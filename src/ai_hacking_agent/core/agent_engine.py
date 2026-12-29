"""Durable, policy-gated lifecycle engine for specialist agent plans.

The engine owns run state and scheduling; agents never receive broader authority
than the target passed through Orchestrator.run_scoped.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import threading
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from uuid import uuid4

from ai_hacking_agent.core.task_contract import validate_team_plan
from ai_hacking_agent.models import AuthorizationRecord


class AgentRunStore:
    """Small durable SQLite checkpoint store; permissions are private on POSIX."""
    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        if self.path == ":memory:":
            raise ValueError("AgentRunStore requires a durable file-backed SQLite database.")
        Path(self.path).expanduser().parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._lock = threading.RLock()
        with self._connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS agent_runs(
                    run_id TEXT PRIMARY KEY, target TEXT NOT NULL,
                    authorization_id TEXT NOT NULL, plan_json TEXT NOT NULL,
                    status TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                    scheduler_worker_id TEXT, scheduler_lease_token TEXT,
                    scheduler_lease_expires_at TEXT, scheduler_heartbeat_at TEXT
                );
                CREATE TABLE IF NOT EXISTS agent_run_steps(
                    run_id TEXT NOT NULL, assignment_id TEXT NOT NULL, agent TEXT NOT NULL,
                    task_json TEXT NOT NULL, depends_json TEXT NOT NULL, status TEXT NOT NULL,
                    result_json TEXT, started_at TEXT, finished_at TEXT, error_type TEXT,
                    worker_id TEXT, lease_token TEXT, lease_expires_at TEXT,
                    heartbeat_at TEXT, attempt_count INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY(run_id, assignment_id),
                    FOREIGN KEY(run_id) REFERENCES agent_runs(run_id) ON DELETE CASCADE
                );
                CREATE TABLE IF NOT EXISTS agent_run_events(
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL,
                    event_type TEXT NOT NULL, payload_json TEXT NOT NULL, created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_agent_runs_updated ON agent_runs(updated_at);
                CREATE INDEX IF NOT EXISTS idx_agent_events_run ON agent_run_events(run_id,event_id);
            """)
            run_columns = {row["name"] for row in db.execute("PRAGMA table_info(agent_runs)")}
            for name in ("scheduler_worker_id", "scheduler_lease_token",
                         "scheduler_lease_expires_at", "scheduler_heartbeat_at"):
                if name not in run_columns:
                    db.execute(f"ALTER TABLE agent_runs ADD COLUMN {name} TEXT")
            columns = {row["name"] for row in db.execute("PRAGMA table_info(agent_run_steps)")}
            for name, declaration in (
                ("worker_id", "TEXT"), ("lease_token", "TEXT"),
                ("lease_expires_at", "TEXT"), ("heartbeat_at", "TEXT"),
                ("attempt_count", "INTEGER NOT NULL DEFAULT 0"),
            ):
                if name not in columns:
                    db.execute(f"ALTER TABLE agent_run_steps ADD COLUMN {name} {declaration}")
        if os.name == "posix":
            for candidate in (self.path, self.path + "-wal", self.path + "-shm"):
                try:
                    os.chmod(candidate, 0o600)
                except OSError:
                    pass

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=15)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=15000")
        return db

    @staticmethod
    def _now() -> str:
        return datetime.now(timezone.utc).isoformat()

    def create(self, target: str, authorization_id: str, plan: list[dict[str, Any]]) -> str:
        if not isinstance(target, str) or not target.strip() or len(target) > 2048:
            raise ValueError("Run target must contain 1 to 2048 characters.")
        if not isinstance(authorization_id, str) or not authorization_id.strip() or len(authorization_id) > 128:
            raise ValueError("Authorization ID must contain 1 to 128 characters.")
        run_id, now = str(uuid4()), self._now()
        encoded = json.dumps(plan, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
        if len(encoded.encode("utf-8")) > 1_000_000:
            raise ValueError("Serialized agent plan exceeds 1 MB.")
        with self._lock, self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("""INSERT INTO agent_runs
                (run_id,target,authorization_id,plan_json,status,created_at,updated_at)
                VALUES(?,?,?,?,?,?,?)""",
                (run_id, target, authorization_id, encoded, "pending", now, now))
            for item in plan:
                db.execute("""INSERT INTO agent_run_steps
                    (run_id,assignment_id,agent,task_json,depends_json,status)
                    VALUES(?,?,?,?,?,'pending')""",
                    (run_id, item["id"], item["agent"],
                     json.dumps(item["task"], ensure_ascii=False, allow_nan=False),
                     json.dumps(item["depends_on"])))
            self._event(db, run_id, "run.created", {"steps": len(plan)})
        return run_id

    def _event(self, db, run_id: str, event_type: str, payload: dict[str, Any]) -> None:
        encoded = json.dumps(payload, ensure_ascii=False, allow_nan=False, default=str)
        if len(encoded.encode("utf-8")) > 32_000:
            encoded = json.dumps({"truncated": True, "event_type": event_type,
                                  "payload_keys": list(payload)[:50]})
        db.execute("INSERT INTO agent_run_events(run_id,event_type,payload_json,created_at) VALUES(?,?,?,?)",
                   (run_id, event_type, encoded, self._now()))

    def event(self, run_id: str, event_type: str, payload: dict[str, Any]) -> None:
        with self._lock, self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._event(db, run_id, event_type, payload)
            db.execute("UPDATE agent_runs SET updated_at=? WHERE run_id=?", (self._now(), run_id))

    def set_run_status(self, run_id: str, status: str) -> None:
        if status not in {"pending", "running", "completed", "blocked", "partial",
                          "cancelled", "timed_out", "needs_reconciliation"}:
            raise ValueError("Unsupported agent run status.")
        with self._lock, self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            changed = db.execute("UPDATE agent_runs SET status=?,updated_at=? WHERE run_id=?",
                                 (status, self._now(), run_id)).rowcount
            if changed != 1:
                raise ValueError("Unknown agent run ID.")
            self._event(db, run_id, "run." + status, {})

    def claim_run(self, run_id: str, *, worker_id: str, lease_seconds: int = 60) -> str | None:
        if not isinstance(worker_id, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,120}", worker_id):
            raise ValueError("Worker ID must be a bounded safe identifier.")
        if not isinstance(lease_seconds, int) or isinstance(lease_seconds, bool) or not 5 <= lease_seconds <= 3600:
            raise ValueError("Run lease duration must be between 5 and 3600 seconds.")
        now_dt = datetime.now(timezone.utc)
        now = now_dt.isoformat()
        expiry = datetime.fromtimestamp(now_dt.timestamp() + lease_seconds, timezone.utc).isoformat()
        token = str(uuid4())
        with self._lock, self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            changed = db.execute("""UPDATE agent_runs SET scheduler_worker_id=?,
                scheduler_lease_token=?,scheduler_lease_expires_at=?,scheduler_heartbeat_at=?,
                status='running',updated_at=? WHERE run_id=? AND status IN
                ('pending','running','cancelled','timed_out') AND
                (scheduler_lease_token IS NULL OR scheduler_lease_expires_at IS NULL
                 OR scheduler_lease_expires_at<=?)""",
                (worker_id, token, expiry, now, now, run_id, now)).rowcount
            if changed:
                self._event(db, run_id, "run.scheduler_claimed",
                    {"worker_id": worker_id, "lease_expires_at": expiry})
                return token
            return None

    def heartbeat_run(self, run_id: str, worker_id: str, lease_token: str,
                      lease_seconds: int = 60) -> bool:
        if not isinstance(lease_seconds, int) or isinstance(lease_seconds, bool) or not 5 <= lease_seconds <= 3600:
            raise ValueError("Run lease duration must be between 5 and 3600 seconds.")
        now_dt = datetime.now(timezone.utc)
        now = now_dt.isoformat()
        expiry = datetime.fromtimestamp(now_dt.timestamp() + lease_seconds, timezone.utc).isoformat()
        with self._lock, self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            changed = db.execute("""UPDATE agent_runs SET scheduler_heartbeat_at=?,
                scheduler_lease_expires_at=?,updated_at=? WHERE run_id=? AND status='running'
                AND scheduler_worker_id=? AND scheduler_lease_token=?
                AND scheduler_lease_expires_at>?""",
                (now, expiry, now, run_id, worker_id, lease_token, now)).rowcount
            return changed == 1

    def release_run(self, run_id: str, worker_id: str, lease_token: str) -> bool:
        now = self._now()
        with self._lock, self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            changed = db.execute("""UPDATE agent_runs SET scheduler_worker_id=NULL,
                scheduler_lease_token=NULL,scheduler_lease_expires_at=NULL,
                scheduler_heartbeat_at=NULL,updated_at=? WHERE run_id=?
                AND scheduler_worker_id=? AND scheduler_lease_token=?""",
                (now, run_id, worker_id, lease_token)).rowcount
            if changed:
                self._event(db, run_id, "run.scheduler_released", {"worker_id": worker_id})
            return changed == 1

    def claim(self, run_id: str, assignment_id: str, *, worker_id: str = "local-worker",
              lease_seconds: int = 60) -> str | None:
        if not isinstance(worker_id, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,120}", worker_id):
            raise ValueError("Worker ID must be a bounded safe identifier.")
        if not isinstance(lease_seconds, int) or isinstance(lease_seconds, bool) or not 5 <= lease_seconds <= 3600:
            raise ValueError("Lease duration must be between 5 and 3600 seconds.")
        now_dt = datetime.now(timezone.utc)
        now = now_dt.isoformat()
        expiry = datetime.fromtimestamp(now_dt.timestamp() + lease_seconds, timezone.utc).isoformat()
        token = str(uuid4())
        with self._lock, self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            cur = db.execute("""UPDATE agent_run_steps SET status='running',started_at=?,
                worker_id=?,lease_token=?,lease_expires_at=?,heartbeat_at=?,
                attempt_count=attempt_count+1
                WHERE run_id=? AND assignment_id=? AND status='pending'""",
                (now, worker_id, token, expiry, now, run_id, assignment_id))
            if cur.rowcount:
                self._event(db, run_id, "step.started",
                    {"assignment_id": assignment_id, "worker_id": worker_id,
                     "lease_expires_at": expiry})
                return token
            return None

    def heartbeat(self, run_id: str, assignment_id: str, worker_id: str,
                  lease_token: str, lease_seconds: int = 60) -> bool:
        if not isinstance(lease_seconds, int) or isinstance(lease_seconds, bool) or not 5 <= lease_seconds <= 3600:
            raise ValueError("Lease duration must be between 5 and 3600 seconds.")
        now_dt = datetime.now(timezone.utc)
        now = now_dt.isoformat()
        expiry = datetime.fromtimestamp(now_dt.timestamp() + lease_seconds, timezone.utc).isoformat()
        with self._lock, self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            changed = db.execute("""UPDATE agent_run_steps SET heartbeat_at=?,lease_expires_at=?
                WHERE run_id=? AND assignment_id=? AND status='running'
                AND worker_id=? AND lease_token=? AND lease_expires_at>?""",
                (now, expiry, run_id, assignment_id, worker_id, lease_token, now)).rowcount
            if changed:
                self._event(db, run_id, "step.heartbeat",
                    {"assignment_id": assignment_id, "worker_id": worker_id,
                     "lease_expires_at": expiry})
            return changed == 1

    def finish(self, run_id: str, assignment_id: str, status: str,
               result: dict[str, Any] | None = None, error_type: str | None = None,
               *, lease_token: str) -> bool:
        if status not in {"completed", "blocked", "rejected", "error", "skipped"}:
            raise ValueError("Unsupported terminal step status.")
        encoded = json.dumps(result, ensure_ascii=False, allow_nan=False, default=str) if result is not None else None
        if encoded and len(encoded.encode("utf-8")) > 512_000:
            status, encoded, error_type = "error", None, "ResultTooLarge"
        with self._lock, self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            changed = db.execute("""UPDATE agent_run_steps SET status=?,result_json=?,finished_at=?,
                error_type=?,worker_id=NULL,lease_token=NULL,lease_expires_at=NULL,heartbeat_at=NULL
                WHERE run_id=? AND assignment_id=? AND status='running' AND lease_token=?
                AND lease_expires_at>?""",
                (status, encoded, self._now(), error_type, run_id, assignment_id, lease_token,
                 self._now())).rowcount
            if changed:
                self._event(db, run_id, "step." + status, {"assignment_id": assignment_id,
                                                           "error_type": error_type})
            return changed == 1

    def resolve_step_reconciliation(self, run_id: str, assignment_id: str,
                                    decision: str, actor: str, reason: str) -> dict[str, Any]:
        if decision not in {"retry", "mark_completed", "mark_failed"}:
            raise ValueError("Decision must be retry, mark_completed, or mark_failed.")
        if not isinstance(actor, str) or not actor.strip() or len(actor) > 120:
            raise ValueError("Reconciliation actor must contain 1 to 120 characters.")
        if not isinstance(reason, str) or not reason.strip() or len(reason) > 1000:
            raise ValueError("A reconciliation reason of 1 to 1000 characters is required.")
        now = datetime.now(timezone.utc)
        timestamp = now.isoformat()
        with self._lock, self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            run = db.execute("""SELECT status,scheduler_lease_expires_at
                FROM agent_runs WHERE run_id=?""", (run_id,)).fetchone()
            step = db.execute("""SELECT status,lease_expires_at FROM agent_run_steps
                WHERE run_id=? AND assignment_id=?""", (run_id, assignment_id)).fetchone()
            if run is None or step is None:
                raise ValueError("Unknown run or assignment.")
            if run["status"] not in {"running", "needs_reconciliation"} or step["status"] != "running":
                raise ValueError("Only a running step in a reconciliation-required run can be resolved.")
            scheduler_expiry = run["scheduler_lease_expires_at"]
            if scheduler_expiry and datetime.fromisoformat(scheduler_expiry) > now:
                raise ValueError("The run scheduler lease is still active; do not override a live scheduler.")
            expiry = step["lease_expires_at"]
            if expiry and datetime.fromisoformat(expiry) > now:
                raise ValueError("The worker lease is still active; do not override a live worker.")
            if decision == "retry":
                db.execute("""UPDATE agent_run_steps SET status='pending',result_json=NULL,
                    started_at=NULL,finished_at=NULL,error_type=NULL,worker_id=NULL,
                    lease_token=NULL,lease_expires_at=NULL,heartbeat_at=NULL
                    WHERE run_id=? AND assignment_id=?""", (run_id, assignment_id))
                new_status = "pending"
            else:
                step_status = "completed" if decision == "mark_completed" else "error"
                payload = json.dumps({"status": step_status, "operator_reconciled": True,
                                      "actor": actor.strip(), "reason": reason.strip()},
                                     ensure_ascii=False, allow_nan=False)
                db.execute("""UPDATE agent_run_steps SET status=?,result_json=?,finished_at=?,
                    error_type=?,worker_id=NULL,lease_token=NULL,lease_expires_at=NULL,heartbeat_at=NULL
                    WHERE run_id=? AND assignment_id=?""",
                    (step_status, payload, timestamp,
                     None if step_status == "completed" else "OperatorReconciled",
                     run_id, assignment_id))
                new_status = step_status
            remaining = db.execute("""SELECT COUNT(*) FROM agent_run_steps
                WHERE run_id=? AND status='running'""", (run_id,)).fetchone()[0]
            run_status = "needs_reconciliation" if remaining else (
                "partial" if decision == "mark_failed" else "pending")
            db.execute("UPDATE agent_runs SET status=?,updated_at=? WHERE run_id=?",
                       (run_status, timestamp, run_id))
            self._event(db, run_id, "step.reconciled", {
                "assignment_id": assignment_id, "decision": decision,
                "actor": actor.strip(), "reason": reason.strip()[:1000]})
        return {"run_id": run_id, "assignment_id": assignment_id,
                "step_status": new_status, "run_status": run_status}

    def get(self, run_id: str) -> dict[str, Any] | None:
        with self._connect() as db:
            run = db.execute("SELECT * FROM agent_runs WHERE run_id=?", (run_id,)).fetchone()
            if run is None:
                return None
            steps = db.execute("SELECT * FROM agent_run_steps WHERE run_id=? ORDER BY rowid",
                               (run_id,)).fetchall()
            events = db.execute("SELECT event_type,payload_json,created_at FROM agent_run_events "
                                "WHERE run_id=? ORDER BY event_id", (run_id,)).fetchall()
        result = dict(run)
        result.pop("scheduler_lease_token", None)
        result["plan"] = json.loads(result.pop("plan_json"))
        result["steps"] = []
        for row in steps:
            item = dict(row)
            item.pop("lease_token", None)
            item["task"] = json.loads(item.pop("task_json"))
            item["depends_on"] = json.loads(item.pop("depends_json"))
            item["result"] = json.loads(item.pop("result_json")) if item.get("result_json") else None
            result["steps"].append(item)
        result["events"] = [{"type": e["event_type"], "payload": json.loads(e["payload_json"]),
                             "created_at": e["created_at"]} for e in events]
        return result

    def list_runs(self, limit: int = 50) -> list[dict[str, Any]]:
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 200:
            raise ValueError("Run listing limit must be between 1 and 200.")
        with self._connect() as db:
            rows = db.execute("SELECT run_id,target,authorization_id,status,created_at,updated_at "
                              "FROM agent_runs ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        return [dict(row) for row in rows]


class AgentEngine:
    """Bounded sequential DAG executor with durable checkpoints and safe resume."""
    def __init__(self, orchestrator, store: AgentRunStore, event_hook: Callable | None = None):
        self.orchestrator = orchestrator
        self.store = store
        self.event_hook = event_hook
        self.worker_id = f"agent-worker-{os.getpid()}-{uuid4()}"

    def _emit(self, run_id: str, event_type: str, payload: dict[str, Any]) -> None:
        self.store.event(run_id, event_type, payload)
        if self.event_hook:
            try:
                self.event_hook({"run_id": run_id, "type": event_type, **payload})
            except Exception:
                self.store.event(run_id, "hook.error", {"source_event": event_type})

    def _execute_claimed(self, run_id: str, target: str, authorization: AuthorizationRecord,
                         *, cancel_event=None, timeout_seconds: int = 900, max_steps: int = 12,
                         max_workers: int = 3, resume: bool = False,
                         scheduler_lease_lost=None) -> dict[str, Any]:
        started = time.monotonic()
        deadline = started + timeout_seconds
        snapshot = self.store.get(run_id)
        if snapshot is None:
            return {"status": "rejected", "reason": "Unknown run ID."}
        if snapshot["target"] != target or snapshot["authorization_id"] != authorization.authorization_id:
            return {"status": "rejected", "reason": "Run target or authorization identity mismatch."}
        steps = snapshot["steps"]
        if len(steps) > max_steps:
            return {"status": "rejected", "reason": "Stored plan exceeds this execution's step budget."}
        if snapshot["status"] == "completed":
            return {"status": "completed", "run_id": run_id,
                    "steps": {step["assignment_id"]: step["status"] for step in steps}}
        if snapshot["status"] == "needs_reconciliation":
            return {"status": "needs_reconciliation", "run_id": run_id,
                    "reason": "An operator must reconcile interrupted work before this run can continue."}
        running = [step for step in steps if step["status"] == "running"]
        if running:
            now = datetime.now(timezone.utc)
            active = [step for step in running if step.get("lease_expires_at")
                      and datetime.fromisoformat(step["lease_expires_at"]) > now]
            if active:
                return {"status": "already_running", "run_id": run_id,
                        "reason": "Another worker holds an active step lease."}
            self.store.set_run_status(run_id, "needs_reconciliation")
            return {"status": "needs_reconciliation", "run_id": run_id,
                    "reason": "A worker lease expired while a step was running. Side effects are uncertain; automatic replay is disabled."}
        if any(s["status"] in {"error", "blocked", "rejected"} for s in steps):
            return {"status": "partial", "run_id": run_id,
                    "reason": "Run contains terminal failed steps; create a new run for a fresh execution."}
        self.store.set_run_status(run_id, "running")
        statuses = {step["assignment_id"]: step["status"] for step in steps}
        pending = {step["assignment_id"]: step for step in steps if step["status"] == "pending"}
        in_flight = {}
        completed_now = 0
        stop_reason = None

        def mark_skipped(step, reason):
            sid = step["assignment_id"]
            token = self.store.claim(run_id, sid, worker_id=self.worker_id)
            if not token:
                return False
            finished = self.store.finish(
                run_id, sid, "skipped", {"status": "skipped", "reason": reason},
                lease_token=token)
            if finished:
                statuses[sid] = "skipped"
            return finished

        def execute_step(step):
            sid = step["assignment_id"]
            step_worker_id = f"{self.worker_id}:{threading.current_thread().name}"
            lease_token = self.store.claim(
                run_id, sid, worker_id=step_worker_id, lease_seconds=60)
            if not lease_token:
                return {"status": "claim_lost"}
            self._emit(run_id, "agent.dispatch", {
                "assignment_id": sid, "agent": step["agent"], "worker_id": step_worker_id})
            heartbeat_stop = threading.Event()

            def heartbeat_loop():
                while not heartbeat_stop.wait(20):
                    try:
                        renewed = self.store.heartbeat(
                            run_id, sid, step_worker_id, lease_token, 60)
                    except Exception:
                        renewed = False
                    if not renewed:
                        return

            heartbeat_thread = threading.Thread(target=heartbeat_loop, daemon=True)
            heartbeat_thread.start()
            try:
                step_target = step["task"].get("target", target)
                if step["agent"] == "recon-aggregate":
                    result = self.orchestrator.aggregate_recon(
                        step_target, authorization, step["task"])
                else:
                    result = self.orchestrator.run_scoped(
                        step["agent"], step_target, authorization, step["task"])
                if not isinstance(result, dict):
                    result = {"status": "error", "error_type": "InvalidAgentResult"}
            except Exception as exc:
                result = {"status": "error", "error_type": type(exc).__name__}
            finally:
                heartbeat_stop.set()
                heartbeat_thread.join(timeout=2)
            status = result.get("status", "error")
            if status not in {"completed", "blocked", "rejected", "error"}:
                status = "error"
                result = {"status": "error", "error_type": "InvalidAgentStatus"}
            finished = self.store.finish(
                run_id, sid, status, result,
                result.get("error_type") if status == "error" else None,
                lease_token=lease_token)
            if not finished:
                return {"status": "needs_reconciliation"}
            self._emit(run_id, "agent.result", {"assignment_id": sid, "status": status})
            return {"status": status}

        with ThreadPoolExecutor(max_workers=max_workers,
                                thread_name_prefix="aha-agent-step") as pool:
            while pending or in_flight:
                if scheduler_lease_lost is not None and scheduler_lease_lost.is_set():
                    stop_reason = "lease_lost"
                elif cancel_event is not None and cancel_event.is_set():
                    stop_reason = "cancelled"
                elif time.monotonic() >= deadline:
                    stop_reason = "timed_out"

                if stop_reason is None and not in_flight:
                    # Dispatch in bounded waves. Do not refill a free slot until
                    # every task in the current wave has reported its outcome;
                    # this preserves fail-stop behavior when a sibling blocks.
                    for step in steps:
                        sid = step["assignment_id"]
                        if sid not in pending or len(in_flight) >= max_workers:
                            continue
                        dependency_states = [statuses.get(dep) for dep in step["depends_on"]]
                        if any(state in {"blocked", "error", "rejected", "skipped"}
                               for state in dependency_states):
                            if not mark_skipped(
                                    step, "A prerequisite assignment did not complete."):
                                stop_reason = "claim_lost"
                                break
                            pending.pop(sid, None)
                            continue
                        if all(state == "completed" for state in dependency_states):
                            future = pool.submit(execute_step, step)
                            in_flight[future] = sid
                            pending.pop(sid, None)

                if in_flight:
                    done, _ = wait(tuple(in_flight), timeout=0.2,
                                   return_when=FIRST_COMPLETED)
                    for future in done:
                        sid = in_flight.pop(future)
                        try:
                            outcome = future.result()
                        except Exception:
                            outcome = {"status": "needs_reconciliation"}
                        status = outcome.get("status")
                        if status == "claim_lost":
                            if stop_reason != "lease_lost":
                                stop_reason = "claim_lost"
                        elif status == "needs_reconciliation":
                            if stop_reason != "lease_lost":
                                stop_reason = "needs_reconciliation"
                        else:
                            statuses[sid] = status
                            completed_now += 1
                            if status in {"blocked", "error", "rejected"} and stop_reason in {
                                    None, "cancelled", "timed_out"}:
                                stop_reason = "failed_step"
                    continue

                if stop_reason is not None:
                    break
                if pending:
                    # A validated DAG should always have a ready node or an in-flight
                    # prerequisite. If neither exists, fail closed instead of spinning.
                    stop_reason = "needs_reconciliation"
                    break

        if stop_reason == "lease_lost":
            return {"status": "already_running", "run_id": run_id,
                    "reason": "Scheduler lease was lost; no additional steps were dispatched."}
        if stop_reason == "claim_lost":
            self.store.set_run_status(run_id, "needs_reconciliation")
            return {"status": "needs_reconciliation", "run_id": run_id,
                    "reason": "A step claim changed concurrently; operator reconciliation is required."}
        if stop_reason == "needs_reconciliation":
            self.store.set_run_status(run_id, "needs_reconciliation")
            return {"status": "needs_reconciliation", "run_id": run_id,
                    "reason": "A worker outcome or dependency state could not be safely confirmed."}
        if stop_reason in {"cancelled", "timed_out"}:
            self.store.set_run_status(run_id, stop_reason)
            return {"status": stop_reason, "run_id": run_id,
                    "completed_this_call": completed_now}
        if stop_reason == "failed_step":
            for step in steps:
                sid = step["assignment_id"]
                if sid in pending:
                    if not mark_skipped(
                            step, "Execution stopped after a failed or blocked step."):
                        self.store.set_run_status(run_id, "needs_reconciliation")
                        return {"status": "needs_reconciliation", "run_id": run_id,
                                "reason": "A pending step changed before it could be safely skipped."}
                    pending.pop(sid, None)
            final = "blocked" if "blocked" in statuses.values() else "partial"
            self.store.set_run_status(run_id, final)
            return {"status": final, "run_id": run_id,
                    "completed_this_call": completed_now, "steps": statuses}

        final = "completed" if all(value in {"completed", "skipped"}
                                   for value in statuses.values()) else "partial"
        self.store.set_run_status(run_id, final)
        return {"status": final, "run_id": run_id, "completed_this_call": completed_now,
                "steps": statuses, "elapsed_seconds": round(time.monotonic() - started, 3)}

    def _execute(self, run_id: str, target: str, authorization: AuthorizationRecord,
                 *, cancel_event=None, timeout_seconds: int = 900, max_steps: int = 12,
                 max_workers: int = 3, resume: bool = False) -> dict[str, Any]:
        if not isinstance(max_workers, int) or isinstance(max_workers, bool) or not 1 <= max_workers <= 5:
            return {"status": "rejected", "reason": "max_workers must be between 1 and 5."}
        snapshot = self.store.get(run_id)
        if snapshot is None:
            return {"status": "rejected", "reason": "Unknown run ID."}
        if snapshot["target"] != target or snapshot["authorization_id"] != authorization.authorization_id:
            return {"status": "rejected", "reason": "Run target or authorization identity mismatch."}
        if snapshot["status"] == "completed":
            return {"status": "completed", "run_id": run_id,
                    "steps": {step["assignment_id"]: step["status"] for step in snapshot["steps"]}}
        if snapshot["status"] == "needs_reconciliation":
            return {"status": "needs_reconciliation", "run_id": run_id,
                    "reason": "An operator must reconcile interrupted work before this run can continue."}
        if snapshot["status"] in {"partial", "blocked"}:
            return {"status": snapshot["status"], "run_id": run_id,
                    "reason": "Run contains terminal failed steps; create a new run for a fresh execution."}
        token = self.store.claim_run(run_id, worker_id=self.worker_id, lease_seconds=60)
        if not token:
            current = self.store.get(run_id)
            if current is None:
                return {"status": "rejected", "reason": "Unknown run ID."}
            if current["status"] == "completed":
                return {"status": "completed", "run_id": run_id,
                        "steps": {step["assignment_id"]: step["status"] for step in current["steps"]}}
            if current["status"] == "needs_reconciliation":
                return {"status": "needs_reconciliation", "run_id": run_id,
                        "reason": "An operator must reconcile interrupted work before this run can continue."}
            if current["status"] in {"partial", "blocked"}:
                return {"status": current["status"], "run_id": run_id,
                        "reason": "Run contains terminal failed steps; create a new run for a fresh execution."}
            return {"status": "already_running", "run_id": run_id,
                    "reason": "Another scheduler holds the active run lease."}
        heartbeat_stop = threading.Event()
        lease_lost = threading.Event()

        def scheduler_heartbeat():
            while not heartbeat_stop.wait(20):
                try:
                    renewed = self.store.heartbeat_run(run_id, self.worker_id, token, 60)
                except Exception:
                    renewed = False
                if not renewed:
                    lease_lost.set()
                    return

        heartbeat_thread = threading.Thread(target=scheduler_heartbeat, daemon=True)
        heartbeat_thread.start()
        try:
            return self._execute_claimed(
                run_id, target, authorization, cancel_event=cancel_event,
                timeout_seconds=timeout_seconds, max_steps=max_steps,
                max_workers=max_workers, resume=resume, scheduler_lease_lost=lease_lost)
        finally:
            heartbeat_stop.set()
            heartbeat_thread.join(timeout=2)
            self.store.release_run(run_id, self.worker_id, token)

    def run(self, target: str, authorization: AuthorizationRecord, assignments: list[dict[str, Any]],
            *, cancel_event=None, timeout_seconds: int = 900, max_steps: int = 12,
            max_workers: int = 3) -> dict[str, Any]:
        if not isinstance(timeout_seconds, int) or isinstance(timeout_seconds, bool) or not 1 <= timeout_seconds <= 3600:
            return {"status": "rejected", "reason": "timeout_seconds must be between 1 and 3600."}
        if not isinstance(max_steps, int) or isinstance(max_steps, bool) or not 1 <= max_steps <= 12:
            return {"status": "rejected", "reason": "max_steps must be between 1 and 12."}
        if not isinstance(max_workers, int) or isinstance(max_workers, bool) or not 1 <= max_workers <= 5:
            return {"status": "rejected", "reason": "max_workers must be between 1 and 5."}
        try:
            plan = validate_team_plan(assignments)
        except (TypeError, ValueError) as exc:
            return {"status": "rejected", "reason": str(exc)}
        if len(plan) > max_steps:
            return {"status": "rejected", "reason": "Plan exceeds max_steps."}
        if not isinstance(target, str) or not target.strip() or len(target) > 2048:
            return {"status": "rejected", "reason": "A valid target is required."}
        serial_plan = [{"id": x.assignment_id, "agent": x.agent, "task": x.task,
                        "depends_on": list(x.depends_on)} for x in plan]
        try:
            run_id = self.store.create(target, authorization.authorization_id, serial_plan)
        except (TypeError, ValueError) as exc:
            return {"status": "rejected", "reason": str(exc)}
        return self._execute(run_id, target, authorization, cancel_event=cancel_event,
                             timeout_seconds=timeout_seconds, max_steps=max_steps,
                             max_workers=max_workers)

    def resume(self, run_id: str, target: str, authorization: AuthorizationRecord,
               *, cancel_event=None, timeout_seconds: int = 900, max_steps: int = 12,
               max_workers: int = 3) -> dict[str, Any]:
        if not isinstance(timeout_seconds, int) or isinstance(timeout_seconds, bool) or not 1 <= timeout_seconds <= 3600:
            return {"status": "rejected", "reason": "timeout_seconds must be between 1 and 3600."}
        if not isinstance(max_steps, int) or isinstance(max_steps, bool) or not 1 <= max_steps <= 12:
            return {"status": "rejected", "reason": "max_steps must be between 1 and 12."}
        if not isinstance(max_workers, int) or isinstance(max_workers, bool) or not 1 <= max_workers <= 5:
            return {"status": "rejected", "reason": "max_workers must be between 1 and 5."}
        return self._execute(run_id, target, authorization, cancel_event=cancel_event,
                             timeout_seconds=timeout_seconds, max_steps=max_steps,
                             max_workers=max_workers, resume=True)
