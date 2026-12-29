"""Durable, per-program queue for authorized bug-bounty workflows.

Plans are stored only inside their program's private directory. Authorization
records are never persisted and must be supplied again by an operator.
"""
from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID, uuid4


class ProgramQueueStore:
    STATES = {"queued", "running", "needs_reconciliation", "completed", "blocked", "failed", "abandoned"}

    def __init__(self, path: str | Path, program_id: str) -> None:
        self.path = Path(path).expanduser()
        self.program_id = str(UUID(program_id))
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            self.path.parent.chmod(0o700)
        except OSError:
            pass
        with self.connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("""CREATE TABLE IF NOT EXISTS bounty_queue_jobs(
                job_id TEXT PRIMARY KEY, program_id TEXT NOT NULL, authorization_id TEXT NOT NULL,
                target TEXT NOT NULL, assignments_json TEXT NOT NULL, state TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL, started_at TEXT, finished_at TEXT, result_json TEXT
            )""")
            db.execute("CREATE INDEX IF NOT EXISTS idx_bounty_queue_state ON bounty_queue_jobs(state,created_at)")
        if os.name == "posix":
            try:
                self.path.chmod(0o600)
            except OSError:
                pass

    def connect(self):
        db = sqlite3.connect(self.path, timeout=15)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout=15000")
        return db

    def enqueue(self, authorization_id: str, target: str, assignments: list) -> dict:
        try:
            payload = json.dumps(assignments, ensure_ascii=False, allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise ValueError("Queue assignments must be JSON-safe.") from exc
        if len(payload.encode("utf-8")) > 200_000:
            raise ValueError("Queue assignment plan exceeds 200 KB.")
        if not isinstance(authorization_id, str) or not authorization_id.strip():
            raise ValueError("Authorization ID is required.")
        if not isinstance(target, str) or not target.strip() or len(target) > 253:
            raise ValueError("Target must be bounded non-empty text.")
        job_id = str(uuid4())
        now = datetime.now(timezone.utc).isoformat()
        with self.connect() as db:
            db.execute("""INSERT INTO bounty_queue_jobs
                (job_id,program_id,authorization_id,target,assignments_json,state,attempts,created_at,updated_at)
                VALUES(?,?,?,?,?,'queued',0,?,?)""",
                (job_id, self.program_id, authorization_id, target, payload, now, now))
        return {"job_id": job_id, "program_id": self.program_id, "state": "queued", "created_at": now}

    def claim_next(self) -> dict | None:
        now = datetime.now(timezone.utc).isoformat()
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("""SELECT * FROM bounty_queue_jobs
                WHERE state='queued' ORDER BY created_at,job_id LIMIT 1""").fetchone()
            if row is None:
                return None
            changed = db.execute("""UPDATE bounty_queue_jobs
                SET state='running',attempts=attempts+1,started_at=?,updated_at=?
                WHERE job_id=? AND state='queued'""", (now, now, row["job_id"])).rowcount
            if changed != 1:
                return None
            item = dict(row)
            item["state"] = "running"
            item["attempts"] += 1
            item["started_at"] = now
            item["assignments"] = json.loads(item.pop("assignments_json"))
            return item

    def finish(self, job_id: str, state: str, summary: dict) -> bool:
        if state not in {"completed", "blocked", "failed"}:
            raise ValueError("Final queue state must be completed, blocked, or failed.")
        try:
            payload = json.dumps(summary, ensure_ascii=False, allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise ValueError("Queue result summary must be JSON-safe.") from exc
        if len(payload) > 20_000:
            raise ValueError("Queue result summary exceeds 20 KB.")
        now = datetime.now(timezone.utc).isoformat()
        with self.connect() as db:
            return db.execute("""UPDATE bounty_queue_jobs
                SET state=?,result_json=?,finished_at=?,updated_at=?
                WHERE job_id=? AND state='running'""",
                (state, payload, now, now, str(UUID(job_id)))).rowcount == 1

    def mark_needs_reconciliation(self, job_id: str) -> bool:
        now = datetime.now(timezone.utc).isoformat()
        with self.connect() as db:
            return db.execute("""UPDATE bounty_queue_jobs
                SET state='needs_reconciliation',updated_at=?
                WHERE job_id=? AND state='running'""",
                (now, str(UUID(job_id)))).rowcount == 1

    def resolve_reconciliation(self, job_id: str, decision: str) -> bool:
        if decision not in {"requeue", "abandon"}:
            raise ValueError("Decision must be requeue or abandon.")
        state = "queued" if decision == "requeue" else "abandoned"
        now = datetime.now(timezone.utc).isoformat()
        with self.connect() as db:
            return db.execute("""UPDATE bounty_queue_jobs
                SET state=?,started_at=NULL,finished_at=?,updated_at=?
                WHERE job_id=? AND state='needs_reconciliation'""",
                (state, None if decision == "requeue" else now, now, str(UUID(job_id)))).rowcount == 1

    def cancel_queued(self, job_id: str) -> bool:
        """Cancel only a job that has not been claimed by a worker."""
        now = datetime.now(timezone.utc).isoformat()
        with self.connect() as db:
            return db.execute("""UPDATE bounty_queue_jobs
                SET state='abandoned',finished_at=?,updated_at=?
                WHERE job_id=? AND state='queued'""",
                (now, now, str(UUID(job_id)))).rowcount == 1

    def retry_final(self, job_id: str) -> bool:
        """Explicitly requeue a failed/blocked job; authorization is checked on processing."""
        now = datetime.now(timezone.utc).isoformat()
        with self.connect() as db:
            return db.execute("""UPDATE bounty_queue_jobs
                SET state='queued',started_at=NULL,finished_at=NULL,result_json=NULL,updated_at=?
                WHERE job_id=? AND state IN ('failed','blocked')""",
                (now, str(UUID(job_id)))).rowcount == 1

    def list_jobs(self, limit: int = 100) -> list[dict]:
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 500:
            raise ValueError("limit must be between 1 and 500.")
        with self.connect() as db:
            rows = db.execute("""SELECT job_id,program_id,authorization_id,target,state,attempts,
                created_at,updated_at,started_at,finished_at,result_json
                FROM bounty_queue_jobs ORDER BY created_at DESC LIMIT ?""", (limit,)).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            if item["result_json"]:
                item["result"] = json.loads(item.pop("result_json"))
            else:
                item.pop("result_json")
            result.append(item)
        return result
