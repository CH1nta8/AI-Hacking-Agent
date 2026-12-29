import json
import threading
import time
import pytest

from ai_hacking_agent.core.agent_engine import AgentEngine, AgentRunStore
from ai_hacking_agent.models import AuthorizationRecord


class FakeOrchestrator:
    def __init__(self, statuses=None):
        self.calls = []
        self.statuses = statuses or {}

    def run_scoped(self, agent, target, authorization, task):
        self.calls.append((agent, target, task))
        return {"status": self.statuses.get(agent, "completed"), "agent_result": {"ok": True}}


def auth():
    return AuthorizationRecord.from_dict({
        "authorization_id": "auth-123", "organization": "Example",
        "authorized_by": "security@example.com", "evidence_reference": "ticket-1",
        "in_scope": ["example.com"], "out_of_scope": [],
        "starts_at": "2026-01-01T00:00:00Z", "expires_at": "2030-01-01T00:00:00Z"
    })


def test_engine_executes_dependency_plan_and_persists_events(tmp_path):
    store = AgentRunStore(tmp_path / "runs.db")
    orchestrator = FakeOrchestrator()
    events = []
    engine = AgentEngine(orchestrator, store, events.append)
    result = engine.run("example.com", auth(), [
        {"id": "recon", "agent": "passive-recon", "task": {"assets": ["example.com"]}},
        {"id": "review", "agent": "code-review", "task": {}, "depends_on": ["recon"]},
    ])
    assert result["status"] == "completed"
    saved = store.get(result["run_id"])
    assert [x["status"] for x in saved["steps"]] == ["completed", "completed"]
    assert any(x["type"] == "agent.dispatch" for x in events)
    assert saved["events"]


def test_engine_stops_after_blocked_step_and_skips_dependants(tmp_path):
    store = AgentRunStore(tmp_path / "runs.db")
    engine = AgentEngine(FakeOrchestrator({"passive-recon": "blocked"}), store)
    result = engine.run("example.com", auth(), [
        {"id": "one", "agent": "passive-recon", "task": {}},
        {"id": "two", "agent": "code-review", "task": {}, "depends_on": ["one"]},
    ])
    assert result["status"] == "blocked"
    saved = store.get(result["run_id"])
    assert [x["status"] for x in saved["steps"]] == ["blocked", "skipped"]


def test_engine_cancellation_before_first_step(tmp_path):
    event = threading.Event()
    event.set()
    store = AgentRunStore(tmp_path / "runs.db")
    fake = FakeOrchestrator()
    result = AgentEngine(fake, store).run(
        "example.com", auth(), [{"agent": "passive-recon", "task": {}}], cancel_event=event)
    assert result["status"] == "cancelled"
    assert fake.calls == []


def test_engine_rejects_invalid_plan_before_execution(tmp_path):
    fake = FakeOrchestrator()
    result = AgentEngine(fake, AgentRunStore(tmp_path / "runs.db")).run(
        "example.com", auth(), [
            {"id": "a", "agent": "passive-recon", "task": {}, "depends_on": ["missing"]}
        ])
    assert result["status"] == "rejected"
    assert fake.calls == []


def test_engine_refuses_to_replay_interrupted_step(tmp_path):
    store = AgentRunStore(tmp_path / "runs.db")
    plan = [{"id": "a", "agent": "passive-recon", "task": {}, "depends_on": []}]
    run_id = store.create("example.com", auth().authorization_id, plan)
    token = store.claim(run_id, "a", worker_id="crashed-worker", lease_seconds=5)
    assert token
    with store._connect() as db:
        db.execute("UPDATE agent_run_steps SET lease_expires_at=? WHERE run_id=? AND assignment_id=?",
                   ("2000-01-01T00:00:00+00:00", run_id, "a"))
    fake = FakeOrchestrator()
    result = AgentEngine(fake, store).resume(run_id, "example.com", auth())
    assert result["status"] == "needs_reconciliation"
    assert fake.calls == []


def test_engine_rejects_target_or_authorization_mismatch(tmp_path):
    store = AgentRunStore(tmp_path / "runs.db")
    run_id = store.create("example.com", auth().authorization_id, [
        {"id": "a", "agent": "passive-recon", "task": {}, "depends_on": []}])
    result = AgentEngine(FakeOrchestrator(), store).resume(run_id, "other.example.com", auth())
    assert result["status"] == "rejected"


def test_engine_cli_parser_exposes_run_resume_and_list():
    from ai_hacking_agent.cli import build_parser
    parser = build_parser()
    assert parser.parse_args(["engine", "list"]).engine_command == "list"
    assert parser.parse_args(["engine", "run", "--authorization", "a.json", "--target", "example.com", "--assignments", "plan.json"]).engine_command == "run"
    assert parser.parse_args(["engine", "resume", "run-1", "--authorization", "a.json", "--target", "example.com"]).engine_command == "resume"



def test_agent_engine_persists_recon_aggregate_scope_history(tmp_path):
    from ai_hacking_agent.core.controller import MasterController
    from ai_hacking_agent.core.orchestrator import Orchestrator

    authorization = auth()
    authorization.in_scope.append("*.example.com")
    orchestrator = Orchestrator(MasterController(str(tmp_path / "engine-recon.sqlite")))
    store = AgentRunStore(tmp_path / "runs.db")
    result = AgentEngine(orchestrator, store).run("example.com", authorization, [
        {"id": "recon", "agent": "recon-aggregate",
         "task": {"assets": ["example.com", "api.example.com"]}},
        {"id": "review", "agent": "api-review", "depends_on": ["recon"],
         "task": {"spec": {"openapi": "3.0.0", "info": {"title": "API", "version": "1"},
                           "paths": {}}}},
    ])

    assert result["status"] == "completed"
    recon_step = store.get(result["run_id"])["steps"][0]["result"]
    assert recon_step["agent_result"]["scope_summary"]["in_scope"] == 2
    assert recon_step["agent_result"]["asset_history"]["discovered"] == 2
    assert len(orchestrator.controller.database.list_asset_graph(
        authorization.authorization_id)) == 2



def test_engine_preserves_per_step_authorized_target(tmp_path):
    fake = FakeOrchestrator()
    result = AgentEngine(fake, AgentRunStore(tmp_path / "target-routing.db")).run("example.com", auth(), [
        {"id": "recon", "agent": "passive-recon",
         "task": {"target": "api.example.com", "assets": ["api.example.com"]}},
    ])
    assert result["status"] == "completed"
    assert fake.calls[0][1] == "api.example.com"


def test_agent_run_lease_prevents_concurrent_worker_resume_and_fences_finish(tmp_path):
    store = AgentRunStore(tmp_path / "leases.db")
    run_id = store.create("example.com", auth().authorization_id, [
        {"id": "a", "agent": "passive-recon", "task": {}, "depends_on": []}])
    token = store.claim(run_id, "a", worker_id="worker-a", lease_seconds=10)
    assert token
    assert "lease_token" not in store.get(run_id)["steps"][0]
    result = AgentEngine(FakeOrchestrator(), store).resume(run_id, "example.com", auth())
    assert result["status"] == "already_running"
    assert not store.finish(run_id, "a", "completed", {"status": "completed"},
                            lease_token="wrong-token")
    assert store.heartbeat(run_id, "a", "worker-a", token, 10)
    assert store.finish(run_id, "a", "completed", {"status": "completed"},
                        lease_token=token)


def test_agent_run_expired_lease_requires_manual_reconciliation(tmp_path):
    store = AgentRunStore(tmp_path / "expired.db")
    run_id = store.create("example.com", auth().authorization_id, [
        {"id": "a", "agent": "passive-recon", "task": {}, "depends_on": []}])
    assert store.claim(run_id, "a", worker_id="crashed-worker", lease_seconds=5)
    with store._connect() as db:
        db.execute("UPDATE agent_run_steps SET lease_expires_at=? WHERE run_id=? AND assignment_id=?",
                   ("2000-01-01T00:00:00+00:00", run_id, "a"))
    fake = FakeOrchestrator()
    result = AgentEngine(fake, store).resume(run_id, "example.com", auth())
    assert result["status"] == "needs_reconciliation"
    assert fake.calls == []


def test_agent_run_expired_lease_requires_operator_reconciliation_before_retry(tmp_path):
    store = AgentRunStore(tmp_path / "manual-reconcile.db")
    authorization = auth()
    run_id = store.create("example.com", authorization.authorization_id, [
        {"id": "a", "agent": "passive-recon", "task": {}, "depends_on": []}])
    assert store.claim(run_id, "a", worker_id="crashed-worker", lease_seconds=5)
    with store._connect() as db:
        db.execute("UPDATE agent_run_steps SET lease_expires_at=? WHERE run_id=? AND assignment_id=?",
                   ("2000-01-01T00:00:00+00:00", run_id, "a"))
    store.set_run_status(run_id, "needs_reconciliation")
    resolved = store.resolve_step_reconciliation(run_id, "a", "retry", "operator",
                                                  "Confirmed prior worker is no longer active.")
    assert resolved["step_status"] == "pending"
    assert resolved["run_status"] == "pending"
    fake = FakeOrchestrator()
    resumed = AgentEngine(fake, store).resume(run_id, "example.com", authorization)
    assert resumed["status"] == "completed"
    assert len(fake.calls) == 1


def test_agent_run_reconciliation_cannot_override_active_worker(tmp_path):
    store = AgentRunStore(tmp_path / "active-reconcile.db")
    authorization = auth()
    run_id = store.create("example.com", authorization.authorization_id, [
        {"id": "a", "agent": "passive-recon", "task": {}, "depends_on": []}])
    assert store.claim(run_id, "a", worker_id="active-worker", lease_seconds=60)
    store.set_run_status(run_id, "needs_reconciliation")
    with pytest.raises(ValueError, match="lease is still active"):
        store.resolve_step_reconciliation(run_id, "a", "retry", "operator", "Attempted override.")


def test_agent_engine_cli_parser_supports_explicit_reconciliation():
    from ai_hacking_agent.cli import build_parser
    args = build_parser().parse_args(["engine", "reconcile", "run-1", "step-1",
        "--decision", "retry", "--actor", "operator", "--reason", "Side effects checked"])
    assert args.engine_command == "reconcile" and args.decision == "retry"


def test_agent_run_expired_worker_cannot_commit_late_result(tmp_path):
    store = AgentRunStore(tmp_path / "late-result.db")
    run_id = store.create("example.com", auth().authorization_id, [
        {"id": "a", "agent": "passive-recon", "task": {}, "depends_on": []}])
    token = store.claim(run_id, "a", worker_id="worker-a", lease_seconds=5)
    with store._connect() as db:
        db.execute("UPDATE agent_run_steps SET lease_expires_at=? WHERE run_id=? AND assignment_id=?",
                   ("2000-01-01T00:00:00+00:00", run_id, "a"))
    assert not store.finish(run_id, "a", "completed", {"status": "completed"},
                            lease_token=token)


def test_agent_run_store_requires_file_backed_database_and_valid_run_states(tmp_path):
    with pytest.raises(ValueError, match="file-backed"):
        AgentRunStore(":memory:")
    store = AgentRunStore(tmp_path / "states.db")
    with pytest.raises(ValueError, match="Unsupported"):
        store.set_run_status("missing", "arbitrary")
    with pytest.raises(ValueError, match="Unknown"):
        store.set_run_status("missing", "running")


def test_agent_run_scheduler_lease_is_exclusive_heartbeated_and_fenced(tmp_path):
    store = AgentRunStore(tmp_path / "scheduler-leases.db")
    run_id = store.create("example.com", auth().authorization_id, [
        {"id": "a", "agent": "passive-recon", "task": {}, "depends_on": []}])
    token = store.claim_run(run_id, worker_id="scheduler-a", lease_seconds=5)
    assert token
    assert store.claim_run(run_id, worker_id="scheduler-b", lease_seconds=5) is None
    assert store.heartbeat_run(run_id, "scheduler-a", token, lease_seconds=5)
    assert not store.release_run(run_id, "scheduler-b", token)
    assert store.release_run(run_id, "scheduler-a", token)
    assert store.claim_run(run_id, worker_id="scheduler-b", lease_seconds=5)


def test_agent_run_reconciliation_cannot_override_active_scheduler_lease(tmp_path):
    store = AgentRunStore(tmp_path / "scheduler-reconcile.db")
    run_id = store.create("example.com", auth().authorization_id, [
        {"id": "a", "agent": "passive-recon", "task": {}, "depends_on": []}])
    scheduler = store.claim_run(run_id, worker_id="scheduler-a", lease_seconds=60)
    step = store.claim(run_id, "a", worker_id="step-worker", lease_seconds=5)
    assert scheduler and step
    with store._connect() as db:
        db.execute("UPDATE agent_run_steps SET lease_expires_at=? WHERE run_id=? AND assignment_id=?",
                   ("2000-01-01T00:00:00+00:00", run_id, "a"))
    store.set_run_status(run_id, "needs_reconciliation")
    with pytest.raises(ValueError, match="scheduler lease is still active"):
        store.resolve_step_reconciliation(run_id, "a", "retry", "operator", "Tried to override scheduler.")


def test_agent_engine_concurrent_scheduler_resume_is_exclusive(tmp_path):
    entered = threading.Event()
    release = threading.Event()
    class BlockingOrchestrator(FakeOrchestrator):
        def run_scoped(self, agent, target, authorization, task):
            self.calls.append((agent, target, task))
            entered.set()
            assert release.wait(3)
            return {"status": "completed"}
    store = AgentRunStore(tmp_path / "scheduler-exclusive.db")
    orchestrator = BlockingOrchestrator()
    engine = AgentEngine(orchestrator, store)
    outcome = {}
    def execute():
        outcome["result"] = engine.run("example.com", auth(), [
            {"id": "a", "agent": "passive-recon", "task": {}}])
    thread = threading.Thread(target=execute)
    thread.start()
    assert entered.wait(2)
    run_id = next(item["run_id"] for item in store.list_runs())
    concurrent = engine.resume(run_id, "example.com", auth())
    assert concurrent["status"] == "already_running"
    release.set()
    thread.join(timeout=5)
    assert not thread.is_alive()
    assert outcome["result"]["status"] == "completed"
    assert len(orchestrator.calls) == 1


def test_agent_engine_runs_independent_steps_in_parallel(tmp_path):
    barrier = threading.Barrier(2)
    class ParallelOrchestrator(FakeOrchestrator):
        def run_scoped(self, agent, target, authorization, task):
            self.calls.append((agent, target, task))
            barrier.wait(timeout=3)
            return {"status": "completed"}
    orchestrator = ParallelOrchestrator()
    result = AgentEngine(orchestrator, AgentRunStore(tmp_path / "parallel.db")).run(
        "example.com", auth(), [
            {"id": "one", "agent": "passive-recon", "task": {}},
            {"id": "two", "agent": "code-review", "task": {}},
        ], max_workers=2)
    assert result["status"] == "completed"
    assert len(orchestrator.calls) == 2


def test_agent_engine_respects_worker_limit_and_stops_scheduling_after_failure(tmp_path):
    lock = threading.Lock()
    active = 0
    maximum = 0
    calls = []
    class LimitedOrchestrator(FakeOrchestrator):
        def run_scoped(self, agent, target, authorization, task):
            nonlocal active, maximum
            with lock:
                active += 1
                maximum = max(maximum, active)
                calls.append(agent)
            time.sleep(0.05)
            with lock:
                active -= 1
            return {"status": "blocked" if agent == "passive-recon" else "completed"}
    import time
    result = AgentEngine(LimitedOrchestrator(), AgentRunStore(tmp_path / "bounded-pool.db")).run(
        "example.com", auth(), [
            {"id": "one", "agent": "passive-recon", "task": {}},
            {"id": "two", "agent": "code-review", "task": {}},
            {"id": "three", "agent": "api-review", "task": {}},
            {"id": "four", "agent": "network-review", "task": {}},
        ], max_workers=2)
    assert maximum <= 2
    assert maximum == 2
    assert result["status"] == "blocked"
    assert "api-review" not in calls and "network-review" not in calls
    saved = AgentRunStore(tmp_path / "bounded-pool.db").get(result["run_id"])
    assert saved["steps"][2]["status"] == "skipped"
    assert saved["steps"][3]["status"] == "skipped"


def test_agent_engine_converts_worker_exceptions_to_terminal_error(tmp_path):
    class RaisingOrchestrator(FakeOrchestrator):
        def run_scoped(self, *args):
            raise RuntimeError("sensitive detail must not be stored")
    store = AgentRunStore(tmp_path / "worker-exception.db")
    result = AgentEngine(RaisingOrchestrator(), store).run(
        "example.com", auth(), [{"id": "one", "agent": "passive-recon", "task": {}}])
    assert result["status"] == "partial"
    step = store.get(result["run_id"])["steps"][0]
    assert step["status"] == "error"
    assert step["error_type"] == "RuntimeError"
    assert "sensitive detail" not in json.dumps(step["result"])


def test_agent_engine_rejects_worker_limits_outside_bounds(tmp_path):
    engine = AgentEngine(FakeOrchestrator(), AgentRunStore(tmp_path / "worker-bounds.db"))
    result = engine.run("example.com", auth(), [
        {"id": "one", "agent": "passive-recon", "task": {}}], max_workers=6)
    assert result["status"] == "rejected"
