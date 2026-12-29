from datetime import datetime,timedelta,timezone
from uuid import uuid4
import pytest
from ai_hacking_agent.core.bug_bounty import BugBountyController,BugBountyStore
from ai_hacking_agent.models import AuthorizationRecord

def auth(target="example.com",auth_id=None):
    now=datetime.now(timezone.utc)
    return AuthorizationRecord("Test Org","Program Owner","authorization-proof",[target],[],(now-timedelta(minutes=1)).isoformat(),(now+timedelta(hours=1)).isoformat(),authorization_id=auth_id or str(uuid4()))
def plan(target="example.com"):
    return [{"id":"inventory","agent":"passive-recon","task":{"assets":[target]}}]
def setup(tmp_path):
    store=BugBountyStore(tmp_path/"master.sqlite3")
    return BugBountyController(store,tmp_path/"program-data"),store

def test_registration_rejects_out_of_scope(tmp_path):
    engine,store=setup(tmp_path)
    with pytest.raises(ValueError,match="not authorized"): store.register("Bad","outside.test",auth())
    assert store.list_programs()==[]
def test_register_and_run_persists_isolated_program(tmp_path):
    engine,store=setup(tmp_path); authorization=auth()
    program=store.register("Example bounty","example.com",authorization)
    result=engine.run_program(program["program_id"],authorization,plan())
    assert result["status"]=="completed"
    assert store.list_runs(program["program_id"])[0]["assignment_count"]==1
    assert (tmp_path/"program-data"/program["program_id"]/"agent.sqlite3").exists()
def test_wrong_authorization_is_blocked(tmp_path):
    engine,store=setup(tmp_path); program=store.register("Example","example.com",auth())
    result=engine.run_program(program["program_id"],auth(),plan())
    assert result["status"]=="blocked" and "does not match" in result["reason"]
    assert store.list_runs()==[]
def test_parallel_programs_use_isolated_databases_and_stable_order(tmp_path):
    engine,store=setup(tmp_path); a,b=auth(),auth("other.example"); ids=[str(uuid4()),str(uuid4())]
    jobs=[{"program_id":ids[0],"program_name":"A","target":"example.com","authorization":a,"assignments":plan()},
          {"program_id":ids[1],"program_name":"B","target":"other.example","authorization":b,"assignments":plan("other.example")}]
    result=engine.run_parallel(jobs,2)
    assert [x["status"] for x in result]==["completed","completed"] and len(store.list_runs())==2
    assert all((tmp_path/"program-data"/pid/"agent.sqlite3").exists() for pid in ids)
def test_batch_prevalidation_prevents_partial_registration(tmp_path):
    engine,store=setup(tmp_path); a=auth()
    jobs=[{"program_id":str(uuid4()),"program_name":"Good","target":"example.com","authorization":a,"assignments":plan()},
          {"program_id":str(uuid4()),"program_name":"Bad","target":"outside.test","authorization":a,"assignments":plan()}]
    with pytest.raises(ValueError): engine.run_parallel(jobs)
    assert store.list_programs()==[]
def test_parallel_rejects_duplicate_ids(tmp_path):
    engine,store=setup(tmp_path); a=auth(); pid=str(uuid4())
    job={"program_id":pid,"program_name":"One","target":"example.com","authorization":a,"assignments":plan()}
    with pytest.raises(ValueError,match="Duplicate"): engine.run_parallel([job,job])

def test_run_history_can_list_global_and_program_scoped(tmp_path):
    engine, store = setup(tmp_path)
    authorization = auth()
    program = store.register("History", "example.com", authorization)
    result = engine.run_program(program["program_id"], authorization, plan())
    assert store.list_runs(program["program_id"])[0]["run_id"] == result["run_id"]
    assert store.list_runs()[0]["program_id"] == program["program_id"]

def test_cross_program_index_deduplicates_without_exposing_finding_content(tmp_path):
    from ai_hacking_agent.storage.database import Database
    engine, store = setup(tmp_path)
    authorization_a, authorization_b = auth(), auth()
    program_a = store.register("A", "example.com", authorization_a)
    program_b = store.register("B", "example.com", authorization_b)
    for program in (program_a, program_b):
        db_path = tmp_path / "program-data" / program["program_id"] / "agent.sqlite3"
        db_path.parent.mkdir(parents=True)
        db = Database(db_path)
        db.add_finding("Reflected input", "example.com", "medium",
                       "Sensitive private description", [], "unique-" + program["program_id"])
        indexed = store.index_program_findings(program["program_id"], db_path)
        assert indexed["indexed"] == 1
    intelligence = store.list_cross_program_intelligence()
    assert len(intelligence) == 1
    assert intelligence[0]["program_count"] == 2
    assert "Reflected input" not in str(intelligence)
    assert "Sensitive private description" not in str(intelligence)

def test_cross_program_index_is_idempotent(tmp_path):
    from ai_hacking_agent.storage.database import Database
    engine, store = setup(tmp_path)
    authorization = auth()
    program = store.register("Idempotent", "example.com", authorization)
    db_path = tmp_path / "program-data" / program["program_id"] / "agent.sqlite3"
    db_path.parent.mkdir(parents=True)
    db = Database(db_path)
    db.add_finding("Issue", "example.com", "low", "Description", [], "stable")
    assert store.index_program_findings(program["program_id"], db_path)["indexed"] == 1
    assert store.index_program_findings(program["program_id"], db_path)["indexed"] == 0

def test_program_lifecycle_pause_resume_archive_and_events(tmp_path):
    engine, store = setup(tmp_path)
    authorization = auth()
    program = store.register("Lifecycle", "example.com", authorization)
    assert program["state"] == "ready"
    assert store.set_program_state(program["program_id"], "active")["state"] == "active"
    assert store.set_program_state(program["program_id"], "paused")["state"] == "paused"
    blocked = engine.run_program(program["program_id"], authorization, plan())
    assert blocked["status"] == "blocked"
    assert store.list_runs() == []
    assert store.set_program_state(program["program_id"], "active")["state"] == "active"
    result = engine.run_program(program["program_id"], authorization, plan())
    assert result["status"] == "completed"
    # A successful run must not overwrite the operator-controlled lifecycle state.
    assert store.get_program(program["program_id"])["state"] == "active"
    store.set_program_state(program["program_id"], "archived")
    with pytest.raises(ValueError, match="Invalid lifecycle"):
        store.set_program_state(program["program_id"], "active")
    assert engine.run_program(program["program_id"], authorization, plan())["status"] == "blocked"
    events = store.list_program_events(program["program_id"])
    assert [event["new_state"] for event in reversed(events)] == ["active", "paused", "active", "archived"]

def test_parallel_batch_rejects_paused_registered_program_before_execution(tmp_path):
    engine, store = setup(tmp_path)
    authorization = auth()
    program = store.register("Paused", "example.com", authorization)
    store.set_program_state(program["program_id"], "paused")
    job = {"program_id": program["program_id"], "target": "example.com",
           "authorization": authorization, "assignments": plan()}
    with pytest.raises(ValueError, match="paused or archived"):
        engine.run_parallel([job])
    assert store.list_runs() == []

def test_program_state_rejects_invalid_values_and_unknown_ids(tmp_path):
    _, store = setup(tmp_path)
    with pytest.raises(ValueError, match="State must"):
        store.set_program_state(str(uuid4()), "deleted")
    with pytest.raises(ValueError, match="Unknown program"):
        store.set_program_state(str(uuid4()), "paused")

def test_durable_program_queue_enqueue_process_and_isolation(tmp_path):
    engine, store = setup(tmp_path)
    authorization = auth()
    program = store.register("Queued", "example.com", authorization)
    queued = engine.enqueue_program_job(program["program_id"], authorization, plan())
    assert queued["state"] == "queued"
    queue_path = tmp_path / "program-data" / program["program_id"] / "queue.sqlite3"
    assert queue_path.exists()
    jobs = engine.list_program_queue(program["program_id"])
    assert jobs[0]["job_id"] == queued["job_id"]
    assert "assignments" not in jobs[0]
    processed = engine.process_program_queue(program["program_id"], authorization)
    assert processed["processed"][0]["state"] == "completed"
    assert engine.list_program_queue(program["program_id"])[0]["state"] == "completed"

def test_queue_requires_authorization_and_scope_revalidation(tmp_path):
    engine, store = setup(tmp_path)
    authorization = auth()
    program = store.register("Queued", "example.com", authorization)
    with pytest.raises(ValueError, match="does not match"):
        engine.enqueue_program_job(program["program_id"], auth(), plan())
    queued = engine.enqueue_program_job(program["program_id"], authorization, plan())
    assert queued["state"] == "queued"

def test_queue_crash_reconciliation_requires_explicit_operator_decision(tmp_path):
    from ai_hacking_agent.core.bounty_queue import ProgramQueueStore
    engine, store = setup(tmp_path)
    authorization = auth()
    program = store.register("Crash", "example.com", authorization)
    engine.enqueue_program_job(program["program_id"], authorization, plan())
    queue = ProgramQueueStore(tmp_path / "program-data" / program["program_id"] / "queue.sqlite3",
                              program["program_id"])
    claimed = queue.claim_next()
    assert claimed["state"] == "running"
    assert queue.mark_needs_reconciliation(claimed["job_id"])
    assert engine.reconcile_program_queue(program["program_id"], claimed["job_id"], "requeue")["state"] == "queued"
    assert engine.list_program_queue(program["program_id"])[0]["attempts"] == 1

def test_queue_does_not_auto_replay_running_jobs(tmp_path):
    from ai_hacking_agent.core.bounty_queue import ProgramQueueStore
    engine, store = setup(tmp_path)
    authorization = auth()
    program = store.register("No replay", "example.com", authorization)
    engine.enqueue_program_job(program["program_id"], authorization, plan())
    queue = ProgramQueueStore(tmp_path / "program-data" / program["program_id"] / "queue.sqlite3",
                              program["program_id"])
    queue.claim_next()
    result = engine.process_program_queue(program["program_id"], authorization)
    assert result["processed"] == []
    assert engine.list_program_queue(program["program_id"])[0]["state"] == "running"

def test_program_queue_processes_with_bounded_parallel_workers(tmp_path, monkeypatch):
    import threading
    import time
    engine, store = setup(tmp_path)
    authorization = auth()
    program = store.register("Parallel queue", "example.com", authorization)
    for _ in range(4):
        engine.enqueue_program_job(program["program_id"], authorization, plan())
    active = 0
    peak = 0
    lock = threading.Lock()
    def fake_run(program_id, auth_record, assignments):
        nonlocal active, peak
        with lock:
            active += 1
            peak = max(peak, active)
        time.sleep(0.03)
        with lock:
            active -= 1
        return {"status": "completed", "finding_ids": []}
    monkeypatch.setattr(engine, "run_program", fake_run)
    result = engine.process_program_queue(program["program_id"], authorization, limit=4, workers=2)
    assert len(result["processed"]) == 4
    assert all(item["state"] == "completed" for item in result["processed"])
    assert peak == 2
    assert result["remaining"] == 0

def test_program_queue_worker_limit_and_lifecycle_are_fail_closed(tmp_path):
    engine, store = setup(tmp_path)
    authorization = auth()
    program = store.register("Queue limits", "example.com", authorization)
    with pytest.raises(ValueError, match="workers"):
        engine.process_program_queue(program["program_id"], authorization, workers=6)
    engine.enqueue_program_job(program["program_id"], authorization, plan())
    store.set_program_state(program["program_id"], "paused")
    result = engine.process_program_queue(program["program_id"], authorization, workers=2)
    assert result["processed"] == []
    assert result["blocked"]
    assert engine.list_program_queue(program["program_id"])[0]["state"] == "queued"

def test_queue_cancel_only_cancels_unclaimed_jobs(tmp_path):
    engine, store = setup(tmp_path)
    authorization = auth()
    program = store.register("Cancel queue", "example.com", authorization)
    queued = engine.enqueue_program_job(program["program_id"], authorization, plan())
    assert engine.cancel_program_queue_job(program["program_id"], queued["job_id"])["state"] == "abandoned"
    with pytest.raises(ValueError, match="Only a queued"):
        engine.cancel_program_queue_job(program["program_id"], queued["job_id"])

def test_queue_retry_requires_failed_or_blocked_and_active_program(tmp_path):
    from ai_hacking_agent.core.bounty_queue import ProgramQueueStore
    engine, store = setup(tmp_path)
    authorization = auth()
    program = store.register("Retry queue", "example.com", authorization)
    queued = engine.enqueue_program_job(program["program_id"], authorization, plan())
    q = ProgramQueueStore(tmp_path / "program-data" / program["program_id"] / "queue.sqlite3",
                          program["program_id"])
    claimed = q.claim_next()
    assert q.finish(claimed["job_id"], "failed", {"error_type": "TestError"},
                    lease_token=claimed["lease_token"])
    assert engine.retry_program_queue_job(program["program_id"], queued["job_id"])["state"] == "queued"
    store.set_program_state(program["program_id"], "paused")
    with pytest.raises(ValueError, match="Paused or archived"):
        engine.retry_program_queue_job(program["program_id"], queued["job_id"])

def test_queue_retry_does_not_reset_attempt_counter(tmp_path):
    from ai_hacking_agent.core.bounty_queue import ProgramQueueStore
    engine, store = setup(tmp_path)
    authorization = auth()
    program = store.register("Retry attempts", "example.com", authorization)
    queued = engine.enqueue_program_job(program["program_id"], authorization, plan())
    q = ProgramQueueStore(tmp_path / "program-data" / program["program_id"] / "queue.sqlite3",
                          program["program_id"])
    claimed = q.claim_next()
    q.finish(claimed["job_id"], "blocked", {"reason": "temporary"},
             lease_token=claimed["lease_token"])
    assert q.retry_final(queued["job_id"])
    next_claim = q.claim_next()
    assert next_claim["attempts"] == 2

def test_queue_claims_only_current_worker_batch_before_execution(tmp_path, monkeypatch):
    engine, store = setup(tmp_path)
    authorization = auth()
    program = store.register("Bounded claims", "example.com", authorization)
    for _ in range(7):
        engine.enqueue_program_job(program["program_id"], authorization, plan())
    max_running_seen = 0
    def fake_run(program_id, auth_record, assignments):
        nonlocal max_running_seen
        running = sum(1 for job in engine.list_program_queue(program_id, 100)
                      if job["state"] == "running")
        max_running_seen = max(max_running_seen, running)
        return {"status": "completed", "finding_ids": []}
    monkeypatch.setattr(engine, "run_program", fake_run)
    result = engine.process_program_queue(program["program_id"], authorization, limit=7, workers=2)
    assert len(result["processed"]) == 7
    assert max_running_seen <= 2

def test_assessment_pipeline_runs_scoped_offline_modules_and_generates_draft(tmp_path):
    engine, store = setup(tmp_path)
    authorization = auth()
    program = store.register("Pipeline", "example.com", authorization)
    payload = {
        "recon": {"assets": ["example.com", "www.example.com"]},
        "modules": [
            {"id": "web", "agent": "web-review", "target": "example.com",
             "task": {"url": "https://example.com", "headers": {}, "status_code": 200}},
        ],
    }
    result = engine.run_assessment_pipeline(program["program_id"], authorization, payload)
    assert result["status"] == "completed"
    pipeline = result["assessment_pipeline"]
    assert pipeline["mode"] == "offline_artifact_review"
    assert pipeline["active_testing_performed"] is False
    assert pipeline["human_review_required"] is True
    assert pipeline["finding_count"] >= 1
    assert "# Security Assessment Report" in pipeline["draft_report"]
    assert pipeline["verification"]["confirmed_count"] == 0

    # Verify the complete program-isolated integration boundary: recon history,
    # findings, cross-program opaque index, verification and report audit.
    from ai_hacking_agent.core.orchestrator import Orchestrator
    from ai_hacking_agent.core.program import ProgramContext
    context = ProgramContext(program["name"], authorization.authorization_id,
                             program_id=program["program_id"])
    specialist = Orchestrator.for_program(context, engine.data_root)
    assert len(specialist.controller.database.list_asset_graph(program["program_id"])) == 2
    assert all(specialist.controller.database.get_finding(fid) is not None
               for fid in result["finding_ids"])
    assert result["cross_program_index"]["indexed"] >= 1
    audit = specialist.controller.database.list_audit_events(100)
    assert any(event["event_type"] == "assessment.pipeline_report_generated" for event in audit)

def test_assessment_pipeline_rejects_out_of_scope_module_before_any_run(tmp_path):
    engine, store = setup(tmp_path)
    authorization = auth()
    program = store.register("Pipeline scope", "example.com", authorization)
    payload = {"recon": {"assets": ["example.com"]}, "modules": [
        {"id": "web", "agent": "web-review", "target": "outside.test",
         "task": {"url": "https://outside.test", "headers": {}}}
    ]}
    result = engine.run_assessment_pipeline(program["program_id"], authorization, payload)
    assert result["status"] == "blocked"
    assert store.list_runs(program["program_id"]) == []

def test_assessment_pipeline_rejects_live_agents_and_out_of_scope_embedded_hosts(tmp_path):
    engine, store = setup(tmp_path)
    authorization = auth()
    program = store.register("Pipeline safe", "example.com", authorization)
    live = {"recon": {"assets": ["example.com"]}, "modules": [
        {"id": "live", "agent": "live-web", "target": "example.com", "task": {"url": "https://example.com"}}
    ]}
    result = engine.run_assessment_pipeline(program["program_id"], authorization, live)
    assert result["status"] == "blocked"
    xml = '<nmaprun><host><address addr="203.0.113.9" addrtype="ipv4"/></host></nmaprun>'
    network = {"recon": {"assets": ["example.com"]}, "modules": [
        {"id": "network", "agent": "network-review", "target": "example.com", "task": {"xml": xml}}
    ]}
    result = engine.run_assessment_pipeline(program["program_id"], authorization, network)
    assert result["status"] == "blocked"
    assert store.list_runs(program["program_id"]) == []

def test_assessment_pipeline_checks_web_url_host_and_module_count(tmp_path):
    engine, store = setup(tmp_path)
    authorization = auth()
    program = store.register("Pipeline web", "example.com", authorization)
    payload = {"recon": {"assets": ["example.com"]}, "modules": [
        {"id": "web", "agent": "web-review", "target": "example.com",
         "task": {"url": "https://outside.test", "headers": {}}}
    ]}
    result = engine.run_assessment_pipeline(program["program_id"], authorization, payload)
    assert result["status"] == "blocked"
    assert store.list_runs(program["program_id"]) == []



def test_assessment_report_redacts_sensitive_evidence_keys_recursively():
    import json
    from ai_hacking_agent.core.assessment_pipeline import _safe_report_findings, generate_assessment_report
    findings = [{
        "title":"Evidence review", "target":"example.com", "severity":"high",
        "status":"new", "description":"No secrets here.",
        "evidence":[{"request":{"headers":{"Authorization":"Bearer supersecret-token-value"},
            "body":{"api_key":"another-secret-value"}}}]
    }]
    sanitized = _safe_report_findings(findings)
    serialized = json.dumps(sanitized)
    assert "supersecret-token-value" not in serialized
    assert "another-secret-value" not in serialized
    assert "[REDACTED]" in serialized
    report = generate_assessment_report("Example", "example.com", findings)
    assert "supersecret-token-value" not in report
    assert "another-secret-value" not in report


def test_assessment_pipeline_rejects_non_http_urls_and_userinfo(tmp_path):
    engine, store = setup(tmp_path)
    authorization = auth()
    program = store.register("URL validation", "example.com", authorization)
    for url in ("javascript:alert(1)", "https://user:password@example.com/"):
        payload = {"recon":{"assets":["example.com"]},"modules":[
            {"id":"web","agent":"web-review","target":"example.com",
             "task":{"url":url,"headers":{}}}
        ]}
        result = engine.run_assessment_pipeline(program["program_id"], authorization, payload)
        assert result["status"] == "blocked"
    assert store.list_runs(program["program_id"]) == []


def test_queue_lease_heartbeat_and_fencing_token(tmp_path):
    from ai_hacking_agent.core.bounty_queue import ProgramQueueStore
    pid = str(uuid4())
    queue = ProgramQueueStore(tmp_path / "lease.sqlite", pid)
    queued = queue.enqueue("auth-1", "example.com", [])
    first = queue.claim_next(worker_id="worker-a", lease_seconds=10)
    assert first["job_id"] == queued["job_id"]
    assert queue.claim_next(worker_id="worker-b", lease_seconds=10) is None
    assert queue.heartbeat(first["job_id"], "worker-a", first["lease_token"], 10)
    assert not queue.heartbeat(first["job_id"], "worker-b", first["lease_token"], 10)
    assert not queue.finish(first["job_id"], "completed", {}, lease_token="wrong-token")
    assert queue.finish(first["job_id"], "completed", {}, lease_token=first["lease_token"])


def test_expired_queue_lease_requires_reconciliation_not_automatic_replay(tmp_path):
    from ai_hacking_agent.core.bounty_queue import ProgramQueueStore
    from datetime import timedelta
    pid = str(uuid4())
    queue = ProgramQueueStore(tmp_path / "expired.sqlite", pid)
    queue.enqueue("auth-1", "example.com", [])
    claimed = queue.claim_next(worker_id="crashed-worker", lease_seconds=10)
    expired = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
    with queue.connect() as db:
        db.execute("UPDATE bounty_queue_jobs SET lease_expires_at=? WHERE job_id=?",
                   (expired, claimed["job_id"]))
    assert queue.reconcile_expired_leases() == 1
    assert queue.list_jobs()[0]["state"] == "needs_reconciliation"
    assert queue.claim_next(worker_id="new-worker") is None
    assert queue.resolve_reconciliation(claimed["job_id"], "requeue")
    assert queue.claim_next(worker_id="new-worker")["state"] == "running"


def test_queue_expired_worker_cannot_commit_late_result(tmp_path):
    from ai_hacking_agent.core.bounty_queue import ProgramQueueStore
    from datetime import timedelta
    pid = str(uuid4())
    queue = ProgramQueueStore(tmp_path / "late-queue.sqlite", pid)
    queue.enqueue("auth-1", "example.com", [])
    job = queue.claim_next(worker_id="worker-a", lease_seconds=10)
    expired = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
    with queue.connect() as db:
        db.execute("UPDATE bounty_queue_jobs SET lease_expires_at=? WHERE job_id=?",
                   (expired, job["job_id"]))
    assert not queue.finish(job["job_id"], "completed", {}, lease_token=job["lease_token"])
    assert queue.reconcile_expired_leases() == 1
    assert queue.list_jobs()[0]["state"] == "needs_reconciliation"
