import pytest
from ai_hacking_agent.core.orchestrator import Orchestrator
from ai_hacking_agent.core.program import ProgramContext

def test_programs_use_separate_databases(tmp_path):
    a = Orchestrator.for_program(ProgramContext("Program A", "auth-a"), tmp_path)
    b = Orchestrator.for_program(ProgramContext("Program B", "auth-b"), tmp_path)
    assert a.controller.database.path != b.controller.database.path
    a.controller.database.add_finding("A issue", "a.example", "low", "A", [], "a-key")
    assert len(a.controller.database.list_findings()) == 1
    assert b.controller.database.list_findings() == []

def test_program_id_must_be_uuid():
    try: ProgramContext("Program", "auth", program_id="../../unsafe")
    except ValueError: pass
    else: raise AssertionError("unsafe program id should be rejected")


def test_program_rejects_another_programs_authorization(tmp_path):
    from datetime import datetime, timedelta, timezone
    from ai_hacking_agent.models import AuthorizationRecord
    context = ProgramContext("Program A", "expected-auth-id")
    engine = Orchestrator.for_program(context, tmp_path)
    now = datetime.now(timezone.utc)
    other = AuthorizationRecord("Org", "Owner", "permission-ref", ["example.com"], [],
        (now-timedelta(minutes=1)).isoformat(), (now+timedelta(hours=1)).isoformat(),
        authorization_id="different-auth-id")
    result = engine.run_scoped("passive-recon", "example.com", other, {"assets": ["example.com"]})
    assert result["status"] == "blocked"
    assert "does not belong" in result["reason"]


def test_parallel_programs_keep_findings_in_separate_databases(tmp_path):
    from datetime import datetime, timedelta, timezone
    from uuid import uuid4
    from ai_hacking_agent.core.parallel import run_parallel_programs
    from ai_hacking_agent.models import AuthorizationRecord
    now = datetime.now(timezone.utc)
    def auth(label):
        return AuthorizationRecord(label, "Owner", "permission-ref", [f"{label.lower()}.example"], [],
            (now-timedelta(minutes=1)).isoformat(), (now+timedelta(hours=1)).isoformat())
    a, b = auth("A"), auth("B")
    jobs = [
        {"program_id": str(uuid4()), "program_name": "A", "authorization": a, "target": "a.example", "agent": "passive-recon", "task": {"assets": ["a.example"]}},
        {"program_id": str(uuid4()), "program_name": "B", "authorization": b, "target": "b.example", "agent": "passive-recon", "task": {"assets": ["b.example"]}},
    ]
    results = run_parallel_programs(jobs, tmp_path, max_workers=2)
    assert [x["result"]["status"] for x in results] == ["completed", "completed"]
    assert jobs[0]["program_id"] != jobs[1]["program_id"]


def test_parallel_programs_reject_duplicate_program_ids(tmp_path):
    from uuid import uuid4
    from ai_hacking_agent.core.parallel import run_parallel_programs
    from ai_hacking_agent.models import AuthorizationRecord
    from datetime import datetime, timedelta, timezone
    now = datetime.now(timezone.utc)
    auth = AuthorizationRecord("Org", "Owner", "ref", ["example.com"], [],
        (now-timedelta(minutes=1)).isoformat(), (now+timedelta(hours=1)).isoformat())
    pid = str(uuid4())
    job = {"program_id": pid, "authorization": auth, "target": "example.com", "agent": "passive-recon", "task": {"assets": []}}
    try: run_parallel_programs([job, job], tmp_path)
    except ValueError: pass
    else: raise AssertionError("duplicate program IDs must be rejected")


def test_parallel_programs_report_top_level_status_and_preserve_order(tmp_path):
    from datetime import datetime, timedelta, timezone
    from uuid import uuid4
    from ai_hacking_agent.core.parallel import run_parallel_programs
    from ai_hacking_agent.models import AuthorizationRecord
    now = datetime.now(timezone.utc)
    auth = AuthorizationRecord("Org", "Owner", "ref", ["example.com"], [],
        (now-timedelta(minutes=1)).isoformat(), (now+timedelta(hours=1)).isoformat())
    ids = [str(uuid4()), str(uuid4())]
    jobs = [
        {"program_id": ids[0], "authorization": auth, "target": "example.com",
         "agent": "passive-recon", "task": {"assets": []}},
        {"program_id": ids[1], "authorization": auth, "target": "outside.test",
         "agent": "passive-recon", "task": {"assets": []}},
    ]
    result = run_parallel_programs(jobs, tmp_path, max_workers=2)
    assert [x["program_id"] for x in result] == ids
    assert [x["status"] for x in result] == ["completed", "blocked"]


def test_parallel_program_ids_are_canonicalized_and_duplicates_rejected(tmp_path):
    from datetime import datetime, timedelta, timezone
    from uuid import uuid4
    from ai_hacking_agent.core.parallel import run_parallel_programs
    from ai_hacking_agent.models import AuthorizationRecord
    now = datetime.now(timezone.utc)
    auth = AuthorizationRecord("Org", "Owner", "ref", ["example.com"], [],
        (now-timedelta(minutes=1)).isoformat(), (now+timedelta(hours=1)).isoformat())
    raw_id = str(uuid4()).upper()
    job = {"program_id": raw_id, "authorization": auth, "target": "example.com",
           "agent": "passive-recon", "task": {"assets": []}}
    result = run_parallel_programs([job], tmp_path)
    assert result[0]["program_id"] == raw_id.lower()
    with pytest.raises(ValueError, match="canonical"):
        run_parallel_programs([job, dict(job, program_id=raw_id.lower())], tmp_path)
