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
