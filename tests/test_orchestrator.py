from datetime import datetime, timedelta, timezone
from ai_hacking_agent.core.orchestrator import Orchestrator
from ai_hacking_agent.models import AuthorizationRecord

def record():
    now = datetime.now(timezone.utc)
    return AuthorizationRecord("Example Org", "Security Lead", "ticket-123",
        ["example.com"], [], (now-timedelta(minutes=1)).isoformat(),
        (now+timedelta(hours=1)).isoformat())

def test_orchestrator_blocks_out_of_scope(tmp_path):
    from ai_hacking_agent.core.controller import MasterController
    engine = Orchestrator(MasterController(str(tmp_path / "db.sqlite")))
    result = engine.run_scoped("passive-recon", "evil.test", record(), {"assets": ["example.com"]})
    assert result["status"] == "blocked"

def test_orchestrator_allows_in_scope_offline_agent(tmp_path):
    from ai_hacking_agent.core.controller import MasterController
    engine = Orchestrator(MasterController(str(tmp_path / "db.sqlite")))
    result = engine.run_scoped("passive-recon", "example.com", record(), {"assets": ["example.com"]})
    assert result["agent_result"]["status"] == "completed"
