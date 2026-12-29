import pytest
from ai_hacking_agent.dashboard import serve_dashboard

def test_dashboard_refuses_non_loopback_host():
    with pytest.raises(ValueError, match="loopback"):
        serve_dashboard("0.0.0.0", 8765)

def test_dashboard_refuses_privileged_or_invalid_port():
    with pytest.raises(ValueError, match="Port"):
        serve_dashboard("127.0.0.1", 80)


def test_dashboard_includes_audit_integrity_view():
    from ai_hacking_agent.dashboard import PAGE
    assert "/api/audit/verify" in PAGE
    assert "integrity" in PAGE



def test_recon_dashboard_data_is_namespace_isolated_and_read_only(tmp_path):
    from ai_hacking_agent.core.controller import MasterController
    from ai_hacking_agent.core.orchestrator import Orchestrator
    from ai_hacking_agent.dashboard import build_recon_dashboard_data
    from ai_hacking_agent.models import AuthorizationRecord
    import hashlib
    controller = MasterController(str(tmp_path / "dashboard.sqlite"))
    auth = AuthorizationRecord.from_dict({
        "authorization_id":"dash-auth","organization":"Example","authorized_by":"security@example.com",
        "evidence_reference":"ticket","in_scope":["example.com"],"out_of_scope":[],
        "starts_at":"2026-01-01T00:00:00Z","expires_at":"2030-01-01T00:00:00Z"})
    Orchestrator(controller).aggregate_recon("example.com", auth, {"assets":["example.com"]})
    result = build_recon_dashboard_data(controller.database, "dash-auth")
    assert result["read_only"] is True
    assert result["summary"]["assets"] == 1
    assert result["assets"][0]["scope_status"] == "in_scope"
    assert "authorization_path" not in str(result)
    assert build_recon_dashboard_data(controller.database, "other-auth")["summary"]["assets"] == 0


def test_recon_dashboard_requires_bounded_namespace(tmp_path):
    from ai_hacking_agent.core.controller import MasterController
    from ai_hacking_agent.dashboard import build_recon_dashboard_data
    controller = MasterController(str(tmp_path / "dashboard-validation.sqlite"))
    with pytest.raises(ValueError, match="namespace"):
        build_recon_dashboard_data(controller.database, "")
    with pytest.raises(ValueError, match="namespace"):
        build_recon_dashboard_data(controller.database, "x" * 201)


def test_dashboard_page_includes_read_only_recon_panels():
    from ai_hacking_agent.dashboard import PAGE
    assert "/api/recon?namespace=" in PAGE
    for section in ("recon-assets", "recon-events", "recon-providers", "recon-schedules", "recon-notifications"):
        assert section in PAGE



def test_recon_dashboard_namespace_discovery_is_bounded_and_deduplicated(tmp_path):
    from ai_hacking_agent.core.controller import MasterController
    from ai_hacking_agent.dashboard import list_recon_namespaces
    controller = MasterController(str(tmp_path / "namespaces.sqlite"))
    with controller.database.connect() as db:
        db.execute("""INSERT INTO recon_schedules
            (schedule_id,namespace,target,authorization_path,interval_seconds,enabled,consent_json,
             next_run_at,created_at,updated_at)
            VALUES('s1','ns-one','example.com','/private/auth.json',3600,0,'{}','2026-01-01','2026-01-01','2026-01-01')""")
    assert list_recon_namespaces(controller.database) == ["ns-one"]
    assert list_recon_namespaces(controller.database, 1) == ["ns-one"]
    with pytest.raises(ValueError, match="limit"):
        list_recon_namespaces(controller.database, 0)
