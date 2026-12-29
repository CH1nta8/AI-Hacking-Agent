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
def test_dashboard_auth_protects_api_but_keeps_login_page_available(tmp_path,monkeypatch):
    import threading,urllib.error,urllib.request
    from ai_hacking_agent.dashboard import create_dashboard_server
    monkeypatch.setenv("AHA_DATABASE_PATH",str(tmp_path/"dashboard.sqlite"))
    monkeypatch.setenv("AHA_DASHBOARD_PASSWORD","correct horse battery")
    server=create_dashboard_server(port=0);thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    base="http://127.0.0.1:"+str(server.server_address[1])
    try:
        with urllib.request.urlopen(base+"/") as response:
            assert response.status==200 and b"auth-panel" in response.read()
        try: urllib.request.urlopen(base+"/api/findings")
        except urllib.error.HTTPError as exc: assert exc.code==401
        else: raise AssertionError("Protected findings API accepted an anonymous request")
    finally:
        server.shutdown();server.server_close();thread.join(timeout=2)



def test_dashboard_auth_success_and_logout_are_recorded_in_audit_chain(tmp_path,monkeypatch):
    import json,threading,urllib.request
    from ai_hacking_agent.dashboard import create_dashboard_server
    from ai_hacking_agent.config import database_path
    from ai_hacking_agent.core.controller import MasterController
    monkeypatch.setenv("AHA_DATABASE_PATH",str(tmp_path/"dashboard.sqlite"))
    monkeypatch.setenv("AHA_DASHBOARD_PASSWORD","correct horse battery")
    server=create_dashboard_server(port=0);thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    base="http://127.0.0.1:"+str(server.server_address[1])
    opener=urllib.request.build_opener(urllib.request.HTTPCookieProcessor())
    origin={"Origin":base}
    try:
        request=urllib.request.Request(base+"/api/auth/login",data=json.dumps({"password":"correct horse battery"}).encode(),headers={**origin,"Content-Type":"application/json"},method="POST")
        login=json.loads(opener.open(request).read())
        audit=json.loads(opener.open(base+"/api/audit").read())
        assert any(item["event_type"]=="dashboard.auth.login_succeeded" for item in audit)
        request=urllib.request.Request(base+"/api/auth/logout",data=b"{}",headers={**origin,"Content-Type":"application/json","X-CSRF-Token":login["csrf_token"]},method="POST")
        opener.open(request).read()
        controller=MasterController(database_path())
        audit=controller.database.list_audit_events(20)
        assert any(item["event_type"]=="dashboard.auth.logout" for item in audit)
        assert controller.database.verify_audit_chain()["valid"] is True
    finally:
        server.shutdown();server.server_close();thread.join(timeout=2)
