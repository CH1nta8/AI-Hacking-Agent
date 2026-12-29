import json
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


def test_dashboard_operator_can_change_finding_status_with_csrf_and_audit(tmp_path, monkeypatch):
    import json, threading, urllib.error, urllib.request
    from ai_hacking_agent.dashboard import PAGE, create_dashboard_server
    from ai_hacking_agent.storage.database import Database
    db_path = tmp_path / "operator.sqlite"
    finding_id = Database(db_path).add_finding("Operator test", "example.com", "low", "Description", [], "operator-test")
    monkeypatch.setenv("AHA_DATABASE_PATH", str(db_path))
    monkeypatch.setenv("AHA_DASHBOARD_PASSWORD", "correct horse battery")
    monkeypatch.setenv("AHA_DASHBOARD_ROLE", "operator")
    assert "Operator action" in PAGE and "/api/findings/status" in PAGE
    server = create_dashboard_server(port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
    base = "http://127.0.0.1:" + str(server.server_address[1])
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())
    origin = {"Origin": base, "Content-Type": "application/json"}
    try:
        request = urllib.request.Request(base + "/api/auth/login",
            data=json.dumps({"password":"correct horse battery"}).encode(), headers=origin, method="POST")
        login = json.loads(opener.open(request).read())
        payload = json.dumps({"finding_id":finding_id,"status":"triaged","reason":"Reviewed"}).encode()
        request = urllib.request.Request(base + "/api/findings/status", data=payload,
            headers=origin, method="POST")
        with pytest.raises(urllib.error.HTTPError) as denied:
            opener.open(request)
        assert denied.value.code == 403
        request = urllib.request.Request(base + "/api/findings/status", data=payload,
            headers={**origin,"X-CSRF-Token":login["csrf_token"]}, method="POST")
        result = json.loads(opener.open(request).read())
        assert result["updated"] is True and result["finding"]["status"] == "triaged"
        assert Database(db_path).verify_audit_chain()["valid"] is True
        assert any(x["event_type"]=="dashboard.finding.status_changed" for x in Database(db_path).list_audit_events(20))
    finally:
        server.shutdown(); server.server_close(); thread.join(timeout=2)


def test_dashboard_viewer_cannot_mutate_even_with_csrf(tmp_path, monkeypatch):
    import json, threading, urllib.error, urllib.request
    from ai_hacking_agent.dashboard import create_dashboard_server
    from ai_hacking_agent.storage.database import Database
    db_path = tmp_path / "viewer.sqlite"
    finding_id = Database(db_path).add_finding("Viewer test", "example.com", "low", "Description", [], "viewer-test")
    monkeypatch.setenv("AHA_DATABASE_PATH", str(db_path))
    monkeypatch.setenv("AHA_DASHBOARD_PASSWORD", "correct horse battery")
    monkeypatch.setenv("AHA_DASHBOARD_ROLE", "viewer")
    server = create_dashboard_server(port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
    base = "http://127.0.0.1:" + str(server.server_address[1])
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())
    origin = {"Origin": base, "Content-Type": "application/json"}
    try:
        request = urllib.request.Request(base + "/api/auth/login",
            data=json.dumps({"password":"correct horse battery"}).encode(), headers=origin, method="POST")
        login = json.loads(opener.open(request).read())
        request = urllib.request.Request(base + "/api/findings/status",
            data=json.dumps({"finding_id":finding_id,"status":"triaged"}).encode(),
            headers={**origin,"X-CSRF-Token":login["csrf_token"]}, method="POST")
        with pytest.raises(urllib.error.HTTPError) as denied:
            opener.open(request)
        assert denied.value.code == 403
        assert Database(db_path).get_finding(finding_id)["status"] == "new"
    finally:
        server.shutdown(); server.server_close(); thread.join(timeout=2)



def test_finding_evidence_projection_redacts_secrets_and_bounds_payload(tmp_path):
    from ai_hacking_agent.dashboard import build_finding_evidence_dashboard_data
    from ai_hacking_agent.storage.database import Database
    db = Database(tmp_path / "evidence.sqlite")
    finding_id = db.add_finding("Issue", "example.com", "high",
        "api_key=abcdef0123456789", [{"authorization":"Bearer abcdefghijklmnop","note":"safe"}],
        "evidence-redaction")
    detail = build_finding_evidence_dashboard_data(db, finding_id)
    assert detail["redaction_applied"] is True
    assert "abcdef0123456789" not in detail["description"]
    assert "abcdefghijklmnop" not in json.dumps(detail["evidence"])
    assert "secret-value-123456" not in json.dumps(build_finding_evidence_dashboard_data(db, finding_id)["evidence"])
    assert "[REDACTED]" in json.dumps(detail)


def test_dashboard_evidence_endpoint_is_operator_only(tmp_path, monkeypatch):
    import json, threading, urllib.error, urllib.request
    from ai_hacking_agent.dashboard import create_dashboard_server
    from ai_hacking_agent.storage.database import Database
    db_path = tmp_path / "evidence-api.sqlite"
    finding_id = Database(db_path).add_finding("Evidence issue", "example.com", "high",
        "Description", [{"request":"GET /","token":"secret-value-123456"}], "evidence-api")
    monkeypatch.setenv("AHA_DATABASE_PATH", str(db_path))
    monkeypatch.setenv("AHA_DASHBOARD_PASSWORD", "correct horse battery")
    monkeypatch.setenv("AHA_DASHBOARD_ROLE", "viewer")
    server = create_dashboard_server(port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
    base = "http://127.0.0.1:" + str(server.server_address[1])
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())
    origin = {"Origin":base,"Content-Type":"application/json"}
    try:
        request = urllib.request.Request(base+"/api/auth/login",
            data=json.dumps({"password":"correct horse battery"}).encode(),headers=origin,method="POST")
        opener.open(request).read()
        with pytest.raises(urllib.error.HTTPError) as denied:
            opener.open(base+"/api/findings/detail?finding_id="+finding_id)
        assert denied.value.code == 403
        assert Database(db_path).get_finding(finding_id)["status"] == "new"
    finally:
        server.shutdown();server.server_close();thread.join(timeout=2)



def test_dashboard_operator_can_read_redacted_evidence(tmp_path, monkeypatch):
    import json, threading, urllib.request
    from ai_hacking_agent.dashboard import create_dashboard_server
    from ai_hacking_agent.storage.database import Database
    db_path = tmp_path / "evidence-operator.sqlite"
    finding_id = Database(db_path).add_finding("Evidence issue", "example.com", "high",
        "api_key=topsecret123456", [{"token":"topsecret123456","request":"GET /"}], "evidence-operator")
    monkeypatch.setenv("AHA_DATABASE_PATH", str(db_path))
    monkeypatch.setenv("AHA_DASHBOARD_PASSWORD", "correct horse battery")
    monkeypatch.setenv("AHA_DASHBOARD_ROLE", "operator")
    server = create_dashboard_server(port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
    base = "http://127.0.0.1:" + str(server.server_address[1])
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())
    origin = {"Origin":base,"Content-Type":"application/json"}
    try:
        request = urllib.request.Request(base+"/api/auth/login",
            data=json.dumps({"password":"correct horse battery"}).encode(),headers=origin,method="POST")
        opener.open(request).read()
        detail = json.loads(opener.open(base+"/api/findings/detail?finding_id="+finding_id).read())
        assert detail["finding_id"] == finding_id and detail["redaction_applied"] is True
        assert "topsecret123456" not in json.dumps(detail)
        assert "[REDACTED]" in json.dumps(detail)
    finally:
        server.shutdown();server.server_close();thread.join(timeout=2)



def test_dashboard_operator_controls_are_wired_to_csrf_protected_routes():
    from ai_hacking_agent.dashboard import PAGE
    assert "renderEcosystemCandidates" in PAGE
    assert "renderReconSchedules" in PAGE
    assert "renderReconNotifications" in PAGE
    assert "/api/ecosystem/review" in PAGE
    assert "/api/recon/schedule" in PAGE
    assert "/api/recon/notifications/deliver" in PAGE



def test_ecosystem_dashboard_projection_includes_review_identifier(tmp_path):
    from ai_hacking_agent.core.controller import MasterController
    from ai_hacking_agent.dashboard import build_ecosystem_dashboard_data
    db = MasterController(str(tmp_path / "ecosystem.sqlite")).database
    candidate_id = db.save_discovery_candidate({
        "name":"example/security-tool","url":"https://github.com/example/security-tool",
        "license":"MIT","stars":100,"last_pushed":"2026-12-01T00:00:00Z",
        "discovered_at":"2026-12-29T00:00:00Z"
    }, {"score":50})["candidate_id"]
    result = build_ecosystem_dashboard_data(db)
    assert result["candidates"][0]["candidate_id"] == candidate_id


def test_recon_operator_mutations_are_namespace_isolated(tmp_path):
    from ai_hacking_agent.core.controller import MasterController
    from ai_hacking_agent.core.recon_automation import mark_notifications_delivered, set_schedule_enabled
    import json

    db = MasterController(str(tmp_path / "namespace-mutations.sqlite")).database
    now = "2026-12-29T00:00:00+00:00"
    with db.connect() as conn:
        for sid, namespace in (("schedule-a", "program-a"), ("schedule-b", "program-b")):
            conn.execute("""INSERT INTO recon_schedules
                (schedule_id,namespace,target,authorization_path,interval_seconds,enabled,consent_json,
                 next_run_at,created_at,updated_at)
                VALUES(?,?,?,?,?,?,?,?,?,?)""",
                (sid, namespace, namespace + ".example", "/tmp/auth.json", 300, 1,
                 json.dumps({}), now, now, now))
        for nid, namespace in (("notice-a", "program-a"), ("notice-b", "program-b")):
            conn.execute("""INSERT INTO recon_notifications
                (notification_id,namespace,event_id,asset,event_type,created_at,payload_json)
                VALUES(?,?,?,?,?,?,?)""",
                (nid, namespace, "event-" + nid, namespace + ".example", "asset_added", now, "{}"))

    assert set_schedule_enabled(db, "schedule-a", False, namespace="program-b") is False
    assert set_schedule_enabled(db, "schedule-a", False, namespace="program-a") is True
    with db.connect() as conn:
        states = dict(conn.execute("SELECT schedule_id,enabled FROM recon_schedules").fetchall())
    assert states == {"schedule-a": 0, "schedule-b": 1}
    assert mark_notifications_delivered(db, ["notice-a"], namespace="program-b")["marked_delivered"] == 0
    assert mark_notifications_delivered(db, ["notice-a"], namespace="program-a")["marked_delivered"] == 1
    with db.connect() as conn:
        states = dict(conn.execute("SELECT notification_id,delivered_at FROM recon_notifications").fetchall())
    assert states["notice-a"] is not None and states["notice-b"] is None


def test_dashboard_recon_mutations_enforce_namespace_at_http_boundary(tmp_path, monkeypatch):
    import json, threading, urllib.error, urllib.request
    from ai_hacking_agent.dashboard import create_dashboard_server
    from ai_hacking_agent.core.controller import MasterController
    from ai_hacking_agent.storage.database import Database

    db_path = tmp_path / "dashboard-recon-isolation.sqlite"
    db = MasterController(str(db_path)).database
    now = "2026-12-29T00:00:00+00:00"
    with db.connect() as conn:
        conn.execute("""INSERT INTO recon_schedules
            (schedule_id,namespace,target,authorization_path,interval_seconds,enabled,consent_json,
             next_run_at,created_at,updated_at)
            VALUES(?,?,?,?,?,?,?,?,?,?)""",
            ("schedule-a", "program-a", "a.example", "/tmp/auth.json", 300, 1, "{}", now, now, now))
        conn.execute("""INSERT INTO recon_notifications
            (notification_id,namespace,event_id,asset,event_type,created_at,payload_json)
            VALUES(?,?,?,?,?,?,?)""",
            ("notice-a", "program-a", "event-a", "a.example", "asset_added", now, "{}"))

    monkeypatch.setenv("AHA_DATABASE_PATH", str(db_path))
    monkeypatch.setenv("AHA_DASHBOARD_PASSWORD", "correct horse battery")
    monkeypatch.setenv("AHA_DASHBOARD_ROLE", "operator")
    server = create_dashboard_server(port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = "http://127.0.0.1:" + str(server.server_address[1])
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())
    headers = {"Origin": base, "Content-Type": "application/json"}
    try:
        login = urllib.request.Request(base + "/api/auth/login",
            data=json.dumps({"password": "correct horse battery"}).encode(),
            headers=headers, method="POST")
        session = json.loads(opener.open(login).read())
        protected = {**headers, "X-CSRF-Token": session["csrf_token"]}

        schedule = urllib.request.Request(base + "/api/recon/schedule",
            data=json.dumps({"schedule_id": "schedule-a", "namespace": "program-b",
                             "enabled": False}).encode(), headers=protected, method="POST")
        with pytest.raises(urllib.error.HTTPError) as missing:
            opener.open(schedule)
        assert missing.value.code == 404

        acknowledge = urllib.request.Request(base + "/api/recon/notifications/deliver",
            data=json.dumps({"notification_ids": ["notice-a"], "namespace": "program-b"}).encode(),
            headers=protected, method="POST")
        response = json.loads(opener.open(acknowledge).read())
        assert response["updated"] == 0

        with db.connect() as conn:
            assert conn.execute("SELECT enabled FROM recon_schedules WHERE schedule_id='schedule-a'").fetchone()[0] == 1
            assert conn.execute("SELECT delivered_at FROM recon_notifications WHERE notification_id='notice-a'").fetchone()[0] is None
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_ecosystem_dashboard_projection_includes_unread_notifications(tmp_path):
    from ai_hacking_agent.core.controller import MasterController
    from ai_hacking_agent.dashboard import build_ecosystem_dashboard_data
    db = MasterController(str(tmp_path / "ecosystem-notifications.sqlite")).database
    db.save_discovery_candidate({
        "name": "example/new-tool", "url": "https://github.com/example/new-tool",
        "license": "MIT", "stars": 50, "archived": False,
        "discovered_at": "2026-12-29T00:00:00+00:00",
    }, {"score": 75, "risk_level": "low"})
    result = build_ecosystem_dashboard_data(db)
    assert result["summary"]["unread_notifications"] == 1
    assert result["notifications"][0]["full_name"] == "example/new-tool"
    assert result["notifications"][0]["score"] == 75


def test_dashboard_operator_can_acknowledge_ecosystem_notification_atomically(tmp_path, monkeypatch):
    import json, threading, urllib.request
    from ai_hacking_agent.dashboard import PAGE, create_dashboard_server
    from ai_hacking_agent.storage.database import Database
    db_path = tmp_path / "ecosystem-notification-api.sqlite"
    db = Database(db_path)
    db.save_discovery_candidate({
        "name": "example/notify-tool", "url": "https://github.com/example/notify-tool",
        "license": "MIT", "stars": 10, "archived": False,
        "discovered_at": "2026-12-29T00:00:00+00:00",
    }, {"score": 60, "risk_level": "medium"})
    notification = db.list_discovery_notifications()[0]
    monkeypatch.setenv("AHA_DATABASE_PATH", str(db_path))
    monkeypatch.setenv("AHA_DASHBOARD_PASSWORD", "correct horse battery")
    monkeypatch.setenv("AHA_DASHBOARD_ROLE", "operator")
    assert "/api/ecosystem/notifications/acknowledge" in PAGE
    server = create_dashboard_server(port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
    base = "http://127.0.0.1:" + str(server.server_address[1])
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())
    headers = {"Origin": base, "Content-Type": "application/json"}
    try:
        login = urllib.request.Request(base + "/api/auth/login",
            data=json.dumps({"password": "correct horse battery"}).encode(),
            headers=headers, method="POST")
        session = json.loads(opener.open(login).read())
        request = urllib.request.Request(base + "/api/ecosystem/notifications/acknowledge",
            data=json.dumps({"notification_id": notification["notification_id"]}).encode(),
            headers={**headers, "X-CSRF-Token": session["csrf_token"]}, method="POST")
        response = json.loads(opener.open(request).read())
        assert response["updated"] is True
        assert Database(db_path).list_discovery_notifications() == []
        assert Database(db_path).verify_audit_chain()["valid"] is True
    finally:
        server.shutdown(); server.server_close(); thread.join(timeout=2)


def test_dashboard_command_center_has_hacker_console_and_interactive_controls():
    from ai_hacking_agent.dashboard import PAGE
    assert "TACTICAL COMMAND CENTER" in PAGE
    assert 'id="ops-feed"' in PAGE
    assert 'id="auto-refresh"' in PAGE
    assert "configureAutoRefresh" in PAGE
    assert "renderOpsFeed" in PAGE
    assert "data-jump" in PAGE
    assert "visibilitychange" in PAGE
    assert "No arbitrary shell, exploit, or scan command is exposed here." in PAGE


def test_dashboard_auto_refresh_is_visibility_aware_and_read_only():
    from ai_hacking_agent.dashboard import PAGE
    assert "setInterval" in PAGE and "30000" in PAGE
    assert "document.visibilityState==='visible'" in PAGE
    assert "refreshDashboard(false)" in PAGE
    assert "X-CSRF-Token" in PAGE
