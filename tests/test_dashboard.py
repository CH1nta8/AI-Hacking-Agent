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
    for section in ("recon-assets", "recon-events", "recon-edges", "recon-providers", "recon-schedules", "recon-notifications"):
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



def test_dashboard_http_recon_endpoints_and_read_only_methods(tmp_path, monkeypatch):
    import json
    import threading
    import urllib.error
    import urllib.request
    from ai_hacking_agent.config import database_path
    from ai_hacking_agent.core.controller import MasterController
    from ai_hacking_agent.dashboard import create_dashboard_server
    from ai_hacking_agent.models import AuthorizationRecord
    monkeypatch.setenv("AHA_DATABASE_PATH", str(tmp_path / "http-dashboard.sqlite"))
    controller = MasterController(database_path())
    auth = AuthorizationRecord.from_dict({
        "authorization_id":"http-auth","organization":"Example","authorized_by":"security@example.com",
        "evidence_reference":"ticket","in_scope":["example.com"],"out_of_scope":[],
        "starts_at":"2026-01-01T00:00:00Z","expires_at":"2030-01-01T00:00:00Z"})
    from ai_hacking_agent.core.orchestrator import Orchestrator
    Orchestrator(controller).aggregate_recon("example.com", auth, {"assets":["example.com"]})
    server = create_dashboard_server(port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = "http://127.0.0.1:" + str(server.server_address[1])
    try:
        with urllib.request.urlopen(base + "/api/recon/namespaces") as response:
            assert json.loads(response.read()) == ["http-auth"]
            assert response.headers["Cache-Control"] == "no-store"
            assert response.headers["X-Frame-Options"] == "DENY"
            assert response.headers["Referrer-Policy"] == "no-referrer"
            assert response.headers["X-Content-Type-Options"] == "nosniff"
        with urllib.request.urlopen(base + "/api/recon?namespace=http-auth") as response:
            data = json.loads(response.read())
            assert data["summary"]["assets"] == 1
            assert data["assets"][0]["authorized"] is True
        with pytest.raises(urllib.error.HTTPError) as error:
            urllib.request.urlopen(base + "/api/recon")
        assert error.value.code == 400
        request = urllib.request.Request(base + "/api/recon?namespace=http-auth", method="POST")
        with pytest.raises(urllib.error.HTTPError) as error:
            urllib.request.urlopen(request)
        assert error.value.code == 405

        bad_host = urllib.request.Request(base + "/api/recon/namespaces", headers={"Host": "attacker.example"})
        with pytest.raises(urllib.error.HTTPError) as error:
            urllib.request.urlopen(bad_host)
        assert error.value.code == 400

        bad_origin = urllib.request.Request(base + "/api/recon/namespaces",
                                            headers={"Origin": "http://attacker.example"})
        with pytest.raises(urllib.error.HTTPError) as error:
            urllib.request.urlopen(bad_origin)
        assert error.value.code == 403
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)



def test_ecosystem_dashboard_exposes_bounded_review_projection(tmp_path):
    from ai_hacking_agent.core.controller import MasterController
    from ai_hacking_agent.dashboard import build_ecosystem_dashboard_data
    controller = MasterController(str(tmp_path / "ecosystem-dashboard.sqlite"))
    controller.database.save_discovery_candidate(
        {"name":"example/tool","url":"https://github.com/example/tool","discovered_at":"2026-12-29T00:00:00Z",
         "description":"A candidate project"},
        {"score":0.8,"review":"metadata-only"})
    data = build_ecosystem_dashboard_data(controller.database)
    assert data["summary"]["pending"] == 1
    assert data["candidates"][0]["full_name"] == "example/tool"
    assert data["candidates"][0]["review_status"] == "pending"
    assert data["read_only"] is True
    assert "metadata" not in data["candidates"][0]
    assert "evaluation" not in data["candidates"][0]


def test_ecosystem_dashboard_page_and_endpoint_are_present():
    from ai_hacking_agent.dashboard import PAGE
    assert "/api/ecosystem" in PAGE
    assert "ecosystem-candidates" in PAGE



def test_recon_dashboard_includes_persisted_graph_edges(tmp_path):
    from ai_hacking_agent.core.controller import MasterController
    from ai_hacking_agent.dashboard import build_recon_dashboard_data
    from ai_hacking_agent.models import AuthorizationRecord
    from ai_hacking_agent.core.orchestrator import Orchestrator
    controller = MasterController(str(tmp_path / "edge-dashboard.sqlite"))
    auth = AuthorizationRecord.from_dict({
        "authorization_id":"edge-dash","organization":"Example","authorized_by":"security@example.com",
        "evidence_reference":"ticket","in_scope":["example.com","*.example.com"],"out_of_scope":[],
        "starts_at":"2026-01-01T00:00:00Z","expires_at":"2030-01-01T00:00:00Z"})
    Orchestrator(controller).aggregate_recon("example.com", auth, {"assets":["example.com","api.example.com"]})
    data = build_recon_dashboard_data(controller.database, "edge-dash")
    assert len(data["edges"]) == 1
    assert data["edges"][0]["source"] == "api.example.com"
    assert data["edges"][0]["target"] == "example.com"
    assert data["edges"][0]["source_scope"] == "in_scope"
    assert data["edges"][0]["target_scope"] == "in_scope"

 
def test_dashboard_has_bounded_accessible_svg_relationship_graph():
    from ai_hacking_agent.dashboard import PAGE
    assert 'id="recon-graph"' in PAGE
    assert 'id="recon-node-detail"' in PAGE
    assert "renderReconGraph" in PAGE
    assert "slice(0,60)" in PAGE and "slice(0,100)" in PAGE
    assert "createElementNS" in PAGE


def test_dashboard_findings_endpoint_omits_raw_evidence_and_descriptions(tmp_path, monkeypatch):
    import json
    import threading
    import urllib.request
    from ai_hacking_agent.config import database_path
    from ai_hacking_agent.core.controller import MasterController
    from ai_hacking_agent.dashboard import create_dashboard_server
    monkeypatch.setenv("AHA_DATABASE_PATH", str(tmp_path / "finding-projection.sqlite"))
    controller = MasterController(database_path())
    controller.database.add_finding(
        "Potential issue", "example.com", "medium", "private diagnostic details",
        [{"type":"http","summary":"Authorization: Bearer secret-value","raw":"secret-value"}],
        "projection-test")
    server=create_dashboard_server(port=0)
    thread=threading.Thread(target=server.serve_forever,daemon=True)
    thread.start()
    base="http://127.0.0.1:"+str(server.server_address[1])
    try:
        with urllib.request.urlopen(base+"/api/findings") as response:
            payload=json.loads(response.read())
        assert len(payload)==1
        assert payload[0]["evidence_count"]==1
        assert "evidence" not in payload[0]
        assert "description" not in payload[0]
        assert "secret-value" not in json.dumps(payload)
        assert "private diagnostic details" not in json.dumps(payload)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_findings_dashboard_projection_is_metadata_only(tmp_path):
    from ai_hacking_agent.core.controller import MasterController
    from ai_hacking_agent.dashboard import build_findings_dashboard_data
    controller=MasterController(str(tmp_path/"finding-projection-helper.sqlite"))
    controller.database.add_finding("Issue","example.com","low","sensitive description",
        [{"type":"text","content":"sensitive evidence"}],"projection-helper")
    item=build_findings_dashboard_data(controller.database)[0]
    assert item["evidence_count"]==1
    assert "evidence" not in item and "description" not in item


def test_dashboard_finding_summaries_are_bounded_and_use_stored_counts(tmp_path):
    from ai_hacking_agent.core.controller import MasterController
    controller=MasterController(str(tmp_path/"finding-summary-count.sqlite"))
    controller.database.add_finding("Issue","example.com","low","description",
        [{"type":"text","content":"one"},{"type":"text","content":"two"}],"summary-count")
    summaries=controller.database.list_finding_summaries()
    assert summaries[0]["evidence_count"]==2
    assert "evidence_json" not in summaries[0]
    assert "description" not in summaries[0]
    with pytest.raises(ValueError, match="limit"):
        controller.database.list_finding_summaries(0)


def test_finding_evidence_count_is_migrated_for_existing_database(tmp_path):
    import sqlite3
    from ai_hacking_agent.storage.database import Database
    path=tmp_path/"legacy-findings.sqlite"
    connection=sqlite3.connect(path)
    connection.execute("""CREATE TABLE findings (
        finding_id TEXT PRIMARY KEY,title TEXT NOT NULL,target TEXT NOT NULL,
        severity TEXT NOT NULL,status TEXT NOT NULL,description TEXT NOT NULL,
        evidence_json TEXT NOT NULL,deduplication_key TEXT NOT NULL UNIQUE,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )""")
    connection.execute("""INSERT INTO findings
        (finding_id,title,target,severity,status,description,evidence_json,deduplication_key)
        VALUES('legacy','Issue','example.com','low','new','desc','[{"type":"a"},{"type":"b"}]','legacy-key')""")
    connection.commit()
    connection.close()
    db=Database(path)
    assert db.list_finding_summaries()[0]["evidence_count"]==2


def test_engine_dashboard_is_read_only_bounded_and_metadata_only(tmp_path):
    import json
    from ai_hacking_agent.core.agent_engine import AgentRunStore
    from ai_hacking_agent.dashboard import build_engine_dashboard_data
    path=tmp_path/"agent-runs.db"
    store=AgentRunStore(path)
    run_id=store.create("example.com","private-auth-id",[
        {"id":"recon","agent":"passive-recon","task":{"secret":"task-secret"},"depends_on":[]}
    ])
    store.claim(run_id,"recon")
    store.finish(run_id,"recon","completed",{"secret":"result-secret"})
    data=build_engine_dashboard_data(path)
    encoded=json.dumps(data)
    assert data["available"] is True
    assert data["summary"]["runs"]==1
    assert data["runs"][0]["steps"][0]["agent"]=="passive-recon"
    assert "task-secret" not in encoded and "result-secret" not in encoded
    assert "private-auth-id" not in encoded
    assert "task" not in data["runs"][0]["steps"][0]
    assert "result" not in data["runs"][0]["steps"][0]
    assert any(event["event_type"] == "step.completed" for event in data["runs"][0]["events"])
    assert all("payload" not in event for event in data["runs"][0]["events"])


def test_engine_dashboard_does_not_create_missing_run_store(tmp_path):
    from ai_hacking_agent.dashboard import build_engine_dashboard_data
    path=tmp_path/"missing-agent-runs.db"
    data=build_engine_dashboard_data(path)
    assert data["available"] is False
    assert data["runs"]==[]
    assert not path.exists()


def test_engine_dashboard_endpoint_and_panel_are_present(tmp_path, monkeypatch):
    import json
    import threading
    import urllib.request
    from pathlib import Path
    from ai_hacking_agent.config import database_path
    from ai_hacking_agent.core.agent_engine import AgentRunStore
    from ai_hacking_agent.dashboard import PAGE, create_dashboard_server
    monkeypatch.setenv("AHA_DATABASE_PATH", str(tmp_path / "dashboard.sqlite"))
    store_path = Path(database_path()).expanduser().with_name("agent-runs.db")
    store = AgentRunStore(store_path)
    store.create("example.com", "auth-hidden", [
        {"id":"one", "agent":"passive-recon", "task":{"private":"hidden"}, "depends_on":[]}
    ])
    server = create_dashboard_server(port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = "http://127.0.0.1:" + str(server.server_address[1])
    try:
        with urllib.request.urlopen(base + "/api/engine/runs") as response:
            data = json.loads(response.read())
        encoded = json.dumps(data)
        assert data["available"] is True
        assert data["summary"]["runs"] == 1
        assert "auth-hidden" not in encoded and "hidden" not in encoded
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
    assert "/api/engine/runs" in PAGE
    assert "Agent Engine Runs" in PAGE
    assert "engine-runs" in PAGE

def test_bug_bounty_dashboard_is_read_only_metadata_only_and_bounded(tmp_path):
    import json
    from datetime import datetime, timedelta, timezone
    from uuid import uuid4
    from ai_hacking_agent.core.bug_bounty import BugBountyStore
    from ai_hacking_agent.core.bounty_queue import ProgramQueueStore
    from ai_hacking_agent.dashboard import build_bug_bounty_dashboard_data
    from ai_hacking_agent.models import AuthorizationRecord
    now = datetime.now(timezone.utc)
    auth = AuthorizationRecord("Org", "Owner", "proof", ["example.com"], [],
        (now - timedelta(minutes=1)).isoformat(), (now + timedelta(hours=1)).isoformat(),
        authorization_id=str(uuid4()))
    catalog, programs_root = tmp_path / "master.sqlite3", tmp_path / "programs"
    store = BugBountyStore(catalog)
    program = store.register("Private Program", "example.com", auth)
    store.set_program_state(program["program_id"], "active")
    queue = ProgramQueueStore(programs_root / program["program_id"] / "queue.sqlite3", program["program_id"])
    queue.enqueue(auth.authorization_id, "example.com",
                  [{"agent":"passive-recon","task":{"secret":"not-for-dashboard"}}])
    data = build_bug_bounty_dashboard_data(catalog, programs_root)
    encoded = json.dumps(data)
    assert data["available"] is True and data["summary"]["programs"] == 1
    assert data["summary"]["active"] == 1 and data["summary"]["queued"] == 1
    assert data["programs"][0]["name"] == "Private Program"
    assert "authorization_id" not in encoded and "not-for-dashboard" not in encoded
    assert "assignments" not in encoded and "result_json" not in encoded
    assert data["read_only"] is True

def test_bug_bounty_dashboard_does_not_create_missing_catalog(tmp_path):
    from ai_hacking_agent.dashboard import build_bug_bounty_dashboard_data
    path = tmp_path / "missing.sqlite3"
    data = build_bug_bounty_dashboard_data(path, tmp_path / "programs")
    assert data["available"] is False and data["programs"] == []
    assert not path.exists()

def test_bug_bounty_dashboard_http_endpoint_and_panel(tmp_path, monkeypatch):
    import json
    import threading
    import urllib.request
    from datetime import datetime, timedelta, timezone
    from pathlib import Path
    from uuid import uuid4
    from ai_hacking_agent.config import database_path
    from ai_hacking_agent.core.bug_bounty import BugBountyStore
    from ai_hacking_agent.dashboard import PAGE, create_dashboard_server
    from ai_hacking_agent.models import AuthorizationRecord
    monkeypatch.setenv("AHA_DATABASE_PATH", str(tmp_path / "dashboard.sqlite"))
    now = datetime.now(timezone.utc)
    auth = AuthorizationRecord("Org", "Owner", "proof", ["example.com"], [],
        (now - timedelta(minutes=1)).isoformat(), (now + timedelta(hours=1)).isoformat(),
        authorization_id=str(uuid4()))
    root = Path(database_path()).expanduser().parent / "bug-bounty"
    store = BugBountyStore(root / "master.sqlite3")
    store.register("Dashboard program", "example.com", auth)
    server = create_dashboard_server(port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = "http://127.0.0.1:" + str(server.server_address[1])
    try:
        with urllib.request.urlopen(base + "/api/bug-bounty") as response:
            data = json.loads(response.read())
        assert data["available"] is True and data["summary"]["programs"] == 1
        assert data["programs"][0]["name"] == "Dashboard program"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
    assert "/api/bug-bounty" in PAGE and "Bug Bounty Programs" in PAGE
    assert "bounty-programs" in PAGE


def test_dashboard_has_professional_responsive_navigation_and_metric_cards():
    from ai_hacking_agent.dashboard import PAGE
    assert 'class="primary-nav"' in PAGE
    assert 'href="#bounty"' in PAGE and 'href="#recon"' in PAGE
    assert 'id="last-updated"' in PAGE
    assert 'function renderMetrics' in PAGE
    assert '@media(max-width:720px)' in PAGE
    assert 'prefers-reduced-motion' in PAGE
    assert 'Security Operations Platform' in PAGE


def test_dashboard_remains_local_read_only_without_external_frontend_dependencies():
    from ai_hacking_agent.dashboard import PAGE
    assert 'https://' not in PAGE
    assert 'LOCAL · READ ONLY' in PAGE
    assert 'addEventListener' in PAGE
    assert 'fetch(' in PAGE

def test_program_findings_dashboard_isolated_metadata_only_and_read_only(tmp_path):
    import json
    from datetime import datetime, timedelta, timezone
    from uuid import uuid4
    from ai_hacking_agent.core.bug_bounty import BugBountyStore
    from ai_hacking_agent.storage.database import Database
    from ai_hacking_agent.models import AuthorizationRecord
    from ai_hacking_agent.dashboard import build_program_findings_dashboard_data
    now=datetime.now(timezone.utc)
    auth=AuthorizationRecord("Org","Owner","proof",["example.com","other.example"],[],(now-timedelta(minutes=1)).isoformat(),(now+timedelta(hours=1)).isoformat(),authorization_id=str(uuid4()))
    catalog=tmp_path/"master.sqlite3";programs=tmp_path/"programs";store=BugBountyStore(catalog)
    one=store.register("Program One","example.com",auth);two=store.register("Program Two","other.example",auth)
    db1=Database(programs/one["program_id"]/"agent.sqlite3")
    db1.add_finding("SQL injection","example.com","high","PRIVATE DESCRIPTION",[{"type":"request","value":"PRIVATE EVIDENCE"}],"one-finding")
    db2=Database(programs/two["program_id"]/"agent.sqlite3")
    db2.add_finding("XSS","other.example","medium","OTHER PRIVATE",[{"type":"note","value":"OTHER EVIDENCE"}],"two-finding")
    before=(programs/one["program_id"]/"agent.sqlite3").read_bytes()
    data=build_program_findings_dashboard_data(catalog,programs,one["program_id"]);encoded=json.dumps(data)
    assert data["program"]["name"]=="Program One" and data["summary"]["total"]==1 and data["summary"]["high"]==1
    assert data["findings"][0]["title"]=="SQL injection"
    assert data["analytics"]["severity_counts"]=={"critical":0,"high":1,"medium":0,"low":0,"info":0}
    assert data["analytics"]["status_counts"]=={"new":1}
    assert all(secret not in encoded for secret in ["PRIVATE DESCRIPTION","PRIVATE EVIDENCE","OTHER PRIVATE","OTHER EVIDENCE"])
    assert data["read_only"] is True and before==(programs/one["program_id"]/"agent.sqlite3").read_bytes()


def test_program_findings_dashboard_rejects_unknown_or_malformed_program(tmp_path):
    import pytest
    from uuid import uuid4
    from ai_hacking_agent.core.bug_bounty import BugBountyStore
    from ai_hacking_agent.dashboard import build_program_findings_dashboard_data
    catalog=tmp_path/"master.sqlite3";BugBountyStore(catalog)
    with pytest.raises(ValueError): build_program_findings_dashboard_data(catalog,tmp_path/"programs","not-a-uuid")
    with pytest.raises(ValueError,match="Unknown program"): build_program_findings_dashboard_data(catalog,tmp_path/"programs",str(uuid4()))


def test_program_findings_dashboard_endpoint_and_ui(tmp_path,monkeypatch):
    import json,threading,urllib.request
    from datetime import datetime,timedelta,timezone
    from pathlib import Path
    from uuid import uuid4
    from ai_hacking_agent.config import database_path
    from ai_hacking_agent.core.bug_bounty import BugBountyStore
    from ai_hacking_agent.storage.database import Database
    from ai_hacking_agent.models import AuthorizationRecord
    from ai_hacking_agent.dashboard import PAGE,create_dashboard_server
    monkeypatch.setenv("AHA_DATABASE_PATH",str(tmp_path/"dashboard.sqlite"))
    now=datetime.now(timezone.utc);auth=AuthorizationRecord("Org","Owner","proof",["example.com"],[],(now-timedelta(minutes=1)).isoformat(),(now+timedelta(hours=1)).isoformat(),authorization_id=str(uuid4()))
    root=Path(database_path()).expanduser().parent/"bug-bounty";store=BugBountyStore(root/"master.sqlite3")
    program=store.register("Finding UI Program","example.com",auth)
    Database(root/"programs"/program["program_id"]/"agent.sqlite3").add_finding("Header issue","example.com","low","secret-description",[],"finding-ui")
    server=create_dashboard_server(port=0);thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start();base="http://127.0.0.1:"+str(server.server_address[1])
    try:
        with urllib.request.urlopen(base+"/api/bug-bounty/findings?program_id="+program["program_id"]) as response: payload=json.loads(response.read())
        assert payload["program"]["name"]=="Finding UI Program" and payload["summary"]["total"]==1
        assert "secret-description" not in json.dumps(payload)
    finally: server.shutdown();server.server_close();thread.join(timeout=2)
    assert "/api/bug-bounty/findings" in PAGE and "program-findings-select" in PAGE and "View findings" in PAGE
    assert "program-findings-severity-filter" in PAGE and "renderSeverityAnalytics" in PAGE
    assert "View metadata" in PAGE and "PRIVATE" not in PAGE



def test_dashboard_auth_sessions_csrf_expiry_and_rbac():
    from ai_hacking_agent.dashboard_auth import DashboardAuthManager
    now=[1000.0]
    manager=DashboardAuthManager("correct horse battery",role="operator",session_ttl=60,clock=lambda:now[0])
    assert manager.enabled
    assert manager.login("127.0.0.1","incorrect password") is None
    login=manager.login("127.0.0.1","correct horse battery")
    cookie="aha_dashboard_session="+login["session_id"]
    session=manager.authenticate(cookie)
    assert session["role"]=="operator" and session["csrf_token"]==login["csrf_token"]
    assert manager.allows_role(session,"viewer") and manager.allows_role(session,"operator")
    assert not manager.logout(cookie,"wrong-token")
    assert manager.authenticate(cookie) is not None
    assert manager.logout(cookie,login["csrf_token"])
    assert manager.authenticate(cookie) is None
    assert not manager.allows_role(None,"viewer")
    login=manager.login("127.0.0.1","correct horse battery")
    now[0]+=61
    assert manager.authenticate("aha_dashboard_session="+login["session_id"]) is None


def test_dashboard_auth_rate_limits_bad_passwords_and_rejects_weak_configuration():
    import pytest
    from ai_hacking_agent.dashboard_auth import DashboardAuthManager
    manager=DashboardAuthManager("correct horse battery")
    for _ in range(5):
        assert manager.login("127.0.0.1","wrong password") is None
    assert manager.login("127.0.0.1","correct horse battery") is None
    with pytest.raises(ValueError): DashboardAuthManager("short")
    with pytest.raises(ValueError): DashboardAuthManager("correct horse battery",role="admin")


def test_dashboard_http_auth_gate_login_csrf_and_logout(tmp_path,monkeypatch):
    import json,threading,urllib.error,urllib.request
    from http.cookiejar import CookieJar
    monkeypatch.setenv("AHA_DATABASE_PATH",str(tmp_path/"dashboard.sqlite"))
    monkeypatch.setenv("AHA_DASHBOARD_PASSWORD","correct horse battery")
    monkeypatch.setenv("AHA_DASHBOARD_ROLE","operator")
    server=create_dashboard_server(port=0);thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    base="http://127.0.0.1:"+str(server.server_address[1])
    opener=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))
    origin={"Origin":base}
    try:
        status=json.loads(opener.open(base+"/api/auth/status").read())
        assert status["enabled"] is True and status["authenticated"] is False
        try: opener.open(base+"/api/bug-bounty")
        except urllib.error.HTTPError as exc: assert exc.code==401
        else: raise AssertionError("Unauthenticated API request was accepted")
        request=urllib.request.Request(base+"/api/auth/login",data=json.dumps({"password":"correct horse battery"}).encode(),headers={**origin,"Content-Type":"application/json"},method="POST")
        login=json.loads(opener.open(request).read())
        assert login["authenticated"] is True and login["role"]=="operator"
        status=json.loads(opener.open(base+"/api/auth/status").read())
        assert status["authenticated"] is True and status["csrf_token"]==login["csrf_token"]
        data=json.loads(opener.open(base+"/api/bug-bounty").read())
        assert data["available"] is False
        bad=urllib.request.Request(base+"/api/auth/logout",data=b"{}",headers={**origin,"Content-Type":"application/json","X-CSRF-Token":"bad"},method="POST")
        try: opener.open(bad)
        except urllib.error.HTTPError as exc: assert exc.code==403
        else: raise AssertionError("Invalid CSRF token was accepted")
        good=urllib.request.Request(base+"/api/auth/logout",data=b"{}",headers={**origin,"Content-Type":"application/json","X-CSRF-Token":login["csrf_token"]},method="POST")
        assert json.loads(opener.open(good).read())["authenticated"] is False
        status=json.loads(opener.open(base+"/api/auth/status").read())
        assert status["authenticated"] is False
    finally:
        server.shutdown();server.server_close();thread.join(timeout=2)
