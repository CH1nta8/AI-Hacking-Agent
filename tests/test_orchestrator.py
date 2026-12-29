from datetime import datetime, timedelta, timezone

from ai_hacking_agent.core.controller import MasterController
from ai_hacking_agent.core.orchestrator import Orchestrator
from ai_hacking_agent.models import AuthorizationRecord


def record():
    now = datetime.now(timezone.utc)
    return AuthorizationRecord(
        "Example Org", "Security Lead", "ticket-123", ["example.com"], [],
        (now - timedelta(minutes=1)).isoformat(),
        (now + timedelta(hours=1)).isoformat(),
    )


def test_orchestrator_blocks_out_of_scope(tmp_path):
    engine = Orchestrator(MasterController(str(tmp_path / "db.sqlite")))
    result = engine.run_scoped(
        "passive-recon", "evil.test", record(), {"assets": ["example.com"]}
    )
    assert result["status"] == "blocked"


def test_orchestrator_allows_in_scope_offline_agent(tmp_path):
    engine = Orchestrator(MasterController(str(tmp_path / "db.sqlite")))
    result = engine.run_scoped(
        "passive-recon", "example.com", record(), {"assets": ["example.com"]}
    )
    assert result["agent_result"]["status"] == "completed"
    assert result["persisted_finding_ids"] == []


def test_orchestrator_persists_structured_agent_findings(tmp_path):
    engine = Orchestrator(MasterController(str(tmp_path / "db.sqlite")))
    result = engine.run_scoped(
        "api-review",
        "example.com",
        record(),
        {"spec": {"openapi": "3.0.0", "info": {"title": "Test", "version": "1"},
                  "paths": {"/x": {"get": {"responses": {"200": {"description": "ok"}}}}}}},
    )
    assert len(result["persisted_finding_ids"]) == 1
    stored = engine.controller.database.list_findings()
    assert stored[0]["target"] == "example.com"
    assert stored[0]["title"] == "No API security schemes declared"
    assert stored[0]["status"] == "new"


def test_orchestrator_runs_web_review_only_after_scope_gate(tmp_path):
    engine = Orchestrator(MasterController(str(tmp_path / "db.sqlite")))
    blocked = engine.run_scoped("web-review", "outside.test", record(),
        {"url": "https://example.com", "headers": {}})
    assert blocked["status"] == "blocked"
    allowed = engine.run_scoped("web-review", "example.com", record(),
        {"url": "https://example.com", "headers": {}})
    assert allowed["status"] == "completed"
    assert allowed["agent_result"]["network_activity"] is False
    assert len(allowed["persisted_finding_ids"]) > 0


def test_orchestrator_registers_network_mobile_cloud_agents(tmp_path):
    engine = Orchestrator(MasterController(str(tmp_path / "db.sqlite")))
    names = {item["name"] for item in engine.list_agents()}
    assert {"network-review", "network-probe", "mobile-review", "cloud-review"} <= names


def test_live_agent_is_registered_but_scope_checked(tmp_path, monkeypatch):
    engine = Orchestrator(MasterController(str(tmp_path / "db.sqlite")))
    result = engine.run_scoped("live-web", "outside.test", record(),
        {"url": "https://outside.test/", "target": "outside.test"})
    assert result["status"] == "blocked"


def test_collaboration_runs_multiple_scope_gated_specialists(tmp_path):
    from ai_hacking_agent.core.collaboration import CollaborationController
    engine = Orchestrator(MasterController(str(tmp_path / "db.sqlite")))
    assignments = [
        {"agent": "api-review", "task": {"spec": {"openapi": "3.0.0", "paths": {"/x": {"get": {}}}}}},
        {"agent": "web-review", "task": {"url": "https://example.com", "headers": {}}},
    ]
    result = CollaborationController(engine).run_team("example.com", record(), assignments)
    assert result["status"] == "completed"
    assert len(result["results"]) == 2
    assert result["collaboration_mode"] == "sequential_policy_gated_with_final_review"


def test_collaboration_stops_when_scope_gate_blocks(tmp_path):
    from ai_hacking_agent.core.collaboration import CollaborationController
    engine = Orchestrator(MasterController(str(tmp_path / "db.sqlite")))
    result = CollaborationController(engine).run_team("outside.test", record(), [
        {"agent": "passive-recon", "task": {"assets": ["outside.test"]}},
        {"agent": "web-review", "task": {"url": "https://example.com", "headers": {}}},
    ])
    assert result["status"] == "blocked"
    assert len(result["results"]) == 1


def test_orchestrator_propagates_agent_rejection_and_does_not_persist_findings(tmp_path):
    engine = Orchestrator(MasterController(str(tmp_path / "db.sqlite")))
    result = engine.run_scoped("api-review", "example.com", record(), {"spec": {"openapi": "2.0"}})
    assert result["status"] == "rejected"
    assert result["persisted_finding_ids"] == []
    assert engine.controller.database.list_findings() == []


def test_orchestrator_returns_error_without_crashing_for_agent_exception(tmp_path, monkeypatch):
    engine = Orchestrator(MasterController(str(tmp_path / "db.sqlite")))
    def explode(_task):
        raise RuntimeError("private details must not leak")
    monkeypatch.setattr(engine.registry.get("passive-recon"), "run", explode)
    result = engine.run_scoped("passive-recon", "example.com", record(), {"assets": []})
    assert result["status"] == "error"
    assert "private details" not in str(result)


def test_collaboration_returns_final_finding_quality_review(tmp_path):
    from ai_hacking_agent.core.collaboration import CollaborationController
    engine = Orchestrator(MasterController(str(tmp_path / "db.sqlite")))
    result = CollaborationController(engine).run_team("example.com", record(), [
        {"agent": "api-review", "task": {"spec": {
            "openapi": "3.0.0", "info": {"title": "Example", "version": "1"},
            "paths": {"/x": {"get": {"responses": {"200": {"description": "ok"}}}}},
        }}},
    ])
    assert result["status"] == "completed"
    assert result["finding_ids"]
    assert result["finding_review"]["status"] == "completed"
    assert len(result["finding_review"]["reviews"]) == len(result["finding_ids"])


def test_collaboration_reports_partial_when_specialist_rejects_task(tmp_path):
    from ai_hacking_agent.core.collaboration import CollaborationController
    engine = Orchestrator(MasterController(str(tmp_path / "db.sqlite")))
    result = CollaborationController(engine).run_team("example.com", record(), [
        {"agent": "api-review", "task": {"spec": {"openapi": "2.0"}}},
        {"agent": "passive-recon", "task": {"assets": ["example.com"]}},
    ])
    assert result["status"] == "partial"
    assert [x["result"]["status"] for x in result["results"]] == ["rejected", "completed"]


def test_live_web_network_activity_is_explicitly_audited(tmp_path, monkeypatch):
    import socket
    from ai_hacking_agent.agents.live_web import LiveWebAssessmentAgent

    class Response:
        status = 302
        def getheaders(self):
            return [("Location", "https://elsewhere.example/")]

    class Connection:
        def __init__(self, *args, **kwargs): self.calls = []
        def request(self, method, path, headers): self.calls.append((method, path))
        def getresponse(self): return Response()
        def close(self): pass

    monkeypatch.setattr(socket, "getaddrinfo",
        lambda *a, **k: [(None, None, None, None, ("93.184.216.34", 443))])
    monkeypatch.setattr("ai_hacking_agent.agents.live_web._PinnedHTTPSConnection", Connection)
    engine = Orchestrator(MasterController(str(tmp_path / "db.sqlite")))
    result = engine.run_scoped("live-web", "example.com", record(),
        {"url": "https://example.com/", "target": "example.com"})
    assert result["status"] == "completed"
    assert result["agent_result"]["http_status"] == 302
    assert result["agent_result"]["redirect_followed"] is False
    events = engine.controller.database.list_audit_events(10)
    assert any("network_activity=True" in event["message"] for event in events)


def test_live_network_probe_is_registered_and_scope_gated(tmp_path, monkeypatch):
    import socket
    engine = Orchestrator(MasterController(str(tmp_path / "db.sqlite")))
    def fail(*args, **kwargs):
        raise AssertionError("out-of-scope target must be blocked before DNS")
    monkeypatch.setattr(socket, "getaddrinfo", fail)
    result = engine.run_scoped("network-probe", "outside.test", record(), {"ports": [80]})
    assert result["status"] == "blocked"


def test_collaboration_skips_dependants_when_prerequisite_rejected(tmp_path):
    from ai_hacking_agent.core.collaboration import CollaborationController
    engine = Orchestrator(MasterController(str(tmp_path / "db.sqlite")))
    result = CollaborationController(engine).run_team("example.com", record(), [
        {"id": "spec", "agent": "api-review", "task": {"spec": {"openapi": "2.0"}}},
        {"id": "followup", "agent": "passive-recon", "depends_on": ["spec"],
         "task": {"assets": ["example.com"]}},
    ])
    assert result["status"] == "partial"
    assert result["assignment_statuses"] == {"spec": "rejected", "followup": "skipped"}
    assert result["results"][1]["result"]["status"] == "skipped"
    assert result["collaboration_mode"].startswith("dependency_aware")



def test_collaboration_routes_recon_aggregate_through_persistent_scope_pipeline(tmp_path):
    from ai_hacking_agent.core.collaboration import CollaborationController

    now = datetime.now(timezone.utc)
    authorization = AuthorizationRecord(
        "Example Org", "Security Lead", "ticket-123",
        ["example.com", "*.example.com"], ["admin.example.com"],
        (now - timedelta(minutes=1)).isoformat(),
        (now + timedelta(hours=1)).isoformat(),
        authorization_id="recon-team-auth",
    )
    engine = Orchestrator(MasterController(str(tmp_path / "db.sqlite")))
    result = CollaborationController(engine).run_team("example.com", authorization, [
        {"id": "recon", "agent": "recon-aggregate",
         "task": {"assets": ["example.com", "api.example.com", "admin.example.com"]}},
        {"id": "api", "agent": "api-review", "depends_on": ["recon"],
         "task": {"spec": {"openapi": "3.0.0", "info": {"title": "API", "version": "1"},
                           "paths": {}}}},
    ])

    assert result["status"] == "completed"
    recon_result = result["results"][0]["result"]["agent_result"]
    assert recon_result["scope_summary"] == {
        "in_scope": 2, "out_of_scope": 1, "unverified": 0
    }
    assets = {item["asset"]: item for item in recon_result["asset_details"]}
    assert assets["admin.example.com"]["authorized"] is False
    assert recon_result["asset_history"]["discovered"] == 3
    assert len(engine.controller.database.list_asset_graph("recon-team-auth")) == 3
    assert result["assignment_statuses"] == {"recon": "completed", "api": "completed"}



def test_scope_and_agent_audit_events_include_authorization_attribution_not_evidence(tmp_path):
    authorization = record()
    engine = Orchestrator(MasterController(str(tmp_path / "audit-attribution.sqlite")))
    result = engine.run_scoped("passive-recon", "example.com", authorization,
                               {"assets": ["example.com"]})
    assert result["status"] == "completed"
    events = engine.controller.database.list_audit_events(20)
    messages = [event["message"] for event in events]
    assert any(f"authorization_id={authorization.authorization_id}" in msg
               and f"expires_at={authorization.expires_at}" in msg for msg in messages)
    assert all(authorization.evidence_reference not in msg for msg in messages)
