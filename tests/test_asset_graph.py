import hashlib

import pytest

from ai_hacking_agent.storage.database import Database
from ai_hacking_agent.core.controller import MasterController
from ai_hacking_agent.core.orchestrator import Orchestrator
from ai_hacking_agent.models import AuthorizationRecord
from ai_hacking_agent.cli import build_parser


def asset(host="api.example.com", scope="in_scope", confidence=0.9, source="ct-export"):
    return {
        "asset": host,
        "asset_id": hashlib.sha256(host.encode()).hexdigest(),
        "type": "domain",
        "role": "subdomain",
        "scope_status": scope,
        "authorized": scope == "in_scope",
        "confidence": confidence,
        "first_seen": "2026-12-01T00:00:00+00:00",
        "sources": [source],
        "provenance": [{
            "source": source, "observation_type": "certificate-name",
            "observed_at": "2026-12-01T00:00:00+00:00", "confidence": confidence,
            "value": "sensitive TXT payload must not be persisted",
        }],
    }


def test_asset_graph_tracks_discovery_change_and_unchanged(tmp_path):
    db = Database(tmp_path / "assets.sqlite")
    namespace = "authorization-one"
    assert db.upsert_asset_graph(namespace, [asset()]) == {
        "discovered": 1, "changed": 0, "unchanged": 0
    }
    assert db.upsert_asset_graph(namespace, [asset()]) == {
        "discovered": 0, "changed": 0, "unchanged": 1
    }
    assert db.upsert_asset_graph(namespace, [asset(scope="out_of_scope", confidence=0.7)]) == {
        "discovered": 0, "changed": 1, "unchanged": 0
    }
    events = db.list_asset_graph_events(namespace)
    assert [event["event_type"] for event in reversed(events)] == ["discovered", "changed"]
    assert events[0]["current"]["scope_status"] == "out_of_scope"
    current = db.list_asset_graph(namespace)
    assert current[0]["scope_status"] == "out_of_scope"
    assert "value" not in current[0]["provenance"][0]


def test_asset_graph_namespaces_are_isolated(tmp_path):
    db = Database(tmp_path / "assets.sqlite")
    db.upsert_asset_graph("program-a", [asset()])
    assert db.list_asset_graph("program-b") == []
    assert db.list_asset_graph_events("program-b") == []


def test_asset_graph_rejects_invalid_authorization_and_unbounded_inputs(tmp_path):
    db = Database(tmp_path / "assets.sqlite")
    invalid = asset(scope="out_of_scope")
    invalid["authorized"] = True
    with pytest.raises(ValueError, match="agree with scope status"):
        db.upsert_asset_graph("auth", [invalid])
    with pytest.raises(ValueError, match="at most 5000"):
        db.upsert_asset_graph("auth", [asset()] * 5001)
    with pytest.raises(ValueError, match="limit"):
        db.list_asset_graph("auth", 0)


def authorization():
    return AuthorizationRecord.from_dict({
        "authorization_id": "asset-history-auth",
        "organization": "Example",
        "authorized_by": "security@example.com",
        "evidence_reference": "ticket-assets",
        "in_scope": ["example.com", "*.example.com"],
        "out_of_scope": ["admin.example.com"],
        "starts_at": "2026-01-01T00:00:00Z",
        "expires_at": "2030-01-01T00:00:00Z",
    })


def test_orchestrator_persists_history_per_authorization(tmp_path):
    db = MasterController(str(tmp_path / "orchestrator.sqlite"))
    orchestrator = Orchestrator(db)
    auth = authorization()
    first = orchestrator.aggregate_recon("example.com", auth, {
        "assets": ["example.com", "api.example.com"]
    })
    assert first["agent_result"]["asset_history"]["discovered"] == 2
    second = orchestrator.aggregate_recon("example.com", auth, {
        "assets": ["example.com", "api.example.com", "www.example.com"]
    })
    history = second["agent_result"]["asset_history"]
    assert history["discovered"] == 1
    assert history["unchanged"] == 2
    assert history["total_current_assets"] == 3
    assert len(db.database.list_asset_graph(auth.authorization_id)) == 3
    assert len(db.database.list_asset_graph_events(auth.authorization_id)) == 3


def test_recon_history_and_changes_cli_parsers():
    history = build_parser().parse_args(["recon", "history", "--namespace", "auth-1"])
    changes = build_parser().parse_args(["recon", "changes", "--namespace", "auth-1"])
    assert history.recon_command == "history"
    assert changes.recon_command == "changes"

def test_collection_invokes_only_explicitly_consented_providers(tmp_path, monkeypatch):
    orchestrator = Orchestrator(MasterController(str(tmp_path / "collect.sqlite")))
    calls = []
    def fake_run_scoped(agent, target, record, task):
        calls.append((agent, task))
        if agent == "dns-intel":
            return {"status": "completed", "agent_result": {
                "records": [{"name": target, "record_type": "A", "value": "93.184.216.34"}]
            }}
        if agent == "ct-intel":
            return {"status": "completed", "agent_result": {
                "discovered_names": [{"hostname": "api.example.com", "observed_at": "2026-12-20T00:00:00Z"}]
            }}
        raise AssertionError("RDAP was not opted in and must not run")
    monkeypatch.setattr(orchestrator, "run_scoped", fake_run_scoped)
    captured = {}
    def fake_aggregate(target, record, payload):
        captured.update(payload)
        return {"status": "completed", "agent_result": {"assets": ["example.com"]}}
    monkeypatch.setattr(orchestrator, "aggregate_recon", fake_aggregate)
    result = orchestrator.collect_recon_intelligence("example.com", authorization(), {
        "external_dns_opt_in": True,
        "external_ct_opt_in": True,
        "external_rdap_opt_in": False,
        "record_types": ["A"],
    })
    assert [item[0] for item in calls] == ["dns-intel", "ct-intel"]
    assert calls[0][1]["external_dns_opt_in"] is True
    assert calls[1][1]["external_ct_opt_in"] is True
    assert result["providers"]["rdap"]["status"] == "not_requested"
    assert result["network_activity"] is True
    assert len(captured["dns_records"]) == 1
    assert captured["certificate_transparency"][0]["name_value"] == "api.example.com"


def test_collection_blocks_out_of_scope_root_before_provider_calls(tmp_path, monkeypatch):
    orchestrator = Orchestrator(MasterController(str(tmp_path / "blocked-collect.sqlite")))
    def unexpected(*args, **kwargs):
        raise AssertionError("No provider or aggregation call is allowed for a blocked root")
    monkeypatch.setattr(orchestrator, "run_scoped", unexpected)
    monkeypatch.setattr(orchestrator, "aggregate_recon", unexpected)
    result = orchestrator.collect_recon_intelligence("outside.test", authorization(), {
        "external_dns_opt_in": True, "external_ct_opt_in": True, "external_rdap_opt_in": True,
    })
    assert result["status"] == "blocked"
    assert "providers" not in result


def test_recon_collect_cli_requires_explicit_provider_flags():
    args = build_parser().parse_args([
        "recon", "collect", "--authorization", "authorization.json",
        "--target", "example.com", "--allow-external-dns", "--dns-record-types", "A", "AAAA",
    ])
    assert args.recon_command == "collect"
    assert args.allow_external_dns is True
    assert args.allow_external_ct is False
    assert args.allow_external_rdap is False
