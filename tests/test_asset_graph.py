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
    edges = build_parser().parse_args(["recon", "edges", "--namespace", "auth-1"])
    assert history.recon_command == "history"
    assert changes.recon_command == "changes"
    assert edges.recon_command == "edges"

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



def test_asset_graph_rejects_hash_mismatch_and_invalid_first_seen(tmp_path):
    db = Database(tmp_path / "strict-assets.sqlite")
    bad_hash = asset()
    bad_hash["asset_id"] = hashlib.sha256(b"other.example.com").hexdigest()
    with pytest.raises(ValueError, match="does not match"):
        db.upsert_asset_graph("auth", [bad_hash])
    bad_time = asset()
    bad_time["first_seen"] = "not-a-date"
    with pytest.raises(ValueError, match="valid ISO timestamp"):
        db.upsert_asset_graph("auth", [bad_time])


def test_recon_schedule_defaults_paused_and_validates_consent(tmp_path):
    import json
    from ai_hacking_agent.core.recon_automation import create_schedule, list_schedules
    db = Database(tmp_path / "schedule.sqlite")
    auth_path = tmp_path / "authorization.json"
    auth_path.write_text(json.dumps({
        "authorization_id":"sched-auth","organization":"Example","authorized_by":"security@example.com",
        "evidence_reference":"ticket","in_scope":["example.com"],"out_of_scope":[],
        "starts_at":"2026-01-01T00:00:00Z","expires_at":"2030-01-01T00:00:00Z"
    }))
    result = create_schedule(db, "sched-auth", "example.com", auth_path, 3600,
                             {"external_dns_opt_in":True}, enabled=False)
    assert result["enabled"] is False
    assert list_schedules(db)[0]["consent"]["external_dns_opt_in"] is True
    with pytest.raises(ValueError, match="between 300 seconds"):
        create_schedule(db, "sched-auth", "example.com", auth_path, 30, {}, enabled=True)
    with pytest.raises(ValueError, match="only be explicitly true"):
        create_schedule(db, "sched-auth", "example.com", auth_path, 3600,
                         {"external_dns_opt_in":False})


def test_notification_retention_dry_run_preserves_pending_and_audit(tmp_path):
    from datetime import datetime, timedelta, timezone
    from ai_hacking_agent.core.recon_automation import retention, list_notifications
    db = Database(tmp_path / "retention.sqlite")
    old = (datetime.now(timezone.utc) - timedelta(days=120)).isoformat()
    with db.connect() as conn:
        conn.execute("""INSERT INTO recon_notifications
            (notification_id,namespace,event_id,asset,event_type,created_at,delivered_at,payload_json)
            VALUES('old','auth','event-old','api.example.com','changed',?,?, '{}')""", (old, old))
        conn.execute("""INSERT INTO recon_notifications
            (notification_id,namespace,event_id,asset,event_type,created_at,delivered_at,payload_json)
            VALUES('pending','auth','event-pending','new.example.com','discovered',?,NULL,'{}')""", (old,))
    preview = retention(db, 90, apply=False)
    assert preview["eligible_delivered_notifications"] == 1
    assert len(list_notifications(db, pending_only=False)) == 2
    applied = retention(db, 90, apply=True)
    assert applied["deleted"] == 1
    assert [x["notification_id"] for x in list_notifications(db, pending_only=False)] == ["pending"]


def test_recon_scheduler_and_notification_cli_parsers():
    parser = build_parser()
    args = parser.parse_args(["recon","schedule","add","--namespace","auth","--target","example.com",
                              "--authorization","auth.json","--allow-external-ct"])
    assert args.schedule_command == "add" and args.enable is False
    notify = parser.parse_args(["recon","notifications","--namespace","auth"])
    assert notify.recon_command == "notifications"
    cleanup = parser.parse_args(["recon","retention","--days","120","--apply"])
    assert cleanup.apply is True



def test_provider_governor_opens_circuit_after_repeated_failures(tmp_path):
    orchestrator = Orchestrator(MasterController(str(tmp_path / "provider-state.sqlite")))
    namespace = "auth-governor"
    assert orchestrator._recon_provider_gate(namespace, "dns")["allowed"] is True
    for _ in range(3):
        orchestrator._record_recon_provider_result(namespace, "dns", "error")
    gate = orchestrator._recon_provider_gate(namespace, "dns")
    assert gate["allowed"] is False
    assert gate["status"] == "circuit_open"


def test_due_scheduler_revalidates_authorization_and_records_notifications(tmp_path):
    import json
    from datetime import datetime, timedelta, timezone
    from ai_hacking_agent.core.recon_automation import create_schedule, run_due_schedules
    db = MasterController(str(tmp_path / "scheduler.sqlite"))
    auth_path = tmp_path / "authorization.json"
    auth_path.write_text(json.dumps({
        "authorization_id":"due-auth","organization":"Example","authorized_by":"security@example.com",
        "evidence_reference":"ticket","in_scope":["example.com"],"out_of_scope":[],
        "starts_at":"2026-01-01T00:00:00Z","expires_at":"2030-01-01T00:00:00Z"
    }))
    create_schedule(db.database, "due-auth", "example.com", auth_path, 3600,
                    {"external_ct_opt_in":True}, enabled=True)
    orchestrator = Orchestrator(db)
    calls = []
    def fake_collect(target, authorization_record, consent):
        calls.append((target, consent))
        return {"status":"completed","providers":{}}
    orchestrator.collect_recon_intelligence = fake_collect
    result = run_due_schedules(orchestrator, now=datetime.now(timezone.utc)+timedelta(seconds=1))
    assert result["claimed"] == 1
    assert result["results"][0]["status"] == "completed"
    assert calls[0][0] == "example.com"


def test_schedule_run_fails_closed_if_authorization_file_expires(tmp_path):
    import json
    from datetime import datetime, timedelta, timezone
    from ai_hacking_agent.core.recon_automation import create_schedule, run_due_schedules
    db = MasterController(str(tmp_path / "expired-scheduler.sqlite"))
    auth_path = tmp_path / "authorization.json"
    auth_path.write_text(json.dumps({
        "authorization_id":"expired-auth","organization":"Example","authorized_by":"security@example.com",
        "evidence_reference":"ticket","in_scope":["example.com"],"out_of_scope":[],
        "starts_at":"2020-01-01T00:00:00Z","expires_at":"2021-01-01T00:00:00Z"
    }))
    create_schedule(db.database, "expired-auth", "example.com", auth_path, 3600,
                    {"external_ct_opt_in":True}, enabled=True)
    orchestrator = Orchestrator(db)
    result = run_due_schedules(orchestrator, now=datetime.now(timezone.utc)+timedelta(seconds=1))
    assert result["results"][0]["status"] == "blocked"
    assert "providers" not in result["results"][0]["result"]



def test_provider_gate_reserves_slot_against_immediate_duplicate_run(tmp_path):
    orchestrator = Orchestrator(MasterController(str(tmp_path / "provider-reservation.sqlite")))
    first = orchestrator._recon_provider_gate("auth-reservation", "ct")
    second = orchestrator._recon_provider_gate("auth-reservation", "ct")
    assert first["allowed"] is True
    assert second["allowed"] is False
    assert second["status"] == "rate_limited"



def test_schedule_cli_omits_unchecked_consent_flags():
    from ai_hacking_agent.cli import _schedule_consent
    parser = build_parser()
    args = parser.parse_args(["recon","schedule","add","--namespace","auth",
                              "--target","example.com","--authorization","auth.json"])
    assert _schedule_consent(args) == {}
    args = parser.parse_args(["recon","schedule","add","--namespace","auth",
                              "--target","example.com","--authorization","auth.json",
                              "--allow-external-ct","--dns-record-types","A","AAAA"])
    assert _schedule_consent(args) == {"external_ct_opt_in":True,"record_types":["A","AAAA"]}



def test_asset_graph_persists_only_relationships_with_both_scoped_endpoints(tmp_path):
    db = Database(tmp_path / "asset-edges.sqlite")
    a, b = "example.com", "api.example.com"
    details = []
    for host in (a,b):
        item = asset()
        item["asset"] = host
        item["asset_id"] = hashlib.sha256(host.encode()).hexdigest()
        details.append(item)
    db.upsert_asset_graph("auth-edges", details)
    result = db.upsert_asset_graph_edges("auth-edges", [
        {"source":b,"relation":"lexical-parent-candidate","target":a},
        {"source":b,"relation":"lexical-parent-candidate","target":"missing.example.com"},
    ])
    assert result == {"stored":1,"skipped_missing_endpoint":1}
    edges = db.list_asset_graph_edges("auth-edges")
    assert len(edges) == 1
    assert edges[0]["source"] == b and edges[0]["target"] == a
    assert db.list_asset_graph_edges("other-namespace") == []


def test_asset_graph_edges_reject_unsupported_relationships(tmp_path):
    db = Database(tmp_path / "bad-edges.sqlite")
    with pytest.raises(ValueError, match="Unsupported"):
        db.upsert_asset_graph_edges("auth", [{"source":"a.example","relation":"resolves-to","target":"b.example"}])

 
def test_asset_graph_relationship_resolves_case_insensitive_dns_endpoints(tmp_path):
    db = Database(tmp_path / "asset-edge-case.sqlite")
    parent, child = asset(), asset()
    parent["asset"] = "Example.COM."
    parent["asset_id"] = hashlib.sha256(parent["asset"].encode()).hexdigest()
    child["asset"] = "API.Example.COM."
    child["asset_id"] = hashlib.sha256(child["asset"].encode()).hexdigest()
    db.upsert_asset_graph("case-auth", [parent, child])
    result = db.upsert_asset_graph_edges("case-auth", [
        {"source": "api.example.com", "relation": "lexical-parent-candidate", "target": "example.com"}
    ])
    assert result == {"stored": 1, "skipped_missing_endpoint": 0}
    edge = db.list_asset_graph_edges("case-auth")[0]
    assert edge["source"] == "API.Example.COM."
    assert edge["target"] == "Example.COM."


def test_asset_first_seen_requires_timezone(tmp_path):
    db = Database(tmp_path / "asset-timezone.sqlite")
    item = asset()
    item["first_seen"] = "2026-12-29T10:00:00"
    with pytest.raises(ValueError, match="timezone"):
        db.upsert_asset_graph("auth-time", [item])


def test_asset_graph_relationship_skips_ambiguous_casefolded_endpoint(tmp_path):
    db = Database(tmp_path / "asset-edge-ambiguous.sqlite")
    first, second, child = asset(), asset(), asset()
    first["asset"] = "Example.com"
    first["asset_id"] = hashlib.sha256(first["asset"].encode()).hexdigest()
    second["asset"] = "example.com"
    second["asset_id"] = hashlib.sha256(second["asset"].encode()).hexdigest()
    child["asset"] = "api.example.com"
    child["asset_id"] = hashlib.sha256(child["asset"].encode()).hexdigest()
    db.upsert_asset_graph("ambiguous-auth", [first, second, child])
    result = db.upsert_asset_graph_edges("ambiguous-auth", [
        {"source": "api.example.com", "relation": "lexical-parent-candidate", "target": "example.com"}
    ])
    assert result == {"stored": 0, "skipped_missing_endpoint": 1}
