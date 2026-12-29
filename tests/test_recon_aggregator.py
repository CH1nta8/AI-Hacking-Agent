from ai_hacking_agent.agents.recon_aggregator import ReconAggregationAgent
from ai_hacking_agent.core.controller import MasterController
from ai_hacking_agent.core.orchestrator import Orchestrator
from ai_hacking_agent.models import AuthorizationRecord
from ai_hacking_agent.cli import build_parser


def authorization():
    return AuthorizationRecord.from_dict({
        "authorization_id": "recon-auth",
        "organization": "Example",
        "authorized_by": "security@example.com",
        "evidence_reference": "ticket-recon-1",
        "in_scope": ["example.com", "*.example.com"],
        "out_of_scope": ["admin.example.com"],
        "starts_at": "2026-01-01T00:00:00Z",
        "expires_at": "2030-01-01T00:00:00Z",
    })


def test_aggregator_deduplicates_and_preserves_provenance():
    result = ReconAggregationAgent().run({
        "assets": ["Example.com", "api.example.com"],
        "certificate_transparency": [
            {"name_value": "api.example.com", "entry_timestamp": "2026-12-20T00:00:00Z"},
            {"name_value": "www.example.com", "entry_timestamp": "2026-12-20T00:00:00Z"},
        ],
        "dns_records": [{
            "name": "www.example.com", "record_type": "A",
            "value": "93.184.216.34", "observed_at": "2026-12-21T00:00:00Z",
        }],
    })
    assert result["status"] == "completed"
    assert len(result["assets"]) == 3
    api = next(item for item in result["asset_details"] if item["asset"] == "api.example.com")
    assert set(api["sources"]) == {"user-inventory", "certificate-transparency-export"}
    assert api["asset_id"] and len(api["asset_id"]) == 64
    assert api["scope_status"] == "unverified"
    assert api["authorized"] is False
    assert api["provenance"][0]["source"]


def test_aggregator_rejects_unbounded_or_invalid_input():
    agent = ReconAggregationAgent()
    assert agent.run({"assets": ["x.example"], "dns_records": "not-a-list"})["status"] == "rejected"
    result = agent.run({"assets": ["bad host"]})
    assert result["status"] == "completed"
    assert result["rejected"] == ["bad host"]


def test_orchestrator_classifies_every_asset_against_scope(tmp_path):
    controller = MasterController(str(tmp_path / "recon.sqlite"))
    orchestrator = Orchestrator(controller)
    result = orchestrator.aggregate_recon(
        "example.com", authorization(),
        {"assets": ["example.com", "api.example.com", "admin.example.com", "outside.test"]},
    )
    assert result["status"] == "completed"
    assets = {item["asset"]: item for item in result["agent_result"]["asset_details"]}
    assert assets["example.com"]["scope_status"] == "in_scope"
    assert assets["api.example.com"]["scope_status"] == "in_scope"
    assert assets["admin.example.com"]["scope_status"] == "out_of_scope"
    assert assets["outside.test"]["scope_status"] == "out_of_scope"
    assert assets["admin.example.com"]["authorized"] is False
    assert result["agent_result"]["scope_summary"] == {
        "in_scope": 2, "out_of_scope": 2, "unverified": 0
    }


def test_orchestrator_blocks_aggregate_when_root_target_is_not_authorized(tmp_path):
    orchestrator = Orchestrator(MasterController(str(tmp_path / "blocked.sqlite")))
    result = orchestrator.aggregate_recon("outside.test", authorization(), {"assets": ["outside.test"]})
    assert result["status"] == "blocked"
    assert "agent_result" not in result


def test_cli_parser_exposes_authorized_recon_aggregate():
    args = build_parser().parse_args([
        "recon", "aggregate", "--authorization", "authorization.json",
        "--target", "example.com", "--input", "recon.json",
    ])
    assert args.command == "recon"
    assert args.recon_command == "aggregate"
    assert args.target == "example.com"
