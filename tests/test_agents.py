from ai_hacking_agent.agents.registry import AgentRegistry
from ai_hacking_agent.agents.recon import PassiveReconAgent
from ai_hacking_agent.agents.code_review import CodeReviewAgent
from ai_hacking_agent.agents.api_review import APIReviewAgent
from ai_hacking_agent.reporting.markdown import render_report


def test_registry_and_passive_inventory():
    registry = AgentRegistry()
    registry.register(PassiveReconAgent())
    result = registry.run("passive-recon", {"assets": ["HTTPS://Example.com/path", "bad host"]})
    assert result["assets"] == ["example.com"]
    assert result["network_activity"] is False
    assert result["rejected"] == ["bad host"]


def test_registry_rejects_duplicate():
    registry = AgentRegistry()
    registry.register(PassiveReconAgent())
    try:
        registry.register(PassiveReconAgent())
    except ValueError:
        pass
    else:
        raise AssertionError("duplicate agent should be rejected")


def test_code_review_is_local_and_redacts_possible_secrets(tmp_path):
    source = tmp_path / "sample.py"
    secret = "super-secret-value-123"
    source.write_text(
        f'API_KEY = "{secret}"\nrequests.get(url, verify=False)\n', encoding="utf-8"
    )
    result = CodeReviewAgent().run({"path": str(source)})
    assert result["status"] == "completed"
    assert any(x["rule_id"] == "tls-verification-disabled" for x in result["findings"])
    secret_finding = next(x for x in result["findings"] if x["rule_id"] == "possible-hardcoded-secret")
    assert secret not in str(secret_finding)
    assert "redacted" in secret_finding["evidence"]


def test_api_review_offline_and_malformed_components():
    result = APIReviewAgent().run({
        "spec": {"openapi": "3.0.0", "components": [], "paths": {"/x": {"get": {}}}}
    })
    assert result["status"] == "completed"
    assert result["network_activity"] is False


def test_api_review_rejects_non_object_paths():
    result = APIReviewAgent().run({"spec": {"paths": []}})
    assert result["status"] == "rejected"


def test_report_contains_warning():
    report = render_report("Test", "Program A", [])
    assert "Draft report" in report
    assert "No findings" in report
