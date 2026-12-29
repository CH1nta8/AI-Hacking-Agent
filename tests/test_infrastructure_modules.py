import pytest

from ai_hacking_agent.providers.router import ProviderConfig, ProviderRouter
from ai_hacking_agent.providers.policy import ProviderPolicy
from ai_hacking_agent.core.task_contract import validate_team_plan
from ai_hacking_agent.discovery.ecosystem import discover_ecosystem


def test_provider_policy_prefers_local_and_never_routes_sensitive_data_to_cloud(monkeypatch):
    monkeypatch.setenv("KEY", "test")
    router = ProviderRouter({
        "openai": ProviderConfig("openai", True, "cloud", api_key_env="KEY"),
        "ollama": ProviderConfig("ollama", True, "local", local=True),
    })
    result = ProviderPolicy(router).route("code_review")
    assert [item["provider"] for item in result["candidates"]] == ["ollama"]
    assert result["privacy"] == "local_only"
    assert result["automatic_execution"] is False


def test_provider_policy_honors_allowlist_and_bounded_attempts(monkeypatch):
    monkeypatch.setenv("KEY", "test")
    router = ProviderRouter({
        "openai": ProviderConfig("openai", True, "m", api_key_env="KEY"),
        "gemini": ProviderConfig("gemini", True, "m", api_key_env="KEY"),
        "ollama": ProviderConfig("ollama", True, "m", local=True),
    })
    result = ProviderPolicy(router).route("general", allowed_providers=["gemini", "openai"],
                                          max_attempts=1, allow_cloud_disclosure=True)
    assert len(result["candidates"]) == 1
    assert result["candidates"][0]["provider"] == "openai"


def test_provider_policy_rejects_invalid_limits_and_empty_allowlist():
    policy = ProviderPolicy(ProviderRouter({}))
    with pytest.raises(ValueError):
        policy.route("general", max_attempts=0)
    with pytest.raises(ValueError):
        policy.route("general", allowed_providers=[])


def test_team_plan_orders_dependencies_and_rejects_cycles():
    plan = validate_team_plan([
        {"id": "report", "agent": "report-review", "depends_on": ["recon"], "task": {}},
        {"id": "recon", "agent": "passive-recon", "task": {}},
    ])
    assert [item.assignment_id for item in plan] == ["recon", "report"]
    with pytest.raises(ValueError, match="cycle"):
        validate_team_plan([
            {"id": "a", "agent": "passive-recon", "depends_on": ["b"], "task": {}},
            {"id": "b", "agent": "report-review", "depends_on": ["a"], "task": {}},
        ])


def test_team_plan_rejects_missing_dependency_and_duplicate_id():
    with pytest.raises(ValueError, match="reference"):
        validate_team_plan([{"id": "a", "agent": "passive-recon", "depends_on": ["missing"], "task": {}}])
    with pytest.raises(ValueError, match="unique"):
        validate_team_plan([
            {"id": "a", "agent": "passive-recon", "task": {}},
            {"id": "a", "agent": "report-review", "task": {}},
        ])


def test_ecosystem_discovery_deduplicates_and_scores_metadata():
    class Fake:
        def search(self, query, limit):
            return [{"name": "org/tool", "url": "https://github.com/org/tool",
                     "stars": 100, "license": "MIT", "last_pushed": "2026-12-28T00:00:00Z",
                     "description": query, "archived": False}]
    result = discover_ecosystem(["mcp"], limit=2, client=Fake())
    assert result["repositories"] == 1
    assert len(result["results"][0]["ecosystem_categories"]) == 1
    assert result["auto_install"] is False


def test_ecosystem_discovery_rejects_unknown_category():
    with pytest.raises(ValueError, match="Unknown"):
        discover_ecosystem(["unknown"])
