import pytest

from ai_hacking_agent.providers.router import ProviderConfig, ProviderRouter


def test_provider_router_requires_local_for_sensitive_tasks(monkeypatch):
    monkeypatch.setenv("TEST_API_KEY", "test-secret")
    router = ProviderRouter({
        "cloud": ProviderConfig("cloud", True, "model-x", api_key_env="TEST_API_KEY"),
        "local": ProviderConfig("local", True, "local-model", local=True),
    })
    assert router.choose("private_data").name == "local"
    assert router.choose("summarize", sensitive=True).name == "local"
    assert router.choose("summarize").name == "cloud"


def test_provider_router_fails_closed_without_local_provider():
    router = ProviderRouter({
        "cloud": ProviderConfig("cloud", True, "model-x", api_key_env="TEST_API_KEY"),
    })
    with pytest.raises(RuntimeError, match="local provider"):
        router.choose("code_review")


def test_default_router_keeps_all_providers_disabled(monkeypatch):
    monkeypatch.delenv("AHA_ENABLED_PROVIDERS", raising=False)
    router = ProviderRouter()
    assert all(not item["enabled"] for item in router.available())


def test_environment_explicitly_enables_provider(monkeypatch):
    monkeypatch.setenv("AHA_ENABLED_PROVIDERS", "ollama")
    monkeypatch.setenv("AHA_OLLAMA_MODEL", "qwen2.5:7b")
    router = ProviderRouter()
    assert router.choose("code_review").model == "qwen2.5:7b"
