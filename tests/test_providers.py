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
    assert router.choose("summarize").name == "local"
    assert router.choose("summarize", allow_cloud_disclosure=True).name == "cloud"


def test_provider_router_fails_closed_without_local_provider():
    router = ProviderRouter({
        "cloud": ProviderConfig("cloud", True, "model-x", api_key_env="TEST_API_KEY"),
    })
    with pytest.raises(RuntimeError, match="local provider"):
        router.choose("code_review")


def test_default_router_enables_only_local_ollama(monkeypatch):
    monkeypatch.delenv("AHA_ENABLED_PROVIDERS", raising=False)
    router = ProviderRouter()
    states = {item["name"]: item["enabled"] for item in router.available()}
    assert states["ollama"] is True
    assert all(not states[name] for name in ("openai", "anthropic", "gemini", "deepseek"))


def test_explicit_empty_provider_environment_disables_even_local_default(monkeypatch):
    monkeypatch.setenv("AHA_ENABLED_PROVIDERS", "")
    router = ProviderRouter()
    assert all(not item["enabled"] for item in router.available())


def test_environment_explicitly_enables_provider(monkeypatch):
    monkeypatch.setenv("AHA_ENABLED_PROVIDERS", "ollama")
    monkeypatch.setenv("AHA_OLLAMA_MODEL", "qwen2.5:7b")
    router = ProviderRouter()
    assert router.choose("code_review").model == "qwen2.5:7b"


def test_provider_policy_defaults_to_local_only_and_requires_cloud_consent(monkeypatch):
    from ai_hacking_agent.providers.policy import ProviderPolicy
    monkeypatch.setenv("TEST_API_KEY", "test-secret")
    router = ProviderRouter({
        "cloud": ProviderConfig("cloud", True, "model-x", api_key_env="TEST_API_KEY"),
        "local": ProviderConfig("local", True, "local-model", local=True),
    })
    policy = ProviderPolicy(router)
    route = policy.route("general")
    assert route["privacy"] == "local_only"
    assert route["candidates"][0]["provider"] == "local"
    cloud_route = policy.route("general", allow_cloud_disclosure=True)
    assert cloud_route["privacy"] == "cloud_metadata_consent"
    assert cloud_route["candidates"][0]["provider"] == "cloud"


def test_provider_catalog_reflects_opt_in_configuration(monkeypatch):
    from ai_hacking_agent.providers.catalog import list_providers
    monkeypatch.setenv("AHA_ENABLED_PROVIDERS", "ollama,openai")
    providers = list_providers()
    assert providers["ollama"]["enabled"] is True
    assert providers["openai"]["enabled"] is True
    assert providers["anthropic"]["enabled"] is False
    assert providers["ollama"]["kind"] == "local"


def test_provider_router_rejects_invalid_task_and_unknown_environment_provider(monkeypatch):
    router = ProviderRouter({"local": ProviderConfig("local", True, "local-model", local=True)})
    with pytest.raises(ValueError, match="task_type"):
        router.choose(None)
    monkeypatch.setenv("AHA_ENABLED_PROVIDERS", "ollama,not-a-provider")
    with pytest.raises(ValueError, match="Unknown enabled provider"):
        ProviderRouter()


def test_provider_router_rejects_blank_credentials(monkeypatch):
    monkeypatch.setenv("TEST_API_KEY", "   ")
    router = ProviderRouter({
        "cloud": ProviderConfig("cloud", True, "model-x", api_key_env="TEST_API_KEY"),
        "local": ProviderConfig("local", True, "local-model", local=True),
    })
    with pytest.raises(RuntimeError, match="TEST_API_KEY"):
        router.require_credential(router.providers["cloud"])


@pytest.mark.parametrize("flags", [
    {"prefer_local": "false"},
    {"sensitive": 1},
])
def test_provider_router_rejects_non_boolean_privacy_flags(flags):
    router = ProviderRouter({"local": ProviderConfig("local", True, "local-model", local=True)})
    with pytest.raises(ValueError, match="booleans"):
        router.choose("general", **flags)


def test_provider_router_rejects_mismatched_or_invalid_provider_configs():
    with pytest.raises(ValueError, match="mapping keys"):
        ProviderRouter({"openai": ProviderConfig("anthropic", True, "model", api_key_env="KEY")})
    with pytest.raises(ValueError, match="booleans"):
        ProviderRouter({"ollama": ProviderConfig("ollama", "yes", "llama3.2",
                                                  "http://127.0.0.1:11434", None, True)})


def test_provider_policy_privacy_label_reflects_actual_candidates():
    from ai_hacking_agent.providers.policy import ProviderPolicy
    router = ProviderRouter({"ollama": ProviderConfig(
        "ollama", True, "llama3.2", "http://127.0.0.1:11434", None, True)})
    route = ProviderPolicy(router).route("general", allow_cloud_disclosure=True)
    assert route["candidates"][0]["provider"] == "ollama"
    assert route["privacy"] == "local_only"


@pytest.mark.parametrize("provider", [
    ProviderConfig("ollama", True, "llama3.2", "https://api.openai.com/v1", "KEY", False),
    ProviderConfig("openai", True, "model", "http://127.0.0.1:11434", None, True),
])
def test_provider_router_prevents_builtin_locality_reclassification(provider):
    with pytest.raises(ValueError, match="locality"):
        ProviderRouter({provider.name: provider})


def test_provider_policy_fallback_candidates_ignore_whitespace_credentials(monkeypatch):
    from ai_hacking_agent.providers.policy import ProviderPolicy
    monkeypatch.setenv("OPENAI_KEY", "valid")
    monkeypatch.setenv("DEEPSEEK_KEY", "   ")
    router = ProviderRouter({
        "openai": ProviderConfig("openai", True, "model", "https://api.openai.com/v1", "OPENAI_KEY"),
        "deepseek": ProviderConfig("deepseek", True, "model", "https://api.deepseek.com/v1", "DEEPSEEK_KEY"),
    })
    route = ProviderPolicy(router).route("security_research", allow_cloud_disclosure=True,
                                         max_attempts=5)
    names = [item["provider"] for item in route["candidates"]]
    assert "openai" in names
    assert "deepseek" not in names
