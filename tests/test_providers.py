import pytest

from ai_hacking_agent.providers.router import ProviderConfig, ProviderRouter


def test_provider_router_requires_local_for_sensitive_tasks():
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
