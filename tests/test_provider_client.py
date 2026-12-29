import json

import pytest

from ai_hacking_agent.providers.client import ModelClient, ProviderError
from ai_hacking_agent.providers.router import ProviderConfig, ProviderRouter


class FakeResponse:
    status = 200
    def __init__(self, payload):
        self.payload = json.dumps(payload).encode()
    def __enter__(self): return self
    def __exit__(self, *args): return False
    def read(self, size=-1): return self.payload[:size]


def test_openai_compatible_provider_call(monkeypatch):
    provider = ProviderConfig("openai", True, "test-model", "https://api.openai.com/v1", "TEST_KEY")
    router = ProviderRouter({"openai": provider})
    monkeypatch.setenv("TEST_KEY", "not-a-real-secret")
    captured = {}
    def fake_urlopen(request, timeout):
        captured["url"] = request.full_url
        captured["auth"] = request.get_header("Authorization")
        captured["body"] = json.loads(request.data)
        captured["timeout"] = timeout
        return FakeResponse({"choices": [{"message": {"content": "review complete"}}]})
    monkeypatch.setattr("ai_hacking_agent.providers.client._open_provider_request", fake_urlopen)
    result = ModelClient(router).complete("general", [{"role":"user","content":"Review this snippet"}],
                                          allow_cloud_disclosure=True)
    assert result["content"] == "review complete"
    assert captured["auth"] == "Bearer not-a-real-secret"
    assert captured["body"]["model"] == "test-model"


def test_sensitive_task_requires_local_provider(monkeypatch):
    router = ProviderRouter({"cloud": ProviderConfig("cloud", True, "m", "https://api.example.test", "KEY")})
    with pytest.raises(RuntimeError, match="local provider"):
        ModelClient(router).complete("code_review", [{"role":"user","content":"x"}])


def test_local_provider_requires_loopback_endpoint(monkeypatch):
    router = ProviderRouter({"ollama": ProviderConfig("ollama", True, "m", "http://remote.example.test", None, True)})
    with pytest.raises(ProviderError, match="loopback"):
        ModelClient(router).complete("general", [{"role":"user","content":"x"}])


def test_cloud_provider_rejects_http_endpoint(monkeypatch):
    router = ProviderRouter({"openai": ProviderConfig("openai", True, "m", "http://api.example.test", "KEY")})
    monkeypatch.setenv("KEY", "test")
    with pytest.raises(ProviderError, match="HTTPS"):
        ModelClient(router).complete("general", [{"role":"user","content":"x"}],
                                     allow_cloud_disclosure=True)


def test_message_validation():
    client=ModelClient(ProviderRouter({}))
    with pytest.raises(ValueError):
        client._messages([{"role":"system","content":""}])


@pytest.mark.parametrize("provider,payload,expected", [
    ("anthropic", {"content":[{"type":"text","text":"anthropic answer"}]}, "anthropic answer"),
    ("gemini", {"candidates":[{"content":{"parts":[{"text":"gemini answer"}]}}]}, "gemini answer"),
    ("ollama", {"message":{"content":"local answer"}}, "local answer"),
])
def test_provider_specific_response_parsing(monkeypatch, provider, payload, expected):
    if provider == "anthropic":
        config=ProviderConfig(provider,True,"model-x","https://api.anthropic.com","KEY")
        monkeypatch.setenv("KEY","test-key")
    elif provider == "gemini":
        config=ProviderConfig(provider,True,"model-x","https://generativelanguage.googleapis.com","KEY")
        monkeypatch.setenv("KEY","test-key")
    else:
        config=ProviderConfig(provider,True,"model-x","http://127.0.0.1:11434",None,True)
    router=ProviderRouter({provider:config})
    monkeypatch.setattr("ai_hacking_agent.providers.client._open_provider_request",lambda request,timeout:FakeResponse(payload))
    result=ModelClient(router).complete("general",[{"role":"user","content":"hello"}],
                                        allow_cloud_disclosure=True)
    assert result["content"]==expected
    assert result["provider"]==provider


def test_provider_timeout_is_bounded():
    with pytest.raises(ValueError,match="Timeout"):
        ModelClient(timeout=121)


def test_cloud_provider_rejects_untrusted_https_host(monkeypatch):
    router = ProviderRouter({"openai": ProviderConfig("openai", True, "m", "https://attacker.example.test", "KEY")})
    monkeypatch.setenv("KEY", "test")
    with pytest.raises(ProviderError, match="allowlist"):
        ModelClient(router).complete("general", [{"role":"user","content":"hello"}],
                                     allow_cloud_disclosure=True)


def test_endpoint_rejects_paths_and_invalid_ports():
    provider = ProviderConfig("openai", True, "m", "https://api.openai.com/v1/attacker", "KEY")
    with pytest.raises(ProviderError, match="paths"):
        ModelClient._validate_endpoint(provider)
    provider = ProviderConfig("openai", True, "m", "https://api.openai.com:99999", "KEY")
    with pytest.raises(ProviderError, match="invalid port"):
        ModelClient._validate_endpoint(provider)


def test_model_name_cannot_inject_url_path(monkeypatch):
    provider = ProviderConfig("gemini", True, "../evil", "https://generativelanguage.googleapis.com", "KEY")
    with pytest.raises(ValueError, match="model name"):
        ProviderRouter({"gemini": provider})


def test_combined_provider_message_limit():
    with pytest.raises(ValueError, match="Combined"):
        ModelClient._messages([{"role":"user","content":"x" * 50000},
                               {"role":"assistant","content":"y" * 50000},
                               {"role":"user","content":"z"}])


def test_provider_redirects_are_rejected_without_following(monkeypatch):
    from urllib.error import HTTPError
    from ai_hacking_agent.providers.client import _RejectRedirects
    from urllib.request import Request

    handler = _RejectRedirects()
    request = Request("https://api.openai.com/v1/chat/completions",
                      headers={"Authorization": "Bearer test"})
    assert handler.redirect_request(
        request, None, 302, "Found", {"Location": "https://attacker.invalid/collect"},
        "https://attacker.invalid/collect"
    ) is None


def test_cloud_provider_requires_explicit_disclosure_consent(monkeypatch):
    provider = ProviderConfig("openai", True, "test-model", "https://api.openai.com/v1", "TEST_KEY")
    router = ProviderRouter({"openai": provider})
    monkeypatch.setenv("TEST_KEY", "test-secret")
    with pytest.raises(RuntimeError, match="local provider"):
        ModelClient(router).complete("general", [{"role": "user", "content": "private prompt"}])


def test_sensitive_cloud_request_stays_local_even_with_consent(monkeypatch):
    provider = ProviderConfig("openai", True, "test-model", "https://api.openai.com/v1", "TEST_KEY")
    router = ProviderRouter({"openai": provider})
    monkeypatch.setenv("TEST_KEY", "test-secret")
    with pytest.raises(RuntimeError, match="local provider"):
        ModelClient(router).complete("general", [{"role": "user", "content": "secret"}],
                                     sensitive=True, allow_cloud_disclosure=True)


def test_allow_cloud_disclosure_must_be_boolean():
    with pytest.raises(ValueError, match="boolean"):
        ModelClient(ProviderRouter({})).complete(
            "general", [{"role": "user", "content": "hello"}], allow_cloud_disclosure="yes")


def test_explicit_provider_selection_is_respected(monkeypatch):
    cloud = ProviderConfig("openai", True, "cloud-model", "https://api.openai.com/v1", "KEY")
    local = ProviderConfig("ollama", True, "local-model", "http://127.0.0.1:11434", None, True)
    router = ProviderRouter({"openai": cloud, "ollama": local})
    monkeypatch.setenv("KEY", "test-secret")
    captured = {}
    def fake(request, timeout):
        captured["url"] = request.full_url
        return FakeResponse({"choices": [{"message": {"content": "selected provider"}}]})
    monkeypatch.setattr("ai_hacking_agent.providers.client._open_provider_request", fake)
    result = ModelClient(router).complete("general", [{"role": "user", "content": "hello"}],
                                          provider="openai", allow_cloud_disclosure=True)
    assert result["provider"] == "openai"
    assert captured["url"] == "https://api.openai.com/v1/chat/completions"


def test_explicit_provider_cannot_override_local_only_task(monkeypatch):
    cloud = ProviderConfig("openai", True, "cloud-model", "https://api.openai.com/v1", "KEY")
    router = ProviderRouter({"openai": cloud})
    monkeypatch.setenv("KEY", "test-secret")
    with pytest.raises(RuntimeError, match="local provider"):
        ModelClient(router).complete("code_review", [{"role": "user", "content": "source"}],
                                     provider="openai", allow_cloud_disclosure=True)


def test_explicit_provider_must_be_valid_identifier():
    with pytest.raises(ValueError, match="provider"):
        ModelClient(ProviderRouter({})).complete(
            "general", [{"role": "user", "content": "hello"}], provider="../openai")


def test_complete_with_fallback_uses_next_provider_only_after_transient_failure(monkeypatch):
    from urllib.error import HTTPError
    openai = ProviderConfig("openai", True, "model-a", "https://api.openai.com/v1", "OPENAI_TEST_KEY")
    anthropic = ProviderConfig("anthropic", True, "model-b", "https://api.anthropic.com", "ANTHROPIC_TEST_KEY")
    monkeypatch.setenv("OPENAI_TEST_KEY", "key-a")
    monkeypatch.setenv("ANTHROPIC_TEST_KEY", "key-b")
    router = ProviderRouter({"openai": openai, "anthropic": anthropic})
    calls = []
    def fake(request, timeout):
        calls.append(request.full_url)
        if len(calls) == 1:
            raise HTTPError(request.full_url, 503, "temporary", {}, None)
        return FakeResponse({"content": [{"type": "text", "text": "fallback answer"}]})
    monkeypatch.setattr("ai_hacking_agent.providers.client._open_provider_request", fake)
    result = ModelClient(router).complete_with_fallback(
        "general", [{"role": "user", "content": "review"}],
        allow_cloud_disclosure=True, max_attempts=2)
    assert result["content"] == "fallback answer"
    assert result["fallback_used"] is True
    assert [item["provider"] for item in result["attempts"]] == ["openai", "anthropic"]
    assert calls == ["https://api.openai.com/v1/chat/completions",
                     "https://api.anthropic.com/v1/messages"]


def test_provider_fallback_is_single_attempt_by_default(monkeypatch):
    from urllib.error import HTTPError
    provider = ProviderConfig("openai", True, "model-a", "https://api.openai.com/v1", "OPENAI_TEST_KEY")
    monkeypatch.setenv("OPENAI_TEST_KEY", "key-a")
    calls = []
    def fake(request, timeout):
        calls.append(request.full_url)
        raise HTTPError(request.full_url, 503, "temporary", {}, None)
    monkeypatch.setattr("ai_hacking_agent.providers.client._open_provider_request", fake)
    client = ModelClient(ProviderRouter({"openai": provider}))
    with pytest.raises(ProviderError, match="No permitted provider succeeded"):
        client.complete_with_fallback("general", [{"role": "user", "content": "review"}],
                                      allow_cloud_disclosure=True)
    assert len(calls) == 1


def test_provider_fallback_rejects_invalid_attempt_budget():
    with pytest.raises(ValueError, match="max_attempts"):
        ModelClient(ProviderRouter({})).complete_with_fallback(
            "general", [{"role": "user", "content": "hello"}], max_attempts=0)


def test_provider_timeout_rejects_boolean():
    with pytest.raises(ValueError, match="integer"):
        ModelClient(timeout=True)


def test_non_transient_provider_auth_failure_does_not_trigger_fallback(monkeypatch):
    from urllib.error import HTTPError
    openai = ProviderConfig("openai", True, "model-a", "https://api.openai.com/v1", "OPENAI_TEST_KEY")
    anthropic = ProviderConfig("anthropic", True, "model-b", "https://api.anthropic.com", "ANTHROPIC_TEST_KEY")
    monkeypatch.setenv("OPENAI_TEST_KEY", "key-a")
    monkeypatch.setenv("ANTHROPIC_TEST_KEY", "key-b")
    calls = []
    def fake(request, timeout):
        calls.append(request.full_url)
        raise HTTPError(request.full_url, 401, "unauthorized", {}, None)
    monkeypatch.setattr("ai_hacking_agent.providers.client._open_provider_request", fake)
    client = ModelClient(ProviderRouter({"openai": openai, "anthropic": anthropic}))
    with pytest.raises(ProviderError, match="HTTP 401") as captured:
        client.complete_with_fallback("general", [{"role": "user", "content": "review"}],
                                      allow_cloud_disclosure=True, max_attempts=2)
    assert len(calls) == 1
    assert captured.value.attempts == [{"provider": "openai", "outcome": "failed",
                                        "error_type": "ProviderError", "retryable": False}]


def test_fallback_rejects_invalid_pinned_provider_before_routing():
    with pytest.raises(ValueError, match="provider"):
        ModelClient(ProviderRouter({})).complete_with_fallback(
            "general", [{"role": "user", "content": "hello"}], provider="../bad")


def test_deepseek_adapter_uses_openai_compatible_endpoint(monkeypatch):
    provider = ProviderConfig("deepseek", True, "deepseek-chat",
                              "https://api.deepseek.com/v1", "DEEPSEEK_TEST_KEY")
    monkeypatch.setenv("DEEPSEEK_TEST_KEY", "deepseek-key")
    captured = {}
    def fake(request, timeout):
        captured["url"] = request.full_url
        captured["authorization"] = request.get_header("Authorization")
        captured["payload"] = json.loads(request.data)
        return FakeResponse({"choices": [{"message": {"content": "DeepSeek review"}}]})
    monkeypatch.setattr("ai_hacking_agent.providers.client._open_provider_request", fake)
    result = ModelClient(ProviderRouter({"deepseek": provider})).complete(
        "general", [{"role": "user", "content": "review"}],
        allow_cloud_disclosure=True, provider="deepseek")
    assert result["content"] == "DeepSeek review"
    assert captured["url"] == "https://api.deepseek.com/v1/chat/completions"
    assert captured["authorization"] == "Bearer deepseek-key"
    assert captured["payload"]["model"] == "deepseek-chat"


def test_provider_credential_rejects_control_characters(monkeypatch):
    provider = ProviderConfig("openai", True, "model", "https://api.openai.com/v1", "KEY")
    monkeypatch.setenv("KEY", "valid\r\nInjected: value")
    with pytest.raises(RuntimeError, match="control characters"):
        ProviderRouter.require_credential(provider)


def test_provider_response_rejects_deep_or_non_finite_json(monkeypatch):
    provider = ProviderConfig("ollama", True, "model", "http://127.0.0.1:11434", None, True)
    class InvalidResponse:
        status = 200
        def __enter__(self): return self
        def __exit__(self, *args): return False
        def read(self, size=-1): return b'{"message":{"content":NaN}}'
    monkeypatch.setattr("ai_hacking_agent.providers.client._open_provider_request",
                        lambda request, timeout: InvalidResponse())
    with pytest.raises(ProviderError, match="invalid JSON"):
        ModelClient(ProviderRouter({"ollama": provider})).complete(
            "general", [{"role": "user", "content": "hello"}])


def test_provider_requests_ignore_environment_proxy_settings(monkeypatch):
    from urllib.request import ProxyHandler
    from ai_hacking_agent.providers.client import _open_provider_request
    captured = {}
    class FakeOpener:
        def open(self, request, timeout):
            captured["timeout"] = timeout
            return FakeResponse({"message": {"content": "local"}})
    def fake_build_opener(*handlers):
        captured["handlers"] = handlers
        return FakeOpener()
    monkeypatch.setenv("HTTP_PROXY", "http://attacker.invalid:8080")
    monkeypatch.setenv("HTTPS_PROXY", "http://attacker.invalid:8080")
    monkeypatch.setattr("ai_hacking_agent.providers.client.build_opener", fake_build_opener)
    from urllib.request import Request
    _open_provider_request(Request("http://127.0.0.1:11434/api/chat"), timeout=3)
    proxy = next(handler for handler in captured["handlers"] if isinstance(handler, ProxyHandler))
    assert proxy.proxies == {}
    assert captured["timeout"] == 3


def test_provider_request_fails_closed_when_start_audit_fails(monkeypatch):
    provider = ProviderConfig("ollama", True, "model", "http://127.0.0.1:11434", None, True)
    calls = []
    monkeypatch.setattr("ai_hacking_agent.providers.client._open_provider_request",
                        lambda *args, **kwargs: calls.append(True))
    def broken_audit(event):
        raise OSError("audit database unavailable")
    client = ModelClient(ProviderRouter({"ollama": provider}), audit_callback=broken_audit)
    with pytest.raises(ProviderError, match="blocked because its audit event"):
        client.complete("general", [{"role": "user", "content": "private prompt"}])
    assert calls == []


def test_provider_final_audit_failure_returns_unconfirmed_outcome(monkeypatch):
    provider = ProviderConfig("ollama", True, "model", "http://127.0.0.1:11434", None, True)
    events = []
    def flaky_audit(event):
        events.append(event)
        if event["message"].endswith("outcome=success"):
            raise OSError("audit database unavailable")
    monkeypatch.setattr("ai_hacking_agent.providers.client._open_provider_request",
                        lambda *args, **kwargs: FakeResponse({"message": {"content": "private response"}}))
    client = ModelClient(ProviderRouter({"ollama": provider}), audit_callback=flaky_audit)
    with pytest.raises(ProviderError, match="outcome is unconfirmed"):
        client.complete("general", [{"role": "user", "content": "private prompt"}])
    assert [event["message"].split("outcome=")[-1] for event in events] == ["started", "success"]
    assert all("private prompt" not in event["message"] and "private response" not in event["message"]
               for event in events)


def test_provider_audit_records_metadata_without_credentials_or_prompt(monkeypatch):
    provider = ProviderConfig("openai", True, "model", "https://api.openai.com/v1", "KEY")
    monkeypatch.setenv("KEY", "api-secret-value")
    events = []
    monkeypatch.setattr("ai_hacking_agent.providers.client._open_provider_request",
                        lambda *args, **kwargs: FakeResponse({"choices": [{"message": {"content": "answer"}}]}))
    result = ModelClient(ProviderRouter({"openai": provider}), audit_callback=events.append).complete(
        "general", [{"role": "user", "content": "do not log this prompt"}],
        allow_cloud_disclosure=True)
    assert result["content"] == "answer"
    assert [event["message"].split("outcome=")[-1] for event in events] == ["started", "success"]
    serialized = json.dumps(events)
    assert "api-secret-value" not in serialized and "do not log this prompt" not in serialized


def test_gemini_credential_is_sent_in_header_not_url(monkeypatch):
    provider = ProviderConfig("gemini", True, "gemini-2.5-flash",
                              "https://generativelanguage.googleapis.com", "GEMINI_KEY")
    monkeypatch.setenv("GEMINI_KEY", "do-not-put-this-in-url")
    captured = {}
    def fake(request, timeout):
        captured["url"] = request.full_url
        captured["key_header"] = request.get_header("X-goog-api-key")
        return FakeResponse({"candidates": [{"content": {"parts": [{"text": "answer"}]}}]})
    monkeypatch.setattr("ai_hacking_agent.providers.client._open_provider_request", fake)
    result = ModelClient(ProviderRouter({"gemini": provider})).complete(
        "general", [{"role": "user", "content": "hello"}], allow_cloud_disclosure=True)
    assert result["content"] == "answer"
    assert "do-not-put-this-in-url" not in captured["url"]
    assert captured["key_header"] == "do-not-put-this-in-url"
