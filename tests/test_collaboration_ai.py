import json
import pytest
from ai_hacking_agent.core.collaboration import ai_review_findings

class FakeModel:
    def __init__(self, provider="ollama"): self.call=None; self.provider=provider
    def complete(self,*args,**kwargs):
        self.call=(args,kwargs)
        return {"provider":self.provider,"model":"test-model","content":"Review carefully.",
                "data_disclosure":"local_only" if self.provider=="ollama" else "cloud_metadata_consent"}

def test_ai_review_defaults_to_local_and_excludes_sensitive_fields():
    model=FakeModel()
    result=ai_review_findings([{"title":"Possible XSS","severity":"high","status":"new",
        "target":"secret.example","description":"private description","evidence":[{"token":"secret"}]}],
        client=model)
    args,kwargs=model.call
    assert kwargs["prefer_local"] is True and kwargs["sensitive"] is True
    serialized=json.dumps(args)
    assert "secret.example" not in serialized and "private description" not in serialized and "secret" not in serialized
    assert result["data_disclosure"]=="local_only" and result["status"]=="completed"

def test_ai_review_cloud_requires_explicit_flag_and_is_reported():
    model=FakeModel("openai")
    result=ai_review_findings([{"title":"Issue","severity":"medium","status":"triaged"}],
        allow_cloud_disclosure=True,client=model)
    assert model.call[1]["prefer_local"] is False and model.call[1]["sensitive"] is False
    assert result["data_disclosure"]=="cloud_metadata_consent"

def test_ai_review_input_and_budget_are_bounded():
    with pytest.raises(ValueError): ai_review_findings([{"title":"x"}])
    with pytest.raises(ValueError): ai_review_findings([],max_tokens=0)
    with pytest.raises(ValueError): ai_review_findings([{} for _ in range(101)])


def test_ai_review_cloud_consent_is_forwarded_to_client():
    class ConsentClient:
        def __init__(self): self.kwargs = None
        def complete(self, *args, **kwargs):
            self.kwargs = kwargs
            return {"provider": "openai", "model": "test", "content": "advisory"}
    client = ConsentClient()
    ai_review_findings([{"title": "Issue", "severity": "medium", "status": "new"}],
                       allow_cloud_disclosure=True, client=client)
    assert client.kwargs["allow_cloud_disclosure"] is True
    assert client.kwargs["sensitive"] is False


def test_ai_review_can_select_explicit_provider():
    class SelectedClient:
        def __init__(self): self.kwargs = None
        def complete(self, *args, **kwargs):
            self.kwargs = kwargs
            return {"provider": "ollama", "model": "local", "content": "review"}
    client = SelectedClient()
    ai_review_findings([{"title": "Issue", "severity": "low", "status": "new"}],
                       provider="ollama", client=client)
    assert client.kwargs["provider"] == "ollama"


def test_ai_review_redacts_title_identifiers_and_rejects_unbounded_metadata():
    model = FakeModel()
    ai_review_findings([{
        "title": "XSS at https://private.example.com/path?token=secret on 192.0.2.4 and private.example.com; contact user@example.org with sk-12345678901234567890",
        "severity": "high", "status": "new",
    }], client=model)
    serialized = json.dumps(model.call[0])
    assert "private.example.com" not in serialized
    assert "192.0.2.4" not in serialized
    assert "token=secret" not in serialized
    assert "user@example.org" not in serialized and "sk-12345678901234567890" not in serialized
    assert "[URL]" in serialized and "[IP]" in serialized and "[HOST]" in serialized
    assert "[EMAIL]" in serialized and "[REDACTED]" in serialized
    with pytest.raises(ValueError, match="severity"):
        ai_review_findings([{"title": "Issue", "severity": ["secret"], "status": "new"}], client=model)


def test_ai_review_passes_explicit_fallback_budget_to_real_model_client():
    class FallbackClient:
        def __init__(self): self.kwargs = None
        def complete_with_fallback(self, *args, **kwargs):
            self.kwargs = kwargs
            return {"provider": "ollama", "model": "local", "content": "review",
                    "attempts": [{"provider": "ollama", "outcome": "success"}],
                    "fallback_used": False}
    client = FallbackClient()
    result = ai_review_findings([{"title": "Issue", "severity": "low", "status": "new"}],
                                max_attempts=3, client=client)
    assert client.kwargs["max_attempts"] == 3
    assert result["fallback_used"] is False


def test_cloud_consent_does_not_mislabel_a_local_provider_call():
    result = ai_review_findings([{"title": "Issue", "severity": "low", "status": "new"}],
                                allow_cloud_disclosure=True, client=FakeModel("ollama"))
    assert result["data_disclosure"] == "local_only"
