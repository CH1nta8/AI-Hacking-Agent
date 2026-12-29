import json
import pytest
from ai_hacking_agent.discovery.github import GitHubDiscovery, DiscoveryError

class FakeResponse:
    status=200
    def __init__(self,payload): self.payload=json.dumps(payload).encode()
    def __enter__(self): return self
    def __exit__(self,*args): return False
    def read(self,size=-1): return self.payload[:size]

def test_github_discovery_returns_metadata_without_installing(monkeypatch):
    captured={}
    payload={"items":[{"full_name":"org/tool","html_url":"https://github.com/org/tool",
        "description":"A tool","stargazers_count":120,"language":"Python",
        "license":{"spdx_id":"MIT"},"pushed_at":"2026-12-01T00:00:00Z",
        "archived":False,"topics":["security","scanner"]}]}
    def fake_urlopen(request,timeout):
        captured["url"]=request.full_url
        return FakeResponse(payload)
    monkeypatch.setattr("ai_hacking_agent.discovery.github.urlopen",fake_urlopen)
    results=GitHubDiscovery().search("security scanner",limit=5)
    assert results[0]["name"]=="org/tool"
    assert results[0]["license"]=="MIT"
    assert results[0]["review_required"] is True
    assert results[0]["auto_install"] is False
    assert "sort=updated" in captured["url"]

def test_github_discovery_validates_query_and_limit():
    with pytest.raises(ValueError): GitHubDiscovery().search("")
    with pytest.raises(ValueError): GitHubDiscovery().search("security",limit=100)

def test_github_discovery_sanitizes_api_errors(monkeypatch):
    from urllib.error import HTTPError
    def fail(*args,**kwargs): raise HTTPError("https://api.github.com",403,"forbidden",{},None)
    monkeypatch.setattr("ai_hacking_agent.discovery.github.urlopen",fail)
    with pytest.raises(DiscoveryError,match="rate limit"):
        GitHubDiscovery().search("security")
