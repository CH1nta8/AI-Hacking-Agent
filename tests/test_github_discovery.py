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
    monkeypatch.setattr(GitHubDiscovery, "_open_request", staticmethod(fake_urlopen))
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
    monkeypatch.setattr(GitHubDiscovery, "_open_request", staticmethod(fail))
    with pytest.raises(DiscoveryError,match="rate limit"):
        GitHubDiscovery().search("security")


def test_github_enrichment_collects_release_community_advisory_and_sbom(monkeypatch):
    calls = []
    responses = {
        "/repos/org/tool": {"license": {"spdx_id": "MIT"}, "archived": False,
            "pushed_at": "2026-12-20T00:00:00Z", "created_at": "2020-01-01T00:00:00Z",
            "updated_at": "2026-12-20T00:00:00Z", "default_branch": "main",
            "forks_count": 20, "open_issues_count": 4, "size": 1200,
            "has_issues": True, "topics": ["security"]},
        "/repos/org/tool/releases/latest": {"tag_name": "v1.2.0", "published_at": "2026-12-01T00:00:00Z",
                             "prerelease": False},
        "/repos/org/tool/community/profile": {"health_percentage": 90, "files": {
            "readme": {"url": "https://github.com/org/tool"}, "contributing": {"url": "https://github.com/org/tool"},
            "security": {"url": "https://github.com/org/tool/security/policy"},
            "code_of_conduct": {"url": "https://github.com/org/tool"}}},
        "/repos/org/tool/security/advisories?per_page=100": [{"ghsa_id": "GHSA-test"}],
        "/repos/org/tool/dependency-graph/sbom": {"sbom": {"packages": [{}, {}, {}]}},
    }
    class Response:
        status = 200
        def __init__(self, payload): self.payload = json.dumps(payload).encode()
        def __enter__(self): return self
        def __exit__(self, *args): return False
        def read(self, size=-1): return self.payload[:size]
    def fake(request, timeout):
        from urllib.parse import urlparse
        path = urlparse(request.full_url).path
        if path.endswith("/security/advisories"):
            path += "?per_page=100"
        calls.append(path)
        return Response(responses[path])
    monkeypatch.setattr(GitHubDiscovery, "_open_request", staticmethod(fake))
    enriched = GitHubDiscovery().enrich_candidate({"name": "org/tool", "url": "https://github.com/org/tool"})
    assert enriched["enrichment_status"] == "complete"
    assert enriched["latest_release"] == "v1.2.0"
    assert enriched["security_advisory_count"] == 1
    assert enriched["dependency_count"] == 2
    assert enriched["has_security_policy"] is True
    assert len(calls) == 5


def test_github_enrichment_rejects_noncanonical_repository_name():
    with pytest.raises(ValueError):
        GitHubDiscovery().enrich_candidate({"name": "https://attacker.example/org/tool"})


def test_github_enrichment_preserves_partial_results_when_optional_endpoint_is_forbidden(monkeypatch):
    from urllib.error import HTTPError
    base_repo = {"license": {"spdx_id": "MIT"}, "archived": False,
        "pushed_at": "2026-12-20T00:00:00Z", "created_at": "2020-01-01T00:00:00Z",
        "updated_at": "2026-12-20T00:00:00Z", "default_branch": "main",
        "forks_count": 3, "open_issues_count": 2, "size": 100,
        "has_issues": True, "topics": ["security"]}
    def fake(request, timeout):
        from urllib.parse import urlparse
        path = urlparse(request.full_url).path
        if path == "/repos/org/partial":
            return FakeResponse(base_repo)
        if path == "/repos/org/partial/releases/latest":
            return FakeResponse({"tag_name": "v1.0.0", "published_at": "2026-12-01T00:00:00Z"})
        if path == "/repos/org/partial/community/profile":
            raise HTTPError(request.full_url, 403, "forbidden", {}, None)
        if path == "/repos/org/partial/security/advisories":
            return FakeResponse([])
        if path == "/repos/org/partial/dependency-graph/sbom":
            raise HTTPError(request.full_url, 403, "forbidden", {}, None)
        raise AssertionError(path)
    monkeypatch.setattr(GitHubDiscovery, "_open_request", staticmethod(fake))
    result = GitHubDiscovery().enrich_candidate({"name": "org/partial"})
    assert result["enrichment_status"] == "partial"
    assert result["latest_release"] == "v1.0.0"
    assert result["security_advisory_count"] == 0
    assert result["sbom_available"] is False
    assert len(result["enrichment_errors"]) == 2


def test_github_search_skips_noncanonical_repository_urls(monkeypatch):
    payload = {"items": [
        {"full_name": "org/tool", "html_url": "https://github.com/org/tool",
         "stargazers_count": "10", "license": {"spdx_id": "MIT"}},
        {"full_name": "attacker/repo", "html_url": "https://evil.example/attacker/repo",
         "stargazers_count": 999},
    ]}
    monkeypatch.setattr(GitHubDiscovery, "_open_request",
        staticmethod(lambda request, timeout: FakeResponse(payload)))
    result = GitHubDiscovery().search("security", limit=2)
    assert len(result) == 1 and result[0]["name"] == "org/tool"


def test_github_api_requests_bypass_environment_proxies(monkeypatch):
    from urllib.request import ProxyHandler
    captured = {}
    class FakeOpener:
        def open(self, request, timeout):
            captured["timeout"] = timeout
            return FakeResponse({"items": []})
    def fake_build_opener(*handlers):
        captured["handlers"] = handlers
        return FakeOpener()
    monkeypatch.setenv("HTTPS_PROXY", "http://attacker.invalid:8080")
    monkeypatch.setattr("ai_hacking_agent.discovery.github.build_opener", fake_build_opener)
    GitHubDiscovery().search("security")
    proxy = next(handler for handler in captured["handlers"] if isinstance(handler, ProxyHandler))
    assert proxy.proxies == {}
    assert captured["timeout"] == 15


def test_github_discovery_rejects_duplicate_keys_and_non_finite_json(monkeypatch):
    class RawResponse:
        status = 200
        def __init__(self, raw): self.raw = raw
        def __enter__(self): return self
        def __exit__(self, *args): return False
        def read(self, size=-1): return self.raw[:size]
    for raw in (b'{"items":[],"items":[]}', b'{"items":[],"bad":NaN}'):
        monkeypatch.setattr("ai_hacking_agent.discovery.github.GitHubDiscovery._open_request",
                            staticmethod(lambda request, timeout, body=raw: RawResponse(body)))
        with pytest.raises(DiscoveryError, match="invalid JSON"):
            GitHubDiscovery().search("security")


def test_github_discovery_never_returns_more_than_requested_limit(monkeypatch):
    payload = {"items": [
        {"full_name": f"org/tool-{index}", "html_url": f"https://github.com/org/tool-{index}",
         "stargazers_count": index}
        for index in range(5)
    ]}
    monkeypatch.setattr(GitHubDiscovery, "_open_request",
                        staticmethod(lambda request, timeout: FakeResponse(payload)))
    assert len(GitHubDiscovery().search("security", limit=2)) == 2


def test_github_advisory_inventory_marks_page_limit_as_lower_bound(monkeypatch):
    base_repo = {"license": {"spdx_id": "MIT"}, "archived": False,
        "pushed_at": "2026-12-20T00:00:00Z", "created_at": "2020-01-01T00:00:00Z",
        "updated_at": "2026-12-20T00:00:00Z", "default_branch": "main",
        "forks_count": 3, "open_issues_count": 2, "size": 100,
        "has_issues": True, "topics": ["security"]}
    class Response:
        status = 200
        def __init__(self, payload): self.payload = json.dumps(payload).encode()
        def __enter__(self): return self
        def __exit__(self, *args): return False
        def read(self, size=-1): return self.payload[:size]
    def fake(request, timeout):
        from urllib.parse import urlparse
        path = urlparse(request.full_url).path
        if path == "/repos/org/truncated":
            return Response(base_repo)
        if path.endswith("/releases/latest"):
            return Response({"tag_name": "v1.0"})
        if path.endswith("/community/profile"):
            return Response({"health_percentage": 90, "files": {}})
        if path.endswith("/security/advisories"):
            return Response([{"ghsa_id": f"GHSA-{i}"} for i in range(100)])
        if path.endswith("/dependency-graph/sbom"):
            return Response({"sbom": {"packages": [{}]}})
        raise AssertionError(path)
    monkeypatch.setattr(GitHubDiscovery, "_open_request", staticmethod(fake))
    result = GitHubDiscovery().enrich_candidate({"name": "org/truncated"})
    assert result["security_advisory_count"] == 100
    assert result["security_advisory_truncated"] is True
    assert result["enrichment_status"] == "partial"


def test_github_discovery_rejects_unapproved_api_paths(monkeypatch):
    calls = []
    monkeypatch.setattr(GitHubDiscovery, "_open_request",
                        staticmethod(lambda request, timeout: calls.append(request.full_url)))
    with pytest.raises(DiscoveryError, match="approved read-only API set"):
        GitHubDiscovery()._request_json("https://api.github.com/user")
    assert calls == []


def test_github_search_treats_malformed_boolean_and_numeric_fields_as_unknown():
    payload = {"items": [{
        "full_name": "org/strict", "html_url": "https://github.com/org/strict",
        "stargazers_count": True, "archived": "false", "topics": ["safe", 123],
        "license": {"spdx_id": 123}, "language": 7, "pushed_at": 9,
    }]}
    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setattr(GitHubDiscovery, "_open_request",
                        staticmethod(lambda request, timeout: FakeResponse(payload)))
    try:
        result = GitHubDiscovery().search("security", limit=1)[0]
    finally:
        monkeypatch.undo()
    assert result["stars"] == 0
    assert result["archived"] is None
    assert result["topics"] == ["safe"]
    assert result["license"] == "unknown"
    assert result["language"] is None
    assert result["last_pushed"] is None
