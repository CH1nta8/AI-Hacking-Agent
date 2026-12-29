import socket
from ai_hacking_agent.agents.live_web import LiveWebAssessmentAgent

class FakeResponse:
    status = 200
    def getheaders(self):
        return [("Content-Type", "text/html"), ("X-Content-Type-Options", "nosniff")]
class FakeConnection:
    def __init__(self, *args, **kwargs): self.requested = None
    def request(self, method, path, headers): self.requested = (method, path, headers)
    def getresponse(self): return FakeResponse()
    def close(self): pass

def test_live_web_uses_single_head_and_never_reads_body(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(None,None,None,None,("93.184.216.34",443))])
    monkeypatch.setattr("ai_hacking_agent.agents.live_web._PinnedHTTPSConnection", FakeConnection)
    result = LiveWebAssessmentAgent().run({"url":"https://example.com/health","target":"example.com"})
    assert result["status"] == "completed"
    assert result["method"] == "HEAD"
    assert result["response_body_read"] is False
    assert result["redirect_followed"] is False

def test_live_web_rejects_host_mismatch_without_dns(monkeypatch):
    def fail(*a, **k): raise AssertionError("DNS must not run")
    monkeypatch.setattr(socket, "getaddrinfo", fail)
    result = LiveWebAssessmentAgent().run({"url":"https://attacker.example/","target":"example.com"})
    assert result["status"] == "rejected"


def test_live_web_checks_only_bounded_user_supplied_paths(monkeypatch):
    requested = []
    class PathConnection(FakeConnection):
        def request(self, method, path, headers):
            requested.append((method, path))
            self.requested = (method, path, headers)
    monkeypatch.setattr(socket, "getaddrinfo",
        lambda *a, **k: [(None, None, None, None, ("93.184.216.34", 443))])
    monkeypatch.setattr("ai_hacking_agent.agents.live_web._PinnedHTTPSConnection", PathConnection)
    result = LiveWebAssessmentAgent().run({
        "url": "https://example.com/", "target": "example.com",
        "paths": ["/", "/health", "/api/status", "/health"],
    })
    assert result["status"] == "completed"
    assert result["request_count"] == 3
    assert requested == [("HEAD", "/"), ("HEAD", "/health"), ("HEAD", "/api/status")]
    assert all(item["response_body_read"] is False for item in result["endpoints"])


def test_live_web_rejects_external_or_unsafe_paths_before_dns(monkeypatch):
    def fail(*a, **k):
        raise AssertionError("DNS must not run for invalid paths")
    monkeypatch.setattr(socket, "getaddrinfo", fail)
    agent = LiveWebAssessmentAgent()
    for path in ["https://evil.example/", "//evil.example/path", "/x?next=https://evil.example",
                 "/x#fragment", "/x\\r\\nHost:evil.example", "relative"]:
        result = agent.run({"url": "https://example.com/", "target": "example.com", "paths": [path]})
        assert result["status"] == "rejected"


def test_live_web_enforces_ten_request_budget(monkeypatch):
    def fail(*a, **k):
        raise AssertionError("DNS must not run for an oversized request list")
    monkeypatch.setattr(socket, "getaddrinfo", fail)
    result = LiveWebAssessmentAgent().run({
        "url": "https://example.com/", "target": "example.com",
        "paths": [f"/health/{i}" for i in range(11)],
    })
    assert result["status"] == "rejected"


def test_live_api_checks_only_static_get_head_routes_with_head(monkeypatch):
    import socket
    from ai_hacking_agent.agents.live_api import LiveAPIAssessmentAgent
    requested = []
    class Response:
        status = 200
        def getheaders(self): return [("Content-Type", "application/json")]
    class Connection:
        def __init__(self, *args, **kwargs): pass
        def request(self, method, path, headers): requested.append((method, path))
        def getresponse(self): return Response()
        def close(self): pass
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(None,None,None,None,("93.184.216.34",443))])
    monkeypatch.setattr("ai_hacking_agent.agents.live_web._PinnedHTTPSConnection", Connection)
    result = LiveAPIAssessmentAgent().run({
        "base_url":"https://example.com/v1","target":"example.com",
        "spec":{"openapi":"3.0.3","info":{"title":"T","version":"1"},
                "paths":{"/health":{"get":{"responses":{"200":{"description":"ok"}}}},
                         "/items/{id}":{"get":{"responses":{"200":{"description":"ok"}}}},
                         "/mutate":{"post":{"responses":{"204":{"description":"ok"}}}}}})
    assert result["status"] == "completed"
    assert requested == [("HEAD","/v1/health")]
    assert result["skipped_parameterized_routes"] == 1
    assert result["response_body_read"] is False


def test_live_api_rejects_host_mismatch_before_dns(monkeypatch):
    import socket
    from ai_hacking_agent.agents.live_api import LiveAPIAssessmentAgent
    def fail(*a, **k): raise AssertionError("DNS must not run")
    monkeypatch.setattr(socket, "getaddrinfo", fail)
    result = LiveAPIAssessmentAgent().run({
        "base_url":"https://other.example/","target":"example.com",
        "spec":{"openapi":"3.0.0","info":{"title":"T","version":"1"},"paths":{}}})
    assert result["status"] == "rejected"
