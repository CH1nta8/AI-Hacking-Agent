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
        def getheaders(self):
            return [("Content-Type", "application/json")]

    class Connection:
        def __init__(self, *args, **kwargs):
            pass
        def request(self, method, path, headers):
            requested.append((method, path))
        def getresponse(self):
            return Response()
        def close(self):
            pass

    monkeypatch.setattr(socket, "getaddrinfo",
        lambda *a, **k: [(None, None, None, None, ("93.184.216.34", 443))])
    monkeypatch.setattr("ai_hacking_agent.agents.live_web._PinnedHTTPSConnection", Connection)
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "T", "version": "1"},
        "paths": {
            "/health": {"get": {"responses": {"200": {"description": "ok"}}}},
            "/items/{id}": {"get": {"responses": {"200": {"description": "ok"}}}},
            "/mutate": {"post": {"responses": {"204": {"description": "ok"}}}},
        },
    }
    result = LiveAPIAssessmentAgent().run({
        "base_url": "https://example.com/v1", "target": "example.com", "spec": spec
    })
    assert result["status"] == "completed"
    assert requested == [("HEAD", "/v1/health")]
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


def test_live_api_skips_path_traversal_and_encoded_separators(monkeypatch):
    import socket
    from ai_hacking_agent.agents.live_api import LiveAPIAssessmentAgent
    requested = []
    class Response:
        status = 200
        def getheaders(self): return []
    class Connection:
        def __init__(self, *args, **kwargs): pass
        def request(self, method, path, headers): requested.append(path)
        def getresponse(self): return Response()
        def close(self): pass
    monkeypatch.setattr(socket, "getaddrinfo",
        lambda *a, **k: [(None, None, None, None, ("93.184.216.34", 443))])
    monkeypatch.setattr("ai_hacking_agent.agents.live_web._PinnedHTTPSConnection", Connection)
    spec = {
        "openapi": "3.0.3", "info": {"title": "T", "version": "1"},
        "paths": {
            "/safe": {"get": {"responses": {"200": {"description": "ok"}}}},
            "/../outside": {"get": {"responses": {"200": {"description": "ok"}}}},
            "/%2e%2e/outside": {"get": {"responses": {"200": {"description": "ok"}}}},
            "/encoded%2fseparator": {"get": {"responses": {"200": {"description": "ok"}}}},
            "/back%5cslash": {"get": {"responses": {"200": {"description": "ok"}}}},
        },
    }
    result = LiveAPIAssessmentAgent().run({
        "base_url": "https://example.com", "target": "example.com", "spec": spec
    })
    assert result["status"] == "completed"
    assert requested == ["/safe"]
    assert result["skipped_unsafe_routes"] == 4


def test_live_api_reports_route_budget_truncation(monkeypatch):
    import socket
    from ai_hacking_agent.agents.live_api import LiveAPIAssessmentAgent
    requested = []
    class Response:
        status = 200
        def getheaders(self): return []
    class Connection:
        def __init__(self, *args, **kwargs): pass
        def request(self, method, path, headers): requested.append(path)
        def getresponse(self): return Response()
        def close(self): pass
    monkeypatch.setattr(socket, "getaddrinfo",
        lambda *a, **k: [(None, None, None, None, ("93.184.216.34", 443))])
    monkeypatch.setattr("ai_hacking_agent.agents.live_web._PinnedHTTPSConnection", Connection)
    paths = {f"/route-{i}": {"get": {"responses": {"200": {"description": "ok"}}}}
             for i in range(12)}
    result = LiveAPIAssessmentAgent().run({
        "base_url": "https://example.com", "target": "example.com",
        "spec": {"openapi": "3.0.3", "info": {"title": "T", "version": "1"}, "paths": paths}
    })
    assert result["status"] == "completed"
    assert len(requested) == 10
    assert result["planned_endpoint_count"] == 10
    assert result["route_plan_truncated"] is True


def test_live_web_rejects_query_and_encoded_traversal_before_dns(monkeypatch):
    def fail(*args, **kwargs):
        raise AssertionError("DNS must not run for unsafe URL/path input")
    monkeypatch.setattr(socket, "getaddrinfo", fail)
    agent = LiveWebAssessmentAgent()
    query = agent.run({"url": "https://example.com/health?token=secret", "target": "example.com"})
    assert query["status"] == "rejected"
    for path in ["/%2e%2e/admin", "/%2f%2fevil.example", "/%0d%0aHost:evil", "/%252e%252e/admin", "/bad%zz"]:
        result = agent.run({"url": "https://example.com/", "target": "example.com", "paths": [path]})
        assert result["status"] == "rejected"


def test_live_web_rejects_encoded_dot_segments_and_url_query(monkeypatch):
    def fail(*args, **kwargs):
        raise AssertionError("DNS must not run")
    monkeypatch.setattr(socket, "getaddrinfo", fail)
    result = LiveWebAssessmentAgent().run({
        "url": "https://example.com/%2e%2e/private", "target": "example.com"
    })
    assert result["status"] == "rejected"


def test_live_web_rejects_zero_and_nonstandard_ports_before_dns(monkeypatch):
    def fail(*args, **kwargs):
        raise AssertionError("DNS must not run for invalid ports")
    monkeypatch.setattr(socket, "getaddrinfo", fail)
    agent = LiveWebAssessmentAgent()
    for url in ["https://example.com:0/", "https://example.com:8443/", "http://example.com:443/"]:
        result = agent.run({"url": url, "target": "example.com"})
        assert result["status"] == "rejected"


def test_live_api_rejects_zero_port_before_dns(monkeypatch):
    from ai_hacking_agent.agents.live_api import LiveAPIAssessmentAgent
    def fail(*args, **kwargs):
        raise AssertionError("DNS must not run for an invalid explicit port")
    monkeypatch.setattr(socket, "getaddrinfo", fail)
    spec = {"openapi": "3.0.3", "info": {"title": "T", "version": "1"}, "paths": {}}
    result = LiveAPIAssessmentAgent().run({
        "base_url": "https://example.com:0", "target": "example.com", "spec": spec,
    })
    assert result["status"] == "rejected"


def test_live_api_skips_malformed_nested_and_encoded_delimiter_routes(monkeypatch):
    from ai_hacking_agent.agents.live_api import LiveAPIAssessmentAgent
    requested = []
    class Response:
        status = 200
        def getheaders(self): return []
    class Connection:
        def __init__(self, *args, **kwargs): pass
        def request(self, method, path, headers): requested.append(path)
        def getresponse(self): return Response()
        def close(self): pass
    monkeypatch.setattr(socket, "getaddrinfo",
        lambda *args, **kwargs: [(None, None, None, None, ("93.184.216.34", 443))])
    monkeypatch.setattr("ai_hacking_agent.agents.live_web._PinnedHTTPSConnection", Connection)
    routes = {
        "/safe": {"get": {"responses": {"200": {"description": "ok"}}}},
        "/double/%252e%252e/admin": {"get": {"responses": {"200": {"description": "ok"}}}},
        "/query%3fadmin=true": {"get": {"responses": {"200": {"description": "ok"}}}},
        "/fragment%23admin": {"get": {"responses": {"200": {"description": "ok"}}}},
        "/bad%zz": {"get": {"responses": {"200": {"description": "ok"}}}},
        "/nested%252fseparator": {"get": {"responses": {"200": {"description": "ok"}}}},
    }
    result = LiveAPIAssessmentAgent().run({
        "base_url": "https://example.com", "target": "example.com",
        "spec": {"openapi": "3.0.3", "info": {"title": "T", "version": "1"}, "paths": routes},
    })
    assert result["status"] == "completed"
    assert requested == ["/safe"]
    assert result["skipped_unsafe_routes"] == 5


def test_live_api_rejects_unsafe_base_path_before_dns(monkeypatch):
    from ai_hacking_agent.agents.live_api import LiveAPIAssessmentAgent
    def fail(*args, **kwargs):
        raise AssertionError("DNS must not run for unsafe base path")
    monkeypatch.setattr(socket, "getaddrinfo", fail)
    spec = {"openapi": "3.0.3", "info": {"title": "T", "version": "1"}, "paths": {}}
    result = LiveAPIAssessmentAgent().run({
        "base_url": "https://example.com/api/%252e%252e/admin",
        "target": "example.com", "spec": spec,
    })
    assert result["status"] == "rejected"
