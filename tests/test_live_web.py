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
