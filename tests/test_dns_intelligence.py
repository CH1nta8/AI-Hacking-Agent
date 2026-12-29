from ai_hacking_agent.agents.dns_intelligence import DNSIntelligenceAgent


def test_dns_intel_requires_explicit_external_provider_opt_in():
    result = DNSIntelligenceAgent().run({"target": "example.com"})
    assert result["status"] == "rejected"
    assert "external_dns_opt_in" in result["reason"]


def test_dns_intel_queries_only_requested_types_and_does_not_follow_cname(monkeypatch):
    agent = DNSIntelligenceAgent()
    calls = []
    def fake(name, record_type):
        calls.append((name, record_type))
        if record_type == "A":
            return {"Status": 0, "Answer": [
                {"type": 1, "name": name, "data": "93.184.216.34"},
                {"type": 5, "name": name, "data": "alias.example.net."},
            ]}
        return {"Status": 0, "Answer": [{"type": 28, "name": name, "data": "2606:2800:220:1:248:1893:25c8:1946"}]}
    monkeypatch.setattr(agent, "_fetch_json", fake)
    result = agent.run({"target": "EXAMPLE.com.", "external_dns_opt_in": True,
                        "record_types": ["A", "AAAA"]})
    assert result["status"] == "completed"
    assert calls == [("example.com", "A"), ("example.com", "AAAA")]
    assert [item["record_type"] for item in result["records"]] == ["A", "AAAA"]
    assert result["subdomain_enumeration"] is False
    assert result["resolved_addresses_contacted"] is False


def test_dns_intel_rejects_private_names_ips_and_unknown_record_types():
    agent = DNSIntelligenceAgent()
    assert agent.run({"target": "printer.local", "external_dns_opt_in": True})["status"] == "rejected"
    assert agent.run({"target": "192.0.2.10", "external_dns_opt_in": True})["status"] == "rejected"
    assert agent.run({"target": "example.com", "external_dns_opt_in": True,
                      "record_types": ["AXFR"]})["status"] == "rejected"


def test_dns_intel_bounds_response_answers_and_redacts_provider_errors(monkeypatch):
    agent = DNSIntelligenceAgent()
    monkeypatch.setattr(agent, "_fetch_json", lambda *a: {"Status": 0, "Answer": [{}] * 101})
    result = agent.run({"target": "example.com", "external_dns_opt_in": True, "record_types": ["A"]})
    assert result["status"] == "error"
    assert result["records"] == []
    assert "provider" in result
    assert "traceback" not in str(result).lower()
