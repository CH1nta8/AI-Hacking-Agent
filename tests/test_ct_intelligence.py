from ai_hacking_agent.agents.ct_intelligence import CertificateTransparencyAgent


def test_ct_intel_requires_explicit_external_disclosure_opt_in():
    result = CertificateTransparencyAgent().run({"target": "example.com"})
    assert result["status"] == "rejected"
    assert "external_ct_opt_in" in result["reason"]


def test_ct_intel_normalizes_and_deduplicates_names_without_probing(monkeypatch):
    agent = CertificateTransparencyAgent()
    monkeypatch.setattr(agent, "_fetch_json", lambda domain: [
        {"id": 12, "issuer_name": "Example CA", "common_name": "*.example.com",
         "name_value": "*.example.com\napi.example.com\napi.example.com\nevil-example.com",
         "not_before": "2026-01-01", "not_after": "2027-01-01",
         "entry_timestamp": "2026-01-01T00:00:00Z"},
        {"id": 13, "name_value": "admin.api.example.com"},
    ])
    result = agent.run({"target": "EXAMPLE.COM.", "external_ct_opt_in": True})
    assert result["status"] == "completed"
    names = [item["hostname"] for item in result["discovered_names"]]
    assert names == ["example.com", "api.example.com", "admin.api.example.com"]
    assert all(item["scope_status"] == "unverified" for item in result["discovered_names"])
    assert all(item["authorized"] is False for item in result["discovered_names"])
    assert result["discovered_hosts_contacted"] is False


def test_ct_intel_rejects_wildcards_ips_internal_and_suffix_lookalikes():
    agent = CertificateTransparencyAgent()
    assert agent.run({"target": "*.example.com", "external_ct_opt_in": True})["status"] == "rejected"
    assert agent.run({"target": "192.0.2.2", "external_ct_opt_in": True})["status"] == "rejected"
    assert agent.run({"target": "host.local", "external_ct_opt_in": True})["status"] == "rejected"
    assert agent._normalize_names("api.example.com\nevil-example.com\nexample.com.attacker.net", "example.com") == ["api.example.com"]


def test_ct_intel_provider_failure_is_safe_and_bounded(monkeypatch):
    agent = CertificateTransparencyAgent()
    def fail(_domain):
        raise ValueError("provider returned huge response")
    monkeypatch.setattr(agent, "_fetch_json", fail)
    result = agent.run({"target": "example.com", "external_ct_opt_in": True})
    assert result["status"] == "error"
    assert result["certificates"] == []
    assert "huge response" not in str(result)


def test_ct_intel_rejects_oversized_provider_list(monkeypatch):
    agent = CertificateTransparencyAgent()
    monkeypatch.setattr(agent, "_fetch_json", lambda _domain: [{"id": i} for i in range(501)])
    result = agent.run({"target": "example.com", "external_ct_opt_in": True})
    assert result["status"] == "completed"
    assert result["certificate_count"] == 500
