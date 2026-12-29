from ai_hacking_agent.agents.rdap_intelligence import RDAPIntelligenceAgent


def sample_rdap():
    return {
        "objectClassName": "domain",
        "handle": "EXAMPLE-123",
        "ldhName": "example.com",
        "unicodeName": "example.com",
        "status": ["active", "client transfer prohibited"],
        "events": [
            {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
            {"eventAction": "expiration", "eventDate": "2027-08-13T04:00:00Z"},
            {"eventAction": "last changed", "eventDate": "2025-01-01T00:00:00Z"},
        ],
        "nameservers": [
            {"ldhName": "a.iana-servers.net"},
            {"ldhName": "A.IANA-SERVERS.NET."},
            {"ldhName": "bad name"},
        ],
        "entities": [
            {"roles": ["registrar"], "vcardArray": ["vcard", [
                ["fn", {}, "text", "Example Registrar"],
                ["email", {}, "text", "private@example.com"],
                ["tel", {}, "text", "+1-555-0100"],
            ]]},
            {"roles": ["administrative"], "vcardArray": ["vcard", [
                ["fn", {}, "text", "Private Contact"],
            ]]},
        ],
        "secureDNS": {"delegationSigned": True},
    }


def test_rdap_requires_external_disclosure_opt_in():
    result = RDAPIntelligenceAgent().run({"target": "example.com"})
    assert result["status"] == "rejected"
    assert "external_rdap_opt_in" in result["reason"]


def test_rdap_extracts_allowlisted_metadata_and_omits_contact_pii(monkeypatch):
    agent = RDAPIntelligenceAgent()
    monkeypatch.setattr(agent, "_fetch_json", lambda domain: sample_rdap())
    result = agent.run({"target": "EXAMPLE.COM.", "external_rdap_opt_in": True})
    assert result["status"] == "completed"
    assert result["registrar"] == "Example Registrar"
    assert result["registration_date"] == "1995-08-14T04:00:00Z"
    assert result["expiration_date"] == "2027-08-13T04:00:00Z"
    assert result["nameservers"] == ["a.iana-servers.net"]
    assert result["dnssec_delegation_signed"] is True
    assert "private@example.com" not in str(result)
    assert "+1-555-0100" not in str(result)
    assert "Private Contact" not in str(result)
    assert result["target_hosts_contacted"] is False


def test_rdap_rejects_wildcards_ips_urls_and_internal_names():
    agent = RDAPIntelligenceAgent()
    for target in ("*.example.com", "192.0.2.1", "https://example.com", "printer.local"):
        result = agent.run({"target": target, "external_rdap_opt_in": True})
        assert result["status"] == "rejected"


def test_rdap_provider_failure_is_sanitized(monkeypatch):
    agent = RDAPIntelligenceAgent()
    monkeypatch.setattr(agent, "_fetch_json", lambda domain: (_ for _ in ()).throw(ValueError("private provider response")))
    result = agent.run({"target": "example.com", "external_rdap_opt_in": True})
    assert result["status"] == "error"
    assert "private provider response" not in str(result)


def test_rdap_caps_nameserver_and_status_metadata():
    agent = RDAPIntelligenceAgent()
    data = sample_rdap()
    data["nameservers"] = [{"ldhName": f"ns{i}.example.net"} for i in range(100)]
    data["status"] = [f"status-{i}" for i in range(100)]
    monkeypatch_result = agent._nameservers(data["nameservers"])
    assert len(monkeypatch_result) == agent.MAX_NAMESERVERS
    assert len([x for x in data["status"][:agent.MAX_STATUSES]]) == agent.MAX_STATUSES
