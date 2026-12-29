from ai_hacking_agent.agents.verification import FindingVerificationAgent


def test_verification_scores_evidence_without_confirming_finding():
    result = FindingVerificationAgent().run({"findings": [{
        "title": "Missing security header", "target": "https://example.test",
        "severity": "low", "description": "Header absent", "rule_id": "header-x",
        "reproduction": "Inspect response headers",
        "evidence": [{"type": "http", "source": "snapshot-1", "excerpt": "HTTP/1.1 200 OK"}],
    }]})
    item = result["results"][0]
    assert item["verification_status"] == "evidence-review-required"
    assert item["evidence_quality_score"] >= 70
    assert item["decision"] == "NOT_CONFIRMED"
    assert result["confirmed_count"] == 0


def test_verification_redacts_secrets_and_flags_mitigation_claim():
    result = FindingVerificationAgent().run({"findings": [{
        "title": "Potential issue", "target": "a.test", "severity": "medium",
        "description": "Review", "disposition": "mitigated",
        "evidence": [{"type": "log", "source": "log-1", "excerpt": "api_key=supersecretvalue"}],
    }]})
    item = result["results"][0]
    assert "supersecretvalue" not in str(item)
    assert item["verification_status"] == "manual-triage-required"
    assert item["decision"] == "NOT_CONFIRMED"


def test_verification_bounds_input_and_rejects_invalid_container():
    agent = FindingVerificationAgent()
    assert agent.run({"findings": "bad"})["status"] == "rejected"
    assert agent.run({"findings": [{}] * 1001})["status"] == "rejected"


def test_verification_rejects_unknown_evidence_type():
    result = FindingVerificationAgent().run({"findings": [{
        "title": "x", "target": "a.test", "severity": "low", "description": "x",
        "evidence": [{"type": "shell-command", "source": "x", "excerpt": "output"}],
    }]})
    assert result["results"][0]["verification_status"] == "insufficient-evidence"


def test_verification_redacts_bearer_tokens():
    result = FindingVerificationAgent().run({"findings": [{
        "title": "x", "target": "a.test", "severity": "low", "description": "x",
        "evidence": [{"type": "log", "source": "log", "excerpt": "Authorization: Bearer abcdefghijklmnop"}],
    }]})
    assert "abcdefghijklmnop" not in str(result)



def test_verification_accepts_legacy_database_evidence_but_flags_missing_provenance():
    result = FindingVerificationAgent().run({"findings": [{
        "title": "Legacy finding", "target": "a.test", "severity": "low",
        "description": "Imported from existing finding DB",
        "evidence": [{"value": "Header observed missing"}],
    }]})
    item = result["results"][0]
    assert item["verification_status"] == "evidence-review-required"
    assert item["evidence_items"][0]["has_source"] is False
    assert any("provenance is incomplete" in issue for issue in item["issues"])
