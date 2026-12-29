from datetime import datetime, timezone

from ai_hacking_agent.discovery.evaluator import evaluate_candidate


def test_evaluator_rewards_recent_permissive_candidate():
    now = datetime(2026, 12, 29, tzinfo=timezone.utc)
    result = evaluate_candidate({
        "license": "MIT", "last_pushed": "2026-12-01T00:00:00Z",
        "stars": 1500, "description": "Maintained tool", "archived": False,
        "security_advisories": None,
    }, now=now)
    assert result["score"] >= 80
    assert result["risk_level"] == "medium"
    assert result["review_required"] is True
    assert result["auto_install"] is False


def test_evaluator_flags_archived_unknown_license_and_staleness():
    result = evaluate_candidate({
        "license": "unknown", "last_pushed": "2020-01-01T00:00:00Z",
        "stars": 0, "description": "", "archived": True,
    }, now=datetime(2026, 12, 29, tzinfo=timezone.utc))
    assert result["score"] < 30
    assert result["risk_level"] == "high"
    assert {"archived", "license-unknown", "stale"} <= set(result["risk_flags"])


def test_evaluator_uses_advisory_release_community_and_sbom_signals():
    result = evaluate_candidate({
        "license": "MIT", "last_pushed": "2026-12-20T00:00:00Z", "stars": 500,
        "description": "Maintained", "archived": False,
        "security_advisory_status": "available", "security_advisory_count": 2,
        "community_health": 90, "latest_release_published_at": "2026-12-01T00:00:00Z",
        "sbom_available": True, "has_security_policy": True,
    }, now=datetime(2026, 12, 29, tzinfo=timezone.utc))
    assert "published-security-advisories" in result["risk_flags"]
    assert result["score"] >= 80
    assert any("SBOM" in reason for reason in result["reasons"])
