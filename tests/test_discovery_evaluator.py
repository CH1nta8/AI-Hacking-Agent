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


def test_evaluator_scores_compatibility_benchmarks_and_dependency_audit_evidence():
    now = datetime(2026, 12, 29, tzinfo=timezone.utc)
    baseline = {
        "license": "MIT", "last_pushed": "2026-12-20T00:00:00Z",
        "created_at": "2020-01-01T00:00:00Z", "stars": 1500,
        "forks": 150, "description": "Maintained", "archived": False,
        "security_advisory_status": "available", "security_advisory_count": 0,
        "sbom_available": True, "dependency_count": 20,
        "dependency_audit_status": "clean", "dependency_audit_verified": True,
        "dependency_audit_source": "OSV",
        "compatibility_status": "compatible",
        "compatibility_evidence": "CI matrix covers Python 3.10-3.12",
        "benchmark_status": "available", "benchmark_count": 3,
        "benchmark_reference": "https://example.org/benchmarks",
    }
    result = evaluate_candidate(baseline, now=now)
    assert result["score"] >= 90
    assert "compatibility-unknown" not in result["risk_flags"]
    assert "benchmark-evidence-unknown" not in result["risk_flags"]
    assert "dependency-audit-unknown" not in result["risk_flags"]


def test_evaluator_does_not_trust_unverified_compatibility_or_benchmark_claims():
    result = evaluate_candidate({
        "license": "MIT", "last_pushed": "2026-12-20T00:00:00Z",
        "created_at": "2020-01-01T00:00:00Z", "description": "Project",
        "sbom_available": True, "dependency_count": 800,
        "dependency_audit_status": "clean", "dependency_audit_verified": False,
        "compatibility_status": "compatible",
        "benchmark_status": "available", "benchmark_count": 10,
        "benchmark_reference": "http://insecure.example/benchmarks",
    }, now=datetime(2026, 12, 29, tzinfo=timezone.utc))
    assert "dependency-surface-large" in result["risk_flags"]
    assert "dependency-audit-unknown" in result["risk_flags"]
    assert "compatibility-unknown" in result["risk_flags"]
    assert "benchmark-evidence-unknown" in result["risk_flags"]


def test_ecosystem_dedup_preserves_all_categories_when_higher_star_result_replaces():
    from ai_hacking_agent.discovery.ecosystem import discover_ecosystem
    class FakeDiscovery:
        def search(self, query, limit):
            stars = 10 if "AI security agent" in query else 25
            return [{
                "name": "org/shared", "url": "https://github.com/org/shared",
                "description": "Maintained project", "license": "MIT", "stars": stars,
                "archived": False, "last_pushed": "2026-12-28T00:00:00Z",
            }]
    result = discover_ecosystem(["agents", "mcp"], limit=1, client=FakeDiscovery(), enrich_limit=0)
    candidate = result["results"][0]
    assert candidate["stars"] == 25
    assert candidate["ecosystem_categories"] == ["agents", "mcp"]


def test_ecosystem_categories_include_industry_release_tracking():
    from ai_hacking_agent.discovery.ecosystem import ECOSYSTEM_CATEGORIES
    assert "industry-releases" in ECOSYSTEM_CATEGORIES


def test_evaluator_does_not_treat_string_false_as_archived_or_verified():
    result = evaluate_candidate({
        "license": "MIT", "last_pushed": "2026-12-20T00:00:00Z",
        "stars": True, "forks": True, "description": "Project",
        "archived": "false", "security_advisory_status": "available",
        "security_advisory_count": 100, "security_advisory_truncated": True,
    }, now=datetime(2026, 12, 29, tzinfo=timezone.utc))
    assert "archived" not in result["risk_flags"]
    assert "archive-status-unknown" in result["risk_flags"]
    assert "security-advisory-inventory-truncated" in result["risk_flags"]
