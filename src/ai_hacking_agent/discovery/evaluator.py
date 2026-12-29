"""Transparent, conservative evaluation of discovered open-source candidates."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any


PERMISSIVE_LICENSES = {"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "0BSD"}
WEAK_COPYLEFT_LICENSES = {"MPL-2.0", "EPL-2.0", "LGPL-2.1", "LGPL-3.0"}
STRONG_COPYLEFT_LICENSES = {"GPL-2.0", "GPL-3.0", "AGPL-3.0"}
UNKNOWN_LICENSES = {"", "unknown", "NOASSERTION", "OTHER"}


def _age_days(value: str, now: datetime) -> int | None:
    if not value:
        return None
    try:
        stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if stamp.tzinfo is None:
            stamp = stamp.replace(tzinfo=timezone.utc)
        return max(0, (now - stamp.astimezone(timezone.utc)).days)
    except (TypeError, ValueError):
        return None


def evaluate_candidate(candidate: dict[str, Any], now: datetime | None = None) -> dict[str, Any]:
    """Return explainable heuristic score; this is triage, never a security certification."""
    if not isinstance(candidate, dict):
        raise ValueError("Candidate must be an object.")
    now = now or datetime.now(timezone.utc)
    if not isinstance(now, datetime):
        raise ValueError("Evaluation time must be a datetime.")
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    now = now.astimezone(timezone.utc)
    score, reasons, risks = 50, [], []
    raw_license = candidate.get("license")
    license_id = raw_license.strip() if isinstance(raw_license, str) and raw_license.strip() else "unknown"
    if license_id in PERMISSIVE_LICENSES:
        score += 15
        reasons.append("Recognized permissive SPDX license.")
    elif license_id in WEAK_COPYLEFT_LICENSES:
        score += 5
        reasons.append("Recognized file-level/weak-copyleft license; compatibility needs review.")
        risks.append("license-review")
    elif license_id in STRONG_COPYLEFT_LICENSES:
        score -= 10
        reasons.append("Strong-copyleft license may constrain integration.")
        risks.append("license-review")
    else:
        score -= 15
        reasons.append("License is missing, unknown, or not recognized; do not integrate before review.")
        risks.append("license-unknown")

    archived_value = candidate.get("archived")
    archived = archived_value if type(archived_value) is bool else False
    if archived:
        score -= 25
        reasons.append("Repository is archived.")
        risks.append("archived")
    elif type(archived_value) is not bool:
        score -= 5
        reasons.append("Archived status is missing or invalid.")
        risks.append("archive-status-unknown")
    pushed_age = _age_days(str(candidate.get("last_pushed") or ""), now)
    if pushed_age is None:
        score -= 5
        reasons.append("Last-push date is unavailable or invalid.")
        risks.append("maintenance-unknown")
    elif pushed_age <= 90:
        score += 15
        reasons.append("Updated within the last 90 days.")
    elif pushed_age <= 365:
        score += 5
        reasons.append("Updated within the last year.")
    elif pushed_age > 730:
        score -= 15
        reasons.append("No repository push in over two years.")
        risks.append("stale")
    else:
        score -= 5
        reasons.append("Repository may be stale (last push over one year ago).")
        risks.append("stale")

    stars_value = candidate.get("stars", 0)
    stars = max(0, stars_value) if isinstance(stars_value, int) and not isinstance(stars_value, bool) else 0
    if stars >= 1000:
        score += 10
        reasons.append("Established adoption signal (1,000+ stars); not a security guarantee.")
    elif stars >= 100:
        score += 5
        reasons.append("Some adoption signal (100+ stars); not a security guarantee.")
    else:
        reasons.append("Limited public adoption signal; inspect independently.")

    description = candidate.get("description")
    if not isinstance(description, str) or not description.strip():
        score -= 5
        reasons.append("Repository description is missing.")
    advisory_status = candidate.get("security_advisory_status")
    advisory_count = candidate.get("security_advisory_count")
    if (advisory_status != "available" or not isinstance(advisory_count, int)
            or isinstance(advisory_count, bool) or advisory_count < 0):
        reasons.append("Public security-advisory status is unavailable or was not checked.")
        risks.append("security-posture-unknown")
    elif advisory_count:
        reasons.append(f"Repository has {advisory_count} published security advisory record(s); review impact and remediation.")
        risks.append("published-security-advisories")
        if candidate.get("security_advisory_truncated") is True:
            reasons.append("Advisory inventory reached the 100-record page limit; the count is a lower bound.")
            risks.append("security-advisory-inventory-truncated")

    community_health = candidate.get("community_health")
    if isinstance(community_health, (int, float)) and not isinstance(community_health, bool):
        if community_health >= 80:
            score += 5
            reasons.append("GitHub community profile health is at least 80%.")
        elif community_health < 40:
            score -= 5
            reasons.append("GitHub community profile health is below 40%.")
            risks.append("community-health-low")
    else:
        reasons.append("Community health metadata is unavailable.")

    release_age = _age_days(str(candidate.get("latest_release_published_at") or ""), now)
    if release_age is not None:
        if release_age <= 365:
            score += 5
            reasons.append("A release was published within the last year.")
        elif release_age > 730:
            score -= 5
            reasons.append("Latest release is more than two years old.")
            risks.append("release-stale")
    else:
        reasons.append("Latest release metadata is unavailable.")

    created_age = _age_days(str(candidate.get("created_at") or ""), now)
    if created_age is None:
        reasons.append("Repository age is unavailable; project maturity remains uncertain.")
        risks.append("maturity-unknown")
    elif created_age < 30:
        score -= 5
        reasons.append("Repository is less than 30 days old; maturity evidence is limited.")
        risks.append("very-new-project")
    elif created_age >= 365:
        score += 3
        reasons.append("Repository has at least one year of public history.")
    forks_value = candidate.get("forks", 0)
    forks = max(0, forks_value) if isinstance(forks_value, int) and not isinstance(forks_value, bool) else 0
    if forks >= 100:
        score += 3
        reasons.append("Repository has a meaningful fork signal; this is not a security guarantee.")

    if candidate.get("sbom_available") is True:
        dependency_count = candidate.get("dependency_count")
        if isinstance(dependency_count, int) and not isinstance(dependency_count, bool) and dependency_count >= 0:
            reasons.append(f"SBOM inventories {dependency_count} direct/transitive package entries.")
            if dependency_count > 500:
                score -= 5
                risks.append("dependency-surface-large")
                reasons.append("Large dependency surface requires additional supply-chain review.")
        else:
            reasons.append("SBOM is available but its package count is missing or invalid.")
        audit_status = candidate.get("dependency_audit_status")
        if audit_status == "findings":
            score -= 15
            risks.append("dependency-vulnerabilities")
            reasons.append("Dependency audit reported findings; validate severity and remediation.")
        elif (audit_status == "clean" and candidate.get("dependency_audit_verified") is True
              and isinstance(candidate.get("dependency_audit_source"), str)
              and candidate.get("dependency_audit_source").strip()):
            score += 5
            reasons.append("A source-attributed dependency audit reported no known findings.")
        else:
            reasons.append("SBOM is inventory only; dependency vulnerability scanning was not verified.")
            risks.append("dependency-audit-unknown")
    else:
        reasons.append("Dependency SBOM is unavailable; dependency inventory remains unverified.")
        risks.append("dependency-inventory-unknown")

    compatibility = candidate.get("compatibility_status", "unknown")
    compatibility_evidence = candidate.get("compatibility_evidence")
    if compatibility == "compatible" and isinstance(compatibility_evidence, str) and compatibility_evidence.strip():
        score += 5
        reasons.append("Compatibility is marked compatible with supporting evidence.")
    elif compatibility == "incompatible":
        score -= 15
        risks.append("compatibility-incompatible")
        reasons.append("Candidate compatibility check reports an incompatibility.")
    elif compatibility == "partial":
        score -= 2
        risks.append("compatibility-review")
        reasons.append("Compatibility is partial; manual adaptation may be required.")
    else:
        risks.append("compatibility-unknown")
        reasons.append("Compatibility with the host platform/toolchain has not been verified.")

    benchmark_status = candidate.get("benchmark_status", "unknown")
    benchmark_count = candidate.get("benchmark_count")
    benchmark_reference = candidate.get("benchmark_reference")
    if (benchmark_status == "available" and isinstance(benchmark_count, int)
            and not isinstance(benchmark_count, bool) and benchmark_count > 0
            and isinstance(benchmark_reference, str)
            and benchmark_reference.startswith("https://")):
        score += 3
        reasons.append("Benchmark evidence is referenced for independent review.")
    else:
        risks.append("benchmark-evidence-unknown")
        reasons.append("No verifiable benchmark count and HTTPS reference were supplied.")

    if candidate.get("has_security_policy") is False:
        score -= 3
        reasons.append("Repository community profile does not list a SECURITY policy.")
    elif candidate.get("has_security_policy") is True:
        score += 2
        reasons.append("Repository community profile lists a SECURITY policy.")
    score = max(0, min(100, score))
    risk = "high" if risks and ({"archived", "license-unknown", "stale",
                                  "compatibility-incompatible", "dependency-vulnerabilities"} & set(risks)) else (
        "medium" if risks else "low"
    )
    return {
        "score": score,
        "risk_level": risk,
        "reasons": reasons,
        "risk_flags": sorted(set(risks)),
        "review_required": True,
        "auto_install": False,
        "evaluated_at": now.astimezone(timezone.utc).isoformat(),
        "disclaimer": "Heuristic metadata triage only; not a security audit or integration approval.",
    }
