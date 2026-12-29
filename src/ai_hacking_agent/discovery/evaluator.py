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
    now = now or datetime.now(timezone.utc)
    score, reasons, risks = 50, [], []
    license_id = str(candidate.get("license") or "unknown").strip()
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

    archived = bool(candidate.get("archived", False))
    if archived:
        score -= 25
        reasons.append("Repository is archived.")
        risks.append("archived")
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

    stars = candidate.get("stars", 0)
    try:
        stars = max(0, int(stars))
    except (TypeError, ValueError):
        stars = 0
    if stars >= 1000:
        score += 10
        reasons.append("Established adoption signal (1,000+ stars); not a security guarantee.")
    elif stars >= 100:
        score += 5
        reasons.append("Some adoption signal (100+ stars); not a security guarantee.")
    else:
        reasons.append("Limited public adoption signal; inspect independently.")

    if not candidate.get("description"):
        score -= 5
        reasons.append("Repository description is missing.")
    advisory_status = candidate.get("security_advisory_status")
    advisory_count = candidate.get("security_advisory_count")
    if advisory_status != "available" or not isinstance(advisory_count, int):
        reasons.append("Public security-advisory status is unavailable or was not checked.")
        risks.append("security-posture-unknown")
    elif advisory_count:
        reasons.append(f"Repository has {advisory_count} published security advisory record(s); review impact and remediation.")
        risks.append("published-security-advisories")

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

    if candidate.get("sbom_available") is True:
        reasons.append("A dependency SBOM is available for supply-chain review.")
    else:
        reasons.append("Dependency SBOM is unavailable; dependency inventory remains unverified.")
        risks.append("dependency-inventory-unknown")

    if candidate.get("has_security_policy") is False:
        score -= 3
        reasons.append("Repository community profile does not list a SECURITY policy.")
    elif candidate.get("has_security_policy") is True:
        score += 2
        reasons.append("Repository community profile lists a SECURITY policy.")
    score = max(0, min(100, score))
    risk = "high" if risks and ({"archived", "license-unknown", "stale"} & set(risks)) else (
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
