"""Evidence-quality verification and false-positive triage for findings."""
from __future__ import annotations
import re
from typing import Any
from ai_hacking_agent.agents.base import BaseAgent

_PATTERNS = (
    (re.compile(r"(?i)(bearer)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 [REDACTED]"),
    (re.compile(r"(?i)(api[_-]?key|token|password|secret|authorization)\s*[:=]\s*[^\s,;]+"), r"\1=[REDACTED]"),
)
_TYPES = {"source", "http", "configuration", "scan", "log", "screenshot", "other"}

def _safe(value: Any, limit: int = 500) -> str:
    if not isinstance(value, str):
        return ""
    value = value[:limit]
    for pattern, replacement in _PATTERNS:
        value = pattern.sub(replacement, value)
    return value

class FindingVerificationAgent(BaseAgent):
    name = "finding-verification"
    description = "Scores supplied evidence quality and flags review gaps; never confirms exploitability."

    def run(self, task: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(task, dict):
            return {"status": "rejected", "reason": "task must be an object"}
        findings = task.get("findings")
        if not isinstance(findings, list) or len(findings) > 1000:
            return {"status": "rejected", "reason": "findings must be a list containing at most 1000 items"}
        reviewed = []
        for index, finding in enumerate(findings):
            if not isinstance(finding, dict):
                reviewed.append({"index": index, "verification_status": "invalid",
                    "evidence_confidence": "none", "evidence_quality_score": 0,
                    "issues": ["Finding must be an object."], "decision": "NOT_CONFIRMED"})
                continue
            required = ("title", "target", "severity", "description")
            missing = [key for key in required if not isinstance(finding.get(key), str) or not finding[key].strip()]
            issues = ["Missing required fields: " + ", ".join(missing)] if missing else []
            evidence = finding.get("evidence", [])
            if not isinstance(evidence, list) or len(evidence) > 20:
                evidence = []
                issues.append("Evidence must be a list containing at most 20 items.")
            valid = []
            for item in evidence:
                if not isinstance(item, dict):
                    continue
                kind, source = item.get("type", "other"), item.get("source")
                if not isinstance(kind, str) or kind not in _TYPES:
                    issues.append("Evidence contains an unsupported evidence type.")
                    continue
                has_source = isinstance(source, str) and bool(source.strip())
                if not has_source:
                    issues.append("Evidence source reference is missing; provenance is incomplete.")
                excerpt = _safe(item.get("excerpt", item.get("value", "")))
                valid.append({"type": kind, "source": _safe(source, 200) if has_source else "",
                              "has_source": has_source, "excerpt": excerpt,
                              "has_excerpt": bool(excerpt.strip())})
            score = (20 if not missing else 0)
            score += 10 if isinstance(finding.get("rule_id"), str) and finding["rule_id"].strip() else 0
            score += 15 if isinstance(finding.get("reproduction"), str) and finding["reproduction"].strip() else 0
            score += (20 if any(item["has_source"] for item in valid) else 10) if valid else 0
            score += min(20, 10 * (len(valid) - 1)) if len(valid) > 1 else 0
            score += 10 if any(item["has_excerpt"] for item in valid) else 0
            score = min(score, 100)
            status = "insufficient-evidence" if not valid else ("incomplete" if missing else "evidence-review-required")
            if isinstance(finding.get("analyst_note"), str) and finding["analyst_note"].strip():
                issues.append("Analyst note supplied; independently validate its rationale.")
            disposition = finding.get("disposition")
            if isinstance(disposition, str) and disposition in {"not-applicable", "mitigated", "expected-behavior"}:
                issues.append("Potential false-positive/mitigation claim requires independent evidence.")
                status = "manual-triage-required"
            confidence = "low" if score < 40 else ("moderate" if score < 70 else "strong-evidence-package")
            reviewed.append({
                "index": index, "title": _safe(finding.get("title", "Untitled"), 300),
                "target": _safe(finding.get("target", ""), 300),
                "severity_claimed": _safe(finding.get("severity", ""), 30),
                "verification_status": status, "evidence_quality_score": score,
                "evidence_confidence": confidence, "evidence_items": valid, "issues": issues,
                "decision": "NOT_CONFIRMED",
                "note": "Evidence quality is not proof of exploitability. Human analyst validation is mandatory."
            })
        return {"status": "completed", "reviewed_count": len(reviewed), "results": reviewed,
                "confirmed_count": 0, "false_positive_count": 0, "automatic_target_testing": False}
