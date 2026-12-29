"""Conservative local source-code heuristic review; findings require human validation."""
from pathlib import Path
import re
from typing import Any

from ai_hacking_agent.agents.base import BaseAgent


_RULES = [
    (
        "possible-hardcoded-secret",
        "high",
        re.compile(r"(?i)(api[_-]?key|secret|password|token)\s*[:=]\s*[\"'][^\"']{8,}[\"']"),
        "Possible hard-coded credential. Verify whether it is a real, active secret.",
    ),
    (
        "tls-verification-disabled",
        "medium",
        re.compile(r"(?i)(verify\s*=\s*False|CERT_NONE)"),
        "TLS certificate verification appears disabled.",
    ),
    (
        "unsafe-deserialization",
        "high",
        re.compile(r"(?i)pickle\.(loads|load)\s*\("),
        "Unsafe deserialization primitive detected; verify whether input is untrusted.",
    ),
    (
        "shell-command-construction",
        "medium",
        re.compile(r"(?i)(shell\s*=\s*True|os\.system\s*\()"),
        "Shell command execution pattern detected; review input handling.",
    ),
]


class CodeReviewAgent(BaseAgent):
    name = "code-review"
    description = "Runs local, heuristic source checks on a supplied file; does not execute it."

    def run(self, task: dict[str, Any]) -> dict[str, Any]:
        path = Path(str(task.get("path", ""))).expanduser()
        if not path.is_file():
            return {"status": "rejected", "reason": "A readable local file path is required."}
        if path.stat().st_size > 2_000_000:
            return {"status": "rejected", "reason": "File exceeds 2 MB safety limit."}
        try:
            source = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            return {"status": "error", "reason": str(exc)}
        findings = []
        for number, line in enumerate(source.splitlines(), 1):
            for rule_id, severity, pattern, description in _RULES:
                if pattern.search(line):
                    # Never copy a possible credential into the database or report evidence.
                    evidence = (
                        "Potential secret assignment detected; value redacted."
                        if rule_id == "possible-hardcoded-secret"
                        else line.strip()[:240]
                    )
                    findings.append({
                        "rule_id": rule_id,
                        "severity": severity,
                        "line": number,
                        "description": description,
                        "evidence": evidence,
                    })
        return {
            "status": "completed",
            "file": str(path),
            "findings": findings,
            "limitations": [
                "Heuristic only; false positives and false negatives are possible.",
                "Potential secret values are redacted from evidence.",
                "No code was executed.",
            ],
        }
