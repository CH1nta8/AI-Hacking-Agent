"""Offline heuristic review of Terraform and Kubernetes configuration text."""
import re
from typing import Any
from ai_hacking_agent.agents.base import BaseAgent

class CloudConfigReviewAgent(BaseAgent):
    name = "cloud-review"
    description = "Checks supplied IaC/Kubernetes text for selected risky patterns."
    RULES = [
        (r"(?i)0\.0\.0\.0/0", "public-ingress", "Broad public network access configured", "high", "A rule references 0.0.0.0/0; verify the port and service must be public."),
        (r"""(?i)\bacl\s*=\s*["']public-read["']""", "public-object-acl", "Public object storage ACL", "high", "A public-read ACL is present."),
        (r"(?i)\bprivileged\s*:\s*true", "privileged-container", "Privileged container configured", "high", "A container is configured with privileged mode."),
        (r"(?i)\bhostNetwork\s*:\s*true", "host-network", "Kubernetes host networking enabled", "medium", "A pod shares the host network namespace."),
        (r"(?i)\b(encrypted|enable_encryption)\s*=\s*false", "encryption-disabled", "Encryption explicitly disabled", "high", "The configuration explicitly disables encryption."),
        (r"(?i)\bpublicly_accessible\s*=\s*true", "publicly-accessible-database", "Database publicly accessible", "high", "A database is configured as publicly accessible."),
    ]
    def run(self, task: dict[str, Any]) -> dict[str, Any]:
        source = task.get("content")
        if not isinstance(source, str) or not source.strip() or len(source) > 2_000_000:
            return {"status": "rejected", "reason": "Provide configuration text up to 2 MB."}
        findings = []
        for pattern, rule, title, severity, description in self.RULES:
            for match in re.finditer(pattern, source):
                line = source.count("\n", 0, match.start()) + 1
                findings.append({"rule_id": rule, "title": title, "severity": severity,
                    "description": description, "evidence": f"configuration match at line {line}", "line": line})
                if len(findings) >= 500:
                    break
        return {"status": "completed", "findings": findings, "network_activity": False,
            "limitations": ["Heuristic text scan only; no cloud account/API access.",
                            "Review effective permissions, inherited policies and provider context."]}
