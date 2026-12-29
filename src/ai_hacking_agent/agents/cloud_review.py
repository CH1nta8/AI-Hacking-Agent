"""Offline cloud/IaC posture review; no cloud API access."""
import json
import re
from typing import Any
from ai_hacking_agent.agents.base import BaseAgent


class CloudConfigReviewAgent(BaseAgent):
    name = "cloud-review"
    description = "Offline Terraform, Kubernetes and normalized cloud posture review."
    MAX_INPUT = 2_000_000
    RULES = [
        (r"(?i)0\.0\.0\.0/0|::/0", "public-ingress", "Broad public network ingress", "high", "Restrict global source ranges and required ports."),
        (r"""(?i)\bacl\s*=\s*["']public-read["']""", "public-object-acl", "Public object storage ACL", "high", "Review whether public object access is necessary."),
        (r"(?i)\bpublicly_accessible\s*=\s*true", "public-database", "Database publicly accessible", "high", "Restrict database network exposure."),
        (r"(?i)\b(encrypted|enable_encryption)\s*=\s*false", "encryption-disabled", "Encryption explicitly disabled", "high", "Enable encryption at rest and in transit."),
        (r"(?i)\b(actions|Action)\s*[:=]\s*\[?\s*['\"]\*['\"]", "iam-wildcard-actions", "IAM wildcard actions", "high", "Apply least privilege to identity policies."),
        (r"(?i)\bprivileged\s*:\s*true", "privileged-container", "Privileged container configured", "high", "Avoid privileged containers unless essential."),
        (r"(?i)\bhostNetwork\s*:\s*true", "host-network", "Kubernetes host networking enabled", "medium", "Review host namespace exposure."),
        (r"(?i)\bhostPath\s*:", "host-path-volume", "Kubernetes hostPath volume configured", "medium", "Review host filesystem mounts."),
        (r"(?i)\brunAsNonRoot\s*:\s*false", "container-root-user", "Container may run as root", "medium", "Set runAsNonRoot where possible."),
        (r"(?i)\ballowPrivilegeEscalation\s*:\s*true", "privilege-escalation", "Privilege escalation allowed", "high", "Disable privilege escalation."),
        (r"(?i)\bendpoint_public_access\s*=\s*true", "public-kubernetes-endpoint", "Kubernetes API endpoint is public", "medium", "Restrict endpoint access."),
        (r"(?i)\b(enable_logging|logging_enabled)\s*=\s*false", "logging-disabled", "Cloud logging disabled", "medium", "Enable and retain audit logs."),
        (r"(?i)\bminimum_tls_version\s*=\s*['\"]1\.[01]['\"]", "legacy-tls", "Legacy TLS version configured", "high", "Use a current TLS baseline."),
        (r"(?i)\bimage\s*:\s*[^#\s]+:latest\b", "mutable-latest-image", "Container image uses latest tag", "low", "Pin reviewed immutable image versions."),
    ]

    def run(self, task: dict[str, Any]) -> dict[str, Any]:
        source = task.get("content")
        if "posture" in task:
            try:
                source = json.dumps(task["posture"], ensure_ascii=True)
            except (TypeError, ValueError):
                return {"status": "rejected", "reason": "Posture must be JSON-serializable."}
        if not isinstance(source, str) or not source.strip() or len(source) > self.MAX_INPUT:
            return {"status": "rejected", "reason": "Provide non-empty configuration or posture JSON up to 2 MB."}
        findings = []
        for pattern, rule, title, severity, description in self.RULES:
            for match in re.finditer(pattern, source):
                line = source.count("\n", 0, match.start()) + 1
                findings.append({"rule_id": rule, "title": title, "severity": severity,
                    "description": description, "evidence": f"configuration match at line {line}"})
                if len(findings) >= 500:
                    break
            if len(findings) >= 500:
                break
        try:
            data = json.loads(source)
        except json.JSONDecodeError:
            data = None
        if isinstance(data, dict) and isinstance(data.get("resources"), list):
            for index, item in enumerate(data["resources"][:2000]):
                if not isinstance(item, dict):
                    continue
                cfg = item.get("configuration", item.get("config", item))
                kind = str(item.get("type", item.get("resource_type", ""))).lower()
                if not isinstance(cfg, dict):
                    continue
                checks = [
                    (kind in {"s3_bucket", "aws_s3_bucket", "storage_bucket"} and cfg.get("public") is True,
                     "cloud-storage-public", "Cloud storage is public", "high", "Imported posture marks storage public."),
                    (kind in {"security_group", "aws_security_group", "firewall"} and cfg.get("ingress_cidr") in ("0.0.0.0/0", "::/0"),
                     "cloud-firewall-public", "Cloud firewall allows global ingress", "high", "Imported firewall has global source range."),
                    (kind in {"iam_policy", "role", "policy"} and cfg.get("wildcard_actions") is True,
                     "cloud-iam-wildcard", "Cloud IAM policy uses wildcard actions", "high", "Imported policy indicates wildcard actions."),
                    (kind in {"database", "rds", "managed_database"} and cfg.get("publicly_accessible") is True,
                     "cloud-database-public", "Managed database is public", "high", "Imported posture marks database public."),
                    (cfg.get("encryption_enabled") is False, "cloud-encryption-disabled", "Cloud encryption disabled", "high", "Imported posture disables encryption."),
                    (cfg.get("logging_enabled") is False, "cloud-logging-disabled", "Cloud logging disabled", "medium", "Imported posture disables logging."),
                ]
                for matched, rule, title, severity, description in checks:
                    if matched and len(findings) < 500:
                        findings.append({"rule_id": rule, "title": title, "severity": severity,
                            "description": description, "evidence": f"resource index {index}"})
        unique = []
        seen = set()
        for finding in findings:
            key = (finding["rule_id"], finding["evidence"])
            if key not in seen:
                seen.add(key)
                unique.append(finding)
        return {"status": "completed", "findings": unique[:500], "network_activity": False,
            "input_type": "posture-json" if isinstance(data, dict) else "configuration-text",
            "limitations": ["Offline heuristics only; no AWS/Azure/GCP API access.",
                "No complete HCL/YAML parsing or effective inherited-policy evaluation.",
                "Imported posture JSON must be normalized; validate context and false positives manually."]}
