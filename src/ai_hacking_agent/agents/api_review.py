"""Offline OpenAPI document review; no endpoint is contacted."""
from typing import Any

from ai_hacking_agent.agents.base import BaseAgent


class APIReviewAgent(BaseAgent):
    name = "api-review"
    description = "Reviews a supplied OpenAPI mapping for common documentation risks."

    def run(self, task: dict[str, Any]) -> dict[str, Any]:
        spec = task.get("spec")
        if not isinstance(spec, dict):
            return {"status": "rejected", "reason": "Pass a parsed OpenAPI document as spec."}
        components = spec.get("components", {})
        if not isinstance(components, dict):
            components = {}
        security = components.get("securitySchemes", {})
        if not isinstance(security, dict):
            security = {}
        findings = []
        if not security:
            findings.append({
                "severity": "medium",
                "rule_id": "missing-security-schemes",
                "description": "No OpenAPI securitySchemes are declared.",
            })
        paths = spec.get("paths", {})
        if not isinstance(paths, dict):
            return {"status": "rejected", "reason": "OpenAPI paths must be an object."}
        global_security = spec.get("security")
        for path, operations in paths.items():
            if not isinstance(operations, dict):
                continue
            for method, operation in operations.items():
                if method.lower() not in {
                    "get", "post", "put", "patch", "delete", "options", "head", "trace"
                } or not isinstance(operation, dict):
                    continue
                operation_security = operation.get("security", global_security)
                if not operation_security and security:
                    findings.append({
                        "severity": "medium",
                        "rule_id": "operation-without-security",
                        "path": path,
                        "method": method.upper(),
                        "description": "Operation does not declare an applicable security requirement.",
                    })
                params = operation.get("parameters", [])
                if isinstance(params, list):
                    for param in params:
                        if (
                            isinstance(param, dict)
                            and param.get("in") == "path"
                            and param.get("required") is False
                        ):
                            findings.append({
                                "severity": "low",
                                "rule_id": "optional-path-parameter",
                                "path": path,
                                "method": method.upper(),
                                "description": "Path parameter is marked optional.",
                            })
        return {
            "status": "completed",
            "findings": findings,
            "paths_reviewed": len(paths),
            "network_activity": False,
            "limitations": ["Static document review only; not a live API security test."],
        }
