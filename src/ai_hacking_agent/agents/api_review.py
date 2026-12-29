"""Offline OpenAPI document review; no endpoint is contacted."""
from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from ai_hacking_agent.agents.base import BaseAgent


class APIReviewAgent(BaseAgent):
    name = "api-review"
    description = "Reviews supplied OpenAPI documents for common API design and security gaps."

    METHODS = {"get", "post", "put", "patch", "delete", "options", "head", "trace"}

    def run(self, task: dict[str, Any]) -> dict[str, Any]:
        spec = task.get("spec")
        if not isinstance(spec, dict):
            return {"status": "rejected", "reason": "Pass a parsed OpenAPI document as spec."}
        if len(spec) > 100:
            return {"status": "rejected", "reason": "OpenAPI document has too many root properties."}
        version = spec.get("openapi")
        if not isinstance(version, str) or not (version.startswith("3.0.") or version.startswith("3.1.")):
            return {"status": "rejected", "reason": "Only OpenAPI 3.0.x and 3.1.x documents are supported."}

        paths = spec.get("paths", {})
        if not isinstance(paths, dict) or len(paths) > 1000:
            return {"status": "rejected", "reason": "OpenAPI paths must be an object with at most 1000 entries."}
        components = spec.get("components", {})
        if not isinstance(components, dict):
            components = {}
        security_schemes = components.get("securitySchemes", {})
        if not isinstance(security_schemes, dict):
            security_schemes = {}
        global_security = spec.get("security")
        if global_security is not None and not isinstance(global_security, list):
            return {"status": "rejected", "reason": "Top-level security must be an array."}

        findings: list[dict[str, Any]] = []
        endpoint_plan: list[dict[str, Any]] = []

        def add(rule: str, title: str, severity: str, description: str,
                path: str | None = None, method: str | None = None) -> None:
            item = {"rule_id": rule, "title": title, "severity": severity,
                    "description": description}
            if path is not None:
                item["path"] = path[:300]
            if method is not None:
                item["method"] = method.upper()
            findings.append(item)

        if not security_schemes:
            add("missing-security-schemes", "No API security schemes declared", "medium",
                "No components.securitySchemes are declared; verify how clients authenticate.")
        if not isinstance(spec.get("info"), dict) or not spec["info"].get("title") or not spec["info"].get("version"):
            add("incomplete-api-metadata", "API title or version is missing", "low",
                "OpenAPI info should define a title and version.")

        servers = spec.get("servers", [])
        if not isinstance(servers, list):
            return {"status": "rejected", "reason": "OpenAPI servers must be an array."}
        for server in servers[:100]:
            if not isinstance(server, dict) or not isinstance(server.get("url"), str):
                continue
            try:
                parsed = urlsplit(server["url"])
            except ValueError:
                add("invalid-server-url", "Malformed API server URL", "medium",
                    "A declared server URL could not be parsed.")
                continue
            if parsed.username or parsed.password:
                add("server-url-credentials", "Credentials embedded in server URL", "high",
                    "Server URLs should not contain embedded credentials.")
            if parsed.scheme and parsed.scheme.lower() != "https":
                add("insecure-server-scheme", "API server does not use HTTPS", "high",
                    "A server URL uses a non-HTTPS scheme; verify transport protection.")

        operation_count = 0
        operation_ids: dict[str, tuple[str, str]] = {}
        for path, path_item in paths.items():
            if not isinstance(path, str) or len(path) > 300 or not isinstance(path_item, dict):
                continue
            path_parameters = path_item.get("parameters", [])
            if not isinstance(path_parameters, list):
                path_parameters = []
            for method, operation in path_item.items():
                if not isinstance(method, str) or method.lower() not in self.METHODS:
                    continue
                if not isinstance(operation, dict):
                    continue
                operation_count += 1
                if operation_count > 5000:
                    return {"status": "rejected", "reason": "OpenAPI document exceeds 5000 operations."}

                operation_security = operation.get("security", global_security)
                if operation_security == []:
                    add("operation-security-disabled", "Operation explicitly disables security", "high",
                        "An empty security array overrides inherited security requirements.", path, method)
                elif not operation_security and security_schemes:
                    add("operation-without-security", "Operation has no security requirement", "medium",
                        "Operation does not declare an applicable security requirement.", path, method)

                operation_id = operation.get("operationId")
                if isinstance(operation_id, str) and operation_id.strip():
                    previous = operation_ids.get(operation_id)
                    if previous:
                        add("duplicate-operation-id", "Duplicate OpenAPI operationId", "low",
                            f"operationId is also used by {previous[1].upper()} {previous[0]}.", path, method)
                    else:
                        operation_ids[operation_id] = (path, method)

                if operation.get("deprecated") is True:
                    add("deprecated-operation", "Deprecated API operation", "informational",
                        "Operation is marked deprecated; confirm retirement and migration plans.", path, method)
                if not isinstance(operation.get("responses"), dict) or not operation.get("responses"):
                    add("missing-operation-responses", "Operation has no documented responses", "low",
                        "Define expected success and error response codes and schemas.", path, method)

                parameters = [*path_parameters]
                own_parameters = operation.get("parameters", [])
                if isinstance(own_parameters, list):
                    parameters.extend(own_parameters)
                if len(parameters) > 200:
                    add("excessive-operation-parameters", "Operation declares many parameters", "low",
                        "Review whether the operation needs more than 200 parameter declarations.", path, method)
                merged_parameters: dict[tuple[str, str], dict[str, Any]] = {}
                unresolved_parameter_refs = 0
                for parameter in parameters:
                    if not isinstance(parameter, dict):
                        continue
                    if "$ref" in parameter:
                        unresolved_parameter_refs += 1
                        continue
                    location, name = parameter.get("in"), parameter.get("name")
                    if isinstance(location, str) and isinstance(name, str):
                        merged_parameters[(location, name)] = parameter
                    if parameter.get("in") == "path" and parameter.get("required") is False:
                        add("optional-path-parameter", "Path parameter marked optional", "low",
                            "OpenAPI path parameters must be required.", path, method)
                parameter_plan = []
                for (location, name), parameter in sorted(merged_parameters.items()):
                    parameter_plan.append({
                        "name": name[:120], "in": location[:30],
                        "required": parameter.get("required") is True or location == "path",
                        "schema_type": (parameter.get("schema", {}).get("type")
                                        if isinstance(parameter.get("schema"), dict) else None),
                    })
                if len(endpoint_plan) < 500:
                    endpoint_plan.append({
                        "method": method.upper(), "path": path[:300],
                        "operation_id": operation.get("operationId")[:160]
                            if isinstance(operation.get("operationId"), str) else None,
                        "security": ("explicitly-disabled" if operation_security == [] else
                                     "declared" if isinstance(operation_security, list) and operation_security else
                                     "not-declared"),
                        "parameters": parameter_plan[:200],
                        "unresolved_parameter_refs": unresolved_parameter_refs,
                        "deprecated": operation.get("deprecated") is True,
                    })

        return {
            "status": "completed",
            "findings": findings[:2000],
            "paths_reviewed": len(paths),
            "operations_reviewed": operation_count,
            "security_schemes_declared": len(security_schemes),
            "endpoint_plan": endpoint_plan,
            "endpoint_plan_truncated": operation_count > len(endpoint_plan),
            "network_activity": False,
            "limitations": [
                "Static document review and offline endpoint inventory only; no live API requests were sent.",
                "Endpoint plans contain route and parameter metadata only; parameter examples and values are excluded.",
                "Referenced parameters and external documents are not dereferenced.",
                "Findings describe specification gaps, not confirmed runtime vulnerabilities.",
                "Referenced schemas, external documents and authorization behavior are not resolved.",
            ],
        }
