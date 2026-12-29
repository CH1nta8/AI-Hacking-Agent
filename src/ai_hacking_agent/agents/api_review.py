"""Offline OpenAPI document review; no endpoint is contacted."""
from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urlsplit

from ai_hacking_agent.agents.base import BaseAgent


class APIReviewAgent(BaseAgent):
    name = "api-review"
    description = "Reviews supplied OpenAPI documents for common API design and security gaps."

    METHODS = {"get", "post", "put", "patch", "delete", "options", "head", "trace"}

    def run(self, task: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(task, dict):
            return {"status": "rejected", "reason": "Task must be an object."}
        spec = task.get("spec")
        if not isinstance(spec, dict):
            return {"status": "rejected", "reason": "Pass a parsed OpenAPI document as spec."}
        try:
            serialized_spec = json.dumps(spec, ensure_ascii=False, allow_nan=False)
        except (TypeError, ValueError, RecursionError):
            return {"status": "rejected", "reason": "OpenAPI document must contain bounded JSON-safe values."}
        if len(serialized_spec.encode("utf-8")) > 2_000_000:
            return {"status": "rejected", "reason": "OpenAPI document exceeds the 2 MB review limit."}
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
        if not isinstance(security_schemes, dict) or len(security_schemes) > 100:
            return {"status": "rejected", "reason": "OpenAPI securitySchemes must be an object with at most 100 entries."}
        global_security = spec.get("security")
        if global_security is not None and not isinstance(global_security, list):
            return {"status": "rejected", "reason": "Top-level security must be an array."}

        findings: list[dict[str, Any]] = []
        endpoint_plan: list[dict[str, Any]] = []

        def add(rule: str, title: str, severity: str, description: str,
                path: str | None = None, method: str | None = None) -> None:
            # Keep both intermediate memory use and serialized findings bounded.
            if len(findings) >= 2000:
                return
            item = {"rule_id": rule, "title": title, "severity": severity,
                    "description": description}
            if path is not None:
                item["path"] = path[:300]
            if method is not None:
                item["method"] = method.upper()
            findings.append(item)

        def check_security(requirements, path: str | None = None, method: str | None = None) -> None:
            if not isinstance(requirements, list):
                add("invalid-security-requirements", "Malformed security requirements", "medium",
                    "Security requirements must be an array of requirement objects.", path, method)
                return
            if len(requirements) > 100:
                add("excessive-security-requirements", "Too many security requirement alternatives", "low",
                    "Review the unusually large number of security alternatives.", path, method)
            for requirement in requirements[:100]:
                if not isinstance(requirement, dict):
                    add("invalid-security-requirement", "Malformed security requirement entry", "medium",
                        "Each security requirement must be an object.", path, method)
                    continue
                if len(requirement) > 100:
                    add("excessive-security-scheme-references", "Too many schemes in one security requirement", "low",
                        "Review the unusually large security requirement object.", path, method)
                for scheme_name, scopes in list(requirement.items())[:100]:
                    if not isinstance(scheme_name, str) or scheme_name not in security_schemes:
                        add("undefined-security-scheme", "Security requirement references an undefined scheme", "medium",
                            "A security requirement references a scheme that is not declared in components.securitySchemes.", path, method)
                    if not isinstance(scopes, list) or any(not isinstance(scope, str) for scope in scopes):
                        add("invalid-security-scopes", "Malformed security scope list", "medium",
                            "Security requirement scopes must be an array of strings.", path, method)
                    elif not scopes and isinstance(requirement, dict) and not requirement:
                        add("anonymous-security-alternative", "Security requirement permits anonymous access", "medium",
                            "An empty security requirement object represents an anonymous alternative; verify that public access is intentional.", path, method)
                    elif isinstance(scheme_name, str) and isinstance(security_schemes.get(scheme_name), dict):
                        declared_scheme = security_schemes[scheme_name]
                        if declared_scheme.get("type") == "oauth2":
                            declared_scopes = set()
                            flows = declared_scheme.get("flows", {})
                            if isinstance(flows, dict):
                                for flow in flows.values():
                                    if isinstance(flow, dict) and isinstance(flow.get("scopes"), dict):
                                        declared_scopes.update(key for key in flow["scopes"] if isinstance(key, str))
                            for scope in scopes:
                                if isinstance(scope, str) and scope not in declared_scopes:
                                    add("undefined-oauth-scope", "Security requirement uses an undefined OAuth scope", "medium",
                                        "The operation references an OAuth scope not declared by the referenced scheme's flows.", path, method)
                        elif scopes:
                            add("scopes-on-non-oauth-scheme", "Scopes supplied for a non-OAuth security scheme", "low",
                                "Only OAuth2 and OpenID Connect security requirements use scope names; verify this requirement.", path, method)

        for scheme_name, scheme in security_schemes.items():
            if not isinstance(scheme_name, str) or not isinstance(scheme, dict):
                add("invalid-security-scheme", "Malformed security scheme definition", "medium",
                    "Each declared security scheme must be an object with a supported type.")
                continue
            scheme_type = scheme.get("type")
            if scheme_type not in {"apiKey", "http", "oauth2", "openIdConnect"}:
                add("unsupported-security-scheme-type", "Unsupported OpenAPI security scheme type", "medium",
                    "Security scheme type must be apiKey, http, oauth2, or openIdConnect.")
                continue
            if scheme_type == "apiKey":
                location = scheme.get("in")
                key_name = scheme.get("name")
                if not isinstance(key_name, str) or not key_name.strip() or len(key_name) > 128:
                    add("invalid-api-key-name", "API key scheme name is missing or invalid", "medium",
                        "API key schemes must declare a non-empty bounded parameter name.")
                if location not in {"query", "header", "cookie"}:
                    add("invalid-api-key-location", "API key scheme has an invalid location", "medium",
                        "API key schemes must use query, header, or cookie placement.")
                elif location == "query":
                    add("api-key-in-query", "API key is transported in a URL query", "high",
                        "Query-string API keys can leak through browser history, logs, referrers, and monitoring systems.")
            elif scheme_type == "http":
                http_scheme = scheme.get("scheme")
                if not isinstance(http_scheme, str) or not http_scheme.strip():
                    add("invalid-http-auth-scheme", "HTTP authentication scheme is missing", "medium",
                        "HTTP security schemes must declare a non-empty scheme name.")
                elif not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", http_scheme):
                    add("invalid-http-auth-scheme", "HTTP authentication scheme contains invalid characters", "medium",
                        "HTTP authentication scheme names must use valid token characters.")
                elif http_scheme.lower() == "basic":
                    add("http-basic-auth", "HTTP Basic authentication is declared", "medium",
                        "Prefer a modern token-based scheme and enforce TLS for every request.")
                elif http_scheme.lower() == "bearer":
                    bearer_format = scheme.get("bearerFormat")
                    if bearer_format is not None and (not isinstance(bearer_format, str) or len(bearer_format) > 80):
                        add("invalid-bearer-format", "Bearer token format hint is malformed", "low",
                            "bearerFormat should be a short descriptive string.")
                    elif not bearer_format:
                        add("unspecified-bearer-format", "Bearer token format is unspecified", "informational",
                            "Document the token format where useful; this hint does not validate token security or runtime behavior.")
            elif scheme_type == "oauth2":
                flows = scheme.get("flows")
                if not isinstance(flows, dict):
                    add("invalid-oauth-flows", "OAuth2 flow definitions are malformed", "medium",
                        "OAuth2 security schemes must declare a flows object.")
                else:
                    if len(flows) > 10:
                        add("excessive-oauth-flows", "Too many OAuth flow declarations", "low",
                            "Review the unusually large number of flow definitions.")
                    for flow_name, flow in list(flows.items())[:10]:
                        if flow_name not in {"implicit", "password", "clientCredentials", "authorizationCode"}:
                            add("unsupported-oauth-flow", "Unsupported OAuth2 flow name", "medium",
                                "The OAuth2 flow name is not defined by OpenAPI.")
                            continue
                        if not isinstance(flow, dict):
                            add("invalid-oauth-flow-definition", "Malformed OAuth2 flow definition", "medium",
                                "Each OAuth2 flow must be an object.")
                            continue
                        required_urls = {
                            "implicit": ("authorizationUrl",),
                            "password": ("tokenUrl",),
                            "clientCredentials": ("tokenUrl",),
                            "authorizationCode": ("authorizationUrl", "tokenUrl"),
                        }
                        for required_key in required_urls[flow_name]:
                            if not isinstance(flow.get(required_key), str) or not flow[required_key].strip():
                                add("missing-oauth-endpoint", "OAuth flow is missing a required endpoint", "medium",
                                    f"The {flow_name} flow requires a {required_key} URL.")
                        for endpoint_key in ("authorizationUrl", "tokenUrl", "refreshUrl"):
                            endpoint_url = flow.get(endpoint_key)
                            if endpoint_url is None:
                                continue
                            try:
                                parsed_endpoint = urlsplit(endpoint_url) if isinstance(endpoint_url, str) else None
                                valid_https = (parsed_endpoint is not None and parsed_endpoint.scheme.lower() == "https"
                                               and bool(parsed_endpoint.hostname)
                                               and not parsed_endpoint.username and not parsed_endpoint.password)
                            except ValueError:
                                valid_https = False
                            if not valid_https:
                                add("insecure-oauth-endpoint", "OAuth endpoint is invalid or not HTTPS", "high",
                                    "OAuth authorization, token, and refresh endpoints should use valid HTTPS URLs.")
                        scopes = flow.get("scopes")
                        if not isinstance(scopes, dict) or len(scopes) > 500:
                            add("invalid-oauth-scopes", "OAuth flow scopes are malformed", "medium",
                                "OAuth flow scopes must be an object with at most 500 scope definitions.")
                        elif any(not isinstance(scope_name, str) or not scope_name.strip()
                                 or len(scope_name) > 200 or not isinstance(description, str)
                                 for scope_name, description in scopes.items()):
                            add("invalid-oauth-scope-definition", "OAuth scope definition is malformed", "medium",
                                "OAuth scope names must be non-empty bounded strings and descriptions must be strings.")
                    if "implicit" in flows:
                        add("oauth-implicit-flow", "OAuth implicit flow is declared", "high",
                            "The implicit grant is deprecated for modern OAuth clients; use authorization code with PKCE.")
                    if "password" in flows:
                        add("oauth-password-flow", "OAuth resource-owner password flow is declared", "high",
                            "The password grant exposes user credentials to clients and is deprecated.")
            elif scheme_type == "openIdConnect":
                discovery_url = scheme.get("openIdConnectUrl")
                try:
                    parsed_discovery = urlsplit(discovery_url) if isinstance(discovery_url, str) else None
                except ValueError:
                    parsed_discovery = None
                if (parsed_discovery is None or parsed_discovery.scheme.lower() != "https"
                        or not parsed_discovery.hostname or parsed_discovery.username or parsed_discovery.password):
                    add("insecure-openid-discovery", "OpenID Connect discovery URL is invalid or not HTTPS", "high",
                        "OpenID Connect discovery metadata must be fetched from a valid HTTPS URL.")

        if global_security is not None:
            check_security(global_security)

        if not security_schemes:
            add("missing-security-schemes", "No API security schemes declared", "medium",
                "No components.securitySchemes are declared; verify how clients authenticate.")
        if not isinstance(spec.get("info"), dict) or not spec["info"].get("title") or not spec["info"].get("version"):
            add("incomplete-api-metadata", "API title or version is missing", "low",
                "OpenAPI info should define a title and version.")

        servers = spec.get("servers", [])
        if not isinstance(servers, list):
            return {"status": "rejected", "reason": "OpenAPI servers must be an array."}
        if len(servers) > 100:
            add("excessive-server-definitions", "Too many API server definitions", "low",
                "Only the first 100 server definitions are reviewed.")
        for server in servers[:100]:
            if not isinstance(server, dict) or not isinstance(server.get("url"), str):
                add("invalid-server-url", "API server URL is missing or invalid", "medium",
                    "Each server definition must include a URL string.")
                continue
            server_url = server["url"]
            if not server_url or len(server_url) > 2048:
                add("invalid-server-url", "API server URL is empty or too long", "medium",
                    "Server URLs must be non-empty and no longer than 2048 characters.")
                continue
            try:
                parsed = urlsplit(server_url)
                _ = parsed.port
            except ValueError:
                add("invalid-server-url", "Malformed API server URL", "medium",
                    "A declared server URL could not be parsed or contains an invalid port.")
                continue
            if parsed.username or parsed.password:
                add("server-url-credentials", "Credentials embedded in server URL", "high",
                    "Server URLs should not contain embedded credentials.")
            if parsed.scheme.lower() in {"http", "https"} and not parsed.hostname:
                add("invalid-server-url", "API server URL has no hostname", "medium",
                    "Absolute HTTP(S) server URLs must declare a valid hostname.")
            if parsed.scheme and parsed.scheme.lower() != "https":
                add("insecure-server-scheme", "API server does not use HTTPS", "high",
                    "A server URL uses a non-HTTPS scheme; verify transport protection.")
            if not parsed.scheme and server_url.startswith("//"):
                add("ambiguous-server-url", "API server uses a protocol-relative URL", "medium",
                    "Prefer an explicit HTTPS scheme or a clearly relative server URL.")
            variables = server.get("variables", {})
            if not isinstance(variables, dict) or len(variables) > 100:
                add("invalid-server-variables", "Server variables are malformed", "medium",
                    "Server variables must be an object with at most 100 entries.")
                variables = {}
            placeholders = set(re.findall(r"{([^{}]+)}", server_url))
            malformed_placeholders = "{" in re.sub(r"{[^{}]+}", "", server_url) or "}" in re.sub(r"{[^{}]+}", "", server_url)
            if malformed_placeholders:
                add("invalid-server-template", "Server URL has malformed variable syntax", "medium",
                    "Server variable placeholders must use balanced {name} syntax.")
            for variable_name in placeholders:
                variable = variables.get(variable_name)
                if not isinstance(variable, dict):
                    add("undefined-server-variable", "Server URL references an undefined variable", "medium",
                        "Every server URL template variable must have a matching server.variables entry.")
                    continue
                default = variable.get("default")
                if not isinstance(default, str) or not default:
                    add("missing-server-variable-default", "Server variable has no non-empty default", "medium",
                        "Every server variable must declare a non-empty string default.")
                enum = variable.get("enum")
                if enum is not None and (not isinstance(enum, list) or not enum
                                         or any(not isinstance(item, str) for item in enum)
                                         or (isinstance(default, str) and default not in enum)):
                    add("invalid-server-variable-enum", "Server variable enum is invalid", "medium",
                        "A server variable enum must be a non-empty string array containing its default.")
            for variable_name, variable in variables.items():
                if variable_name not in placeholders:
                    add("unused-server-variable", "Unused server variable", "low",
                        "A declared server variable is not referenced by the server URL.")
                if not isinstance(variable_name, str) or not isinstance(variable, dict):
                    add("invalid-server-variable", "Malformed server variable", "medium",
                        "Each server variable must be an object keyed by its placeholder name.")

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
                if "security" in operation and not isinstance(operation_security, list):
                    check_security(operation_security, path, method)
                elif operation_security is not None:
                    check_security(operation_security, path, method)
                if operation_security == []:
                    add("operation-security-disabled", "Operation explicitly disables security", "high",
                        "An empty security array overrides inherited security requirements.", path, method)
                elif operation_security is None and "security" not in operation and security_schemes:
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

                own_parameters = operation.get("parameters", [])
                if not isinstance(own_parameters, list):
                    own_parameters = []
                parameter_count = len(path_parameters) + len(own_parameters)
                if parameter_count > 200:
                    add("excessive-operation-parameters", "Operation declares many parameters", "low",
                        "Only the first 200 parameter declarations are included in the review plan.", path, method)
                parameters = path_parameters[:200]
                remaining_parameter_budget = max(0, 200 - len(parameters))
                if remaining_parameter_budget:
                    parameters.extend(own_parameters[:remaining_parameter_budget])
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
                        normalized_name = name.lower().replace("-", "_")
                        if location == "query" and any(token in normalized_name for token in ("token", "password", "secret", "api_key", "apikey", "authorization", "credential", "signature")):
                            add("sensitive-query-parameter", "Sensitive value is defined as a query parameter", "high",
                                "Avoid placing passwords, tokens, secrets, or API keys in URLs.", path, method)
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
