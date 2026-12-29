"""Offline review of a supplied HTTP response snapshot; never sends network traffic."""
from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit, urlunsplit

from ai_hacking_agent.agents.base import BaseAgent


class WebResponseReviewAgent(BaseAgent):
    name = "web-review"
    description = "Reviews supplied HTTP response headers and cookie attributes without contacting the target."

    def run(self, task: dict[str, Any]) -> dict[str, Any]:
        url = task.get("url")
        headers = task.get("headers")
        status_code = task.get("status_code")
        if not isinstance(url, str) or len(url) > 2048:
            return {"status": "rejected", "reason": "A response URL is required and must not exceed 2048 characters."}
        if status_code is not None and (isinstance(status_code, bool) or not isinstance(status_code, int)
                                        or not 100 <= status_code <= 599):
            return {"status": "rejected", "reason": "status_code must be an HTTP status integer from 100 to 599."}
        try:
            parsed = urlsplit(url)
        except ValueError:
            return {"status": "rejected", "reason": "URL is malformed."}
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
            return {"status": "rejected", "reason": "URL must be an absolute HTTP(S) URL without embedded credentials."}
        if not isinstance(headers, dict):
            return {"status": "rejected", "reason": "headers must be an object of response header names and values."}
        if len(headers) > 100:
            return {"status": "rejected", "reason": "At most 100 response headers are supported."}
        normalized: dict[str, str] = {}
        total_header_bytes = 0
        for key, value in headers.items():
            if not isinstance(key, str) or not isinstance(value, (str, int, float)):
                return {"status": "rejected", "reason": "Header names must be strings and values must be scalar text."}
            token_chars = "!#$%&'*+-.^_`|~"
            if (key != key.strip() or not key or len(key) > 128 or len(str(value)) > 8192
                    or any(not (char.isascii() and (char.isalnum() or char in token_chars)) for char in key)
                    or any((ord(char) < 32 and char != "\\t") or ord(char) == 127 for char in str(value))):
                return {"status": "rejected", "reason": "A response header name or value is malformed or exceeds its size limit."}
            total_header_bytes += len(key.encode("utf-8")) + len(str(value).encode("utf-8"))
            if total_header_bytes > 65536:
                return {"status": "rejected", "reason": "Combined response headers exceed 64 KB."}
            normalized[key.strip().lower()] = str(value).strip()

        findings: list[dict[str, Any]] = []
        is_https = parsed.scheme == "https"
        def add(rule: str, title: str, severity: str, description: str, evidence: str) -> None:
            findings.append({"rule_id": rule, "title": title, "severity": severity,
                             "description": description, "evidence": evidence})

        if is_https and "strict-transport-security" not in normalized:
            add("missing-hsts", "Strict-Transport-Security header missing", "medium",
                "HTTPS response does not advertise HTTP Strict Transport Security.",
                "strict-transport-security: absent")
        elif is_https:
            hsts_parts = [part.strip().lower() for part in normalized["strict-transport-security"].split(";")]
            max_age = next((part.split("=", 1)[1] for part in hsts_parts
                            if part.startswith("max-age=") and "=" in part), None)
            try:
                hsts_seconds = int(max_age) if max_age is not None else -1
            except ValueError:
                hsts_seconds = -1
            if hsts_seconds <= 0:
                add("hsts-invalid-max-age", "HSTS max-age is missing, invalid or disabled", "high",
                    "Strict-Transport-Security should include a positive max-age value.",
                    "strict-transport-security: max-age-invalid-or-zero")
        if "content-security-policy" not in normalized:
            add("missing-csp", "Content-Security-Policy header missing", "medium",
                "No Content Security Policy was present in the supplied response snapshot.",
                "content-security-policy: absent")
        if normalized.get("x-content-type-options", "").lower() != "nosniff":
            add("missing-nosniff", "X-Content-Type-Options is not nosniff", "low",
                "The response does not set X-Content-Type-Options to nosniff.",
                ("x-content-type-options: absent" if "x-content-type-options" not in normalized else "x-content-type-options: present-not-nosniff"))
        csp = normalized.get("content-security-policy", "").lower()
        csp_directives: dict[str, list[str]] = {}
        for directive in csp.split(";")[:100]:
            parts = directive.strip().split()
            if parts and parts[0] not in csp_directives:
                csp_directives[parts[0]] = parts[1:][:100]
        script_sources = csp_directives.get("script-src-elem", csp_directives.get("script-src", csp_directives.get("default-src", [])))
        if "*" in script_sources:
            add("csp-wildcard-script-source", "CSP permits wildcard script sources", "high",
                "A wildcard script source weakens the ability of CSP to constrain script loading.",
                "content-security-policy: wildcard-script-source")
        if "'unsafe-inline'" in script_sources:
            add("csp-unsafe-inline-script", "CSP permits inline scripts", "medium",
                "Inline script execution weakens CSP protection against script injection.",
                "content-security-policy: unsafe-inline")
        if "'unsafe-eval'" in script_sources:
            add("csp-unsafe-eval-script", "CSP permits eval-like script execution", "medium",
                "Eval-like script execution weakens CSP protection and should be avoided where possible.",
                "content-security-policy: unsafe-eval")
        if "'unsafe-inline'" in csp_directives.get("script-src-attr", []):
            add("csp-unsafe-inline-attribute", "CSP permits inline script attributes", "medium",
                "Inline event-handler attributes weaken CSP protection against script injection.",
                "content-security-policy: script-src-attr-unsafe-inline")
        if csp and "object-src" not in csp_directives and ("default-src" not in csp_directives or "*" in csp_directives["default-src"]):
            add("csp-object-src-not-explicit", "CSP does not explicitly restrict object sources", "low",
                "Consider object-src 'none' to prevent legacy plugin content from loading.",
                "content-security-policy: object-src-not-explicit")
        if csp and "base-uri" not in csp_directives:
            add("csp-base-uri-not-explicit", "CSP does not explicitly restrict base URLs", "low",
                "Consider a restrictive base-uri directive to reduce base-tag injection impact.",
                "content-security-policy: base-uri-not-explicit")
        if "frame-ancestors" not in csp_directives and "x-frame-options" not in normalized:
            add("missing-clickjacking-protection", "Clickjacking protection header missing", "low",
                "Neither CSP frame-ancestors nor X-Frame-Options was present.",
                "frame-ancestors: absent; x-frame-options: absent")
        if "x-frame-options" in normalized and normalized["x-frame-options"].strip().lower() not in {"deny", "sameorigin"}:
            add("invalid-x-frame-options", "X-Frame-Options value is not recognized", "low",
                "Use DENY or SAMEORIGIN, or define an appropriate CSP frame-ancestors policy.",
                "x-frame-options: unrecognized-value")
        if "referrer-policy" not in normalized:
            add("missing-referrer-policy", "Referrer-Policy header missing", "low",
                "The response does not define a Referrer-Policy.",
                "referrer-policy: absent")
        if "permissions-policy" not in normalized:
            add("missing-permissions-policy", "Permissions-Policy header missing", "informational",
                "The response does not define a Permissions-Policy; applicability depends on application features.",
                "permissions-policy: absent")

        raw_cookies = normalized.get("set-cookie", "")
        cookie_lines = task.get("set_cookie", [])
        if isinstance(cookie_lines, str):
            cookie_lines = [cookie_lines]
        if not isinstance(cookie_lines, list) or len(cookie_lines) > 50:
            return {"status": "rejected", "reason": "set_cookie must be a list containing at most 50 cookie lines."}
        if raw_cookies:
            cookie_lines = [*cookie_lines, raw_cookies]
        if len(cookie_lines) > 50:
            return {"status": "rejected", "reason": "At most 50 Set-Cookie entries are supported."}
        for index, cookie in enumerate(cookie_lines):
            if not isinstance(cookie, str) or len(cookie) > 4096:
                return {"status": "rejected", "reason": "Each Set-Cookie entry must be text no longer than 4096 characters."}
            if any(ord(char) < 32 or ord(char) == 127 for char in cookie):
                return {"status": "rejected", "reason": "Set-Cookie entries must not contain control characters."}
            parts = [part.strip().lower() for part in cookie.split(";")]
            attributes = set(parts[1:])
            cookie_name = cookie.split("=", 1)[0].strip()[:80] or f"cookie-{index + 1}"
            if cookie_name.lower().startswith("__secure-") and "secure" not in attributes:
                add("cookie-secure-prefix-invalid", f"Cookie {cookie_name} violates its Secure prefix", "medium",
                    "Cookies using the __Secure- prefix must include the Secure attribute.",
                    f"set-cookie name={cookie_name}; secure=false")
            if cookie_name.lower().startswith("__host-"):
                if "secure" not in attributes:
                    add("cookie-host-prefix-missing-secure", f"Cookie {cookie_name} violates its Host prefix", "high",
                        "Cookies using the __Host- prefix require Secure, Path=/, and no Domain attribute.",
                        f"set-cookie name={cookie_name}; secure=false")
                if not any(part == "path=/" for part in attributes):
                    add("cookie-host-prefix-invalid-path", f"Cookie {cookie_name} violates its Host path requirement", "high",
                        "Cookies using the __Host- prefix must set Path=/.",
                        f"set-cookie name={cookie_name}; path-root=false")
                if any(part.startswith("domain=") for part in attributes):
                    add("cookie-host-prefix-has-domain", f"Cookie {cookie_name} violates its Host domain requirement", "high",
                        "Cookies using the __Host- prefix must not set a Domain attribute.",
                        f"set-cookie name={cookie_name}; domain-present=true")
            if any(part == "samesite=none" for part in attributes) and "secure" not in attributes:
                add("cookie-samesite-none-without-secure", f"Cookie {cookie_name} uses SameSite=None without Secure", "medium",
                    "Cookies using SameSite=None must also include Secure.",
                    f"set-cookie name={cookie_name}; samesite=none; secure=false")
            if "secure" not in attributes:
                add("cookie-missing-secure", f"Cookie {cookie_name} lacks Secure", "low",
                    "A supplied Set-Cookie entry does not include the Secure attribute.",
                    f"set-cookie name={cookie_name}; secure=false")
            if "httponly" not in attributes:
                add("cookie-missing-httponly", f"Cookie {cookie_name} lacks HttpOnly", "low",
                    "A supplied Set-Cookie entry does not include the HttpOnly attribute.",
                    f"set-cookie name={cookie_name}; httponly=false")
            if not any(part.startswith("samesite=") for part in attributes):
                add("cookie-missing-samesite", f"Cookie {cookie_name} lacks SameSite", "low",
                    "A supplied Set-Cookie entry does not explicitly define SameSite.",
                    f"set-cookie name={cookie_name}; samesite=absent")

        safe_url = urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))
        return {"status": "completed", "url": safe_url, "query_redacted": bool(parsed.query),
                "status_code": status_code, "findings": findings, "headers_reviewed": len(normalized),
                "cookies_reviewed": len(cookie_lines), "network_activity": False,
                "limitations": ["Offline snapshot analysis only; no requests were sent.",
                                "Header presence does not prove a policy is correctly configured.",
                                "Cookie findings are heuristic and may need application-context review."]}
