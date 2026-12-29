"""Bounded live HTTP metadata checks for explicitly authorized exact hosts.

Accepts at most ten caller-supplied paths and sends HEAD requests only. DNS
results are pinned to a globally routable IP; redirects are never followed.
"""
from __future__ import annotations

import http.client
import ipaddress
import re
import socket
import ssl
from typing import Any
from urllib.parse import unquote, urlsplit

from ai_hacking_agent.agents.base import BaseAgent
from ai_hacking_agent.agents.web_review import WebResponseReviewAgent


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, hostname: str, address: str, port: int, timeout: int):
        super().__init__(hostname, port=port, timeout=timeout,
                         context=ssl.create_default_context())
        self._address = address

    def connect(self):
        sock = socket.create_connection((self._address, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


class LiveWebAssessmentAgent(BaseAgent):
    name = "live-web"
    description = "Performs bounded HEAD metadata checks on caller-supplied paths for an exact authorized hostname."
    MAX_REQUESTS = 10
    TIMEOUT_SECONDS = 5

    @staticmethod
    def _validate_path(value: Any) -> str | None:
        if (not isinstance(value, str) or not value.startswith("/")
                or value.startswith("//") or len(value) > 1024
                or "\\" in value or "?" in value or "#" in value
                or any(ord(char) < 32 or ord(char) == 127 for char in value)):
            return None
        if re.search(r"%(?![0-9a-fA-F]{2})", value):
            return None
        lowered = value.lower()
        if any(token in lowered for token in ("%2f", "%5c", "%0a", "%0d", "%7f", "%25")):
            return None
        try:
            parsed = urlsplit(value)
        except ValueError:
            return None
        if parsed.scheme or parsed.netloc or parsed.query or parsed.fragment:
            return None
        decoded_segments = [segment for segment in unquote(parsed.path).split("/")
                            if segment]
        if any(segment in {".", ".."} or "\\" in segment
               or any(ord(char) < 32 or ord(char) == 127 for char in segment)
               for segment in decoded_segments):
            return None
        return value or "/"

    @staticmethod
    def _normalize_headers(response_headers: list[tuple[str, str]]) -> tuple[dict[str, str], list[str]]:
        normalized: dict[str, str] = {}
        cookies: list[str] = []
        for key, value in response_headers[:100]:
            if key.lower() == "set-cookie":
                cookies.append(value[:4096])
            elif key.lower() not in normalized:
                normalized[key.lower()] = value[:8192]
        return normalized, cookies

    def run(self, task: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(task, dict):
            return {"status": "rejected", "reason": "Task must be an object."}
        url, target = task.get("url"), task.get("target")
        if not isinstance(url, str) or len(url) > 2048 or not isinstance(target, str):
            return {"status": "rejected", "reason": "Provide a bounded URL and authorized target."}
        try:
            parsed = urlsplit(url)
        except ValueError:
            return {"status": "rejected", "reason": "Malformed URL."}
        if (parsed.scheme not in {"http", "https"} or not parsed.hostname
                or parsed.username or parsed.password or parsed.fragment or parsed.query):
            return {"status": "rejected", "reason": "URL must be HTTP(S), without credentials, query strings or fragments."}
        host = parsed.hostname.rstrip(".").lower()
        if host != target.rstrip(".").lower():
            return {"status": "rejected", "reason": "URL hostname must exactly match the scope-checked target."}
        try:
            explicit_port = parsed.port
            port = explicit_port if explicit_port is not None else (443 if parsed.scheme == "https" else 80)
        except ValueError:
            return {"status": "rejected", "reason": "Invalid URL port."}
        if port not in {80, 443} or (parsed.scheme == "https" and port != 443) or (parsed.scheme == "http" and port != 80):
            return {"status": "rejected", "reason": "Only standard HTTP/HTTPS ports are allowed."}

        requested_paths = task.get("paths")
        if requested_paths is None:
            default_path = self._validate_path(parsed.path or "/")
            if default_path is None:
                return {"status": "rejected", "reason": "URL path contains unsafe or ambiguous path encoding."}
            paths = [default_path]
        else:
            if not isinstance(requested_paths, list) or not 1 <= len(requested_paths) <= self.MAX_REQUESTS:
                return {"status": "rejected", "reason": f"paths must contain 1 to {self.MAX_REQUESTS} entries."}
            paths = []
            for item in requested_paths:
                safe_path = self._validate_path(item)
                if safe_path is None:
                    return {"status": "rejected", "reason": "Each path must be a relative absolute-path beginning with /; URLs, queries, fragments and control characters are not accepted."}
                if safe_path not in paths:
                    paths.append(safe_path)
            if not paths:
                return {"status": "rejected", "reason": "At least one unique path is required."}

        try:
            records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            addresses = list(dict.fromkeys(record[4][0] for record in records))
            if not addresses or len(addresses) > 32 or any(not ipaddress.ip_address(address).is_global for address in addresses):
                return {"status": "blocked", "reason": "Target resolves to a non-public, excessive or unsupported address set."}
            address = addresses[0]
        except (OSError, socket.gaierror, ValueError):
            return {"status": "error", "reason": "Target DNS resolution failed safely."}

        endpoint_results: list[dict[str, Any]] = []
        all_findings: list[dict[str, Any]] = []
        for path in paths:
            connection = None
            try:
                if parsed.scheme == "https":
                    connection = _PinnedHTTPSConnection(host, address, port, self.TIMEOUT_SECONDS)
                else:
                    connection = http.client.HTTPConnection(address, port=port, timeout=self.TIMEOUT_SECONDS)
                headers = {
                    "Host": parsed.netloc,
                    "User-Agent": "AI-Hacking-Agent/0.2 (authorized HEAD check)",
                }
                connection.request("HEAD", path, headers=headers)
                response = connection.getresponse()
                status = response.status
                response_headers, cookies = self._normalize_headers(response.getheaders())
                review = WebResponseReviewAgent().run({
                    "url": f"{parsed.scheme}://{parsed.netloc}{path}",
                    "headers": response_headers,
                    "set_cookie": cookies,
                })
                findings = review.get("findings", [])
                for finding in findings:
                    all_findings.append({**finding, "endpoint_path": path})
                endpoint_results.append({
                    "path": path, "http_status": status, "headers": response_headers,
                    "findings": findings, "redirect_response": 300 <= status < 400,
                    "response_body_read": False,
                })
            except (OSError, socket.gaierror, ssl.SSLError, http.client.HTTPException, ValueError):
                endpoint_results.append({
                    "path": path, "status": "error",
                    "reason": "The bounded HEAD request failed; no response body was requested.",
                    "response_body_read": False,
                })
            finally:
                if connection is not None:
                    connection.close()

        successful = [item for item in endpoint_results if "http_status" in item]
        if not successful:
            return {
                "status": "error", "method": "HEAD", "request_count": len(paths),
                "endpoints": endpoint_results, "network_activity": True,
                "reason": "All bounded HEAD requests failed.",
            }
        primary = successful[0]
        return {
            "status": "completed", "url": url, "http_status": primary["http_status"],
            "method": "HEAD", "headers": primary["headers"], "findings": all_findings,
            "endpoints": endpoint_results, "request_count": len(paths),
            "redirect_followed": False, "response_body_read": False,
            "network_activity": True, "resolved_address": address,
            "limitations": [
                "At most ten caller-supplied paths are checked with HEAD; no crawling or path guessing occurs.",
                "Redirects are reported but never followed; response bodies are not read.",
                "No authentication, fuzzing, exploit attempts or comprehensive API tests are performed.",
                "Header warnings are leads, not proof of exploitable vulnerabilities.",
            ],
        }
