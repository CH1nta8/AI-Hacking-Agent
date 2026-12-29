"""Minimal live HTTP metadata check for explicitly authorized exact hosts.

Only one HEAD request is sent. DNS results are pinned to a globally routable IP,
redirects are never followed, and request methods/bodies/headers are not user-controlled.
"""
from __future__ import annotations
import http.client
import ipaddress
import socket
import ssl
from urllib.parse import urlsplit
from typing import Any
from ai_hacking_agent.agents.base import BaseAgent
from ai_hacking_agent.agents.web_review import WebResponseReviewAgent

class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, hostname: str, address: str, port: int, timeout: int):
        super().__init__(hostname, port=port, timeout=timeout, context=ssl.create_default_context())
        self._address = address
    def connect(self):
        sock = socket.create_connection((self._address, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)

class LiveWebAssessmentAgent(BaseAgent):
    name = "live-web"
    description = "Performs one bounded HEAD metadata request against an exact authorized hostname."
    def run(self, task: dict[str, Any]) -> dict[str, Any]:
        url, target = task.get("url"), task.get("target")
        if not isinstance(url, str) or len(url) > 2048 or not isinstance(target, str):
            return {"status": "rejected", "reason": "Provide a bounded URL and authorized target."}
        try: parsed = urlsplit(url)
        except ValueError: return {"status": "rejected", "reason": "Malformed URL."}
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
            return {"status": "rejected", "reason": "URL must be HTTP(S), without credentials or fragments."}
        host = parsed.hostname.rstrip(".").lower()
        if host != target.rstrip(".").lower():
            return {"status": "rejected", "reason": "URL hostname must exactly match the scope-checked target."}
        try: port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except ValueError: return {"status": "rejected", "reason": "Invalid URL port."}
        if port not in {80, 443} or (parsed.scheme == "https" and port != 443) or (parsed.scheme == "http" and port != 80):
            return {"status": "rejected", "reason": "Only standard HTTP/HTTPS ports are allowed."}
        try:
            records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            addresses = list(dict.fromkeys(record[4][0] for record in records))
            if not addresses or any(not ipaddress.ip_address(address).is_global for address in addresses):
                return {"status": "blocked", "reason": "Target resolves to a non-public or unsupported address."}
            address = addresses[0]
            path = parsed.path or "/"
            if parsed.query: path += "?" + parsed.query
            if len(path) > 1024: return {"status": "rejected", "reason": "URL path is too long."}
            if parsed.scheme == "https":
                connection = _PinnedHTTPSConnection(host, address, port, 5)
            else:
                connection = http.client.HTTPConnection(address, port=port, timeout=5)
            try:
                headers = {"Host": parsed.netloc, "User-Agent": "AI-Hacking-Agent/0.2 (authorized HEAD check)"}
                connection.request("HEAD", path, headers=headers)
                response = connection.getresponse()
                response_headers = response.getheaders()[:100]
                status = response.status
            finally:
                connection.close()
        except (OSError, socket.gaierror, ssl.SSLError, http.client.HTTPException, ValueError):
            return {"status": "error", "reason": "The bounded HEAD request failed; no response body was requested."}
        normalized = {}
        cookies = []
        for key, value in response_headers:
            if key.lower() == "set-cookie": cookies.append(value[:4096])
            elif key.lower() not in normalized: normalized[key.lower()] = value[:8192]
        review = WebResponseReviewAgent().run({"url": url, "headers": normalized, "set_cookie": cookies})
        return {"status": "completed", "url": url, "http_status": status, "method": "HEAD",
                "headers": normalized, "findings": review.get("findings", []),
                "redirect_followed": False, "response_body_read": False,
                "network_activity": True, "resolved_address": address,
                "limitations": ["One HEAD request only; no crawling, fuzzing, authentication or exploit attempts.",
                                "Redirects are reported but never followed.",
                                "A header warning is not proof of an exploitable vulnerability."]}
