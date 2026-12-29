"""Explicit opt-in DNS-over-HTTPS intelligence for one authorized hostname.

This agent queries public DNS metadata only. It does not enumerate subdomains,
connect to resolved addresses, or follow CNAME targets.
"""
from __future__ import annotations

import ipaddress
import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from ai_hacking_agent.agents.base import BaseAgent
from ai_hacking_agent.policy.scope import normalize_host


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, new_url):
        return None


class DNSIntelligenceAgent(BaseAgent):
    name = "dns-intel"
    description = "Collects bounded public DNS record metadata for one explicitly authorized hostname."
    DNS_ENDPOINT = "https://dns.google/resolve"
    RECORD_TYPES = {"A": 1, "AAAA": 28, "CNAME": 5, "MX": 15, "NS": 2, "TXT": 16, "CAA": 257}
    MAX_RESPONSE_BYTES = 64 * 1024
    TIMEOUT_SECONDS = 5

    @staticmethod
    def _validate_name(value: Any) -> str:
        if not isinstance(value, str) or not value or len(value) > 253:
            raise ValueError("Provide one valid hostname.")
        host = normalize_host(value)
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            raise ValueError("DNS intelligence accepts hostnames, not IP addresses.")
        if "." not in host or host.endswith((".local", ".internal", ".localhost", ".test", ".invalid")):
            raise ValueError("Public DNS lookup is disabled for single-label and reserved/internal names.")
        return host

    def _fetch_json(self, name: str, record_type: str) -> dict[str, Any]:
        query = urllib.parse.urlencode({"name": name, "type": self.RECORD_TYPES[record_type]})
        request = urllib.request.Request(
            self.DNS_ENDPOINT + "?" + query,
            headers={"Accept": "application/dns-json", "User-Agent": "AI-Hacking-Agent/0.2"},
            method="GET",
        )
        opener = urllib.request.build_opener(_NoRedirect())
        with opener.open(request, timeout=self.TIMEOUT_SECONDS) as response:
            if response.status != 200:
                raise ValueError("DNS provider returned a non-success response.")
            raw = response.read(self.MAX_RESPONSE_BYTES + 1)
        if len(raw) > self.MAX_RESPONSE_BYTES:
            raise ValueError("DNS response exceeded the configured size limit.")
        payload = json.loads(raw.decode("utf-8"))
        if not isinstance(payload, dict):
            raise ValueError("DNS provider response was not an object.")
        return payload

    def run(self, task: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(task, dict):
            return {"status": "rejected", "reason": "Task must be an object."}
        if task.get("external_dns_opt_in") is not True:
            return {"status": "rejected",
                    "reason": "Set external_dns_opt_in=true to disclose this hostname to the public DNS provider."}
        try:
            target = self._validate_name(task.get("target"))
        except ValueError as exc:
            return {"status": "rejected", "reason": str(exc)}

        requested = task.get("record_types", list(self.RECORD_TYPES))
        if (not isinstance(requested, list) or not requested or len(requested) > len(self.RECORD_TYPES)
                or any(not isinstance(item, str) or item.upper() not in self.RECORD_TYPES for item in requested)):
            return {"status": "rejected", "reason": "record_types must contain 1 to 7 supported DNS types."}
        record_types = list(dict.fromkeys(item.upper() for item in requested))
        records: list[dict[str, str]] = []
        errors: list[dict[str, str]] = []
        requests = 0
        for record_type in record_types:
            requests += 1
            try:
                payload = self._fetch_json(target, record_type)
                status_code = payload.get("Status")
                if isinstance(status_code, bool) or not isinstance(status_code, int):
                    raise ValueError("DNS response omitted a valid status code.")
                if status_code not in {0, 3}:
                    errors.append({"record_type": record_type, "reason": "DNS provider returned a DNS error."})
                    continue
                answers = payload.get("Answer", [])
                if not isinstance(answers, list) or len(answers) > 100:
                    raise ValueError("DNS answer list exceeded the configured limit.")
                for answer in answers:
                    if not isinstance(answer, dict):
                        continue
                    data = answer.get("data")
                    if not isinstance(data, str):
                        continue
                    safe_data = "".join(ch for ch in data[:1024] if ch >= " " and ch != "\x7f")
                    answer_type = answer.get("type")
                    if answer_type == self.RECORD_TYPES[record_type]:
                        records.append({"name": target, "record_type": record_type, "value": safe_data})
            except (OSError, urllib.error.URLError, urllib.error.HTTPError, UnicodeError,
                    json.JSONDecodeError, ValueError):
                errors.append({"record_type": record_type, "reason": "DNS lookup failed or returned invalid bounded data."})

        return {
            "status": "completed" if not errors or records else "error",
            "target": target,
            "provider": "Google Public DNS-over-HTTPS",
            "records": records,
            "record_types_queried": record_types,
            "request_count": requests,
            "network_activity": True,
            "subdomain_enumeration": False,
            "resolved_addresses_contacted": False,
            "errors": errors,
            "note": "Only public DNS metadata for the exact authorized hostname was queried. CNAME targets were not followed. The hostname was disclosed to the selected public DNS provider.",
        }
