"""Passive Certificate Transparency metadata collection.

The agent queries crt.sh only after explicit external-disclosure consent. It
never connects to discovered hosts; discovered names remain unverified assets.
"""
from __future__ import annotations

import ipaddress
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any

from ai_hacking_agent.agents.base import BaseAgent
from ai_hacking_agent.policy.scope import normalize_host


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, new_url):
        return None


class CertificateTransparencyAgent(BaseAgent):
    name = "ct-intel"
    description = "Collects bounded passive certificate-transparency metadata for one scope-approved domain."
    CT_ENDPOINT = "https://crt.sh/"
    MAX_RESPONSE_BYTES = 2 * 1024 * 1024
    MAX_CERTIFICATES = 500
    MAX_NAMES = 1000
    TIMEOUT_SECONDS = 8
    _LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

    @classmethod
    def _validate_domain(cls, value: Any) -> str:
        if not isinstance(value, str) or not value or len(value) > 253:
            raise ValueError("Provide one valid base domain.")
        host = normalize_host(value)
        if host.startswith("*.") or "*" in host or "/" in host or ":" in host:
            raise ValueError("Provide an exact base domain, not a wildcard or URL.")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            raise ValueError("Certificate Transparency lookup accepts domains, not IP addresses.")
        if "." not in host or host.endswith((".local", ".internal", ".localhost", ".test", ".invalid")):
            raise ValueError("Public CT lookup is disabled for single-label and reserved/internal names.")
        labels = host.split(".")
        if len(host) > 253 or any(not cls._LABEL.fullmatch(label) for label in labels):
            raise ValueError("Domain contains invalid DNS labels.")
        return host

    def _fetch_json(self, domain: str) -> list[dict[str, Any]]:
        # crt.sh wildcard query is limited to the exact supplied DNS suffix.
        query = urllib.parse.urlencode({"q": f"%.{domain}", "output": "json"})
        request = urllib.request.Request(
            self.CT_ENDPOINT + "?" + query,
            headers={"Accept": "application/json", "User-Agent": "AI-Hacking-Agent/0.2"},
            method="GET",
        )
        opener = urllib.request.build_opener(_NoRedirect())
        with opener.open(request, timeout=self.TIMEOUT_SECONDS) as response:
            if response.status != 200:
                raise ValueError("CT provider returned a non-success response.")
            raw = response.read(self.MAX_RESPONSE_BYTES + 1)
        if len(raw) > self.MAX_RESPONSE_BYTES:
            raise ValueError("CT response exceeded the configured size limit.")
        payload = json.loads(raw.decode("utf-8"))
        if not isinstance(payload, list):
            raise ValueError("CT provider response was not a JSON array.")
        if len(payload) > self.MAX_CERTIFICATES:
            raise ValueError("CT response exceeded the certificate count limit.")
        return [item for item in payload if isinstance(item, dict)]

    @classmethod
    def _normalize_names(cls, value: Any, base_domain: str) -> list[str]:
        if not isinstance(value, str):
            return []
        found: list[str] = []
        for raw in value.splitlines():
            candidate = raw.strip().lower().rstrip(".")
            if candidate.startswith("*."):
                candidate = candidate[2:]
            if not candidate or len(candidate) > 253 or "*" in candidate:
                continue
            try:
                candidate = normalize_host(candidate)
                ipaddress.ip_address(candidate)
                continue
            except ValueError:
                pass
            if candidate == base_domain or candidate.endswith("." + base_domain):
                labels = candidate.split(".")
                if all(cls._LABEL.fullmatch(label) for label in labels):
                    found.append(candidate)
        return found

    @staticmethod
    def _safe_text(value: Any, limit: int = 256) -> str | None:
        if not isinstance(value, str):
            return None
        cleaned = "".join(ch for ch in value if ch >= " " and ch != "\x7f").strip()
        return cleaned[:limit] or None

    def run(self, task: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(task, dict):
            return {"status": "rejected", "reason": "Task must be an object."}
        if task.get("external_ct_opt_in") is not True:
            return {
                "status": "rejected",
                "reason": "Set external_ct_opt_in=true to disclose this domain to the public CT provider.",
            }
        try:
            domain = self._validate_domain(task.get("target"))
        except ValueError as exc:
            return {"status": "rejected", "reason": str(exc)}

        try:
            certificates = self._fetch_json(domain)
        except (OSError, urllib.error.URLError, urllib.error.HTTPError,
                UnicodeError, json.JSONDecodeError, ValueError):
            return {
                "status": "error",
                "target": domain,
                "provider": "crt.sh",
                "certificates": [],
                "discovered_names": [],
                "reason": "CT lookup failed or returned invalid bounded data.",
                "network_activity": True,
            }

        observed_at = datetime.now(timezone.utc).isoformat()
        certificate_rows: list[dict[str, Any]] = []
        name_sources: dict[str, dict[str, Any]] = {}
        for item in certificates:
            cert_id = item.get("id")
            if isinstance(cert_id, bool) or not isinstance(cert_id, (str, int)):
                continue
            cert_id = str(cert_id)[:40]
            names = self._normalize_names(item.get("name_value"), domain)
            if not names:
                names = self._normalize_names(item.get("common_name"), domain)
            safe_names = names[:self.MAX_NAMES]
            if len(certificate_rows) < self.MAX_CERTIFICATES:
                certificate_rows.append({
                    "certificate_id": cert_id,
                    "issuer_name": self._safe_text(item.get("issuer_name")),
                    "common_name": self._safe_text(item.get("common_name")),
                    "not_before": self._safe_text(item.get("not_before"), 80),
                    "not_after": self._safe_text(item.get("not_after"), 80),
                    "entry_timestamp": self._safe_text(item.get("entry_timestamp"), 80),
                    "names": safe_names[:100],
                    "source": "https://crt.sh/",
                    "observed_at": observed_at,
                })
            for name in safe_names:
                if name not in name_sources and len(name_sources) < self.MAX_NAMES:
                    name_sources[name] = {
                        "hostname": name,
                        "source": "crt.sh",
                        "source_url": "https://crt.sh/",
                        "certificate_id": cert_id,
                        "observed_at": observed_at,
                        "scope_status": "unverified",
                        "authorized": False,
                    }

        return {
            "status": "completed",
            "target": domain,
            "provider": "crt.sh",
            "query_type": "exact-domain-suffix",
            "certificates": certificate_rows,
            "discovered_names": list(name_sources.values()),
            "certificate_count": len(certificate_rows),
            "discovered_name_count": len(name_sources),
            "network_activity": True,
            "active_probing": False,
            "discovered_hosts_contacted": False,
            "authorization_note": "The supplied base domain passed the orchestrator scope gate. Every discovered hostname is unverified and must independently pass scope authorization before any later use.",
            "privacy_note": "The exact base domain was disclosed to the public CT provider after explicit opt-in.",
        }
