"""Privacy-minimized passive RDAP domain registration intelligence.

Queries rdap.org only after explicit external-disclosure consent. The agent
extracts a small allowlist of registration metadata and never contacts hosts.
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


class _HTTPSRedirectsOnly(urllib.request.HTTPRedirectHandler):
    """Permit bounded HTTPS redirects only; never downgrade to HTTP."""

    def __init__(self) -> None:
        super().__init__()
        self.redirects = 0

    def redirect_request(self, request, fp, code, message, headers, new_url):
        self.redirects += 1
        parsed = urllib.parse.urlsplit(new_url)
        if self.redirects > 5 or parsed.scheme != "https" or not parsed.hostname:
            return None
        if parsed.username or parsed.password:
            return None
        return super().redirect_request(request, fp, code, message, headers, new_url)


class RDAPIntelligenceAgent(BaseAgent):
    name = "rdap-intel"
    description = "Collects privacy-minimized passive domain registration metadata from RDAP."
    ENDPOINT = "https://rdap.org/domain/"
    MAX_RESPONSE_BYTES = 1024 * 1024
    TIMEOUT_SECONDS = 8
    MAX_NAMESERVERS = 50
    MAX_STATUSES = 50
    _LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

    @classmethod
    def _validate_domain(cls, value: Any) -> str:
        if not isinstance(value, str) or not value or len(value) > 253:
            raise ValueError("Provide one valid domain.")
        if "://" in value or "/" in value or value.strip().startswith("*."):
            raise ValueError("Provide an exact domain, not a wildcard or URL.")
        host = normalize_host(value)
        if "*" in host or "/" in host or ":" in host:
            raise ValueError("Provide an exact domain, not a wildcard or URL.")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            raise ValueError("RDAP lookup accepts domain names, not IP addresses.")
        if "." not in host or host.endswith((".local", ".internal", ".localhost", ".test", ".invalid")):
            raise ValueError("Public RDAP lookup is disabled for single-label and reserved/internal names.")
        if any(not cls._LABEL.fullmatch(label) for label in host.split(".")):
            raise ValueError("Domain contains invalid DNS labels.")
        return host

    def _fetch_json(self, domain: str) -> dict[str, Any]:
        url = self.ENDPOINT + urllib.parse.quote(domain, safe="")
        request = urllib.request.Request(
            url,
            headers={"Accept": "application/rdap+json, application/json", "User-Agent": "AI-Hacking-Agent/0.2"},
            method="GET",
        )
        opener = urllib.request.build_opener(_HTTPSRedirectsOnly())
        with opener.open(request, timeout=self.TIMEOUT_SECONDS) as response:
            if response.status != 200:
                raise ValueError("RDAP provider returned a non-success response.")
            final_url = urllib.parse.urlsplit(response.geturl())
            if final_url.scheme != "https":
                raise ValueError("RDAP provider redirected to a non-HTTPS endpoint.")
            raw = response.read(self.MAX_RESPONSE_BYTES + 1)
        if len(raw) > self.MAX_RESPONSE_BYTES:
            raise ValueError("RDAP response exceeded the configured size limit.")
        payload = json.loads(raw.decode("utf-8"))
        if not isinstance(payload, dict):
            raise ValueError("RDAP response was not a JSON object.")
        return payload

    @staticmethod
    def _clean(value: Any, limit: int = 256) -> str | None:
        if not isinstance(value, str):
            return None
        cleaned = "".join(ch for ch in value if ch >= " " and ch != "\x7f").strip()
        return cleaned[:limit] or None

    @classmethod
    def _registrar_name(cls, entities: Any) -> str | None:
        if not isinstance(entities, list):
            return None
        for entity in entities[:100]:
            if not isinstance(entity, dict):
                continue
            roles = entity.get("roles", [])
            if not isinstance(roles, list) or "registrar" not in roles:
                continue
            vcard = entity.get("vcardArray")
            if isinstance(vcard, list) and len(vcard) > 1 and isinstance(vcard[1], list):
                for entry in vcard[1][:100]:
                    if isinstance(entry, list) and len(entry) >= 4 and entry[0] in {"fn", "org"}:
                        value = entry[3]
                        if isinstance(value, list):
                            value = " ".join(str(part) for part in value[:5])
                        cleaned = cls._clean(value)
                        if cleaned:
                            return cleaned
            return cls._clean(entity.get("handle"))
        return None

    @classmethod
    def _events(cls, raw_events: Any) -> dict[str, str]:
        result: dict[str, str] = {}
        if not isinstance(raw_events, list):
            return result
        mapping = {
            "registration": "registration_date",
            "expiration": "expiration_date",
            "last changed": "last_changed",
            "last update of rdap database": "rdap_updated_at",
        }
        for event in raw_events[:100]:
            if not isinstance(event, dict):
                continue
            action = event.get("eventAction")
            date = cls._clean(event.get("eventDate"), 80)
            key = mapping.get(action.lower()) if isinstance(action, str) else None
            if key and date and key not in result:
                result[key] = date
        return result

    @classmethod
    def _nameservers(cls, raw: Any) -> list[str]:
        output: list[str] = []
        seen: set[str] = set()
        if not isinstance(raw, list):
            return output
        for item in raw[:cls.MAX_NAMESERVERS]:
            if not isinstance(item, dict):
                continue
            name = item.get("ldhName")
            if not isinstance(name, str):
                continue
            name = name.strip().lower().rstrip(".")
            if len(name) > 253 or not name or "*" in name:
                continue
            if any(not cls._LABEL.fullmatch(label) for label in name.split(".")):
                continue
            if name not in seen:
                seen.add(name)
                output.append(name)
        return output

    def run(self, task: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(task, dict):
            return {"status": "rejected", "reason": "Task must be an object."}
        if task.get("external_rdap_opt_in") is not True:
            return {
                "status": "rejected",
                "reason": "Set external_rdap_opt_in=true to disclose this domain to the public RDAP service.",
            }
        try:
            domain = self._validate_domain(task.get("target"))
        except ValueError as exc:
            return {"status": "rejected", "reason": str(exc)}

        try:
            data = self._fetch_json(domain)
        except (OSError, urllib.error.URLError, urllib.error.HTTPError,
                UnicodeError, json.JSONDecodeError, ValueError):
            return {
                "status": "error", "target": domain, "provider": "rdap.org",
                "reason": "RDAP lookup failed or returned invalid bounded data.",
                "network_activity": True,
            }

        observed_at = datetime.now(timezone.utc).isoformat()
        result: dict[str, Any] = {
            "status": "completed",
            "target": domain,
            "provider": "rdap.org",
            "rdap_object_class": self._clean(data.get("objectClassName"), 80),
            "handle": self._clean(data.get("handle"), 120),
            "ldh_name": self._clean(data.get("ldhName"), 253),
            "unicode_name": self._clean(data.get("unicodeName"), 253),
            "registrar": self._registrar_name(data.get("entities")),
            "nameservers": self._nameservers(data.get("nameservers")),
            "domain_status": [
                self._clean(item, 120) for item in data.get("status", [])[:self.MAX_STATUSES]
                if isinstance(item, str)
            ] if isinstance(data.get("status"), list) else [],
            "source": "https://rdap.org/",
            "observed_at": observed_at,
            "network_activity": True,
            "target_hosts_contacted": False,
            "privacy_note": "Contact, postal-address, email, phone, and raw vCard data are intentionally excluded.",
        }
        result.update(self._events(data.get("events")))
        secure_dns = data.get("secureDNS")
        if isinstance(secure_dns, dict):
            result["dnssec_delegation_signed"] = secure_dns.get("delegationSigned") if isinstance(
                secure_dns.get("delegationSigned"), bool) else None
        return result
