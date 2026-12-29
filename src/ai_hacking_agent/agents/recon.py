"""Offline, provenance-aware passive asset intelligence.

Consumes user-supplied inventories and exported CT/DNS observations. It does not
query DNS, certificate-transparency services, WHOIS/RDAP or target systems.
"""
from __future__ import annotations

import ipaddress
from datetime import datetime
from typing import Any

from ai_hacking_agent.agents.base import BaseAgent
from ai_hacking_agent.policy.scope import normalize_host


class PassiveReconAgent(BaseAgent):
    name = "passive-recon"
    description = "Builds a provenance-aware asset inventory from supplied inventory, CT and DNS exports."

    MAX_ITEMS = 5000
    MAX_TEXT = 2048

    @staticmethod
    def _timestamp(value: Any) -> str | None:
        if value is None or value == "":
            return None
        if not isinstance(value, str) or len(value) > 80:
            raise ValueError("observed_at must be an ISO-8601 timestamp string.")
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("observed_at must be a valid ISO-8601 timestamp.") from exc
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError("observed_at must include a timezone.")
        return parsed.isoformat()

    @staticmethod
    def _asset_type(host: str) -> str:
        try:
            return "ipv4" if ipaddress.ip_address(host).version == 4 else "ipv6"
        except ValueError:
            return "domain"

    def run(self, task: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(task, dict):
            return {"status": "rejected", "reason": "task must be an object"}

        raw_assets = task.get("assets", [])
        observations = task.get("observations", [])
        ct_records = task.get("certificate_transparency", [])
        dns_records = task.get("dns_records", [])
        for label, values in (("assets", raw_assets), ("observations", observations),
                              ("certificate_transparency", ct_records), ("dns_records", dns_records)):
            if not isinstance(values, list) or len(values) > self.MAX_ITEMS:
                return {"status": "rejected", "reason": f"{label} must be a list containing at most {self.MAX_ITEMS} entries"}

        collected: dict[str, dict[str, Any]] = {}
        rejected: list[str] = []
        relationships: list[dict[str, str]] = []
        dns_evidence: list[dict[str, str]] = []

        def add_asset(raw: Any, source_default: str = "user-inventory",
                      observed_default: Any = None, confidence_default: Any = 1.0,
                      observation_type: str = "inventory", value: Any = None) -> None:
            if isinstance(raw, dict):
                item = raw
                candidate = item.get("asset", item.get("hostname", item.get("domain", item.get("name"))))
                source = item.get("source", source_default)
                observed = item.get("observed_at", observed_default)
                confidence = item.get("confidence", confidence_default)
                kind = item.get("observation_type", item.get("type", observation_type))
                observed_value = item.get("value", value)
            else:
                candidate, source, observed, confidence, kind, observed_value = (
                    raw, source_default, observed_default, confidence_default, observation_type, value)
            if not isinstance(candidate, str) or not candidate.strip() or len(candidate) > self.MAX_TEXT:
                raise ValueError("Asset names must be non-empty strings no longer than 2048 characters.")
            if not isinstance(source, str) or not source.strip() or len(source) > 120:
                raise ValueError("Each observation requires a bounded source label.")
            if not isinstance(kind, str) or not kind.strip() or len(kind) > 80:
                raise ValueError("Observation type must be bounded text.")
            if isinstance(confidence, bool) or not isinstance(confidence, (int, float)) or not 0 <= confidence <= 1:
                raise ValueError("Confidence must be a number between 0 and 1.")
            timestamp = self._timestamp(observed)
            host = normalize_host(candidate.removeprefix("*."))
            asset_type = self._asset_type(host)
            entry = collected.setdefault(host, {
                "asset": host, "type": asset_type, "role": "ip-address" if asset_type != "domain" else "domain",
                "labels": host.split(".") if asset_type == "domain" else [],
                "service_hints": [], "sources": [], "observations": [],
                "confidence": float(confidence), "first_seen": timestamp, "last_seen": timestamp,
            })
            entry["confidence"] = max(entry["confidence"], float(confidence))
            if source not in entry["sources"]:
                entry["sources"].append(source)
            observation = {"source": source, "type": kind.strip(), "confidence": float(confidence)}
            if timestamp:
                observation["observed_at"] = timestamp
                entry["first_seen"] = min(filter(None, [entry["first_seen"], timestamp]), default=timestamp)
                entry["last_seen"] = max(filter(None, [entry["last_seen"], timestamp]), default=timestamp)
            if observed_value is not None:
                if not isinstance(observed_value, (str, int, float)) or len(str(observed_value)) > self.MAX_TEXT:
                    raise ValueError("Observation value must be bounded scalar text.")
                observation["value"] = str(observed_value)
            if observation not in entry["observations"] and len(entry["observations"]) < 100:
                entry["observations"].append(observation)

        try:
            for item in raw_assets:
                try:
                    add_asset(item)
                except (ValueError, TypeError):
                    rejected.append(item[:200] if isinstance(item, str) else "[invalid asset entry]")
            for item in observations:
                if not isinstance(item, dict):
                    raise ValueError("observations entries must be objects.")
                add_asset(item, source_default="supplied-observation", observation_type="observation")

            # crt.sh-style exported JSON is accepted as input; no CT service is contacted.
            for record in ct_records:
                if not isinstance(record, dict):
                    raise ValueError("certificate_transparency entries must be objects.")
                source_name = record.get("name_value", record.get("common_name", ""))
                if not isinstance(source_name, str) or len(source_name) > self.MAX_TEXT:
                    continue
                timestamp = record.get("entry_timestamp")
                for name in source_name.splitlines():
                    name = name.strip().lower()
                    if not name:
                        continue
                    wildcard = name.startswith("*.")
                    add_asset(name, source_default="certificate-transparency-export",
                              observed_default=timestamp, confidence_default=0.85,
                              observation_type="certificate-name")
                    host = normalize_host(name.removeprefix("*."))
                    if wildcard:
                        collected[host]["observations"][-1]["wildcard_certificate_name"] = True

            allowed_dns_types = {"A", "AAAA", "CNAME", "NS", "MX", "TXT", "CAA", "PTR", "SRV"}
            for record in dns_records:
                if not isinstance(record, dict):
                    raise ValueError("dns_records entries must be objects.")
                name = record.get("name", record.get("hostname"))
                record_type = record.get("record_type", record.get("type", ""))
                value = record.get("value", "")
                if not isinstance(record_type, str) or record_type.upper() not in allowed_dns_types:
                    raise ValueError("DNS record type is not supported.")
                add_asset({"asset": name, "source": record.get("source", "dns-export"),
                           "observed_at": record.get("observed_at"), "confidence": record.get("confidence", 0.9),
                           "observation_type": "dns-" + record_type.upper(), "value": value})
                host = normalize_host(name)
                dns_evidence.append({"name": host, "record_type": record_type.upper(),
                                     "value": str(value)[:self.MAX_TEXT]})
                if record_type.upper() in {"CNAME", "NS", "MX", "PTR"} and isinstance(value, str):
                    try:
                        related = normalize_host(value.split()[-1].rstrip("."))
                        add_asset({"asset": related, "source": record.get("source", "dns-export"),
                                   "observed_at": record.get("observed_at"), "confidence": record.get("confidence", 0.9),
                                   "observation_type": "dns-related-target"})
                        relationships.append({"source": host, "relation": record_type.upper().lower(),
                                               "target": related})
                    except ValueError:
                        pass
        except (ValueError, TypeError) as exc:
            return {"status": "rejected", "reason": str(exc)}

        details = list(collected.values())
        for item in details:
            host, kind = item["asset"], item["type"]
            if kind == "domain":
                labels = host.split(".")
                first = labels[0].lower()
                if first in {"api", "graphql", "rest"}:
                    item["service_hints"].append("api-surface")
                if first in {"dev", "test", "stage", "staging", "uat", "qa"}:
                    item["service_hints"].append("non-production-name")
                if first in {"admin", "manage", "portal", "dashboard"}:
                    item["service_hints"].append("administrative-surface")
                if first in {"vpn", "remote", "gateway", "bastion"}:
                    item["service_hints"].append("remote-access-surface")
                if len(labels) > 2:
                    item["role"] = "subdomain"
                    item["parent_candidate"] = ".".join(labels[-2:])
                    relationships.append({"source": host, "relation": "lexical-parent-candidate",
                                          "target": item["parent_candidate"]})
                else:
                    item["role"] = "domain"
            item["sources"].sort()
        domains = [x for x in details if x["type"] == "domain"]
        return {
            "status": "completed", "mode": "offline-provenance-aware-recon",
            "assets": list(collected), "asset_details": details, "relationships": relationships[:10000],
            "dns_evidence": dns_evidence[:self.MAX_ITEMS], "rejected": rejected,
            "summary": {
                "total": len(details), "domains": len(domains),
                "ip_addresses": len(details) - len(domains),
                "subdomains": sum(x["role"] == "subdomain" for x in domains),
                "service_hints": sum(bool(x["service_hints"]) for x in domains),
                "sources": len({source for item in details for source in item["sources"]}),
                "observations": sum(len(item["observations"]) for item in details),
                "dns_records": len(dns_evidence),
            },
            "network_activity": False,
            "limitations": [
                "All intelligence comes from supplied inventories or exported CT/DNS records; no external source was queried.",
                "Certificate names, DNS observations and lexical parent candidates are leads, not proof of current ownership or reachability.",
                "Confidence values describe input provenance only; they are not vulnerability likelihood scores.",
                "A public-suffix database is not bundled, so parent candidates are lexical hints and may not be registrable domains.",
            ],
        }
