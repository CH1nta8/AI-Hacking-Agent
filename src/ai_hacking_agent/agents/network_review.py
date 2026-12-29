"""Bounded offline review of Nmap XML exports; never initiates network connections."""
from __future__ import annotations

import ipaddress
import xml.etree.ElementTree as ET
from typing import Any

from ai_hacking_agent.agents.base import BaseAgent


class NetworkReviewAgent(BaseAgent):
    name = "network-review"
    description = "Reviews supplied Nmap XML for exposed services without scanning."
    MAX_XML_BYTES = 2_000_000
    MAX_HOSTS = 5_000
    MAX_PORTS = 50_000

    RISKY_PORTS = {
        21: ("FTP service may be exposed", "medium"),
        23: ("Telnet service may be exposed", "high"),
        445: ("SMB service may be exposed", "medium"),
        3389: ("RDP service may be exposed", "medium"),
        5900: ("VNC service may be exposed", "medium"),
        2375: ("Docker API port may be exposed", "high"),
        9200: ("Elasticsearch API port may be exposed", "medium"),
    }

    @staticmethod
    def _safe_text(value: Any, limit: int = 80) -> str | None:
        if not isinstance(value, str):
            return None
        cleaned = "".join(char for char in value if char.isprintable()).strip()
        return cleaned[:limit] or None

    def run(self, task: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(task, dict):
            return {"status": "rejected", "reason": "Task must be an object."}
        raw = task.get("xml")
        if not isinstance(raw, str) or not raw.strip():
            return {"status": "rejected", "reason": "Provide Nmap XML text."}
        if len(raw.encode("utf-8")) > self.MAX_XML_BYTES:
            return {"status": "rejected", "reason": "Nmap XML exceeds the 2 MB limit."}
        upper = raw.upper()
        if "<!DOCTYPE" in upper or "<!ENTITY" in upper:
            return {"status": "rejected", "reason": "DTD and entity declarations are not supported."}
        try:
            root = ET.fromstring(raw)
        except (ET.ParseError, ValueError):
            return {"status": "rejected", "reason": "Input is not valid XML."}
        if root.tag != "nmaprun":
            return {"status": "rejected", "reason": "XML root must be an Nmap nmaprun element."}

        hosts = root.findall("./host")
        if len(hosts) > self.MAX_HOSTS:
            return {"status": "rejected", "reason": "Too many hosts in scan export."}

        findings: list[dict[str, Any]] = []
        reviewed_hosts = 0
        open_ports = 0
        reviewed_ports = 0
        seen: set[tuple[str, str, int]] = set()

        for host in hosts:
            host_state = host.find("./status")
            if host_state is not None and host_state.get("state") != "up":
                continue
            address = None
            for item in host.findall("./address"):
                if item.get("addrtype") not in {"ipv4", "ipv6"}:
                    continue
                try:
                    address = str(ipaddress.ip_address(item.get("addr", "")))
                    break
                except ValueError:
                    continue
            if address is None:
                continue
            reviewed_hosts += 1
            for port in host.findall("./ports/port"):
                reviewed_ports += 1
                if reviewed_ports > self.MAX_PORTS:
                    return {"status": "rejected", "reason": "Too many port records in scan export."}
                protocol = port.get("protocol", "").lower()
                if protocol not in {"tcp", "udp"}:
                    continue
                try:
                    number = int(port.get("portid", ""))
                except (TypeError, ValueError):
                    continue
                if not 1 <= number <= 65535:
                    continue
                state = port.find("./state")
                if state is None or state.get("state") != "open":
                    continue
                open_ports += 1
                key = (address, protocol, number)
                if key in seen:
                    continue
                seen.add(key)
                risk = self.RISKY_PORTS.get(number)
                if risk is None:
                    continue
                title, severity = risk
                service = port.find("./service")
                service_name = self._safe_text(service.get("name")) if service is not None else None
                product = self._safe_text(service.get("product")) if service is not None else None
                details = []
                if service_name:
                    details.append(f"service={service_name}")
                if product:
                    details.append(f"product={product}")
                findings.append({
                    "rule_id": f"open-{protocol}-port-{number}",
                    "title": title,
                    "severity": severity,
                    "description": f"{protocol.upper()} port {number} is reported open on {address}.",
                    "evidence": f"{address}:{number}/{protocol} state=open",
                    "service": service_name,
                    "product": product,
                    "service_hint": "; ".join(details)[:180] if details else None,
                })

        return {
            "status": "completed",
            "hosts_in_export": len(hosts),
            "hosts_reviewed": reviewed_hosts,
            "ports_reviewed": reviewed_ports,
            "open_ports_reported": open_ports,
            "findings": findings,
            "network_activity": False,
            "limitations": [
                "Offline Nmap XML review only; no packets were sent.",
                "Results depend on the supplied scan's scope, timing and scan options.",
                "An open port does not prove internet exposure, service identity, missing authentication or exploitability.",
                "Severity is a triage hint; validate exposure and compensating controls before confirming a finding.",
            ],
        }
