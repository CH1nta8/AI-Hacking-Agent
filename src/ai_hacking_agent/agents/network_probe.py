"""Strictly bounded TCP reachability checks for explicitly authorized public hosts.

This agent sends only TCP connection attempts to a small allowlist of common ports.
It does not send application payloads, enumerate services, or attempt exploitation.
"""
from __future__ import annotations
import ipaddress
import socket
from typing import Any
from ai_hacking_agent.agents.base import BaseAgent


class LiveNetworkProbeAgent(BaseAgent):
    name = "network-probe"
    description = "Checks TCP reachability on at most eight allowlisted ports of a scope-approved public host."
    ALLOWED_PORTS = {22, 53, 80, 443, 445, 3389, 5432, 6379, 8080, 8443, 9200, 27017}

    def run(self, task: dict[str, Any]) -> dict[str, Any]:
        target = task.get("target")
        ports = task.get("ports", [80, 443])
        if not isinstance(target, str) or not target or len(target) > 253:
            return {"status": "rejected", "reason": "A scope-approved hostname or IP is required."}
        if not isinstance(ports, list) or not ports or len(ports) > 8:
            return {"status": "rejected", "reason": "Provide between one and eight TCP ports."}
        if any(not isinstance(port, int) or isinstance(port, bool) or port not in self.ALLOWED_PORTS for port in ports):
            return {"status": "rejected", "reason": "One or more ports are outside the reviewed allowlist."}
        ports = list(dict.fromkeys(ports))
        try:
            records = socket.getaddrinfo(target, None, type=socket.SOCK_STREAM)
            addresses = list(dict.fromkeys(record[4][0] for record in records))
            if not addresses or any(not ipaddress.ip_address(address).is_global for address in addresses):
                return {"status": "blocked", "reason": "Target resolves to a non-public or unsupported address."}
        except (OSError, ValueError):
            return {"status": "error", "reason": "Target DNS resolution failed."}
        address = addresses[0]
        results = []
        for port in ports:
            try:
                with socket.create_connection((address, port), timeout=1.5):
                    state = "open"
            except (ConnectionRefusedError):
                state = "closed"
            except (TimeoutError, socket.timeout):
                state = "no-response"
            except OSError:
                state = "unreachable"
            results.append({"port": port, "protocol": "tcp", "state": state})
        findings = []
        for item in results:
            if item["state"] == "open":
                findings.append({"rule_id": f"tcp-port-open-{item['port']}",
                    "title": f"TCP port {item['port']} accepts connections",
                    "severity": "informational",
                    "description": "A TCP handshake succeeded. Service identity and exposure impact were not tested.",
                    "evidence": f"{address}:{item['port']}/tcp open"})
        return {"status": "completed", "target": target, "resolved_address": address,
            "ports_checked": results, "findings": findings, "network_activity": True,
            "request_count": len(ports),
            "limitations": ["Only TCP connection attempts were made; no application payload or banner was sent.",
                "At most eight allowlisted ports were checked with a 1.5 second timeout each.",
                "A successful handshake does not identify the service or prove a vulnerability.",
                "Only globally routable DNS results are accepted."]}
