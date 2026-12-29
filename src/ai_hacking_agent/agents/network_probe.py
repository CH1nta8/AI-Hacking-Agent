"""Strictly bounded TCP reachability checks for explicitly authorized public hosts."""
from __future__ import annotations

import ipaddress
import re
import socket
from typing import Any

from ai_hacking_agent.agents.base import BaseAgent


class LiveNetworkProbeAgent(BaseAgent):
    name = "network-probe"
    description = "Checks TCP reachability on at most eight allowlisted ports of a scope-approved public host."
    ALLOWED_PORTS = {22, 53, 80, 443, 445, 3389, 5432, 6379, 8080, 8443, 9200, 27017}
    MAX_DNS_ANSWERS = 32
    TIMEOUT_SECONDS = 1.5

    @staticmethod
    def _normalize_target(target: Any) -> str | None:
        if not isinstance(target, str) or not target or len(target) > 253:
            return None
        if target != target.strip() or any(ord(char) < 33 or ord(char) == 127 for char in target):
            return None
        try:
            return str(ipaddress.ip_address(target))
        except ValueError:
            pass
        hostname = target.rstrip(".")
        if not hostname or len(hostname) > 253 or "/" in hostname or ":" in hostname or "\\" in hostname:
            return None
        try:
            ascii_name = hostname.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return None
        labels = ascii_name.split(".")
        if any(not label or len(label) > 63 or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
               for label in labels):
            return None
        return ascii_name

    def run(self, task: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(task, dict):
            return {"status": "rejected", "reason": "Task must be an object."}
        target = self._normalize_target(task.get("target"))
        if target is None:
            return {"status": "rejected", "reason": "Provide a valid hostname or IP address."}
        ports = task.get("ports", [80, 443])
        if not isinstance(ports, list) or not ports or len(ports) > 8:
            return {"status": "rejected", "reason": "Provide between one and eight TCP port entries."}
        if any(not isinstance(port, int) or isinstance(port, bool) or port not in self.ALLOWED_PORTS
               for port in ports):
            return {"status": "rejected", "reason": "One or more ports are outside the reviewed allowlist."}
        ports = list(dict.fromkeys(ports))
        if len(ports) > 8:
            return {"status": "rejected", "reason": "At most eight unique TCP ports may be checked."}

        try:
            records = socket.getaddrinfo(target, None, type=socket.SOCK_STREAM)
            addresses = list(dict.fromkeys(record[4][0] for record in records))
            if not addresses or len(addresses) > self.MAX_DNS_ANSWERS:
                return {"status": "blocked", "reason": "DNS returned no addresses or too many answers."}
            parsed_addresses = [ipaddress.ip_address(address) for address in addresses]
            if any(not address.is_global for address in parsed_addresses):
                return {"status": "blocked", "reason": "Target resolves to a non-public address."}
        except (OSError, ValueError):
            return {"status": "error", "reason": "Target DNS resolution failed or returned an invalid address."}

        # Connect to the selected numeric address, not the hostname, to avoid a second hostname lookup.
        address = str(parsed_addresses[0])
        results = []
        for port in ports:
            try:
                with socket.create_connection((address, port), timeout=self.TIMEOUT_SECONDS):
                    state = "open"
            except ConnectionRefusedError:
                state = "closed"
            except (TimeoutError, socket.timeout):
                state = "no-response"
            except OSError:
                state = "unreachable"
            results.append({"port": port, "protocol": "tcp", "state": state})

        findings = [{
            "rule_id": f"tcp-port-open-{item['port']}",
            "title": f"TCP port {item['port']} accepts connections",
            "severity": "informational",
            "description": "A TCP handshake succeeded. Service identity and exposure impact were not tested.",
            "evidence": f"{address}:{item['port']}/tcp open",
        } for item in results if item["state"] == "open"]

        return {
            "status": "completed",
            "target": target,
            "resolved_address": address,
            "ports_checked": results,
            "findings": findings,
            "network_activity": True,
            "request_count": len(ports),
            "timeout_seconds": self.TIMEOUT_SECONDS,
            "limitations": [
                "Only TCP connection attempts were made; no application payload or banner was sent.",
                "At most eight allowlisted ports were checked with a 1.5 second timeout per port.",
                "Only globally routable DNS answers are accepted; the selected numeric address is used for connections.",
                "A successful handshake does not identify the service or prove a vulnerability.",
            ],
        }
