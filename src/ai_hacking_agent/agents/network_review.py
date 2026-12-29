"""Offline review of Nmap XML exports; never initiates network connections."""
import xml.etree.ElementTree as ET
from typing import Any
from ai_hacking_agent.agents.base import BaseAgent
class NetworkReviewAgent(BaseAgent):
    name = "network-review"
    description = "Reviews supplied Nmap XML for exposed services without scanning."
    def run(self, task: dict[str, Any]) -> dict[str, Any]:
        raw = task.get("xml")
        if not isinstance(raw, str) or not raw.strip() or len(raw) > 2_000_000:
            return {"status": "rejected", "reason": "Provide Nmap XML text up to 2 MB."}
        if "<!DOCTYPE" in raw.upper() or "<!ENTITY" in raw.upper():
            return {"status": "rejected", "reason": "DTD and entity declarations are not supported."}
        try: root = ET.fromstring(raw)
        except ET.ParseError: return {"status": "rejected", "reason": "Input is not valid XML."}
        hosts = root.findall(".//host")
        if len(hosts) > 5000: return {"status": "rejected", "reason": "Too many hosts in scan export."}
        risky = {21: ("FTP exposed", "medium"), 23: ("Telnet exposed", "high"), 445: ("SMB exposed", "medium"), 3389: ("RDP exposed", "medium"), 5900: ("VNC exposed", "medium"), 2375: ("Docker API may be exposed", "critical"), 9200: ("Elasticsearch API may be exposed", "high")}
        findings = []
        for host in hosts:
            addr = next((x.get("addr", "unknown") for x in host.findall("address") if x.get("addrtype") in {"ipv4", "ipv6"}), "unknown")
            for port in host.findall(".//port"):
                state = port.find("state")
                if state is None or state.get("state") != "open": continue
                try: number = int(port.get("portid", ""))
                except ValueError: continue
                if number in risky:
                    title, severity = risky[number]
                    findings.append({"rule_id": f"open-port-{number}", "title": title, "severity": severity, "description": f"Port {number} is reported open on {addr}.", "evidence": f"{addr}:{number}/{port.get('protocol', 'tcp')} state=open"})
        return {"status": "completed", "hosts_reviewed": len(hosts), "findings": findings, "network_activity": False, "limitations": ["Offline Nmap XML review only; no packets were sent.", "An open port does not prove public exposure or exploitability."]}
