"""Offline review of wireless configuration and scan exports; no RF activity."""
import json
import re
from typing import Any
from ai_hacking_agent.agents.base import BaseAgent


class WirelessSecurityReviewAgent(BaseAgent):
    name = "wireless-review"
    description = "Reviews sanitized Wi-Fi configuration and scan metadata offline."
    MAX_BYTES = 1_000_000

    def run(self, task: dict[str, Any]) -> dict[str, Any]:
        raw = task.get("data", task.get("content"))
        if isinstance(raw, str) and len(raw.encode("utf-8")) > self.MAX_BYTES:
            return {"status": "rejected", "reason": "Wireless evidence exceeds 1 MB."}
        if isinstance(raw, str):
            try:
                data = json.loads(raw)
            except json.JSONDecodeError:
                data = {"raw_config": raw}
        else:
            data = raw
        if not isinstance(data, dict):
            return {"status": "rejected", "reason": "Provide wireless configuration text or JSON object."}
        try:
            if len(json.dumps(data, ensure_ascii=True).encode("utf-8")) > self.MAX_BYTES:
                return {"status": "rejected", "reason": "Wireless evidence exceeds 1 MB."}
        except (TypeError, ValueError):
            return {"status": "rejected", "reason": "Wireless evidence must be JSON-serializable."}
        findings = []

        def add(rule, title, severity, description, evidence):
            if len(findings) < 300:
                findings.append({"rule_id": rule, "title": title, "severity": severity,
                    "description": description, "evidence": evidence[:160]})

        networks = data.get("networks", [])
        if isinstance(networks, list):
            for index, network in enumerate(networks[:2000]):
                if not isinstance(network, dict):
                    continue
                cipher = str(network.get("cipher", "")).upper()
                auth = str(network.get("authentication", network.get("auth", ""))).upper()
                ev = f"network-index-{index}"
                if network.get("security") in ("open", "none") or auth in {"OPEN", "NONE"}:
                    add("wifi-open-network", "Wireless network has no authentication", "high",
                        "Use WPA3 or a suitably configured WPA2 network.", ev)
                if "WEP" in cipher or "WEP" in auth:
                    add("wifi-wep", "Legacy WEP security detected", "critical",
                        "Replace WEP with WPA3 or WPA2-AES.", ev)
                if "TKIP" in cipher:
                    add("wifi-tkip", "Legacy TKIP cipher detected", "high",
                        "Disable TKIP and use AES-CCMP/GCMP.", ev)
                if network.get("wps_enabled") is True:
                    add("wifi-wps-enabled", "Wi-Fi Protected Setup enabled", "medium",
                        "Disable WPS unless operationally required.", ev)
                if network.get("pmf") in ("disabled", "optional", False):
                    add("wifi-pmf-not-required", "Protected Management Frames not required", "low",
                        "Require 802.11w PMF where client compatibility permits.", ev)
                if network.get("hidden") is True:
                    add("wifi-hidden-ssid", "SSID broadcast is hidden", "informational",
                        "SSID hiding is not an access-control measure.", ev)
                if auth in {"WPA", "WPA1", "WPA-PERSONAL"}:
                    add("wifi-legacy-wpa", "Legacy WPA authentication detected", "high",
                        "Migrate to WPA3 or WPA2-AES.", ev)
        text_config = data.get("raw_config", "")
        if isinstance(text_config, str):
            rules = [
                (r"(?im)^\s*key_mgmt\s*=\s*NONE\s*$", "wifi-open-network", "Open wireless profile", "high", "No key management is configured."),
                (r"(?im)^\s*wep_key[0-9]*\s*=", "wifi-wep", "WEP key configured", "critical", "A WEP key setting is present; values are redacted."),
                (r"(?im)^\s*pairwise\s*=.*\bTKIP\b", "wifi-tkip", "TKIP cipher configured", "high", "A supplicant profile permits TKIP."),
                (r"(?im)^\s*wps_state\s*=\s*[1-2]\s*$", "wifi-wps-enabled", "WPS configured", "medium", "WPS state appears enabled."),
                (r"(?im)^\s*ieee80211w\s*=\s*0\s*$", "wifi-pmf-not-required", "PMF disabled", "low", "Protected management frames are disabled."),
            ]
            for pattern, rule, title, severity, description in rules:
                for match in re.finditer(pattern, text_config):
                    line = text_config.count("\n", 0, match.start()) + 1
                    add(rule, title, severity, description, f"configuration line {line}")
        return {"status": "completed", "findings": findings, "network_activity": False,
            "privacy": "Credential-like configuration values are never included in evidence.",
            "limitations": ["Offline file review only; no wireless scanning, association or packet capture.",
                "No key cracking, handshake collection, deauthentication or RF transmission.",
                "Missing scan fields are unknown, not secure; validate device and vendor context.",
                "SSID visibility and signal strength do not establish authorization or vulnerability."]}
