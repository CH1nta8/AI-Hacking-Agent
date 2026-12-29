"""Offline review of textual AndroidManifest.xml; no APK installation or execution."""
import xml.etree.ElementTree as ET
from typing import Any
from ai_hacking_agent.agents.base import BaseAgent
ANDROID = "{http://schemas.android.com/apk/res/android}"
class MobileReviewAgent(BaseAgent):
    name = "mobile-review"
    description = "Reviews textual Android manifest configuration."
    def run(self, task: dict[str, Any]) -> dict[str, Any]:
        raw = task.get("manifest_xml")
        if not isinstance(raw, str) or not raw.strip() or len(raw) > 1_000_000:
            return {"status": "rejected", "reason": "Provide textual AndroidManifest.xml up to 1 MB."}
        if "<!DOCTYPE" in raw.upper() or "<!ENTITY" in raw.upper():
            return {"status": "rejected", "reason": "DTD and entity declarations are not supported."}
        try: root = ET.fromstring(raw)
        except ET.ParseError: return {"status": "rejected", "reason": "Invalid XML; binary APK manifests are not supported."}
        app = root.find("application")
        if app is None: return {"status": "rejected", "reason": "Manifest has no application element."}
        findings = []
        def add(rule, title, severity, description):
            findings.append({"rule_id": rule, "title": title, "severity": severity, "description": description, "evidence": rule})
        if app.get(ANDROID + "debuggable", "false").lower() == "true":
            add("android-debuggable", "Android application is debuggable", "high", "A debuggable build should not be distributed as production.")
        if app.get(ANDROID + "allowBackup", "true").lower() == "true":
            add("android-backup-enabled", "Android backup enabled or unspecified", "low", "Review whether app data should be included in device/cloud backups.")
        if app.get(ANDROID + "usesCleartextTraffic", "false").lower() == "true":
            add("android-cleartext-traffic", "Cleartext traffic is permitted", "medium", "The manifest permits cleartext traffic; inspect network security configuration.")
        for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
            for node in app.findall(tag):
                exported = node.get(ANDROID + "exported")
                if exported == "true" or (exported is None and node.find("intent-filter") is not None):
                    name = node.get(ANDROID + "name", "unnamed")[:120]
                    add("android-exported-component", f"Exported Android component: {name}", "medium", "Review component exposure, permissions and intent handling.")
        return {"status": "completed", "package": root.get("package", "unknown"), "findings": findings, "execution_performed": False, "limitations": ["Text manifest only; APK binary decoding and DEX analysis are not implemented.", "Review target SDK and component permissions before confirming findings."]}
