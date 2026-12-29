"""Offline review of textual AndroidManifest.xml; no APK installation or execution."""
import xml.etree.ElementTree as ET
from typing import Any
from ai_hacking_agent.agents.base import BaseAgent

ANDROID = "{http://schemas.android.com/apk/res/android}"
SENSITIVE_PERMISSIONS = {
    "android.permission.READ_SMS", "android.permission.RECEIVE_SMS",
    "android.permission.SEND_SMS", "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS", "android.permission.READ_CALL_LOG",
    "android.permission.RECORD_AUDIO", "android.permission.CAMERA",
    "android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.READ_PHONE_STATE", "android.permission.QUERY_ALL_PACKAGES",
    "android.permission.MANAGE_EXTERNAL_STORAGE", "android.permission.REQUEST_INSTALL_PACKAGES",
}


class MobileReviewAgent(BaseAgent):
    name = "mobile-review"
    description = "Reviews textual Android manifest configuration and sensitive permission declarations."

    def run(self, task: dict[str, Any]) -> dict[str, Any]:
        raw = task.get("manifest_xml")
        if not isinstance(raw, str) or not raw.strip() or len(raw) > 1_000_000:
            return {"status": "rejected", "reason": "Provide textual AndroidManifest.xml up to 1 MB."}
        if "<!DOCTYPE" in raw.upper() or "<!ENTITY" in raw.upper():
            return {"status": "rejected", "reason": "DTD and entity declarations are not supported."}
        try:
            root = ET.fromstring(raw)
        except ET.ParseError:
            return {"status": "rejected", "reason": "Invalid XML; binary APK manifests are not supported."}
        if root.tag != "manifest":
            return {"status": "rejected", "reason": "Expected an Android manifest root element."}
        app = root.find("application")
        if app is None:
            return {"status": "rejected", "reason": "Manifest has no application element."}
        findings = []

        def add(rule, title, severity, description, evidence=None):
            findings.append({"rule_id": rule, "title": title, "severity": severity,
                "description": description, "evidence": evidence or rule})

        if app.get(ANDROID + "debuggable", "false").lower() == "true":
            add("android-debuggable", "Android application is debuggable", "high",
                "A debuggable build should not be distributed as production.")
        if app.get(ANDROID + "allowBackup", "true").lower() == "true":
            add("android-backup-enabled", "Android backup enabled or unspecified", "low",
                "Review whether app data should be included in device/cloud backups.")
        target_sdk = root.find("uses-sdk")
        try:
            target_version = int(target_sdk.get(ANDROID + "targetSdkVersion", "1")) if target_sdk is not None else 1
        except ValueError:
            target_version = 1
        cleartext_default = "true" if target_version < 28 else "false"
        if app.get(ANDROID + "usesCleartextTraffic", cleartext_default).lower() == "true":
            add("android-cleartext-traffic", "Cleartext traffic is permitted", "medium",
                "The manifest permits cleartext traffic or targets a platform level with a permissive default.")
        for permission_node in root.findall("uses-permission") + root.findall("uses-permission-sdk-23"):
            permission = permission_node.get(ANDROID + "name", "")
            if permission in SENSITIVE_PERMISSIONS:
                add("android-sensitive-permission", "Sensitive Android permission requested", "medium",
                    "Review necessity, runtime consent, data handling and least-privilege alternatives.",
                    permission)
        for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
            for node in app.findall(tag):
                exported = node.get(ANDROID + "exported")
                has_filter = node.find("intent-filter") is not None
                if exported == "true" or (exported is None and has_filter):
                    name = node.get(ANDROID + "name", "unnamed")[:120]
                    add("android-exported-component", f"Exported Android component: {name}", "medium",
                        "Review component exposure, permissions and intent handling.")
                if target_version >= 31 and has_filter and exported is None:
                    add("android-exported-explicitness", "Component exported state is not explicit", "low",
                        "Components with intent filters should declare android:exported for modern target SDKs.")
        return {"status": "completed", "package": root.get("package", "unknown"),
            "target_sdk": target_version, "findings": findings[:500], "execution_performed": False,
            "network_activity": False,
            "limitations": ["Text manifest only; APK binary decoding and DEX analysis are not implemented.",
                "Review target SDK, network security configuration and component permissions before confirming findings."]}
