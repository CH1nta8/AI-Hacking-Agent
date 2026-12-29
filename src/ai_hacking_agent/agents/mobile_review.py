"""Bounded offline Android APK and manifest static review.

The agent never installs, launches, extracts, or executes an APK and never contacts
the network. APK input is treated as an untrusted ZIP container.
"""
from __future__ import annotations

import re
import struct
import zipfile
from pathlib import Path
from typing import Any
import xml.etree.ElementTree as ET

from ai_hacking_agent.agents.base import BaseAgent

ANDROID = "{http://schemas.android.com/apk/res/android}"
ANDROID_URI = "http://schemas.android.com/apk/res/android"
SENSITIVE_PERMISSIONS = {
    "android.permission.READ_SMS", "android.permission.RECEIVE_SMS",
    "android.permission.SEND_SMS", "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS", "android.permission.READ_CALL_LOG",
    "android.permission.WRITE_CALL_LOG", "android.permission.RECORD_AUDIO",
    "android.permission.CAMERA", "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION", "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.READ_PHONE_STATE", "android.permission.QUERY_ALL_PACKAGES",
    "android.permission.MANAGE_EXTERNAL_STORAGE", "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.READ_EXTERNAL_STORAGE", "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.BLUETOOTH_CONNECT", "android.permission.POST_NOTIFICATIONS",
}
DEX_MARKERS = {
    "webview-javascript-enabled": (
        ("setJavaScriptEnabled",), "WebView JavaScript API reference found",
        "Review whether untrusted content can reach this WebView and whether navigation is restricted.",
        "low",
    ),
    "webview-javascript-bridge": (
        ("addJavascriptInterface",), "WebView JavaScript bridge API reference found",
        "Review exposed bridge methods and ensure only trusted content can invoke them.",
        "medium",
    ),
    "webview-ssl-error-handler": (
        ("onReceivedSslError", "proceed"), "Potential WebView TLS error bypass indicators found",
        "String-level indicators are inconclusive; inspect the call path and ensure certificate errors are cancelled.",
        "medium",
    ),
    "trust-all-tls-indicator": (
        ("X509TrustManager", "checkServerTrusted"), "Custom TLS trust-manager indicators found",
        "Review implementation for permissive certificate validation; string presence alone does not prove a bypass.",
        "low",
    ),
    "insecure-http-url": (
        ("http://",), "HTTP URL string constants found in DEX",
        "Review whether these URLs carry sensitive data and whether HTTPS is available.",
        "low",
    ),
    "world-readable-mode": (
        ("MODE_WORLD_READABLE", "MODE_WORLD_WRITEABLE"), "Legacy world-accessible file mode indicators found",
        "Review file storage APIs and replace world-accessible modes with private storage.",
        "medium",
    ),
}
SECRET_PATTERNS = (
    re.compile(r"(?i)(?:api[_-]?key|client[_-]?secret|access[_-]?token|password)\s*[:=]\s*['\"]?[A-Za-z0-9_./+=-]{12,}"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"),
    re.compile(r"\bsk_live_[0-9A-Za-z]{16,}\b"),
)


class APKReviewError(ValueError):
    """Invalid or unsafe APK input."""


def _u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def _length8(data: bytes, offset: int) -> tuple[int, int]:
    first = data[offset]
    if first & 0x80:
        return ((first & 0x7F) << 8) | data[offset + 1], offset + 2
    return first, offset + 1


def _length16(data: bytes, offset: int) -> tuple[int, int]:
    first = _u16(data, offset)
    if first & 0x8000:
        return ((first & 0x7FFF) << 16) | _u16(data, offset + 2), offset + 4
    return first, offset + 2


def _parse_string_pool(data: bytes, start: int, header_size: int, chunk_size: int) -> list[str]:
    if chunk_size < 28 or start + chunk_size > len(data):
        raise APKReviewError("Malformed Android binary XML string pool.")
    count = _u32(data, start + 8)
    flags = _u32(data, start + 16)
    strings_start = _u32(data, start + 20)
    if count > 100_000 or strings_start > chunk_size:
        raise APKReviewError("Android binary XML string pool exceeds limits.")
    offsets_start = start + header_size
    if offsets_start + count * 4 > start + chunk_size:
        raise APKReviewError("Malformed Android binary XML string offsets.")
    utf8 = bool(flags & 0x100)
    strings = []
    for index in range(count):
        relative = _u32(data, offsets_start + index * 4)
        pos = start + strings_start + relative
        if pos >= start + chunk_size:
            raise APKReviewError("Android binary XML string offset is invalid.")
        if utf8:
            _, pos = _length8(data, pos)
            byte_len, pos = _length8(data, pos)
            end = pos + byte_len
            if end >= start + chunk_size:
                raise APKReviewError("Android binary XML string is truncated.")
            strings.append(data[pos:end].decode("utf-8", "replace"))
        else:
            char_len, pos = _length16(data, pos)
            end = pos + char_len * 2
            if end + 2 > start + chunk_size:
                raise APKReviewError("Android binary XML string is truncated.")
            strings.append(data[pos:end].decode("utf-16le", "replace"))
    return strings


def _parse_binary_xml(data: bytes) -> ET.Element:
    if len(data) < 8 or _u16(data, 0) != 0x0003:
        raise APKReviewError("Unsupported or invalid Android binary XML.")
    declared_size = _u32(data, 4)
    if declared_size != len(data) or declared_size > 1_000_000:
        raise APKReviewError("Android binary XML size is invalid or exceeds 1 MB.")
    strings: list[str] = []
    root: ET.Element | None = None
    stack: list[ET.Element] = []
    offset = 8
    chunks = 0
    while offset + 8 <= len(data):
        chunks += 1
        if chunks > 20_000:
            raise APKReviewError("Android binary XML contains too many chunks.")
        chunk_type, header_size, chunk_size = struct.unpack_from("<HHI", data, offset)
        if header_size < 8 or chunk_size < header_size or offset + chunk_size > len(data):
            raise APKReviewError("Malformed Android binary XML chunk.")
        if chunk_type == 0x0001:
            strings = _parse_string_pool(data, offset, header_size, chunk_size)
        elif chunk_type == 0x0102:
            if not strings or header_size < 16 or chunk_size < 36:
                raise APKReviewError("Malformed Android binary XML start-element chunk.")
            ext = offset + 16
            name_index = _u32(data, ext + 4)
            if name_index >= len(strings):
                raise APKReviewError("Android binary XML element name is invalid.")
            tag = strings[name_index]
            attr_start = _u16(data, ext + 8)
            attr_size = _u16(data, ext + 10)
            attr_count = _u16(data, ext + 12)
            if attr_size < 20 or attr_count > 500:
                raise APKReviewError("Android binary XML attributes exceed limits.")
            attrs_offset = ext + attr_start
            if attrs_offset + attr_count * attr_size > offset + chunk_size:
                raise APKReviewError("Android binary XML attributes are truncated.")
            node = ET.Element(tag)
            for idx in range(attr_count):
                pos = attrs_offset + idx * attr_size
                ns_idx, key_idx, raw_idx = struct.unpack_from("<III", data, pos)
                value_type = data[pos + 15]
                value_data = _u32(data, pos + 16)
                if key_idx >= len(strings):
                    continue
                key = strings[key_idx]
                if ns_idx < len(strings) and strings[ns_idx] == ANDROID_URI:
                    key = ANDROID + key
                if raw_idx != 0xFFFFFFFF and raw_idx < len(strings):
                    value = strings[raw_idx]
                elif value_type == 0x03 and value_data < len(strings):
                    value = strings[value_data]
                elif value_type == 0x12:
                    value = "true" if value_data else "false"
                elif value_type in (0x10, 0x11):
                    value = str(value_data)
                else:
                    value = str(value_data)
                node.set(key, value)
            if stack:
                stack[-1].append(node)
            elif root is None:
                root = node
            else:
                raise APKReviewError("Android binary XML contains multiple roots.")
            stack.append(node)
        elif chunk_type == 0x0103:
            if stack:
                stack.pop()
        offset += chunk_size
    if offset != len(data) or root is None:
        raise APKReviewError("Android binary XML is incomplete.")
    return root


def _manifest_root(raw: bytes | str) -> ET.Element:
    if isinstance(raw, str):
        if not raw.strip() or len(raw.encode("utf-8")) > 1_000_000:
            raise APKReviewError("Manifest must be non-empty and no larger than 1 MB.")
        if "<!DOCTYPE" in raw.upper() or "<!ENTITY" in raw.upper():
            raise APKReviewError("DTD and entity declarations are not supported.")
        try:
            root = ET.fromstring(raw)
        except ET.ParseError as exc:
            raise APKReviewError("Invalid XML manifest.") from exc
    else:
        if not raw or len(raw) > 1_000_000:
            raise APKReviewError("Manifest must be non-empty and no larger than 1 MB.")
        if raw.lstrip().startswith(b"<"):
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise APKReviewError("Text manifest must be UTF-8.") from exc
            return _manifest_root(text)
        try:
            root = _parse_binary_xml(raw)
        except (struct.error, IndexError, OverflowError) as exc:
            raise APKReviewError("Malformed Android binary XML.") from exc
    if root.tag != "manifest":
        raise APKReviewError("Expected an Android manifest root element.")
    return root


def _dex_strings(data: bytes) -> list[str]:
    if len(data) < 112 or not re.fullmatch(rb"dex\n0(?:35|36|37|38|39|40|41)\x00", data[:8]):
        raise APKReviewError("Invalid or unsupported DEX header.")
    file_size, header_size, endian = struct.unpack_from("<III", data, 32)
    if file_size != len(data) or header_size != 112 or endian != 0x12345678:
        raise APKReviewError("Invalid DEX size, header or byte order.")
    string_count, string_offset = struct.unpack_from("<II", data, 56)
    if string_count > 500_000 or string_offset + string_count * 4 > len(data):
        raise APKReviewError("DEX string table exceeds limits.")
    values = []
    for index in range(string_count):
        item_offset = _u32(data, string_offset + index * 4)
        if item_offset >= len(data):
            raise APKReviewError("DEX string offset is invalid.")
        pos = item_offset
        # ULEB128 UTF-16 length; only used as a sanity bound.
        length = 0
        shift = 0
        for _ in range(5):
            byte = data[pos]
            pos += 1
            length |= (byte & 0x7F) << shift
            if not byte & 0x80:
                break
            shift += 7
        else:
            raise APKReviewError("Malformed DEX string length.")
        if length > 100_000:
            continue
        end = data.find(b"\x00", pos, min(len(data), pos + 200_001))
        if end < 0:
            continue
        values.append(data[pos:end].decode("utf-8", "replace"))
    return values


class MobileReviewAgent(BaseAgent):
    name = "mobile-review"
    description = "Performs bounded offline Android manifest, APK archive and DEX string triage."

    MAX_APK_BYTES = 100 * 1024 * 1024
    MAX_ENTRIES = 250
    MAX_TOTAL_UNCOMPRESSED = 80 * 1024 * 1024
    MAX_DEX_TOTAL = 20 * 1024 * 1024
    MAX_DEX_FILES = 32

    def _add(self, findings: list[dict[str, str]], rule: str, title: str,
             severity: str, description: str, evidence: str | None = None) -> None:
        findings.append({"rule_id": rule, "title": title, "severity": severity,
                         "description": description, "evidence": (evidence or rule)[:300]})

    def _review_manifest(self, root: ET.Element, findings: list[dict[str, str]]) -> dict[str, Any]:
        app = root.find("application")
        if app is None:
            raise APKReviewError("Manifest has no application element.")
        target_node = root.find("uses-sdk")
        try:
            target_sdk = int(target_node.get(ANDROID + "targetSdkVersion", "1")) if target_node is not None else 1
        except (TypeError, ValueError):
            target_sdk = 1
        min_sdk = None
        if target_node is not None:
            try:
                min_sdk = int(target_node.get(ANDROID + "minSdkVersion", "1"))
            except (TypeError, ValueError):
                min_sdk = None

        if app.get(ANDROID + "debuggable", "false").lower() == "true":
            self._add(findings, "android-debuggable", "Android application is debuggable", "high",
                      "A debuggable build should not be distributed as production.")
        if app.get(ANDROID + "allowBackup", "true").lower() == "true":
            self._add(findings, "android-backup-enabled", "Android backup enabled or unspecified", "low",
                      "Review backup rules and whether sensitive app data may be included in backups.")
        cleartext_default = target_sdk < 28
        if app.get(ANDROID + "usesCleartextTraffic", str(cleartext_default).lower()).lower() == "true":
            self._add(findings, "android-cleartext-traffic", "Cleartext traffic is permitted", "medium",
                      "The manifest permits cleartext traffic or its target-SDK default is permissive.")
        if app.get(ANDROID + "testOnly", "false").lower() == "true":
            self._add(findings, "android-test-only", "Application is marked test-only", "low",
                      "Confirm this build variant is not distributed to production users.")
        if app.get(ANDROID + "allowNativeHeapPointerTagging", "true").lower() == "false":
            self._add(findings, "android-pointer-tagging-disabled", "Native heap pointer tagging disabled", "low",
                      "Review compatibility rationale and memory-safety impact.")
        for node in root.findall("uses-permission") + root.findall("uses-permission-sdk-23") + root.findall("uses-permission-sdk-m"):
            permission = node.get(ANDROID + "name", "")
            if permission in SENSITIVE_PERMISSIONS:
                self._add(findings, "android-sensitive-permission", "Sensitive Android permission requested",
                          "medium", "Review necessity, runtime consent, data handling and least-privilege alternatives.",
                          permission)
        for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
            for node in app.findall(tag):
                exported = node.get(ANDROID + "exported")
                has_filter = node.find("intent-filter") is not None
                name = node.get(ANDROID + "name", "unnamed")[:120]
                if exported == "true" or (exported is None and has_filter):
                    self._add(findings, "android-exported-component", f"Exported Android component: {name}",
                              "medium", "Review component exposure, permissions and intent handling.", name)
                if target_sdk >= 31 and has_filter and exported is None:
                    self._add(findings, "android-exported-explicitness",
                              f"Component export state is not explicit: {name}", "low",
                              "Components with intent filters should declare android:exported.", name)
                if exported == "true" and not node.get(ANDROID + "permission") and not app.get(ANDROID + "permission"):
                    self._add(findings, "android-exported-no-permission",
                              f"Exported component has no declared permission: {name}", "medium",
                              "Review whether external callers should be allowed to invoke this component.", name)
        return {"package": root.get("package", "unknown"), "target_sdk": target_sdk, "min_sdk": min_sdk,
                "application": app.get(ANDROID + "name", "unspecified")}

    def _review_dex(self, dex_files: list[tuple[str, bytes]], findings: list[dict[str, str]]) -> dict[str, int]:
        marker_counts: dict[str, int] = {}
        secret_count = 0
        for name, content in dex_files:
            strings = _dex_strings(content)
            joined = "\n".join(strings)
            for rule, (markers, title, description, severity) in DEX_MARKERS.items():
                if all(marker in joined for marker in markers):
                    marker_counts[rule] = marker_counts.get(rule, 0) + 1
            for pattern in SECRET_PATTERNS:
                if pattern.search(joined):
                    secret_count += 1
                    break
        for rule, count in sorted(marker_counts.items()):
            meta = DEX_MARKERS[rule]
            self._add(findings, rule, meta[1], meta[3], meta[2],
                      f"{count} DEX file(s) contain matching string indicators; inspect code paths.")
        if secret_count:
            self._add(findings, "possible-hardcoded-secret", "Possible hard-coded secret in DEX strings",
                      "medium", "A secret-like string pattern was detected. Verify locally; the value is never emitted.",
                      f"redacted; detected in {secret_count} DEX file(s)")
        return {"dex_files_reviewed": len(dex_files), "dex_string_indicators": sum(marker_counts.values()),
                "secret_indicator_files": secret_count}

    def _review_apk(self, apk_path: str, findings: list[dict[str, str]]) -> dict[str, Any]:
        path = Path(apk_path).expanduser()
        try:
            if not path.is_file() or path.stat().st_size <= 0 or path.stat().st_size > self.MAX_APK_BYTES:
                raise APKReviewError("APK must be a regular file between 1 byte and 100 MB.")
            with zipfile.ZipFile(path) as archive:
                infos = archive.infolist()
                if len(infos) > self.MAX_ENTRIES:
                    raise APKReviewError("APK contains too many archive entries.")
                names = set()
                total = 0
                dex_infos = []
                manifest_info = None
                network_config_info = None
                native_count = 0
                for info in infos:
                    name = info.filename
                    parts = name.rstrip("/").split("/")
                    if (name.startswith(("/", "\\")) or "\\" in name or
                            any(part in ("", ".", "..") for part in parts) or
                            (len(name) > 1 and name[1] == ":")):
                        raise APKReviewError("APK contains an unsafe archive path.")
                    if name in names:
                        raise APKReviewError("APK contains duplicate archive entry names.")
                    names.add(name)
                    if info.flag_bits & 0x1:
                        raise APKReviewError("Encrypted APK entries are not supported.")
                    if info.file_size < 0 or info.file_size > self.MAX_TOTAL_UNCOMPRESSED:
                        raise APKReviewError("APK entry exceeds the uncompressed size limit.")
                    total += info.file_size
                    if total > self.MAX_TOTAL_UNCOMPRESSED:
                        raise APKReviewError("APK exceeds the total uncompressed size limit.")
                    if info.file_size and info.compress_size == 0:
                        raise APKReviewError("APK entry has an invalid compression ratio.")
                    if info.compress_size and info.file_size > max(1_000_000, info.compress_size * 200):
                        raise APKReviewError("APK entry compression ratio exceeds the safety limit.")
                    if name == "AndroidManifest.xml":
                        manifest_info = info
                    elif name.startswith("classes") and name.endswith(".dex") and re.fullmatch(r"classes(?:[2-9]|[1-9][0-9]+)?\.dex", name):
                        dex_infos.append(info)
                    elif name == "res/xml/network_security_config.xml":
                        network_config_info = info
                    elif name.startswith("lib/") and name.endswith(".so"):
                        native_count += 1
                if manifest_info is None:
                    raise APKReviewError("APK is missing AndroidManifest.xml.")
                if manifest_info.file_size > 1_000_000:
                    raise APKReviewError("APK manifest exceeds the 1 MB parsing limit.")
                if len(dex_infos) > self.MAX_DEX_FILES:
                    raise APKReviewError("APK contains too many DEX files.")
                dex_total = sum(x.file_size for x in dex_infos)
                if dex_total > self.MAX_DEX_TOTAL:
                    raise APKReviewError("APK DEX data exceeds the 20 MB review budget.")
                manifest_bytes = archive.read(manifest_info)
                if len(manifest_bytes) != manifest_info.file_size:
                    raise APKReviewError("APK manifest size did not match archive metadata.")
                root = _manifest_root(manifest_bytes)
                metadata = self._review_manifest(root, findings)
                if network_config_info:
                    if network_config_info.file_size > 256_000:
                        self._add(findings, "android-network-config-too-large",
                                  "Network security configuration exceeds review limit", "low",
                                  "Review the configuration manually; it was not parsed.")
                    else:
                        config = archive.read(network_config_info)
                        try:
                            if config.lstrip().startswith(b"<"):
                                text_config = config.decode("utf-8")
                                if "<!DOCTYPE" in text_config.upper() or "<!ENTITY" in text_config.upper():
                                    raise APKReviewError("DTD and entity declarations are not supported.")
                                config_root = ET.fromstring(text_config)
                            else:
                                config_root = _parse_binary_xml(config)
                        except (APKReviewError, ET.ParseError, UnicodeDecodeError):
                            config_root = None
                        if config_root is not None:
                            cleartext_nodes = [config_root] + config_root.findall(".//base-config") + config_root.findall(".//domain-config")
                            if any(node.get("cleartextTrafficPermitted", "false").lower() == "true"
                                   for node in cleartext_nodes):
                                self._add(findings, "android-network-config-cleartext",
                                          "Network security config permits cleartext traffic", "medium",
                                          "Review domain-specific cleartext exceptions.")
                            for anchor in config_root.findall(".//certificates"):
                                if anchor.get("src") == "user":
                                    self._add(findings, "android-user-trust-anchor",
                                              "User-installed certificates are trusted", "low",
                                              "Review whether user CA trust is intended for production.")
                dex_files = []
                for info in dex_infos:
                    data = archive.read(info)
                    if len(data) != info.file_size:
                        raise APKReviewError("DEX entry size did not match archive metadata.")
                    dex_files.append((info.filename, data))
                dex_summary = self._review_dex(dex_files, findings)
                return {
                    **metadata, **dex_summary, "apk_name": path.name,
                    "archive_entries": len(infos), "native_libraries": native_count,
                    "manifest_format": "binary-axml" if not manifest_bytes.lstrip().startswith(b"<") else "text-xml",
                    "apk_size_bytes": path.stat().st_size,
                }
        except (OSError, zipfile.BadZipFile, RuntimeError, NotImplementedError,
                struct.error, IndexError, OverflowError) as exc:
            raise APKReviewError(f"Could not safely read APK: {type(exc).__name__}.") from exc

    def run(self, task: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(task, dict):
            return {"status": "rejected", "reason": "Task must be a JSON object."}
        findings: list[dict[str, str]] = []
        try:
            if "apk_path" in task:
                if set(task) - {"apk_path", "target"}:
                    return {"status": "rejected", "reason": "APK task accepts only apk_path and optional target."}
                if not isinstance(task["apk_path"], str) or not task["apk_path"].strip():
                    raise APKReviewError("Provide a local APK file path.")
                metadata = self._review_apk(task["apk_path"], findings)
                source_type = "apk"
            else:
                raw = task.get("manifest_xml")
                if not isinstance(raw, str):
                    raise APKReviewError("Provide apk_path or textual manifest_xml.")
                root = _manifest_root(raw)
                metadata = self._review_manifest(root, findings)
                source_type = "manifest-xml"
        except APKReviewError as exc:
            return {"status": "rejected", "reason": str(exc), "findings": [],
                    "execution_performed": False, "network_activity": False}
        return {
            "status": "completed", "source_type": source_type, **metadata,
            "findings": findings[:500], "findings_truncated": len(findings) > 500,
            "execution_performed": False, "network_activity": False,
            "limitations": [
                "Static triage only: no APK installation, execution, emulator/device interaction or network access.",
                "DEX analysis examines bounded string constants, not bytecode control flow or full call graphs.",
                "APK signatures, signing-certificate trust, resources.arsc resolution, native code and iOS packages are not audited.",
                "Findings are heuristic indicators and require manual code/context review; absence of findings does not establish safety.",
            ],
        }
