"""Authorization-first offline assessment pipeline for bounty programs.

The pipeline coordinates supplied artifacts only. It does not initiate live
scans, exploit checks, credential use, or external provider requests.
"""
from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from typing import Any
from urllib.parse import urlsplit

from ai_hacking_agent.core.task_contract import validate_team_plan
from ai_hacking_agent.policy.scope import ScopePolicy
from ai_hacking_agent.reporting.markdown import render_report

OFFLINE_MODULES = {
    "api-review", "web-review", "network-review", "mobile-review",
    "cloud-review", "active-directory-review", "wireless-review", "code-review",
}
MAX_MODULES = 10
MAX_REPORT_FINDINGS = 500
_SECRET_PATTERNS = (
    (re.compile(r"(?i)(bearer)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 [REDACTED]"),
    (re.compile(r"(?i)(api[_-]?key|token|password|secret|authorization)\s*[:=]\s*[^\s,;]+"), r"\1=[REDACTED]"),
)


def _scope_target(value: Any, authorization: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 2048:
        raise ValueError(f"{label} must be a non-empty bounded hostname or IP.")
    decision = ScopePolicy().check(value, authorization.in_scope, authorization.out_of_scope, authorized=True)
    if not decision.allowed:
        raise ValueError(f"{label} is not authorized: {decision.reason}")
    return decision.normalized_target


def _validate_embedded_targets(agent: str, task: dict[str, Any], authorization: Any) -> None:
    targets: list[str] = []
    if agent == "web-review":
        raw_url = task.get("url")
        if not isinstance(raw_url, str) or len(raw_url) > 2048:
            raise ValueError("web-review requires a bounded response URL.")
        parsed = urlsplit(raw_url)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            raise ValueError("web-review URL must be an absolute HTTP(S) URL.")
        if parsed.username or parsed.password:
            raise ValueError("Embedded URL credentials are not permitted.")
        try:
            parsed.port
        except ValueError as exc:
            raise ValueError("web-review URL has an invalid port.") from exc
        targets.append(parsed.hostname)
    elif agent == "api-review":
        spec = task.get("spec")
        if not isinstance(spec, dict):
            raise ValueError("api-review requires a parsed OpenAPI spec object.")
        servers = spec.get("servers", [])
        if not isinstance(servers, list) or len(servers) > 100:
            raise ValueError("OpenAPI servers must be a list containing at most 100 entries.")
        for server in servers:
            if not isinstance(server, dict) or not isinstance(server.get("url"), str):
                raise ValueError("Every OpenAPI server entry must contain a URL string.")
            server_url = server["url"]
            if len(server_url) > 2048:
                raise ValueError("OpenAPI server URL exceeds the 2048 character limit.")
            parsed = urlsplit(server_url)
            if parsed.scheme and parsed.scheme.lower() not in {"http", "https"}:
                raise ValueError("OpenAPI absolute server URLs must use HTTP or HTTPS.")
            if parsed.username or parsed.password:
                raise ValueError("OpenAPI server URL credentials are not permitted.")
            try:
                parsed.port
            except ValueError as exc:
                raise ValueError("OpenAPI server URL has an invalid port.") from exc
            if parsed.scheme and not parsed.hostname:
                raise ValueError("OpenAPI server URL is missing a hostname.")
            if parsed.hostname:
                targets.append(parsed.hostname)
    elif agent == "network-review":
        raw = task.get("xml")
        if not isinstance(raw, str) or len(raw.encode("utf-8")) > 2_000_000:
            raise ValueError("network-review requires Nmap XML text up to 2 MB.")
        if "<!DOCTYPE" in raw.upper() or "<!ENTITY" in raw.upper():
            raise ValueError("Nmap XML DTD/entity declarations are not supported.")
        try:
            root = ET.fromstring(raw)
        except ET.ParseError as exc:
            raise ValueError("Nmap XML is malformed.") from exc
        if root.tag != "nmaprun":
            raise ValueError("Nmap XML root must be nmaprun.")
        for host in root.findall("./host")[:5000]:
            for address in host.findall("./address"):
                value = address.get("addr")
                if value:
                    targets.append(value)
            for hostname in host.findall("./hostnames/hostname"):
                value = hostname.get("name")
                if value:
                    targets.append(value)
        if len(targets) > 10000:
            raise ValueError("Nmap export contains too many target references.")
    for value in targets:
        _scope_target(value, authorization, f"{agent} embedded target")


def build_assessment_assignments(root_target: str, authorization: Any,
                                 payload: Any) -> list[dict[str, Any]]:
    """Build a bounded dependency plan and preflight every supplied target."""
    if not isinstance(payload, dict):
        raise ValueError("Assessment input must be a JSON object.")
    if set(payload) - {"recon", "modules"}:
        raise ValueError("Assessment input supports only recon and modules.")
    recon = payload.get("recon")
    modules = payload.get("modules", [])
    if not isinstance(recon, dict):
        raise ValueError("Assessment input requires a recon object.")
    if not isinstance(modules, list) or len(modules) > MAX_MODULES:
        raise ValueError(f"modules must be a list containing at most {MAX_MODULES} entries.")
    normalized_root = _scope_target(root_target, authorization, "Program target")
    assignments: list[dict[str, Any]] = [
        {"id": "recon", "agent": "recon-aggregate", "task": dict(recon)}
    ]
    seen_ids = {"recon"}
    for index, item in enumerate(modules):
        if not isinstance(item, dict) or set(item) != {"id", "agent", "target", "task"}:
            raise ValueError("Each module requires exactly id, agent, target, and task fields.")
        module_id, agent, task = item["id"], item["agent"], item["task"]
        if not isinstance(module_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,48}", module_id):
            raise ValueError("Module IDs must contain 1 to 48 safe characters.")
        if module_id in seen_ids:
            raise ValueError("Module IDs must be unique and cannot be recon.")
        if agent not in OFFLINE_MODULES:
            raise ValueError("Assessment pipeline permits offline review modules only.")
        if not isinstance(task, dict):
            raise ValueError("Every module task must be an object.")
        normalized_target = _scope_target(item["target"], authorization, f"Module {module_id} target")
        _validate_embedded_targets(agent, task, authorization)
        safe_task = dict(task)
        safe_task["target"] = normalized_target
        assignments.append({"id": module_id, "agent": agent, "task": safe_task,
                            "depends_on": ["recon"]})
        seen_ids.add(module_id)
    validate_team_plan(assignments)
    return assignments


def _safe_report_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    safe: list[dict[str, Any]] = []
    for finding in findings[:MAX_REPORT_FINDINGS]:
        item = {key: finding.get(key) for key in ("title", "target", "severity", "status", "description")}
        for key, limit in (("title", 300), ("target", 2048), ("severity", 30),
                           ("status", 40), ("description", 4000)):
            value = item.get(key)
            value = value if isinstance(value, str) else str(value or "")
            for pattern, replacement in _SECRET_PATTERNS:
                value = pattern.sub(replacement, value)
            item[key] = value[:limit]
        def sanitize_evidence(value, depth=0):
            if depth > 4:
                return "[nested evidence omitted]"
            if isinstance(value, dict):
                clean = {}
                for key, child in list(value.items())[:20]:
                    safe_key = str(key)[:80]
                    if re.search(r"(?i)(api[_-]?key|token|password|secret|authorization)", safe_key):
                        clean[safe_key] = "[REDACTED]"
                    else:
                        clean[safe_key] = sanitize_evidence(child, depth + 1)
                return clean
            if isinstance(value, list):
                return [sanitize_evidence(child, depth + 1) for child in value[:20]]
            if isinstance(value, str):
                text_value = value[:500]
                for pattern, replacement in _SECRET_PATTERNS:
                    text_value = pattern.sub(replacement, text_value)
                return text_value
            if value is None or isinstance(value, (bool, int, float)):
                return value
            return str(value)[:500]
        evidence = finding.get("evidence", [])
        item["evidence"] = [sanitize_evidence(entry) for entry in evidence[:10]] if isinstance(evidence, list) else []
        associations = finding.get("cve_associations", [])
        item["cve_associations"] = []
        if isinstance(associations, list):
            for association in associations[:50]:
                if not isinstance(association, dict) or association.get("review_status") != "accepted":
                    continue
                cvss = association.get("cvss")
                item["cve_associations"].append({
                    "review_status": "accepted", "cve_id": str(association.get("cve_id", ""))[:32],
                    "product_cpe": str(association.get("product_cpe", ""))[:1024],
                    "evidence_reference": str(association.get("evidence_reference", ""))[:512],
                    "references": [
                        {"url": str(ref.get("url", ""))[:2048],
                         "source": str(ref.get("source", ""))[:255],
                         "tags": [str(tag)[:80] for tag in (ref.get("tags", []) if isinstance(ref.get("tags", []), list) else [])[:20] if isinstance(tag, str)]}
                        for ref in association.get("references", [])[:20]
                        if isinstance(ref, dict) and isinstance(ref.get("url"), str)
                        and ref["url"].startswith("https://")
                    ],
                    "cvss": {key: cvss.get(key) for key in (
                        "version", "base_score", "severity", "vector", "metric_source",
                        "metric_type", "record_source", "record_feed_key", "record_last_modified",
                        "record_feed_sha256", "score_origin", "official_record_verified")} if isinstance(cvss, dict) else None,
                })
        estimates = finding.get("provisional_cvss_estimates", [])
        item["provisional_cvss_estimates"] = [
            {key: estimate.get(key) for key in ("version", "base_score", "severity", "vector",
                "score_origin", "official_source_verified")}
            for estimate in estimates[:20] if isinstance(estimate, dict)
            and estimate.get("score_origin") == "platform_provisional_estimate"
        ] if isinstance(estimates, list) else []
        safe.append(item)
    return safe


def generate_assessment_report(program_name: str, target: str,
                               findings: list[dict[str, Any]]) -> str:
    safe = _safe_report_findings(findings)
    report = render_report("Security Assessment Report", f"{program_name} ({target})", safe)
    if len(report.encode("utf-8")) > 5_000_000:
        raise ValueError("Generated report exceeds the 5 MB safety limit.")
    return report
