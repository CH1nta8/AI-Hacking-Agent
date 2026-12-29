"""Explicit-consent, bounded client for the official NVD CVE API."""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from ai_hacking_agent.vulnerability_intelligence import validate_cve_id

_ENDPOINT = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_MAX_RESPONSE_BYTES = 2 * 1024 * 1024
_METRIC_KEYS = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")


class NVDLookupError(RuntimeError):
    """Safe, user-facing NVD lookup failure."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _bounded_text(value: Any, limit: int) -> str:
    return value[:limit] if isinstance(value, str) else ""


def _extract_cvss(metrics: dict[str, Any]) -> dict[str, Any] | None:
    for key in _METRIC_KEYS:
        entries = metrics.get(key)
        if not isinstance(entries, list):
            continue
        candidates = [entry for entry in entries if isinstance(entry, dict)]
        candidates.sort(key=lambda entry: entry.get("type") != "Primary")
        for entry in candidates:
            data = entry.get("cvssData")
            if not isinstance(data, dict):
                continue
            score = data.get("baseScore")
            vector = data.get("vectorString")
            version = data.get("version")
            if isinstance(score, (int, float)) and not isinstance(score, bool) and 0 <= score <= 10:
                return {
                    "version": _bounded_text(version, 12),
                    "base_score": float(score),
                    "severity": _bounded_text(data.get("baseSeverity"), 20).lower(),
                    "vector": _bounded_text(vector, 256),
                    "source": _bounded_text(entry.get("source"), 255),
                    "type": _bounded_text(entry.get("type"), 40),
                    "provenance": "NVD CVE API response; metric source is shown separately",
                }
    return None


class NVDClient:
    """Read one CVE by ID; never sends target, host, finding or product inventory data."""

    def __init__(self, timeout: float = 10.0) -> None:
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 1 <= timeout <= 30:
            raise ValueError("NVD timeout must be between 1 and 30 seconds.")
        self.timeout = float(timeout)

    def lookup_cve(self, cve_id: str) -> dict[str, Any]:
        normalized = validate_cve_id(cve_id)
        query = urllib.parse.urlencode({"cveId": normalized})
        url = f"{_ENDPOINT}?{query}"
        headers = {
            "Accept": "application/json",
            "User-Agent": "AI-Hacking-Agent/0.2 (CVE metadata lookup)",
        }
        api_key = os.environ.get("NVD_API_KEY", "").strip()
        if api_key:
            headers["apiKey"] = api_key
        request = urllib.request.Request(url, headers=headers, method="GET")
        opener = urllib.request.build_opener(_NoRedirect)
        try:
            with opener.open(request, timeout=self.timeout) as response:
                status = getattr(response, "status", 200)
                if status != 200:
                    raise NVDLookupError(f"NVD returned HTTP status {status}.")
                payload = response.read(_MAX_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as exc:
            raise NVDLookupError(f"NVD returned HTTP status {exc.code}.") from exc
        except urllib.error.URLError as exc:
            raise NVDLookupError("NVD lookup could not connect; check network access and retry later.") from exc
        except TimeoutError as exc:
            raise NVDLookupError("NVD lookup timed out.") from exc
        except OSError as exc:
            raise NVDLookupError("NVD lookup failed due to a network or response error.") from exc

        if len(payload) > _MAX_RESPONSE_BYTES:
            raise NVDLookupError("NVD response exceeded the 2 MB safety limit.")
        try:
            document = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise NVDLookupError("NVD returned invalid JSON.") from exc
        if not isinstance(document, dict):
            raise NVDLookupError("NVD returned an unexpected response.")
        vulnerabilities = document.get("vulnerabilities")
        if not isinstance(vulnerabilities, list):
            raise NVDLookupError("NVD response did not contain a vulnerability list.")
        if not vulnerabilities:
            return {
                "status": "not_found",
                "cve_id": normalized,
                "source": "NVD CVE API",
                "nvd_record_verified": False,
            }
        first = vulnerabilities[0]
        cve = first.get("cve") if isinstance(first, dict) else None
        if not isinstance(cve, dict) or cve.get("id") != normalized:
            raise NVDLookupError("NVD response CVE identity did not match the requested identifier.")

        descriptions = cve.get("descriptions", [])
        description = ""
        if isinstance(descriptions, list):
            for item in descriptions:
                if isinstance(item, dict) and item.get("lang") == "en":
                    description = _bounded_text(item.get("value"), 4000)
                    break
        references = []
        raw_references = cve.get("references", [])
        if isinstance(raw_references, list):
            for item in raw_references[:20]:
                if isinstance(item, dict):
                    link = item.get("url")
                    if isinstance(link, str) and link.startswith("https://") and len(link) <= 2048:
                        references.append(link)
        cwes = set()
        weaknesses = cve.get("weaknesses", [])
        if isinstance(weaknesses, list):
            for weakness in weaknesses[:30]:
                if not isinstance(weakness, dict):
                    continue
                for item in weakness.get("description", [])[:10]:
                    if isinstance(item, dict):
                        value = item.get("value")
                        if isinstance(value, str) and value.startswith("CWE-") and len(value) <= 16:
                            cwes.add(value)
        metrics = cve.get("metrics", {})
        cvss = _extract_cvss(metrics) if isinstance(metrics, dict) else None
        return {
            "status": "found",
            "cve_id": normalized,
            "source": "NVD CVE API",
            "nvd_record_verified": True,
            "published": _bounded_text(cve.get("published"), 40),
            "last_modified": _bounded_text(cve.get("lastModified"), 40),
            "description": description,
            "cvss": cvss,
            "cwe_ids": sorted(cwes)[:20],
            "references": references,
            "note": "NVD record identity was checked. CVSS metric source/type are reported separately; this lookup does not match the CVE to a local finding or product version.",
        }
