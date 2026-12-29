"""Evidence-bound, analyst-reviewed CVE association for local findings.

Only exact CPE 2.3 matches from the local NVD mirror become candidates.
No title/description similarity matching or automatic CVE acceptance occurs.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from uuid import uuid4
from typing import Any

from ai_hacking_agent.vulnerability_intelligence import score_cvss_vector, validate_cve_id

_CPE_FIELD = re.compile(r"^[A-Za-z0-9._~-]{1,128}$")

_EVIDENCE_REFERENCE_KEYS = ("evidence_reference", "reference", "evidence_id", "id", "uri")


def _evidence_supports_exact_cpe(evidence: Any, reference: str, cpe: str) -> bool:
    if not isinstance(evidence, list):
        return False
    fields = cpe.split(":")
    for item in evidence[:100]:
        if not isinstance(item, dict):
            continue
        if not any(item.get(key) == reference for key in _EVIDENCE_REFERENCE_KEYS):
            continue
        if any(item.get(key) == cpe for key in ("cpe", "cpe23", "product_cpe")):
            return True
        part = item.get("part")
        if part in {"application", "operating-system", "hardware"}:
            part = {"application": "a", "operating-system": "o", "hardware": "h"}[part]
        if (part == fields[2] and item.get("vendor") == fields[3]
                and item.get("product") == fields[4] and item.get("version") == fields[5]):
            return True
    return False



def validate_exact_cpe(cpe23: str) -> str:
    if not isinstance(cpe23, str) or len(cpe23) > 1024:
        raise ValueError("A bounded CPE 2.3 string is required.")
    fields = cpe23.split(":")
    if len(fields) != 13 or fields[:2] != ["cpe", "2.3"]:
        raise ValueError("CPE must use the CPE 2.3 formatted-string binding.")
    for index, value in enumerate(fields[2:], start=2):
        if index >= 6 and value in {"*", "-"}:
            continue
        if not _CPE_FIELD.fullmatch(value):
            raise ValueError("CPE fields contain unsupported values.")
    if fields[2] not in {"a", "o", "h"}:
        raise ValueError("CPE part must be application, operating system, or hardware.")
    if fields[3] in {"*", "-"} or fields[4] in {"*", "-"} or fields[5] in {"*", "-"}:
        raise ValueError("CPE matching requires exact vendor, product and version evidence.")
    return cpe23


class CVEFindingAssociationService:
    """Create exact-match candidates and require explicit analyst review."""

    def __init__(self, findings_database: Any, vulnerability_database: Any):
        self.findings = findings_database
        self.vulnerabilities = vulnerability_database
        with self.findings.connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS finding_cve_associations (
                association_id TEXT PRIMARY KEY, finding_id TEXT NOT NULL,
                cve_id TEXT NOT NULL, product_cpe TEXT NOT NULL,
                evidence_reference TEXT NOT NULL, review_status TEXT NOT NULL,
                cvss_json TEXT, references_json TEXT NOT NULL DEFAULT '[]',
                source_record TEXT NOT NULL, created_at TEXT NOT NULL,
                reviewed_at TEXT, reviewed_by TEXT, review_reason TEXT NOT NULL DEFAULT '',
                UNIQUE(finding_id,cve_id,product_cpe),
                FOREIGN KEY(finding_id) REFERENCES findings(finding_id))""")
            db.execute("""CREATE INDEX IF NOT EXISTS idx_finding_cve_assoc
                ON finding_cve_associations(finding_id,review_status)""")
            columns = {row["name"] for row in db.execute("PRAGMA table_info(finding_cve_associations)")}
            if "references_json" not in columns:
                db.execute("ALTER TABLE finding_cve_associations ADD COLUMN references_json TEXT NOT NULL DEFAULT '[]'")

    def suggest(self, finding_id: str, product_cpe: str,
                evidence_reference: str, estimated_cvss_vector: str | None = None) -> dict[str, Any]:
        if not isinstance(finding_id, str) or not finding_id.strip() or len(finding_id) > 128:
            raise ValueError("A valid finding ID is required.")
        cpe = validate_exact_cpe(product_cpe)
        if (not isinstance(evidence_reference, str)
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9:/._~-]{0,511}", evidence_reference)):
            raise ValueError("Evidence reference must be a bounded opaque identifier without query or fragment data.")
        finding = self.findings.get_finding(finding_id)
        if finding is None:
            raise ValueError("Unknown finding ID.")
        if not _evidence_supports_exact_cpe(finding.get("evidence"), evidence_reference, cpe):
            raise ValueError("Evidence must bind the reference to the exact CPE or matching part/vendor/product/version fields.")
        candidates = self.vulnerabilities.find_by_cpe(cpe, limit=100)
        created = datetime.now(timezone.utc).isoformat()
        stored = []
        with self.findings.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            for item in candidates:
                cve_id = validate_cve_id(item["cve_id"])
                cvss = None
                if item.get("cvss_score") is not None:
                    feed_state = self.vulnerabilities.feed_state(item.get("feed_key"))
                    feed_sha256 = feed_state.get("feed_sha256") if feed_state else None
                    feed_verified = isinstance(feed_sha256, str) and bool(
                        re.fullmatch(r"[0-9a-f]{64}", feed_sha256))
                    cvss = {
                        "version": item.get("cvss_version"),
                        "base_score": item.get("cvss_score"),
                        "severity": item.get("cvss_severity"),
                        "vector": item.get("cvss_vector"),
                        "metric_source": item.get("cvss_source"),
                        "metric_type": item.get("cvss_type"),
                        "record_source": "NVD CVE JSON 2.0 feed",
                        "record_feed_key": item.get("feed_key"),
                        "record_last_modified": item.get("last_modified"),
                        "record_feed_sha256": feed_sha256,
                        "score_origin": "NVD_recorded_CVSS_metric" if feed_verified else "unverified_local_record",
                        "official_record_verified": feed_verified,
                        "note": "The CVE record feed digest is checked before treating this metric as official. Metric source/type identify the organization that supplied the CVSS metric; NVD hosting does not imply NVD authored every score.",
                    }
                association_id = str(uuid4())
                db.execute("""INSERT OR IGNORE INTO finding_cve_associations
                    (association_id,finding_id,cve_id,product_cpe,evidence_reference,
                     review_status,cvss_json,references_json,source_record,created_at)
                    VALUES(?,?,?,?,?,'candidate',?,?,?,?)""",
                    (association_id, finding_id, cve_id, cpe, evidence_reference,
                     json.dumps(cvss, allow_nan=False) if cvss else None,
                     json.dumps(item.get("references", [])[:50], ensure_ascii=False, allow_nan=False),
                     "NVD CVE JSON 2.0 feed", created))
                row = db.execute("""SELECT * FROM finding_cve_associations
                    WHERE finding_id=? AND cve_id=? AND product_cpe=?""",
                    (finding_id, cve_id, cpe)).fetchone()
                stored_item = dict(row)
                stored_item["references"] = json.loads(stored_item.get("references_json") or "[]")
                stored.append(stored_item)
        estimate = None
        if not candidates and estimated_cvss_vector is not None:
            estimate = score_cvss_vector(estimated_cvss_vector)
            estimate["score_origin"] = "platform_provisional_estimate"
            estimate["official_source_verified"] = False
            estimate = self.findings.record_finding_cvss_estimate(
                finding_id, evidence_reference, estimate)
        self.findings.add_audit_event(
            "finding.cve_candidates_generated",
            f"finding_id={finding_id}; exact_cpe_match_count={len(stored)}; "
            f"estimate_generated={estimate is not None}",
            created)
        return {
            "finding_id": finding_id, "product_cpe": cpe,
            "candidate_count": len(stored), "candidates": stored,
            "provisional_cvss_estimate": estimate,
            "automatic_assignment": False,
            "review_required": bool(stored),
        }

    def review(self, association_id: str, decision: str, actor: str,
               reason: str) -> dict[str, Any]:
        if decision not in {"accepted", "rejected"}:
            raise ValueError("Decision must be accepted or rejected.")
        if not isinstance(association_id, str) or not association_id.strip():
            raise ValueError("Association ID is required.")
        if not isinstance(actor, str) or not actor.strip() or len(actor) > 120:
            raise ValueError("Reviewer must contain 1 to 120 characters.")
        if not isinstance(reason, str) or not reason.strip() or len(reason) > 1000:
            raise ValueError("A review reason of 1 to 1000 characters is required.")
        now = datetime.now(timezone.utc).isoformat()
        with self.findings.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM finding_cve_associations WHERE association_id=?",
                             (association_id,)).fetchone()
            if row is None:
                raise ValueError("Unknown CVE association.")
            if row["review_status"] != "candidate":
                raise ValueError("Only pending CVE candidates can be reviewed.")
            db.execute("""UPDATE finding_cve_associations SET review_status=?,
                reviewed_at=?,reviewed_by=?,review_reason=? WHERE association_id=?""",
                (decision, now, actor.strip(), reason.strip(), association_id))
            updated = db.execute("SELECT * FROM finding_cve_associations WHERE association_id=?",
                                 (association_id,)).fetchone()
        self.findings.add_audit_event(
            "finding.cve_association_reviewed",
            f"association_id={association_id}; finding_id={updated['finding_id']}; "
            f"cve_id={updated['cve_id']}; decision={decision}; actor={actor.strip()[:120]}",
            now)
        return dict(updated)

    def list_for_finding(self, finding_id: str) -> list[dict[str, Any]]:
        if not isinstance(finding_id, str) or not finding_id.strip():
            raise ValueError("Finding ID is required.")
        with self.findings.connect() as db:
            rows = db.execute("""SELECT * FROM finding_cve_associations
                WHERE finding_id=? ORDER BY created_at,cve_id""", (finding_id,)).fetchall()
        associations = []
        for row in rows:
            item = dict(row)
            try:
                item["cvss"] = json.loads(item.pop("cvss_json")) if item.get("cvss_json") else None
                item["references"] = json.loads(item.pop("references_json", "[]"))
            except json.JSONDecodeError as exc:
                raise ValueError("Stored CVE metric provenance is corrupted.") from exc
            associations.append(item)
        return associations
