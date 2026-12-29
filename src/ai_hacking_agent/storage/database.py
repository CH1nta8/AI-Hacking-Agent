"""Local SQLite storage for audit events, findings, discovery and asset intelligence."""
import hashlib
import json
import os
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from ai_hacking_agent.policy.safe_json import validate_json_structure


class Database:
    FINDING_SEVERITIES = {"informational", "low", "medium", "high", "critical"}
    FINDING_STATUSES = {"new", "triaged", "confirmed", "false-positive", "accepted", "submitted", "closed"}

    def __init__(self, path: str | Path = "ai_hacking_agent.db") -> None:
        self.path = str(path)
        Path(self.path).expanduser().parent.mkdir(parents=True, exist_ok=True)
        self.initialize()
        self._restrict_file_permissions()

    def _restrict_file_permissions(self) -> None:
        if os.name == "posix" and self.path != ":memory:":
            for candidate in (self.path, self.path + "-wal", self.path + "-shm"):
                try:
                    os.chmod(candidate, 0o600)
                except OSError:
                    pass

    def connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=15)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout=15000")
        connection.execute("PRAGMA foreign_keys=ON")
        return connection

    def initialize(self) -> None:
        with self.connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS audit_events (
                    event_id TEXT PRIMARY KEY, event_type TEXT NOT NULL,
                    message TEXT NOT NULL, created_at TEXT NOT NULL,
                    previous_hash TEXT, event_hash TEXT
                );
                CREATE TABLE IF NOT EXISTS findings (
                    finding_id TEXT PRIMARY KEY, title TEXT NOT NULL, target TEXT NOT NULL,
                    severity TEXT NOT NULL, status TEXT NOT NULL, description TEXT NOT NULL,
                    evidence_json TEXT NOT NULL, evidence_count INTEGER NOT NULL DEFAULT 0,
                    deduplication_key TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE IF NOT EXISTS finding_cve_associations (
                    association_id TEXT PRIMARY KEY,
                    finding_id TEXT NOT NULL,
                    cve_id TEXT NOT NULL,
                    product_cpe TEXT NOT NULL,
                    evidence_reference TEXT NOT NULL,
                    review_status TEXT NOT NULL,
                    cvss_json TEXT,
                    source_record TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    reviewed_at TEXT,
                    reviewed_by TEXT,
                    review_reason TEXT NOT NULL DEFAULT '',
                    UNIQUE(finding_id,cve_id,product_cpe),
                    FOREIGN KEY(finding_id) REFERENCES findings(finding_id)
                );
                CREATE INDEX IF NOT EXISTS idx_finding_cve_assoc
                    ON finding_cve_associations(finding_id,review_status);
                CREATE TABLE IF NOT EXISTS finding_cvss_estimates (
                    estimate_id TEXT PRIMARY KEY, finding_id TEXT NOT NULL,
                    evidence_reference TEXT NOT NULL, version TEXT NOT NULL,
                    base_score REAL NOT NULL CHECK(base_score >= 0 AND base_score <= 10),
                    severity TEXT NOT NULL, vector TEXT NOT NULL,
                    score_origin TEXT NOT NULL CHECK(score_origin='platform_provisional_estimate'),
                    official_source_verified INTEGER NOT NULL DEFAULT 0 CHECK(official_source_verified=0),
                    created_at TEXT NOT NULL,
                    UNIQUE(finding_id,evidence_reference,vector),
                    FOREIGN KEY(finding_id) REFERENCES findings(finding_id)
                );
                CREATE INDEX IF NOT EXISTS idx_finding_cvss_estimates
                    ON finding_cvss_estimates(finding_id,created_at DESC);
                CREATE TABLE IF NOT EXISTS finding_status_events (
                    event_id TEXT PRIMARY KEY,
                    finding_id TEXT NOT NULL,
                    previous_status TEXT NOT NULL,
                    new_status TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY(finding_id) REFERENCES findings(finding_id)
                );
                CREATE INDEX IF NOT EXISTS idx_finding_status_events
                    ON finding_status_events(finding_id,created_at DESC);
                CREATE TABLE IF NOT EXISTS discovery_candidates (
                    candidate_id TEXT PRIMARY KEY,
                    full_name TEXT NOT NULL UNIQUE,
                    url TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    evaluation_json TEXT NOT NULL,
                    review_status TEXT NOT NULL DEFAULT 'pending',
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    change_count INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS discovery_changes (
                    change_id TEXT PRIMARY KEY,
                    full_name TEXT NOT NULL,
                    changed_at TEXT NOT NULL,
                    previous_metadata_json TEXT NOT NULL,
                    current_metadata_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS discovery_notifications (
                    notification_id TEXT PRIMARY KEY,
                    candidate_id TEXT NOT NULL,
                    full_name TEXT NOT NULL,
                    event_type TEXT NOT NULL CHECK(event_type IN ('new','changed')),
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    acknowledged_at TEXT,
                    acknowledged_by TEXT,
                    FOREIGN KEY(candidate_id) REFERENCES discovery_candidates(candidate_id)
                );
                CREATE INDEX IF NOT EXISTS idx_discovery_notifications_inbox
                    ON discovery_notifications(acknowledged_at,created_at DESC);
                CREATE TABLE IF NOT EXISTS mcp_servers (
                    server_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    config_json TEXT NOT NULL,
                    review_status TEXT NOT NULL DEFAULT 'pending'
                        CHECK(review_status IN ('pending','approved','rejected')),
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    reviewed_by TEXT,
                    review_reason TEXT NOT NULL DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_mcp_servers_review
                    ON mcp_servers(review_status,updated_at DESC);
                CREATE TABLE IF NOT EXISTS asset_graph_assets (
                    namespace TEXT NOT NULL,
                    asset_id TEXT NOT NULL,
                    asset TEXT NOT NULL,
                    asset_type TEXT NOT NULL,
                    role TEXT NOT NULL,
                    scope_status TEXT NOT NULL,
                    authorized INTEGER NOT NULL,
                    confidence REAL NOT NULL,
                    first_seen TEXT,
                    last_observed TEXT NOT NULL,
                    sources_json TEXT NOT NULL,
                    provenance_json TEXT NOT NULL,
                    snapshot_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY(namespace, asset_id)
                );
                CREATE INDEX IF NOT EXISTS idx_asset_graph_asset
                    ON asset_graph_assets(namespace, asset);
                CREATE TABLE IF NOT EXISTS asset_graph_events (
                    event_id TEXT PRIMARY KEY,
                    namespace TEXT NOT NULL,
                    asset_id TEXT NOT NULL,
                    asset TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    changed_at TEXT NOT NULL,
                    previous_json TEXT,
                    current_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_asset_graph_events_namespace
                    ON asset_graph_events(namespace, changed_at DESC);
                CREATE TABLE IF NOT EXISTS asset_graph_edges (
                    namespace TEXT NOT NULL, source_asset_id TEXT NOT NULL,
                    relation TEXT NOT NULL, target_asset_id TEXT NOT NULL,
                    first_seen TEXT NOT NULL, last_observed TEXT NOT NULL,
                    PRIMARY KEY(namespace,source_asset_id,relation,target_asset_id)
                );
                CREATE INDEX IF NOT EXISTS idx_asset_graph_edges_namespace
                    ON asset_graph_edges(namespace,source_asset_id);
                CREATE TABLE IF NOT EXISTS recon_schedules (
                    schedule_id TEXT PRIMARY KEY, namespace TEXT NOT NULL, target TEXT NOT NULL,
                    authorization_path TEXT NOT NULL, interval_seconds INTEGER NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 0, consent_json TEXT NOT NULL,
                    next_run_at TEXT NOT NULL, last_run_at TEXT, last_status TEXT,
                    created_at TEXT NOT NULL, updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_recon_schedules_due
                    ON recon_schedules(enabled, next_run_at);
                CREATE TABLE IF NOT EXISTS recon_provider_state (
                    namespace TEXT NOT NULL, provider TEXT NOT NULL,
                    next_allowed_at TEXT, consecutive_failures INTEGER NOT NULL DEFAULT 0,
                    circuit_open_until TEXT, last_status TEXT, updated_at TEXT NOT NULL,
                    PRIMARY KEY(namespace, provider)
                );
                CREATE TABLE IF NOT EXISTS recon_notifications (
                    notification_id TEXT PRIMARY KEY, namespace TEXT NOT NULL,
                    event_id TEXT NOT NULL UNIQUE, asset TEXT NOT NULL,
                    event_type TEXT NOT NULL, created_at TEXT NOT NULL,
                    delivered_at TEXT, payload_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_recon_notifications_pending
                    ON recon_notifications(delivered_at, created_at);
            """)
            audit_columns = {row["name"] for row in db.execute("PRAGMA table_info(audit_events)")}
            if "previous_hash" not in audit_columns:
                db.execute("ALTER TABLE audit_events ADD COLUMN previous_hash TEXT")
            if "event_hash" not in audit_columns:
                db.execute("ALTER TABLE audit_events ADD COLUMN event_hash TEXT")
            previous = "0" * 64
            rows = db.execute("SELECT event_id,event_type,message,created_at,previous_hash,event_hash FROM audit_events ORDER BY rowid").fetchall()
            for row in rows:
                if row["event_hash"]:
                    previous = row["event_hash"]
                    continue
                digest = self._audit_digest(row["event_id"], row["event_type"], row["message"], row["created_at"], previous)
                db.execute("UPDATE audit_events SET previous_hash=?,event_hash=? WHERE event_id=?",
                           (previous, digest, row["event_id"]))
                previous = digest
            association_columns = {row["name"] for row in db.execute("PRAGMA table_info(finding_cve_associations)")}
            if "references_json" not in association_columns:
                db.execute("ALTER TABLE finding_cve_associations ADD COLUMN references_json TEXT NOT NULL DEFAULT '[]'")
            columns = {row["name"] for row in db.execute("PRAGMA table_info(findings)")}
            if "updated_at" not in columns:
                db.execute("ALTER TABLE findings ADD COLUMN updated_at TEXT")
                db.execute("UPDATE findings SET updated_at = created_at WHERE updated_at IS NULL")
            if "evidence_count" not in columns:
                db.execute("ALTER TABLE findings ADD COLUMN evidence_count INTEGER NOT NULL DEFAULT 0")
                rows = db.execute("SELECT finding_id,evidence_json FROM findings").fetchall()
                for row in rows:
                    try:
                        evidence_count = len(json.loads(row["evidence_json"]))
                    except (TypeError, ValueError):
                        evidence_count = 0
                    db.execute("UPDATE findings SET evidence_count=? WHERE finding_id=?",
                               (evidence_count, row["finding_id"]))

    def _append_audit_event(self, db: sqlite3.Connection, event_type: str,
                            message: str, created_at: str) -> str:
        for name, value, limit in (("event_type", event_type, 120), ("message", message, 4000),
                                   ("created_at", created_at, 80)):
            if not isinstance(value, str) or not value.strip() or len(value) > limit:
                raise ValueError(f"Audit {name} must be non-empty and at most {limit} characters.")
        event_id = str(uuid4())
        event_type, message, created_at = event_type.strip(), message.strip(), created_at.strip()
        row = db.execute("SELECT event_hash FROM audit_events ORDER BY rowid DESC LIMIT 1").fetchone()
        previous = row["event_hash"] if row and row["event_hash"] else "0" * 64
        digest = self._audit_digest(event_id, event_type, message, created_at, previous)
        db.execute("""INSERT INTO audit_events
            (event_id,event_type,message,created_at,previous_hash,event_hash)
            VALUES(?,?,?,?,?,?)""", (event_id,event_type,message,created_at,previous,digest))
        return event_id

    def add_audit_event(self, event_type: str, message: str, created_at: str) -> str:
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            event_id = self._append_audit_event(db, event_type, message, created_at)
        self._restrict_file_permissions()
        return event_id

    @staticmethod
    def _audit_digest(event_id: str, event_type: str, message: str,
                      created_at: str, previous_hash: str) -> str:
        payload = json.dumps({"event_id": event_id, "event_type": event_type,
            "message": message, "created_at": created_at, "previous_hash": previous_hash},
            sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def verify_audit_chain(self) -> dict[str, Any]:
        with self.connect() as db:
            rows = db.execute("SELECT event_id,event_type,message,created_at,previous_hash,event_hash FROM audit_events ORDER BY rowid").fetchall()
        previous = "0" * 64
        for index, row in enumerate(rows, start=1):
            expected = self._audit_digest(row["event_id"], row["event_type"], row["message"], row["created_at"], previous)
            if row["previous_hash"] != previous or row["event_hash"] != expected:
                return {"valid": False, "checked": index - 1, "invalid_event_id": row["event_id"]}
            previous = expected
        return {"valid": True, "checked": len(rows), "head_hash": previous}

    def add_finding(self, title: str, target: str, severity: str, description: str,
                    evidence: list[dict[str, Any]], deduplication_key: str) -> str:
        if severity not in self.FINDING_SEVERITIES:
            raise ValueError(f"Unsupported severity: {severity}")
        required = {"title": (title, 300), "target": (target, 2048),
                    "description": (description, 12000), "deduplication_key": (deduplication_key, 500)}
        for name, (value, limit) in required.items():
            if not isinstance(value, str) or not value.strip() or len(value) > limit:
                raise ValueError(f"Finding {name} must be non-empty and at most {limit} characters.")
        if not isinstance(evidence, list) or len(evidence) > 100:
            raise ValueError("Finding evidence must be a list containing at most 100 items.")
        try:
            evidence_json = json.dumps(evidence, ensure_ascii=False, allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise ValueError("Finding evidence must contain JSON-safe values.") from exc
        if len(evidence_json) > 200_000:
            raise ValueError("Finding evidence exceeds the 200 KB storage limit.")
        finding_id = str(uuid4())
        with self.connect() as db:
            db.execute("""INSERT OR IGNORE INTO findings
                (finding_id,title,target,severity,status,description,evidence_json,evidence_count,deduplication_key)
                VALUES(?,?,?,?,?,?,?,?,?)""",
                (finding_id, title.strip(), target.strip(), severity, "new",
                 description.strip(), evidence_json, len(evidence), deduplication_key.strip()))
            row = db.execute("SELECT finding_id FROM findings WHERE deduplication_key = ?",
                             (deduplication_key.strip(),)).fetchone()
        return str(row["finding_id"])

    def list_accepted_cve_associations(self, finding_id: str) -> list[dict[str, Any]]:
        if not isinstance(finding_id, str) or not finding_id.strip():
            raise ValueError("Finding ID is required.")
        with self.connect() as db:
            rows = db.execute("""SELECT association_id,finding_id,cve_id,product_cpe,
                evidence_reference,review_status,cvss_json,references_json,source_record,created_at,
                reviewed_at,reviewed_by,review_reason FROM finding_cve_associations
                WHERE finding_id=? AND review_status='accepted' ORDER BY cve_id,product_cpe""",
                (finding_id.strip(),)).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            try:
                item["cvss"] = json.loads(item.pop("cvss_json")) if item.get("cvss_json") else None
                item["references"] = json.loads(item.pop("references_json", "[]"))
            except json.JSONDecodeError as exc:
                raise ValueError("Stored CVE metric provenance is corrupted.") from exc
            result.append(item)
        return result

    def record_finding_cvss_estimate(self, finding_id: str, evidence_reference: str,
                                     estimate: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(finding_id, str) or not finding_id.strip():
            raise ValueError("Finding ID is required.")
        if not isinstance(evidence_reference, str) or not evidence_reference.strip() or len(evidence_reference) > 512:
            raise ValueError("A bounded evidence reference is required.")
        if not isinstance(estimate, dict) or estimate.get("score_origin") != "platform_provisional_estimate":
            raise ValueError("Only explicitly labelled platform provisional estimates can be stored.")
        score = estimate.get("base_score")
        if isinstance(score, bool) or not isinstance(score, (int, float)) or not 0 <= score <= 10:
            raise ValueError("Provisional CVSS score must be between 0 and 10.")
        version, vector, severity = estimate.get("version"), estimate.get("vector"), estimate.get("severity")
        if version not in {"3.1", "4.0"} or not isinstance(vector, str) or len(vector) > 512:
            raise ValueError("Provisional CVSS version or vector is invalid.")
        if severity not in {"none", "low", "medium", "high", "critical"} or estimate.get("official_source_verified") is not False:
            raise ValueError("A provisional estimate must have a valid severity and cannot be official.")
        now, estimate_id = datetime.now(timezone.utc).isoformat(), str(uuid4())
        with self.connect() as db:
            db.execute("""INSERT INTO finding_cvss_estimates
                (estimate_id,finding_id,evidence_reference,version,base_score,severity,
                 vector,score_origin,official_source_verified,created_at)
                VALUES(?,?,?,?,?,?,?,?,0,?) ON CONFLICT(finding_id,evidence_reference,vector) DO NOTHING""",
                (estimate_id,finding_id.strip(),evidence_reference.strip(),version,
                 float(score),severity,vector,"platform_provisional_estimate",now))
            row = db.execute("""SELECT * FROM finding_cvss_estimates
                WHERE finding_id=? AND evidence_reference=? AND vector=?""",
                (finding_id.strip(),evidence_reference.strip(),vector)).fetchone()
        result = dict(row)
        result["official_source_verified"] = False
        return result

    def list_finding_cvss_estimates(self, finding_id: str) -> list[dict[str, Any]]:
        if not isinstance(finding_id, str) or not finding_id.strip():
            raise ValueError("Finding ID is required.")
        with self.connect() as db:
            rows = db.execute("""SELECT * FROM finding_cvss_estimates
                WHERE finding_id=? ORDER BY created_at DESC,estimate_id""",
                (finding_id.strip(),)).fetchall()
        result = [dict(row) for row in rows]
        for item in result:
            item["official_source_verified"] = False
        return result

    FINDING_STATUS_TRANSITIONS = {
        "new": {"triaged", "false-positive"},
        "triaged": {"confirmed", "false-positive", "accepted"},
        "confirmed": {"submitted", "accepted", "closed"},
        "false-positive": {"triaged"},
        "accepted": {"triaged", "closed"},
        "submitted": {"accepted", "closed"},
        "closed": {"triaged"},
    }

    def update_finding_status(self, finding_id: str, status: str,
                              actor: str = "operator", reason: str = "") -> bool:
        """Apply an explicit lifecycle transition and atomically record its history."""
        if status not in self.FINDING_STATUSES:
            raise ValueError(f"Unsupported finding status: {status}")
        if not isinstance(finding_id, str) or not finding_id.strip():
            raise ValueError("A finding ID is required.")
        if not isinstance(actor, str) or not actor.strip() or len(actor.strip()) > 120:
            raise ValueError("Finding status actor must contain 1 to 120 characters.")
        if not isinstance(reason, str) or len(reason) > 1000:
            raise ValueError("Finding status reason must be at most 1000 characters.")
        now = datetime.now(timezone.utc).isoformat()
        event_id = str(uuid4())
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT status FROM findings WHERE finding_id=?",
                             (finding_id.strip(),)).fetchone()
            if row is None:
                return False
            previous = row["status"]
            if previous == status:
                return True
            if status not in self.FINDING_STATUS_TRANSITIONS.get(previous, set()):
                raise ValueError(f"Invalid finding status transition: {previous} -> {status}.")
            db.execute("UPDATE findings SET status=?,updated_at=? WHERE finding_id=?",
                       (status, now, finding_id.strip()))
            db.execute("""INSERT INTO finding_status_events
                (event_id,finding_id,previous_status,new_status,actor,reason,created_at)
                VALUES(?,?,?,?,?,?,?)""",
                (event_id,finding_id.strip(),previous,status,actor.strip(),reason.strip(),now))
        return True

    def list_finding_status_events(self, finding_id: str, limit: int = 100) -> list[dict[str, Any]]:
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 500:
            raise ValueError("Finding status history limit must be between 1 and 500.")
        if not isinstance(finding_id, str) or not finding_id.strip():
            raise ValueError("A finding ID is required.")
        with self.connect() as db:
            rows = db.execute("""SELECT event_id,finding_id,previous_status,new_status,
                actor,reason,created_at FROM finding_status_events
                WHERE finding_id=? ORDER BY created_at DESC,event_id DESC LIMIT ?""",
                (finding_id.strip(),limit)).fetchall()
        return [dict(row) for row in rows]

    @staticmethod
    def _finding_row(row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        try:
            item["evidence"] = json.loads(item.pop("evidence_json"))
        except (KeyError, json.JSONDecodeError) as exc:
            raise ValueError("Stored finding evidence is corrupted; restore from a trusted backup.") from exc
        return item

    def get_finding(self, finding_id: str) -> dict[str, Any] | None:
        with self.connect() as db:
            row = db.execute("SELECT * FROM findings WHERE finding_id=?", (finding_id,)).fetchone()
        return None if row is None else self._finding_row(row)

    def list_finding_summaries(self, limit: int = 1000) -> list[dict[str, Any]]:
        """Return bounded finding metadata without loading evidence blobs."""
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 5000:
            raise ValueError("Finding summary limit must be between 1 and 5000.")
        with self.connect() as db:
            rows = db.execute("""SELECT finding_id,title,target,severity,status,created_at,
                updated_at,evidence_count FROM findings
                ORDER BY created_at DESC,finding_id LIMIT ?""", (limit,)).fetchall()
        return [dict(row) for row in rows]

    def list_findings(self, status: str | None = None) -> list[dict[str, Any]]:
        if status is not None and status not in self.FINDING_STATUSES:
            raise ValueError(f"Unsupported finding status: {status}")
        with self.connect() as db:
            rows = (db.execute("SELECT * FROM findings ORDER BY created_at DESC,finding_id").fetchall()
                    if status is None else db.execute(
                        "SELECT * FROM findings WHERE status=? ORDER BY created_at DESC,finding_id",
                        (status,)).fetchall())
        return [self._finding_row(row) for row in rows]

    def list_audit_events(self, limit: int = 500) -> list[dict[str, Any]]:
        if limit < 1 or limit > 10000:
            raise ValueError("Audit event limit must be between 1 and 10000.")
        with self.connect() as db:
            rows = db.execute("SELECT * FROM audit_events ORDER BY created_at DESC,event_id LIMIT ?",
                              (limit,)).fetchall()
        return [dict(row) for row in rows]

    @staticmethod
    def _asset_snapshot(item: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(item, dict):
            raise ValueError("Asset graph entries must be objects.")
        asset = item.get("asset")
        asset_id = item.get("asset_id")
        if not isinstance(asset, str) or not asset or len(asset) > 253:
            raise ValueError("Asset graph hostname must be bounded text.")
        if not isinstance(asset_id, str) or len(asset_id) != 64 or any(c not in "0123456789abcdef" for c in asset_id):
            raise ValueError("Asset graph ID must be a lowercase SHA-256 hex digest.")
        if asset_id != hashlib.sha256(asset.encode("utf-8")).hexdigest():
            raise ValueError("Asset graph ID does not match the canonical asset value.")
        scope_status = item.get("scope_status")
        if scope_status not in {"in_scope", "out_of_scope", "unverified"}:
            raise ValueError("Asset graph scope status is invalid.")
        authorized = item.get("authorized")
        if not isinstance(authorized, bool) or authorized != (scope_status == "in_scope"):
            raise ValueError("Asset authorization flag must agree with scope status.")
        confidence = item.get("confidence", 0.0)
        if isinstance(confidence, bool) or not isinstance(confidence, (int, float)) or not 0 <= confidence <= 1:
            raise ValueError("Asset confidence must be between 0 and 1.")
        sources = item.get("sources", [])
        provenance = item.get("provenance", [])
        if not isinstance(sources, list) or len(sources) > 100 or any(not isinstance(x, str) or not x or len(x) > 120 for x in sources):
            raise ValueError("Asset sources must be a bounded string list.")
        if not isinstance(provenance, list) or len(provenance) > 100:
            raise ValueError("Asset provenance must contain at most 100 entries.")
        safe_provenance = []
        for entry in provenance:
            if not isinstance(entry, dict):
                raise ValueError("Asset provenance entries must be objects.")
            safe = {}
            for key in ("source", "observation_type", "observed_at"):
                value = entry.get(key)
                if value is not None:
                    if not isinstance(value, str) or len(value) > 256:
                        raise ValueError("Asset provenance text exceeds its bound.")
                    safe[key] = value
            score = entry.get("confidence", 0.0)
            if isinstance(score, bool) or not isinstance(score, (int, float)) or not 0 <= score <= 1:
                raise ValueError("Asset provenance confidence is invalid.")
            safe["confidence"] = float(score)
            safe_provenance.append(safe)
        first_seen = item.get("first_seen")
        if first_seen is not None:
            if not isinstance(first_seen, str) or len(first_seen) > 80:
                raise ValueError("Asset first_seen must be a bounded ISO timestamp.")
            try:
                parsed_first_seen = datetime.fromisoformat(first_seen.replace("Z", "+00:00"))
            except ValueError as exc:
                raise ValueError("Asset first_seen must be a valid ISO timestamp.") from exc
            if parsed_first_seen.tzinfo is None or parsed_first_seen.utcoffset() is None:
                raise ValueError("Asset first_seen must include a timezone.")
        snapshot = {
            "asset_id": asset_id, "asset": asset, "type": str(item.get("type", "unknown"))[:40],
            "role": str(item.get("role", "unknown"))[:80], "scope_status": scope_status,
            "authorized": authorized, "confidence": float(confidence),
            "first_seen": first_seen, "sources": sorted(set(sources)),
            "provenance": safe_provenance,
        }
        encoded = json.dumps(snapshot, sort_keys=True, ensure_ascii=False, allow_nan=False)
        if len(encoded) > 100_000:
            raise ValueError("Asset snapshot exceeds the 100 KB storage limit.")
        return snapshot

    def upsert_asset_graph(self, namespace: str, assets: list[dict[str, Any]]) -> dict[str, int]:
        if not isinstance(namespace, str) or not namespace.strip() or len(namespace) > 200:
            raise ValueError("Asset graph namespace is required and must be bounded.")
        if not isinstance(assets, list) or len(assets) > 5000:
            raise ValueError("Asset graph accepts at most 5000 assets per snapshot.")
        prepared = [self._asset_snapshot(item) for item in assets]
        ids = [item["asset_id"] for item in prepared]
        if len(ids) != len(set(ids)):
            raise ValueError("Asset graph snapshot contains duplicate asset IDs.")
        now = datetime.now(timezone.utc).isoformat()
        counts = {"discovered": 0, "changed": 0, "unchanged": 0}
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            for item in prepared:
                asset_id = item["asset_id"]
                encoded = json.dumps(item, sort_keys=True, ensure_ascii=False, allow_nan=False)
                old = db.execute(
                    "SELECT snapshot_json,created_at FROM asset_graph_assets WHERE namespace=? AND asset_id=?",
                    (namespace.strip(), asset_id)).fetchone()
                if old is None:
                    event_type = "discovered"
                    previous_json = None
                    created_at = now
                    counts["discovered"] += 1
                else:
                    previous_json = old["snapshot_json"]
                    created_at = old["created_at"]
                    if previous_json == encoded:
                        event_type = None
                        counts["unchanged"] += 1
                    else:
                        event_type = "changed"
                        counts["changed"] += 1
                db.execute("""INSERT INTO asset_graph_assets
                    (namespace,asset_id,asset,asset_type,role,scope_status,authorized,confidence,
                     first_seen,last_observed,sources_json,provenance_json,snapshot_json,created_at,updated_at)
                    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                    ON CONFLICT(namespace,asset_id) DO UPDATE SET
                    asset=excluded.asset,asset_type=excluded.asset_type,role=excluded.role,
                    scope_status=excluded.scope_status,authorized=excluded.authorized,
                    confidence=excluded.confidence,first_seen=COALESCE(asset_graph_assets.first_seen,excluded.first_seen),
                    last_observed=excluded.last_observed,sources_json=excluded.sources_json,
                    provenance_json=excluded.provenance_json,snapshot_json=excluded.snapshot_json,
                    updated_at=excluded.updated_at""",
                    (namespace.strip(), asset_id, item["asset"], item["type"], item["role"],
                     item["scope_status"], int(item["authorized"]), item["confidence"],
                     item["first_seen"], now, json.dumps(item["sources"]), json.dumps(item["provenance"]),
                     encoded, created_at, now))
                if event_type:
                    db.execute("""INSERT INTO asset_graph_events
                        (event_id,namespace,asset_id,asset,event_type,changed_at,previous_json,current_json)
                        VALUES(?,?,?,?,?,?,?,?)""",
                        (str(uuid4()), namespace.strip(), asset_id, item["asset"], event_type,
                         now, previous_json, encoded))
        self._restrict_file_permissions()
        return counts

    def list_asset_graph(self, namespace: str, limit: int = 1000) -> list[dict[str, Any]]:
        if not isinstance(namespace, str) or not namespace.strip() or len(namespace) > 200:
            raise ValueError("Asset graph namespace is required.")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 5000:
            raise ValueError("Asset graph limit must be between 1 and 5000.")
        with self.connect() as db:
            rows = db.execute("""SELECT * FROM asset_graph_assets WHERE namespace=?
                ORDER BY updated_at DESC,asset LIMIT ?""", (namespace.strip(), limit)).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["authorized"] = bool(item["authorized"])
            item["sources"] = json.loads(item.pop("sources_json"))
            item["provenance"] = json.loads(item.pop("provenance_json"))
            item["snapshot"] = json.loads(item.pop("snapshot_json"))
            result.append(item)
        return result

    def list_asset_graph_events(self, namespace: str, limit: int = 100) -> list[dict[str, Any]]:
        if not isinstance(namespace, str) or not namespace.strip() or len(namespace) > 200:
            raise ValueError("Asset graph namespace is required.")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise ValueError("Asset graph event limit must be between 1 and 1000.")
        with self.connect() as db:
            rows = db.execute("""SELECT * FROM asset_graph_events WHERE namespace=?
                ORDER BY changed_at DESC,event_id DESC LIMIT ?""", (namespace.strip(), limit)).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["previous"] = json.loads(item.pop("previous_json")) if item["previous_json"] else None
            item["current"] = json.loads(item.pop("current_json"))
            result.append(item)
        return result

    def save_discovery_candidate(self, candidate: dict[str, Any],
                                 evaluation: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(candidate, dict) or not isinstance(evaluation, dict):
            raise ValueError("Candidate and evaluation must be objects.")
        full_name, url = candidate.get("name"), candidate.get("url")
        if not isinstance(full_name, str) or not full_name.strip() or len(full_name) > 200:
            raise ValueError("Discovery candidate requires a valid repository full name.")
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}", full_name):
            raise ValueError("Repository name must use canonical owner/repository form.")
        if not isinstance(url, str) or url != f"https://github.com/{full_name}":
            raise ValueError("Candidate URL must match its canonical GitHub repository name.")
        now = candidate.get("discovered_at") or evaluation.get("evaluated_at") or ""
        if not isinstance(now, str) or not now.strip() or len(now) > 80:
            raise ValueError("Discovery candidate requires a bounded discovery timestamp.")
        now = now.strip()
        try:
            parsed_timestamp = datetime.fromisoformat(now.replace("Z", "+00:00"))
        except ValueError:
            raise ValueError("Discovery timestamp must be a valid ISO-8601 value.") from None
        if parsed_timestamp.tzinfo is None:
            raise ValueError("Discovery timestamp must include a timezone.")
        stable_metadata = dict(candidate)
        for transient in ("discovered_at", "enriched_at", "enrichment_errors", "evaluation"):
            stable_metadata.pop(transient, None)
        try:
            validate_json_structure(stable_metadata, max_depth=32, max_nodes=50_000)
            validate_json_structure(evaluation, max_depth=32, max_nodes=10_000)
            metadata_json = json.dumps(stable_metadata, sort_keys=True, ensure_ascii=False, allow_nan=False)
            evaluation_json = json.dumps(evaluation, sort_keys=True, ensure_ascii=False, allow_nan=False)
        except (TypeError, ValueError, RecursionError, UnicodeError) as exc:
            raise ValueError("Discovery metadata and evaluation must be JSON-safe.") from exc
        if len(metadata_json) > 100_000 or len(evaluation_json) > 50_000:
            raise ValueError("Discovery candidate metadata exceeds storage limits.")
        notification_id = None
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            old = db.execute("SELECT * FROM discovery_candidates WHERE full_name=? COLLATE NOCASE",
                             (full_name.strip(),)).fetchone()
            if old is None:
                candidate_id = str(uuid4())
                db.execute("""INSERT INTO discovery_candidates
                    (candidate_id,full_name,url,metadata_json,evaluation_json,review_status,
                     first_seen,last_seen,change_count) VALUES(?,?,?,?,?,'pending',?,?,0)""",
                    (candidate_id, full_name.strip(), url, metadata_json, evaluation_json, now, now))
                changed, event_type = False, "new"
            else:
                candidate_id = old["candidate_id"]
                changed = old["metadata_json"] != metadata_json
                event_type = "changed"
                if changed:
                    db.execute("""INSERT INTO discovery_changes
                        (change_id,full_name,changed_at,previous_metadata_json,current_metadata_json)
                        VALUES(?,?,?,?,?)""",
                        (str(uuid4()), full_name.strip(), now, old["metadata_json"], metadata_json))
                db.execute("""UPDATE discovery_candidates SET full_name=?,url=?,metadata_json=?,evaluation_json=?,
                    last_seen=?,change_count=change_count+?,review_status=CASE
                    WHEN ? THEN 'pending' ELSE review_status END WHERE candidate_id=?""",
                    (full_name.strip(), url, metadata_json, evaluation_json, now,
                     int(changed), int(changed), candidate_id))
            if old is None or changed:
                notification_id = str(uuid4())
                payload = {
                    "name": full_name.strip(), "url": url,
                    "license": str(candidate.get("license") or "unknown")[:80],
                    "score": evaluation.get("score"),
                    "risk_level": evaluation.get("risk_level"),
                    "risk_flags": evaluation.get("risk_flags", [])[:30]
                        if isinstance(evaluation.get("risk_flags", []), list) else [],
                }
                db.execute("""INSERT INTO discovery_notifications
                    (notification_id,candidate_id,full_name,event_type,payload_json,created_at)
                    VALUES(?,?,?,?,?,?)""",
                    (notification_id, candidate_id, full_name.strip(), event_type,
                     json.dumps(payload, sort_keys=True, ensure_ascii=False, allow_nan=False), now))
        return {"candidate_id": candidate_id, "full_name": full_name.strip(),
                "new": old is None, "changed": changed, "notification_id": notification_id}

    def list_discovery_candidates(self, review_status: str | None = None) -> list[dict[str, Any]]:
        allowed = {"pending", "reviewed", "approved", "rejected"}
        if review_status is not None and review_status not in allowed:
            raise ValueError("Unsupported discovery review status.")
        with self.connect() as db:
            rows = (db.execute("SELECT * FROM discovery_candidates ORDER BY last_seen DESC,full_name").fetchall()
                    if review_status is None else db.execute(
                        "SELECT * FROM discovery_candidates WHERE review_status=? ORDER BY last_seen DESC,full_name",
                        (review_status,)).fetchall())
        result = []
        for row in rows:
            item = dict(row)
            item["metadata"] = json.loads(item.pop("metadata_json"))
            item["evaluation"] = json.loads(item.pop("evaluation_json"))
            result.append(item)
        return result

    def review_discovery_candidate(self, candidate_id: str, decision: str,
                                   actor: str = "operator",
                                   reason: str = "Manual ecosystem candidate review.") -> bool:
        if decision not in {"reviewed", "approved", "rejected"}:
            raise ValueError("Decision must be reviewed, approved, or rejected.")
        if not isinstance(candidate_id, str) or not candidate_id.strip() or len(candidate_id) > 64:
            raise ValueError("Candidate ID is invalid.")
        if not isinstance(actor, str) or not actor.strip() or len(actor) > 120:
            raise ValueError("Reviewer must contain 1 to 120 characters.")
        if not isinstance(reason, str) or not reason.strip() or len(reason) > 1000:
            raise ValueError("Review reason must contain 1 to 1000 characters.")
        now = datetime.now(timezone.utc).isoformat()
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT review_status,full_name FROM discovery_candidates WHERE candidate_id=?",
                             (candidate_id.strip(),)).fetchone()
            if row is None:
                return False
            if decision == "approved" and row["review_status"] != "reviewed":
                raise ValueError("A candidate must be in reviewed state before approval.")
            changed = db.execute("UPDATE discovery_candidates SET review_status=? WHERE candidate_id=?",
                                  (decision, candidate_id.strip())).rowcount == 1
            if changed:
                self._append_audit_event(
                    db, "discovery.candidate_reviewed",
                    f"candidate={row['full_name'][:200]}; decision={decision}; actor={actor.strip()}; reason={reason.strip()[:1000]}",
                    now)
        if changed:
            self._restrict_file_permissions()
        return changed

    def list_discovery_notifications(self, *, unread_only: bool = True,
                                     limit: int = 100) -> list[dict[str, Any]]:
        if type(unread_only) is not bool:
            raise ValueError("unread_only must be a boolean.")
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 1000:
            raise ValueError("Notification limit must be between 1 and 1000.")
        with self.connect() as db:
            rows = db.execute(
                "SELECT * FROM discovery_notifications " +
                ("WHERE acknowledged_at IS NULL " if unread_only else "") +
                "ORDER BY created_at DESC,notification_id LIMIT ?", (limit,)).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["payload"] = json.loads(item.pop("payload_json"))
            result.append(item)
        return result

    def acknowledge_discovery_notification(self, notification_id: str,
                                            actor: str = "operator") -> bool:
        if not isinstance(notification_id, str) or not notification_id.strip() or len(notification_id) > 64:
            raise ValueError("Notification ID is invalid.")
        if not isinstance(actor, str) or not actor.strip() or len(actor) > 120:
            raise ValueError("Acknowledgement actor must contain 1 to 120 characters.")
        now = datetime.now(timezone.utc).isoformat()
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            changed = db.execute("""UPDATE discovery_notifications
                SET acknowledged_at=?,acknowledged_by=?
                WHERE notification_id=? AND acknowledged_at IS NULL""",
                (now, actor.strip(), notification_id.strip())).rowcount == 1
            if changed:
                self._append_audit_event(
                    db, "discovery.notification_acknowledged",
                    f"notification={notification_id.strip()}; actor={actor.strip()}", now)
        if changed:
            self._restrict_file_permissions()
        return changed

    def list_discovery_changes(self, full_name: str | None = None,
                               limit: int = 100) -> list[dict[str, Any]]:
        if limit < 1 or limit > 1000:
            raise ValueError("Discovery change limit must be between 1 and 1000.")
        with self.connect() as db:
            rows = (db.execute("SELECT * FROM discovery_changes ORDER BY changed_at DESC LIMIT ?",
                               (limit,)).fetchall() if full_name is None else db.execute(
                "SELECT * FROM discovery_changes WHERE full_name=? ORDER BY changed_at DESC LIMIT ?",
                (full_name, limit)).fetchall())
        result = []
        for row in rows:
            item = dict(row)
            item["previous_metadata"] = json.loads(item.pop("previous_metadata_json"))
            item["current_metadata"] = json.loads(item.pop("current_metadata_json"))
            result.append(item)
        return result


    def upsert_asset_graph_edges(self, namespace: str,
                                 relationships: list[dict[str, Any]]) -> dict[str, int]:
        """Persist only bounded relationships whose endpoints are in this scoped graph."""
        if not isinstance(namespace, str) or not namespace.strip() or len(namespace) > 200:
            raise ValueError("Asset graph namespace is required.")
        if not isinstance(relationships, list) or len(relationships) > 10000:
            raise ValueError("Asset graph accepts at most 10000 relationships.")
        prepared = []
        for item in relationships:
            if not isinstance(item, dict):
                raise ValueError("Asset graph relationships must be objects.")
            source, target, relation = item.get("source"), item.get("target"), item.get("relation")
            if any(not isinstance(value, str) or not value.strip() or len(value) > 253
                   for value in (source, target)):
                raise ValueError("Relationship endpoints must be bounded asset labels.")
            if relation != "lexical-parent-candidate":
                raise ValueError("Unsupported asset relationship type.")
            source, target = source.strip().lower().rstrip("."), target.strip().lower().rstrip(".")
            if source == target:
                raise ValueError("Relationship endpoints must be distinct.")
            prepared.append((source, relation, target))
        now = datetime.now(timezone.utc).isoformat()
        counts = {"stored": 0, "skipped_missing_endpoint": 0}
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            for source, relation, target in prepared:
                source_rows = db.execute("""SELECT asset_id FROM asset_graph_assets
                    WHERE namespace=? AND lower(rtrim(asset,'.'))=? LIMIT 2""",
                    (namespace.strip(), source)).fetchall()
                target_rows = db.execute("""SELECT asset_id FROM asset_graph_assets
                    WHERE namespace=? AND lower(rtrim(asset,'.'))=? LIMIT 2""",
                    (namespace.strip(), target)).fetchall()
                if len(source_rows) != 1 or len(target_rows) != 1:
                    counts["skipped_missing_endpoint"] += 1
                    continue
                source_id, target_id = source_rows[0]["asset_id"], target_rows[0]["asset_id"]
                db.execute("""INSERT INTO asset_graph_edges
                    (namespace,source_asset_id,relation,target_asset_id,first_seen,last_observed)
                    VALUES(?,?,?,?,?,?) ON CONFLICT(namespace,source_asset_id,relation,target_asset_id)
                    DO UPDATE SET last_observed=excluded.last_observed""",
                    (namespace.strip(), source_id, relation, target_id, now, now))
                counts["stored"] += 1
        return counts

    def list_asset_graph_edges(self, namespace: str, limit: int = 1000) -> list[dict[str, Any]]:
        if not isinstance(namespace, str) or not namespace.strip() or len(namespace) > 200:
            raise ValueError("Asset graph namespace is required.")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 10000:
            raise ValueError("Asset graph edge limit must be between 1 and 10000.")
        with self.connect() as db:
            rows = db.execute("""SELECT e.relation,s.asset AS source,t.asset AS target,
                s.scope_status AS source_scope,t.scope_status AS target_scope,
                e.first_seen,e.last_observed
                FROM asset_graph_edges e
                JOIN asset_graph_assets s ON s.namespace=e.namespace AND s.asset_id=e.source_asset_id
                JOIN asset_graph_assets t ON t.namespace=e.namespace AND t.asset_id=e.target_asset_id
                WHERE e.namespace=? ORDER BY e.last_observed DESC LIMIT ?""",
                (namespace.strip(), limit)).fetchall()
        return [dict(row) for row in rows]

    def get_discovery_candidate(self, candidate_id: str) -> dict[str, Any] | None:
        if not isinstance(candidate_id, str) or not candidate_id.strip() or len(candidate_id) > 64:
            raise ValueError("A valid discovery candidate ID is required.")
        with self.connect() as db:
            row = db.execute("SELECT * FROM discovery_candidates WHERE candidate_id=?",
                             (candidate_id.strip(),)).fetchone()
        if row is None:
            return None
        item = dict(row)
        item["metadata"] = json.loads(item.pop("metadata_json"))
        item["evaluation"] = json.loads(item.pop("evaluation_json"))
        return item

    def save_mcp_servers(self, servers: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Import a bounded MCP batch atomically with its audit events."""
        if not isinstance(servers, list) or not 0 <= len(servers) <= 50:
            raise ValueError("MCP server batch must contain between 0 and 50 definitions.")
        prepared = []
        seen_names = set()
        for server in servers:
            if not isinstance(server, dict):
                raise ValueError("MCP server definition must be an object.")
            name = server.get("name")
            if not isinstance(name, str) or not name.strip() or len(name) > 64:
                raise ValueError("MCP server name is required.")
            normalized_name = name.strip().casefold()
            if normalized_name in seen_names:
                raise ValueError("MCP server batch contains duplicate names.")
            seen_names.add(normalized_name)
            source_candidate_id = server.get("source_candidate_id")
            if source_candidate_id is not None:
                if not isinstance(source_candidate_id, str) or len(source_candidate_id) > 64:
                    raise ValueError("MCP source candidate ID is invalid.")
                source = self.get_discovery_candidate(source_candidate_id)
                if source is None or source.get("review_status") != "approved":
                    raise ValueError("MCP source repository must be approved before server registration.")
            config = {key: server.get(key) for key in (
                "name", "transport", "command", "args", "env", "image", "source_candidate_id")}
            config["name"] = name.strip()
            try:
                encoded = json.dumps(config, sort_keys=True, ensure_ascii=False, allow_nan=False)
            except (TypeError, ValueError, RecursionError):
                raise ValueError("MCP server configuration must be JSON-safe.") from None
            if len(encoded.encode("utf-8")) > 32_000:
                raise ValueError("MCP server configuration exceeds 32 KB.")
            prepared.append((name.strip(), encoded))

        now = datetime.now(timezone.utc).isoformat()
        server_ids = []
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            for name, encoded in prepared:
                old = db.execute("SELECT * FROM mcp_servers WHERE name=? COLLATE NOCASE",
                                 (name,)).fetchone()
                is_new = old is None
                changed = False
                if is_new:
                    server_id = str(uuid4())
                    db.execute("""INSERT INTO mcp_servers
                        (server_id,name,config_json,review_status,created_at,updated_at)
                        VALUES(?,?,?,'pending',?,?)""",
                        (server_id, name, encoded, now, now))
                else:
                    server_id = old["server_id"]
                    changed = old["config_json"] != encoded
                    db.execute("""UPDATE mcp_servers SET config_json=?,updated_at=?,
                        review_status=CASE WHEN ? THEN 'pending' ELSE review_status END,
                        reviewed_by=CASE WHEN ? THEN NULL ELSE reviewed_by END,
                        review_reason=CASE WHEN ? THEN '' ELSE review_reason END
                        WHERE server_id=?""",
                        (encoded, now, int(changed), int(changed), int(changed), server_id))
                self._append_audit_event(
                    db, "mcp.server_imported",
                    f"server={name[:64]}; new={is_new}; configuration_changed={changed}",
                    now,
                )
                server_ids.append(server_id)
        self._restrict_file_permissions()
        return [self.get_mcp_server(server_id) for server_id in server_ids]

    def save_mcp_server(self, server: dict[str, Any]) -> dict[str, Any]:
        return self.save_mcp_servers([server])[0]

    def get_mcp_server(self, server_id_or_name: str) -> dict[str, Any] | None:
        if not isinstance(server_id_or_name, str) or not server_id_or_name.strip() or len(server_id_or_name) > 128:
            raise ValueError("A valid MCP server ID or name is required.")
        with self.connect() as db:
            row = db.execute("""SELECT * FROM mcp_servers
                WHERE server_id=? OR name=? COLLATE NOCASE""",
                (server_id_or_name.strip(), server_id_or_name.strip())).fetchone()
        if row is None:
            return None
        item = dict(row)
        config = json.loads(item.pop("config_json"))
        item.update(config)
        item["status"] = item.pop("review_status")
        item["auto_start"] = False
        item["auto_install"] = False
        item["tools"] = []
        return item

    def list_mcp_servers(self, status: str | None = None) -> list[dict[str, Any]]:
        if status is not None and status not in {"pending", "approved", "rejected"}:
            raise ValueError("MCP status must be pending, approved or rejected.")
        with self.connect() as db:
            rows = (db.execute("SELECT server_id FROM mcp_servers ORDER BY name").fetchall()
                    if status is None else db.execute(
                        "SELECT server_id FROM mcp_servers WHERE review_status=? ORDER BY name",
                        (status,)).fetchall())
        return [item for row in rows if (item := self.get_mcp_server(row["server_id"])) is not None]

    def review_mcp_server(self, name: str, decision: str, actor: str, reason: str) -> dict[str, Any] | None:
        if decision not in {"approved", "rejected"}:
            raise ValueError("MCP decision must be approved or rejected.")
        if not isinstance(actor, str) or not actor.strip() or len(actor) > 120:
            raise ValueError("MCP reviewer must contain 1 to 120 characters.")
        if not isinstance(reason, str) or not reason.strip() or len(reason) > 1000:
            raise ValueError("MCP review reason must contain 1 to 1000 characters.")
        now = datetime.now(timezone.utc).isoformat()
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT server_id FROM mcp_servers WHERE name=? COLLATE NOCASE",
                             (name,)).fetchone()
            if row is None:
                return None
            db.execute("""UPDATE mcp_servers SET review_status=?,updated_at=?,
                reviewed_by=?,review_reason=? WHERE server_id=?""",
                (decision, now, actor.strip(), reason.strip(), row["server_id"]))
            self._append_audit_event(
                db, "mcp.server_reviewed",
                f"server={name[:64]}; decision={decision}; actor={actor.strip()[:120]}",
                now,
            )
        self._restrict_file_permissions()
        return self.get_mcp_server(row["server_id"])

