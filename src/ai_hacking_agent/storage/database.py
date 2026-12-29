"""Local SQLite storage for audit events, findings, and discovery candidates."""
import json
import sqlite3
from pathlib import Path
from typing import Any
from uuid import uuid4


class Database:
    def __init__(self, path: str | Path = "ai_hacking_agent.db") -> None:
        self.path = str(path)
        self.initialize()

    def connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        return connection

    def initialize(self) -> None:
        with self.connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS audit_events (
                    event_id TEXT PRIMARY KEY, event_type TEXT NOT NULL,
                    message TEXT NOT NULL, created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS findings (
                    finding_id TEXT PRIMARY KEY, title TEXT NOT NULL, target TEXT NOT NULL,
                    severity TEXT NOT NULL, status TEXT NOT NULL, description TEXT NOT NULL,
                    evidence_json TEXT NOT NULL, deduplication_key TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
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
            """)
            columns = {row["name"] for row in db.execute("PRAGMA table_info(findings)")}
            if "updated_at" not in columns:
                db.execute("ALTER TABLE findings ADD COLUMN updated_at TEXT")
                db.execute("UPDATE findings SET updated_at = created_at WHERE updated_at IS NULL")

    def add_audit_event(self, event_type: str, message: str, created_at: str) -> str:
        event_id = str(uuid4())
        with self.connect() as db:
            db.execute("INSERT INTO audit_events VALUES(?,?,?,?)",
                       (event_id, event_type, message, created_at))
        return event_id

    def add_finding(self, title: str, target: str, severity: str, description: str,
                    evidence: list[dict[str, Any]], deduplication_key: str) -> str:
        allowed = {"informational", "low", "medium", "high", "critical"}
        if severity not in allowed:
            raise ValueError(f"Unsupported severity: {severity}")
        required = {"title": title, "target": target, "description": description,
                    "deduplication_key": deduplication_key}
        if any(not isinstance(value, str) or not value.strip() for value in required.values()):
            raise ValueError("Finding title, target, description, and deduplication key are required.")
        if not isinstance(evidence, list):
            raise ValueError("Finding evidence must be a list.")
        finding_id = str(uuid4())
        with self.connect() as db:
            db.execute("""INSERT OR IGNORE INTO findings
                (finding_id,title,target,severity,status,description,evidence_json,deduplication_key)
                VALUES(?,?,?,?,?,?,?,?)""",
                (finding_id, title.strip(), target.strip(), severity, "new",
                 description.strip(), json.dumps(evidence), deduplication_key.strip()))
            row = db.execute("SELECT finding_id FROM findings WHERE deduplication_key = ?",
                             (deduplication_key.strip(),)).fetchone()
        return str(row["finding_id"])

    def update_finding_status(self, finding_id: str, status: str) -> bool:
        allowed = {"new", "triaged", "confirmed", "false-positive", "accepted", "submitted", "closed"}
        if status not in allowed:
            raise ValueError(f"Unsupported finding status: {status}")
        with self.connect() as db:
            cursor = db.execute("UPDATE findings SET status=?,updated_at=CURRENT_TIMESTAMP WHERE finding_id=?",
                                (status, finding_id))
        return cursor.rowcount == 1

    def get_finding(self, finding_id: str) -> dict[str, Any] | None:
        with self.connect() as db:
            row = db.execute("SELECT * FROM findings WHERE finding_id=?", (finding_id,)).fetchone()
        if row is None:
            return None
        item = dict(row)
        item["evidence"] = json.loads(item.pop("evidence_json"))
        return item

    def list_findings(self, status: str | None = None) -> list[dict[str, Any]]:
        with self.connect() as db:
            rows = (db.execute("SELECT * FROM findings ORDER BY created_at DESC,finding_id").fetchall()
                    if status is None else db.execute(
                        "SELECT * FROM findings WHERE status=? ORDER BY created_at DESC,finding_id",
                        (status,)).fetchall())
        results = []
        for row in rows:
            item = dict(row)
            item["evidence"] = json.loads(item.pop("evidence_json"))
            results.append(item)
        return results

    def list_audit_events(self, limit: int = 500) -> list[dict[str, Any]]:
        if limit < 1 or limit > 10000:
            raise ValueError("Audit event limit must be between 1 and 10000.")
        with self.connect() as db:
            rows = db.execute("SELECT * FROM audit_events ORDER BY created_at DESC,event_id LIMIT ?",
                              (limit,)).fetchall()
        return [dict(row) for row in rows]

    def save_discovery_candidate(self, candidate: dict[str, Any],
                                 evaluation: dict[str, Any]) -> dict[str, Any]:
        full_name = candidate.get("name")
        url = candidate.get("url")
        if not isinstance(full_name, str) or not full_name.strip():
            raise ValueError("Discovery candidate requires a repository full name.")
        if not isinstance(url, str) or not url.startswith("https://github.com/"):
            raise ValueError("Discovery candidate must have a GitHub HTTPS URL.")
        now = str(candidate.get("discovered_at") or evaluation.get("evaluated_at") or "")
        if not now:
            raise ValueError("Discovery candidate requires a discovery timestamp.")
        # discovered_at is scan time, not repository state; exclude it so unchanged
        # candidates do not appear modified on every scheduled scan.
        stable_metadata = dict(candidate)
        stable_metadata.pop("discovered_at", None)
        metadata_json = json.dumps(stable_metadata, sort_keys=True)
        evaluation_json = json.dumps(evaluation, sort_keys=True)
        with self.connect() as db:
            old = db.execute("SELECT * FROM discovery_candidates WHERE full_name=?",
                             (full_name.strip(),)).fetchone()
            if old is None:
                candidate_id = str(uuid4())
                db.execute("""INSERT INTO discovery_candidates
                    (candidate_id,full_name,url,metadata_json,evaluation_json,review_status,
                     first_seen,last_seen,change_count) VALUES(?,?,?,?,?,'pending',?,?,0)""",
                    (candidate_id, full_name.strip(), url, metadata_json, evaluation_json, now, now))
                changed = False
            else:
                candidate_id = old["candidate_id"]
                changed = old["metadata_json"] != metadata_json
                if changed:
                    db.execute("""INSERT INTO discovery_changes
                        (change_id,full_name,changed_at,previous_metadata_json,current_metadata_json)
                        VALUES(?,?,?,?,?)""",
                        (str(uuid4()), full_name.strip(), now, old["metadata_json"], metadata_json))
                db.execute("""UPDATE discovery_candidates SET url=?,metadata_json=?,evaluation_json=?,
                    last_seen=?,change_count=change_count+?,review_status=CASE
                    WHEN ? THEN 'pending' ELSE review_status END WHERE candidate_id=?""",
                    (url, metadata_json, evaluation_json, now, int(changed), int(changed), candidate_id))
        return {"candidate_id": candidate_id, "full_name": full_name.strip(),
                "new": old is None, "changed": changed}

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

    def review_discovery_candidate(self, candidate_id: str, decision: str) -> bool:
        if decision not in {"reviewed", "approved", "rejected"}:
            raise ValueError("Decision must be reviewed, approved, or rejected.")
        with self.connect() as db:
            row = db.execute("SELECT review_status FROM discovery_candidates WHERE candidate_id=?",
                             (candidate_id,)).fetchone()
            if row is None:
                return False
            if decision == "approved" and row["review_status"] == "pending":
                raise ValueError("Mark the candidate reviewed before approving integration.")
            cursor = db.execute("UPDATE discovery_candidates SET review_status=? WHERE candidate_id=?",
                                (decision, candidate_id))
        return cursor.rowcount == 1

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
