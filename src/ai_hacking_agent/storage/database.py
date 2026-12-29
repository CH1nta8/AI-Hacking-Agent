"""Local SQLite storage for audit events and findings."""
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
                    event_id TEXT PRIMARY KEY,
                    event_type TEXT NOT NULL,
                    message TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS findings (
                    finding_id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    target TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    status TEXT NOT NULL,
                    description TEXT NOT NULL,
                    evidence_json TEXT NOT NULL,
                    deduplication_key TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
            """)
            columns = {row["name"] for row in db.execute("PRAGMA table_info(findings)")}
            if "updated_at" not in columns:
                # SQLite cannot add a non-constant CURRENT_TIMESTAMP default to an existing table.
                db.execute("ALTER TABLE findings ADD COLUMN updated_at TEXT")
                db.execute("UPDATE findings SET updated_at = created_at WHERE updated_at IS NULL")

    def add_audit_event(self, event_type: str, message: str, created_at: str) -> str:
        event_id = str(uuid4())
        with self.connect() as db:
            db.execute(
                "INSERT INTO audit_events(event_id,event_type,message,created_at) VALUES(?,?,?,?)",
                (event_id, event_type, message, created_at),
            )
        return event_id

    def add_finding(
        self, title: str, target: str, severity: str, description: str,
        evidence: list[dict[str, Any]], deduplication_key: str,
    ) -> str:
        allowed = {"informational", "low", "medium", "high", "critical"}
        if severity not in allowed:
            raise ValueError(f"Unsupported severity: {severity}")
        required = {
            "title": title, "target": target,
            "description": description, "deduplication_key": deduplication_key,
        }
        if any(not isinstance(value, str) or not value.strip() for value in required.values()):
            raise ValueError("Finding title, target, description, and deduplication key are required.")
        if not isinstance(evidence, list):
            raise ValueError("Finding evidence must be a list.")
        finding_id = str(uuid4())
        with self.connect() as db:
            db.execute(
                """INSERT OR IGNORE INTO findings
                (finding_id,title,target,severity,status,description,evidence_json,deduplication_key)
                VALUES(?,?,?,?,?,?,?,?)""",
                (finding_id, title.strip(), target.strip(), severity, "new",
                 description.strip(), json.dumps(evidence), deduplication_key.strip()),
            )
            row = db.execute(
                "SELECT finding_id FROM findings WHERE deduplication_key = ?",
                (deduplication_key.strip(),),
            ).fetchone()
        return str(row["finding_id"])

    def update_finding_status(self, finding_id: str, status: str) -> bool:
        allowed = {"new", "triaged", "confirmed", "false-positive", "accepted", "submitted", "closed"}
        if status not in allowed:
            raise ValueError(f"Unsupported finding status: {status}")
        with self.connect() as db:
            cursor = db.execute(
                "UPDATE findings SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE finding_id = ?",
                (status, finding_id),
            )
        return cursor.rowcount == 1

    def get_finding(self, finding_id: str) -> dict[str, Any] | None:
        with self.connect() as db:
            row = db.execute("SELECT * FROM findings WHERE finding_id = ?", (finding_id,)).fetchone()
        if row is None:
            return None
        item = dict(row)
        item["evidence"] = json.loads(item.pop("evidence_json"))
        return item

    def list_findings(self, status: str | None = None) -> list[dict[str, Any]]:
        with self.connect() as db:
            if status is None:
                rows = db.execute(
                    "SELECT * FROM findings ORDER BY created_at DESC, finding_id"
                ).fetchall()
            else:
                rows = db.execute(
                    "SELECT * FROM findings WHERE status = ? ORDER BY created_at DESC, finding_id",
                    (status,),
                ).fetchall()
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
            rows = db.execute(
                "SELECT * FROM audit_events ORDER BY created_at DESC, event_id LIMIT ?", (limit,)
            ).fetchall()
        return [dict(row) for row in rows]
