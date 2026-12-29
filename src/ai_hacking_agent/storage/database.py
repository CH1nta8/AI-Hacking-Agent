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
        connection = sqlite3.connect(self.path)
        connection.row_factory = sqlite3.Row
        return connection

    def initialize(self) -> None:
        with self.connect() as db:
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
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
            """)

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
        finding_id = str(uuid4())
        with self.connect() as db:
            db.execute(
                """INSERT INTO findings
                (finding_id,title,target,severity,status,description,evidence_json,deduplication_key)
                VALUES(?,?,?,?,?,?,?,?)""",
                (finding_id, title, target, severity, "new", description,
                 json.dumps(evidence), deduplication_key),
            )
        return finding_id

    def list_findings(self) -> list[dict[str, Any]]:
        with self.connect() as db:
            rows = db.execute("SELECT * FROM findings ORDER BY created_at DESC, finding_id").fetchall()
        results = []
        for row in rows:
            item = dict(row)
            item["evidence"] = json.loads(item.pop("evidence_json"))
            results.append(item)
        return results

    def list_audit_events(self) -> list[dict[str, Any]]:
        with self.connect() as db:
            rows = db.execute("SELECT * FROM audit_events ORDER BY created_at, event_id").fetchall()
        return [dict(row) for row in rows]
