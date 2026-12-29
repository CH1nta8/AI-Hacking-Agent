import sqlite3

import pytest

from ai_hacking_agent.storage.database import Database


def test_finding_deduplication_and_status_lifecycle(tmp_path):
    db = Database(tmp_path / "findings.sqlite")
    args = ("Possible issue", "example.test", "medium", "Review this", [], "rule:example.test")
    first = db.add_finding(*args)
    second = db.add_finding(*args)
    assert first == second
    assert len(db.list_findings()) == 1
    assert db.update_finding_status(first, "triaged")
    assert db.get_finding(first)["status"] == "triaged"
    assert len(db.list_findings(status="triaged")) == 1
    assert not db.update_finding_status("missing", "confirmed")


def test_finding_validation_and_status_validation(tmp_path):
    db = Database(tmp_path / "findings.sqlite")
    with pytest.raises(ValueError):
        db.add_finding("", "example.test", "low", "desc", [], "key")
    with pytest.raises(ValueError):
        db.add_finding("title", "example.test", "urgent", "desc", [], "key")
    with pytest.raises(ValueError):
        db.update_finding_status("id", "unknown")


def test_migrates_legacy_findings_table(tmp_path):
    path = tmp_path / "legacy.sqlite"
    with sqlite3.connect(path) as db:
        db.execute("""
            CREATE TABLE findings (
                finding_id TEXT PRIMARY KEY, title TEXT NOT NULL, target TEXT NOT NULL,
                severity TEXT NOT NULL, status TEXT NOT NULL, description TEXT NOT NULL,
                evidence_json TEXT NOT NULL, deduplication_key TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)
        db.execute(
            "INSERT INTO findings (finding_id,title,target,severity,status,description,evidence_json,deduplication_key) "
            "VALUES ('old','Old','example.test','low','new','desc','[]','old-key')"
        )
    db = Database(path)
    assert db.get_finding("old")["updated_at"]
