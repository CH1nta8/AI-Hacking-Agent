import sqlite3
import pytest
from ai_hacking_agent.storage.database import Database

def test_audit_event_round_trip(tmp_path):
    db = Database(tmp_path / "test.db")
    event_id = db.add_audit_event("scope.check", "Denied out-of-scope target", "2026-01-01T00:00:00+00:00")
    events = db.list_audit_events()
    assert events[0]["event_id"] == event_id
    assert events[0]["event_type"] == "scope.check"

def test_finding_round_trip(tmp_path):
    db = Database(tmp_path / "test.db")
    finding_id = db.add_finding(
        "Example issue", "app.example.test", "medium", "Test description",
        [{"kind": "note", "value": "synthetic test evidence"}], "test-key-1",
    )
    finding = db.list_findings()[0]
    assert finding["finding_id"] == finding_id
    assert finding["evidence"][0]["value"] == "synthetic test evidence"
    assert finding["status"] == "new"

def test_duplicate_finding_key_is_rejected(tmp_path):
    db = Database(tmp_path / "test.db")
    args = ("Same issue", "app.example.test", "low", "desc", [], "same-key")
    db.add_finding(*args)
    with pytest.raises(sqlite3.IntegrityError):
        db.add_finding(*args)

def test_invalid_severity_is_rejected(tmp_path):
    db = Database(tmp_path / "test.db")
    with pytest.raises(ValueError):
        db.add_finding("Bad", "example.test", "urgent", "desc", [], "bad-severity")
