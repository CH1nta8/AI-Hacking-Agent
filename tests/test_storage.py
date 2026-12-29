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


def test_finding_evidence_must_be_json_safe_and_bounded(tmp_path):
    db = Database(tmp_path / "validation.sqlite")
    with pytest.raises(ValueError, match="JSON-safe"):
        db.add_finding("title", "example.test", "low", "desc", [{"bad": object()}], "key")
    with pytest.raises(ValueError, match="100 items"):
        db.add_finding("title", "example.test", "low", "desc", [{}] * 101, "key")


def test_list_findings_rejects_unknown_status(tmp_path):
    db = Database(tmp_path / "validation.sqlite")
    with pytest.raises(ValueError, match="Unsupported finding status"):
        db.list_findings("not-a-status")


def test_audit_event_fields_are_bounded(tmp_path):
    db = Database(tmp_path / "audit.sqlite")
    with pytest.raises(ValueError, match="event_type"):
        db.add_audit_event("", "message", "2026-01-01T00:00:00Z")


def test_audit_hash_chain_verifies_and_detects_tampering(tmp_path):
    import sqlite3
    db = Database(tmp_path / "audit.db")
    db.add_audit_event("scope.allowed", "example.com", "2026-01-01T00:00:00+00:00")
    db.add_audit_event("agent.run", "passive-recon", "2026-01-01T00:00:01+00:00")
    assert db.verify_audit_chain()["valid"] is True
    with sqlite3.connect(db.path) as connection:
        connection.execute("UPDATE audit_events SET message='tampered' WHERE event_type='agent.run'")
    assert db.verify_audit_chain()["valid"] is False


def test_database_file_is_owner_only_on_posix(tmp_path):
    import os, stat
    if os.name != "posix":
        return
    Database(tmp_path / "private.db")
    mode = stat.S_IMODE(os.stat(tmp_path / "private.db").st_mode)
    assert mode == 0o600


def test_audit_chain_serializes_concurrent_writes(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    db = Database(tmp_path / "concurrent-audit.db")
    def write(index):
        return db.add_audit_event("test.concurrent", f"event-{index}", f"2026-01-01T00:00:{index:02d}+00:00")
    with ThreadPoolExecutor(max_workers=5) as pool:
        list(pool.map(write, range(10)))
    result = db.verify_audit_chain()
    assert result["valid"] is True
    assert result["checked"] == 10

def test_finding_status_lifecycle_records_auditable_transitions(tmp_path):
    db = Database(tmp_path / "finding-lifecycle.sqlite")
    finding_id = db.add_finding("Issue", "example.test", "medium", "Details", [], "issue-key")
    assert db.update_finding_status(finding_id, "triaged", actor="reviewer", reason="Initial review")
    assert db.update_finding_status(finding_id, "confirmed", actor="reviewer", reason="Evidence verified")
    assert db.update_finding_status(finding_id, "submitted", actor="operator", reason="Report submitted")
    events = db.list_finding_status_events(finding_id)
    assert [item["new_status"] for item in reversed(events)] == ["triaged", "confirmed", "submitted"]
    assert events[-1]["actor"] == "reviewer"
    assert events[-1]["reason"] == "Initial review"

def test_finding_status_lifecycle_rejects_skips_and_supports_reopen(tmp_path):
    db = Database(tmp_path / "finding-transitions.sqlite")
    finding_id = db.add_finding("Issue", "example.test", "low", "Details", [], "transition-key")
    with pytest.raises(ValueError, match="Invalid finding status transition"):
        db.update_finding_status(finding_id, "submitted")
    assert db.get_finding(finding_id)["status"] == "new"
    assert db.update_finding_status(finding_id, "false-positive")
    assert db.update_finding_status(finding_id, "triaged", reason="New evidence; reopen")
    assert db.get_finding(finding_id)["status"] == "triaged"
    assert len(db.list_finding_status_events(finding_id)) == 2

def test_finding_status_same_state_is_idempotent_and_missing_is_false(tmp_path):
    db = Database(tmp_path / "finding-idempotent.sqlite")
    finding_id = db.add_finding("Issue", "example.test", "low", "Details", [], "same-key")
    assert db.update_finding_status(finding_id, "new")
    assert db.list_finding_status_events(finding_id) == []
    assert not db.update_finding_status("missing", "triaged")

def test_finding_status_actor_reason_and_history_limits_are_validated(tmp_path):
    db = Database(tmp_path / "finding-bounds.sqlite")
    finding_id = db.add_finding("Issue", "example.test", "low", "Details", [], "bounds-key")
    with pytest.raises(ValueError, match="actor"):
        db.update_finding_status(finding_id, "triaged", actor="")
    with pytest.raises(ValueError, match="reason"):
        db.update_finding_status(finding_id, "triaged", reason="x" * 1001)
    with pytest.raises(ValueError, match="history limit"):
        db.list_finding_status_events(finding_id, 0)


def test_mcp_server_review_rolls_back_when_audit_append_fails(tmp_path, monkeypatch):
    from ai_hacking_agent.storage.database import Database
    database = Database(tmp_path / "mcp-review-atomic.sqlite")
    database.save_mcp_server({"name": "atomic-review", "transport": "stdio",
                              "command": "python", "args": [], "env": {}, "image": None,
                              "source_candidate_id": None})
    before = database.get_mcp_server("atomic-review")
    def fail_audit(*args, **kwargs):
        raise OSError("audit unavailable")
    monkeypatch.setattr(database, "_append_audit_event", fail_audit)
    with pytest.raises(OSError):
        database.review_mcp_server("atomic-review", "approved", "reviewer", "checked")
    after = database.get_mcp_server("atomic-review")
    assert after["status"] == before["status"] == "pending"


def test_mcp_server_import_rolls_back_when_audit_append_fails(tmp_path, monkeypatch):
    from ai_hacking_agent.storage.database import Database
    database = Database(tmp_path / "mcp-import-atomic.sqlite")
    def fail_audit(*args, **kwargs):
        raise OSError("audit unavailable")
    monkeypatch.setattr(database, "_append_audit_event", fail_audit)
    with pytest.raises(OSError):
        database.save_mcp_server({"name": "atomic-import", "transport": "stdio",
                                  "command": "python", "args": [], "env": {}, "image": None,
                                  "source_candidate_id": None})
    assert database.get_mcp_server("atomic-import") is None


def test_mcp_server_batch_import_is_atomic_across_audit_failures(tmp_path, monkeypatch):
    from ai_hacking_agent.storage.database import Database
    database = Database(tmp_path / "mcp-batch-atomic.sqlite")
    original = database._append_audit_event
    writes = 0
    def fail_second(db, event_type, message, created_at):
        nonlocal writes
        writes += 1
        if writes == 2:
            raise OSError("audit unavailable during batch")
        return original(db, event_type, message, created_at)
    monkeypatch.setattr(database, "_append_audit_event", fail_second)
    servers = [
        {"name": "batch-one", "transport": "stdio", "command": "python",
         "args": [], "env": {}, "image": None, "source_candidate_id": None},
        {"name": "batch-two", "transport": "stdio", "command": "python",
         "args": [], "env": {}, "image": None, "source_candidate_id": None},
    ]
    with pytest.raises(OSError):
        database.save_mcp_servers(servers)
    assert database.get_mcp_server("batch-one") is None
    assert database.get_mcp_server("batch-two") is None
