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
