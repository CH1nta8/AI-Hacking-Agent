import pytest

from ai_hacking_agent.storage.database import Database


def candidate(name="org/tool", stars=10):
    return {
        "name": name, "url": f"https://github.com/{name}", "stars": stars,
        "license": "MIT", "discovered_at": "2026-12-29T00:00:00+00:00",
    }


def test_discovery_candidate_persistence_and_deduplication(tmp_path):
    db = Database(tmp_path / "discovery.sqlite")
    evaluation = {"score": 75, "evaluated_at": "2026-12-29T00:00:00+00:00"}
    first = db.save_discovery_candidate(candidate(), evaluation)
    again = db.save_discovery_candidate(candidate(), evaluation)
    assert first["new"] is True
    assert again["new"] is False
    assert again["changed"] is False
    assert first["candidate_id"] == again["candidate_id"]
    assert first["notification_id"] is not None
    assert again["notification_id"] is None
    assert len(db.list_discovery_candidates()) == 1
    inbox = db.list_discovery_notifications()
    assert len(inbox) == 1 and inbox[0]["event_type"] == "new"
    assert db.acknowledge_discovery_notification(inbox[0]["notification_id"], "analyst")
    assert db.list_discovery_notifications() == []
    assert len(db.list_discovery_notifications(unread_only=False)) == 1


def test_discovery_metadata_change_is_recorded_and_resets_review(tmp_path):
    db = Database(tmp_path / "discovery.sqlite")
    evaluation = {"score": 70, "evaluated_at": "2026-12-29T00:00:00+00:00"}
    saved = db.save_discovery_candidate(candidate(), evaluation)
    initial_notification = db.list_discovery_notifications()[0]
    db.acknowledge_discovery_notification(initial_notification["notification_id"], "reviewer")
    assert db.review_discovery_candidate(saved["candidate_id"], "reviewed")
    changed = db.save_discovery_candidate(candidate(stars=20), evaluation)
    assert changed["changed"] is True
    item = db.list_discovery_candidates()[0]
    assert item["review_status"] == "pending"
    assert item["change_count"] == 1
    assert len(db.list_discovery_changes("org/tool")) == 1
    notifications = db.list_discovery_notifications()
    assert len(notifications) == 1 and notifications[0]["event_type"] == "changed"
    assert notifications[0]["payload"]["name"] == "org/tool"


def test_approval_requires_review_and_unknown_ids_fail(tmp_path):
    db = Database(tmp_path / "discovery.sqlite")
    saved = db.save_discovery_candidate(candidate(), {"score": 50})
    with pytest.raises(ValueError, match="reviewed"):
        db.review_discovery_candidate(saved["candidate_id"], "approved")
    assert db.review_discovery_candidate(saved["candidate_id"], "reviewed", "reviewer", "Source reviewed.")
    assert db.review_discovery_candidate(saved["candidate_id"], "approved", "reviewer", "Approved for review queue.")
    assert db.verify_audit_chain()["valid"] is True
    assert not db.review_discovery_candidate("missing", "rejected")


def test_discovery_candidate_rejects_non_github_url(tmp_path):
    db = Database(tmp_path / "discovery.sqlite")
    bad = candidate()
    bad["url"] = "https://example.org/repo"
    with pytest.raises(ValueError):
        db.save_discovery_candidate(bad, {})

 
def test_discovery_timestamp_alone_does_not_create_change(tmp_path):
    db = Database(tmp_path / "discovery.sqlite")
    first = candidate()
    evaluation = {"score": 70, "evaluated_at": "2026-12-29T00:00:00+00:00"}
    saved = db.save_discovery_candidate(first, evaluation)
    second = dict(first, discovered_at="2026-12-30T00:00:00+00:00",
                  enriched_at="2026-12-30T00:00:00+00:00",
                  enrichment_errors=["Temporary API permission issue"])
    repeated = db.save_discovery_candidate(second, evaluation)
    assert repeated["candidate_id"] == saved["candidate_id"]
    assert repeated["changed"] is False
    assert db.list_discovery_candidates()[0]["change_count"] == 0


def test_get_discovery_candidate_returns_review_state(tmp_path):
    db = Database(tmp_path / "discovery.sqlite")
    saved = db.save_discovery_candidate(candidate(), {"score": 70})
    item = db.get_discovery_candidate(saved["candidate_id"])
    assert item["review_status"] == "pending"
    assert item["metadata"]["name"] == "org/tool"
    assert db.get_discovery_candidate("missing") is None


def test_evaluation_timestamp_does_not_trigger_candidate_change_or_notification(tmp_path):
    db = Database(tmp_path / "discovery.sqlite")
    first = candidate()
    first["evaluation"] = {"score": 75, "evaluated_at": "2026-12-29T00:00:00+00:00"}
    saved = db.save_discovery_candidate(first, first["evaluation"])
    second = dict(first, evaluation={"score": 76, "evaluated_at": "2026-12-30T00:00:00+00:00"})
    result = db.save_discovery_candidate(second, second["evaluation"])
    assert result["changed"] is False and result["notification_id"] is None
    assert len(db.list_discovery_notifications()) == 1


def test_discovery_review_rolls_back_when_audit_append_fails(tmp_path, monkeypatch):
    db = Database(tmp_path / "review-atomic.sqlite")
    saved = db.save_discovery_candidate(candidate(), {"score": 50})
    monkeypatch.setattr(db, "_append_audit_event",
                        lambda *args, **kwargs: (_ for _ in ()).throw(OSError("audit unavailable")))
    with pytest.raises(OSError, match="audit unavailable"):
        db.review_discovery_candidate(saved["candidate_id"], "reviewed", "analyst", "reviewed source")
    assert db.get_discovery_candidate(saved["candidate_id"])["review_status"] == "pending"


def test_discovery_acknowledgement_rolls_back_when_audit_append_fails(tmp_path, monkeypatch):
    db = Database(tmp_path / "ack-atomic.sqlite")
    saved = db.save_discovery_candidate(candidate(), {"score": 50})
    notification = db.list_discovery_notifications()[0]
    monkeypatch.setattr(db, "_append_audit_event",
                        lambda *args, **kwargs: (_ for _ in ()).throw(OSError("audit unavailable")))
    with pytest.raises(OSError, match="audit unavailable"):
        db.acknowledge_discovery_notification(notification["notification_id"], "analyst")
    assert db.list_discovery_notifications() == [notification]


def test_discovery_storage_rejects_noncanonical_names_and_naive_timestamps(tmp_path):
    db = Database(tmp_path / "strict-candidate.sqlite")
    invalid_name = candidate(name="bad owner/repo")
    with pytest.raises(ValueError, match="canonical owner/repository"):
        db.save_discovery_candidate(invalid_name, {"score": 50})
    invalid_time = candidate()
    invalid_time["discovered_at"] = "2026-12-29T00:00:00"
    with pytest.raises(ValueError, match="timezone"):
        db.save_discovery_candidate(invalid_time, {"score": 50})


def test_discovery_candidate_identity_is_case_insensitive(tmp_path):
    from ai_hacking_agent.storage.database import Database
    from datetime import datetime, timezone
    database = Database(tmp_path / "discovery-casefold.sqlite")
    now = datetime.now(timezone.utc).isoformat()
    first = {
        "name": "Example/Tool", "url": "https://github.com/Example/Tool",
        "description": "first", "license": "MIT", "stars": 10,
        "archived": False, "last_pushed": now, "discovered_at": now,
    }
    evaluation = {"score": 70, "risk_level": "medium", "risk_flags": []}
    created = database.save_discovery_candidate(first, evaluation)
    second = dict(first, name="example/tool", url="https://github.com/example/tool",
                  description="updated")
    updated = database.save_discovery_candidate(second, evaluation)
    assert created["candidate_id"] == updated["candidate_id"]
    assert updated["new"] is False and updated["changed"] is True
    assert len(database.list_discovery_candidates()) == 1
    stored = database.get_discovery_candidate(created["candidate_id"])
    assert stored["full_name"] == "example/tool"
    assert stored["review_status"] == "pending"
