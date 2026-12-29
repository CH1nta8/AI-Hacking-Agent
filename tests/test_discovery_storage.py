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
    assert len(db.list_discovery_candidates()) == 1


def test_discovery_metadata_change_is_recorded_and_resets_review(tmp_path):
    db = Database(tmp_path / "discovery.sqlite")
    evaluation = {"score": 70, "evaluated_at": "2026-12-29T00:00:00+00:00"}
    saved = db.save_discovery_candidate(candidate(), evaluation)
    assert db.review_discovery_candidate(saved["candidate_id"], "reviewed")
    changed = db.save_discovery_candidate(candidate(stars=20), evaluation)
    assert changed["changed"] is True
    item = db.list_discovery_candidates()[0]
    assert item["review_status"] == "pending"
    assert item["change_count"] == 1
    assert len(db.list_discovery_changes("org/tool")) == 1


def test_approval_requires_review_and_unknown_ids_fail(tmp_path):
    db = Database(tmp_path / "discovery.sqlite")
    saved = db.save_discovery_candidate(candidate(), {"score": 50})
    with pytest.raises(ValueError, match="reviewed"):
        db.review_discovery_candidate(saved["candidate_id"], "approved")
    assert db.review_discovery_candidate(saved["candidate_id"], "reviewed")
    assert db.review_discovery_candidate(saved["candidate_id"], "approved")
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
