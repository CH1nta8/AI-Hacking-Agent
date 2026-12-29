from datetime import datetime, timedelta, timezone

from ai_hacking_agent.core.controller import MasterController
from ai_hacking_agent.models import AuthorizationRecord


def make_record():
    now = datetime.now(timezone.utc)
    return AuthorizationRecord(
        organization="Authorized test program",
        authorized_by="Program owner",
        evidence_reference="https://example.test/permission",
        in_scope=["*.example.test"],
        out_of_scope=["admin.example.test"],
        starts_at=(now - timedelta(minutes=1)).isoformat(),
        expires_at=(now + timedelta(hours=2)).isoformat(),
    )


def test_controller_allows_authorized_in_scope_target(tmp_path):
    controller = MasterController(str(tmp_path / "state.db"))
    result = controller.check_authorized_target(make_record(), "api.example.test")
    assert result.allowed is True


def test_controller_denies_explicitly_excluded_target(tmp_path):
    controller = MasterController(str(tmp_path / "state.db"))
    result = controller.check_authorized_target(make_record(), "admin.example.test")
    assert result.allowed is False
    assert "excluded" in result.reason


def test_controller_denies_expired_authorization_and_audits_it(tmp_path):
    controller = MasterController(str(tmp_path / "state.db"))
    record = make_record()
    record.expires_at = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()
    result = controller.check_authorized_target(record, "example.test")
    assert result.allowed is False
    assert "expired" in result.reason
    events = controller.database.list_audit_events()
    assert len(events) == 1
    assert "allowed=False" in events[0]["message"]


def test_credentials_in_target_are_not_written_to_audit_log(tmp_path):
    controller = MasterController(str(tmp_path / "state.db"))
    result = controller.check_authorized_target(
        make_record(), "https://user:super-secret@example.test"
    )
    assert not result.allowed
    assert result.normalized_target == "[invalid-target]"
    audit_text = str(controller.database.list_audit_events())
    assert "super-secret" not in audit_text
    assert "user:" not in audit_text
