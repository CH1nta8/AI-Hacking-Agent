from datetime import datetime, timedelta, timezone

import pytest

from ai_hacking_agent.models import AuthorizationRecord
from ai_hacking_agent.policy.authorization import validate_authorization


def valid_record():
    now = datetime.now(timezone.utc)
    return AuthorizationRecord(
        organization="Example Security Program",
        authorized_by="Program owner",
        evidence_reference="https://example.test/authorization",
        in_scope=["example.test"],
        starts_at=(now - timedelta(days=2)).isoformat(),
        expires_at=(now + timedelta(days=1)).isoformat(),
    )


def test_valid_authorization_record():
    validate_authorization(valid_record())


def test_missing_evidence_is_rejected():
    record = valid_record()
    record.evidence_reference = " "
    with pytest.raises(ValueError, match="written authorization"):
        validate_authorization(record)


def test_expired_authorization_is_rejected():
    record = valid_record()
    record.expires_at = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    with pytest.raises(ValueError, match="expired"):
        validate_authorization(record)


def test_timezone_is_required():
    record = valid_record()
    record.starts_at = "2026-01-01T00:00:00"
    with pytest.raises(ValueError, match="timezone"):
        validate_authorization(record)


def test_naive_current_time_is_rejected():
    with pytest.raises(ValueError, match="Current validation time"):
        validate_authorization(valid_record(), now=datetime(2026, 1, 1))
