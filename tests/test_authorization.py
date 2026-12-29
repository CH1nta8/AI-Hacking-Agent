from datetime import datetime, timedelta, timezone
import pytest
from ai_hacking_agent.models import AuthorizationRecord
from ai_hacking_agent.policy.authorization import validate_authorization

def valid_record():
    now = datetime.now(timezone.utc)
    return AuthorizationRecord("Example Program", "Program owner", "https://example.test/authorization",
        ["example.test", "*.api.example.test"], [], (now-timedelta(days=2)).isoformat(),
        (now+timedelta(days=1)).isoformat())

def test_valid_authorization_record(): validate_authorization(valid_record())

def test_missing_evidence_is_rejected():
    record=valid_record(); record.evidence_reference=" "
    with pytest.raises(ValueError): validate_authorization(record)

def test_expired_authorization_is_rejected():
    record=valid_record(); record.expires_at=(datetime.now(timezone.utc)-timedelta(days=1)).isoformat()
    with pytest.raises(ValueError, match="expired"): validate_authorization(record)

def test_timezone_is_required():
    record=valid_record(); record.starts_at="2026-01-01T00:00:00"
    with pytest.raises(ValueError, match="timezone"): validate_authorization(record)

def test_naive_current_time_is_rejected():
    with pytest.raises(ValueError, match="Current validation time"):
        validate_authorization(valid_record(), now=datetime(2026,1,1))

def test_invalid_scope_type_is_rejected():
    record=valid_record(); record.in_scope="example.test"
    with pytest.raises(ValueError, match="in-scope"): validate_authorization(record)

def test_unknown_authorization_fields_are_rejected():
    data=valid_record().to_dict(); data["authorized"]=True
    with pytest.raises(ValueError, match="Unknown authorization"):
        AuthorizationRecord.from_dict(data)

def test_authorization_from_dict_validates_rules_and_timestamps():
    data=valid_record().to_dict(); data["in_scope"]=["*.example.test"]
    assert AuthorizationRecord.from_dict(data).in_scope == ["*.example.test"]
    data["in_scope"]=["example.test", "example.test"]
    with pytest.raises(ValueError, match="Duplicate"):
        AuthorizationRecord.from_dict(data)

def test_timezone_offset_must_be_valid():
    record=valid_record(); record.starts_at="2026-01-01T00:00:00+99:99"
    with pytest.raises(ValueError, match="ISO-8601"):
        record.validate()

def test_authorization_accepts_utc_z_timestamps_on_all_supported_python_versions():
    record = valid_record()
    record.starts_at = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat().replace("+00:00", "Z")
    record.expires_at = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat().replace("+00:00", "Z")
    validate_authorization(record)



def test_canonical_duplicate_rules_rejected_after_case_and_trailing_dot_normalization():
    record = valid_record()
    record.in_scope = ["Example.Test", "example.test."]
    with pytest.raises(ValueError, match="canonical in-scope"):
        validate_authorization(record)


def test_canonical_duplicate_wildcard_rules_rejected_after_idna_normalization():
    record = valid_record()
    record.in_scope = ["*.bücher.example", "*.xn--bcher-kva.example"]
    with pytest.raises(ValueError, match="canonical in-scope"):
        validate_authorization(record)


def test_scope_rule_and_target_length_are_bounded():
    from ai_hacking_agent.policy.scope import ScopePolicy, normalize_scope_rule
    with pytest.raises(ValueError, match="maximum accepted length"):
        normalize_scope_rule("a" * 2049)
    decision = ScopePolicy().check("a" * 2049, ["example.test"], authorized=True)
    assert decision.allowed is False
    assert decision.normalized_target == "[invalid-target]"
