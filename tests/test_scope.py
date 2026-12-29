import pytest
from ai_hacking_agent.policy.scope import ScopePolicy, normalize_host

def test_exact_host_allowed_with_authorization():
    result = ScopePolicy().check("https://example.com/login", ["example.com"], authorized=True)
    assert result.allowed is True
    assert result.normalized_target == "example.com"

def test_subdomain_allowed():
    assert ScopePolicy().check("api.example.com", ["example.com"], authorized=True).allowed

def test_wildcard_allowed():
    assert ScopePolicy().check("api.example.com", ["*.example.com"], authorized=True).allowed

def test_missing_authorization_denied():
    assert not ScopePolicy().check("example.com", ["example.com"]).allowed

def test_explicit_exclusion_wins():
    result = ScopePolicy().check("admin.example.com", ["example.com"], ["admin.example.com"], True)
    assert result.allowed is False

def test_unlisted_host_denied():
    assert not ScopePolicy().check("other.com", ["example.com"], authorized=True).allowed

def test_invalid_hostname():
    with pytest.raises(ValueError):
        normalize_host("not a valid host")
