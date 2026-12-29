import pytest
from ai_hacking_agent.policy.scope import ScopePolicy, normalize_host, normalize_scope_rule

def test_exact_host_allowed_with_authorization():
    result = ScopePolicy().check("https://example.com/login", ["example.com"], authorized=True)
    assert result.allowed is True
    assert result.normalized_target == "example.com"

def test_base_domain_does_not_implicitly_authorize_subdomains():
    assert not ScopePolicy().check("api.example.com", ["example.com"], authorized=True).allowed

def test_wildcard_authorizes_only_subdomains_not_apex():
    policy = ScopePolicy()
    assert policy.check("api.example.com", ["*.example.com"], authorized=True).allowed
    assert not policy.check("example.com", ["*.example.com"], authorized=True).allowed

def test_exact_exclusion_does_not_exclude_siblings():
    policy = ScopePolicy()
    assert policy.check("api.example.com", ["*.example.com"], ["admin.example.com"], True).allowed
    assert not policy.check("admin.example.com", ["*.example.com"], ["admin.example.com"], True).allowed

def test_wildcard_exclusion_excludes_subdomains_only():
    policy = ScopePolicy()
    assert not policy.check("admin.example.com", ["example.com", "*.example.com"], ["*.example.com"], True).allowed
    assert policy.check("example.com", ["example.com"], ["*.example.com"], True).allowed

def test_missing_authorization_denied():
    assert not ScopePolicy().check("example.com", ["example.com"]).allowed

def test_unlisted_host_denied():
    assert not ScopePolicy().check("other.com", ["example.com"], authorized=True).allowed

def test_invalid_hostname():
    with pytest.raises(ValueError):
        normalize_host("not a valid host")

@pytest.mark.parametrize("target", ["", "https://user:pass@example.com", "ftp://example.com",
                                    "example.com:bad", "https://example.com:99999", "-bad.example"])
def test_malformed_targets_rejected(target):
    assert not ScopePolicy().check(target, ["example.com"], authorized=True).allowed

def test_invalid_rule_fails_closed_even_if_other_rule_matches():
    result = ScopePolicy().check("example.com", ["example.com", "bad..example"], authorized=True)
    assert not result.allowed

def test_wildcard_syntax_is_strict():
    with pytest.raises(ValueError):
        normalize_scope_rule("api.*.example.com")
    with pytest.raises(ValueError):
        normalize_scope_rule("*.127.0.0.1")



def test_target_length_limit_fails_closed():
    result = ScopePolicy().check("a" * 2049, ["example.com"], authorized=True)
    assert result.allowed is False
    assert result.normalized_target == "[invalid-target]"
