from ai_hacking_agent.policy.scope import ScopePolicy, normalize_host


def test_normalizes_url_and_idna():
    assert normalize_host("HTTPS://WWW.Example.com:443/path") == "www.example.com"
    assert normalize_host("https://bücher.example") == "xn--bcher-kva.example"


def test_rejects_invalid_scheme_credentials_and_port():
    for value in ("ftp://example.com", "https://user:pass@example.com", "example.com:bad"):
        try:
            normalize_host(value)
        except ValueError:
            pass
        else:
            raise AssertionError("expected invalid target to be rejected")


def test_domain_boundary_and_wildcard_semantics():
    policy = ScopePolicy()
    assert not policy.check("api.example.com", ["example.com"], authorized=True).allowed
    assert not policy.check("notexample.com", ["example.com"], authorized=True).allowed
    assert not policy.check("example.com", ["*.example.com"], authorized=True).allowed
    assert policy.check("api.example.com", ["*.example.com"], authorized=True).allowed


def test_exclusion_takes_precedence():
    result = ScopePolicy().check(
        "admin.example.com", ["example.com"], ["admin.example.com"], authorized=True
    )
    assert not result.allowed


def test_invalid_target_is_redacted_in_policy_result():
    result = ScopePolicy().check(
        "https://user:secret@example.com", ["example.com"], authorized=True
    )
    assert not result.allowed
    assert result.normalized_target == "[invalid-target]"
    assert "secret" not in result.reason
