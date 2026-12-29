import pytest
from ai_hacking_agent.dashboard import serve_dashboard

def test_dashboard_refuses_non_loopback_host():
    with pytest.raises(ValueError, match="loopback"):
        serve_dashboard("0.0.0.0", 8765)

def test_dashboard_refuses_privileged_or_invalid_port():
    with pytest.raises(ValueError, match="Port"):
        serve_dashboard("127.0.0.1", 80)


def test_dashboard_includes_audit_integrity_view():
    from ai_hacking_agent.dashboard import PAGE
    assert "/api/audit/verify" in PAGE
    assert "integrity" in PAGE
