from ai_hacking_agent.agents.web_review import WebResponseReviewAgent


def test_web_review_reports_missing_security_headers_without_network():
    result = WebResponseReviewAgent().run({
        "url": "https://example.com/", "status_code": 200, "headers": {"Server": "example"}
    })
    rules = {item["rule_id"] for item in result["findings"]}
    assert result["status"] == "completed"
    assert {"missing-hsts", "missing-csp", "missing-nosniff",
            "missing-clickjacking-protection", "missing-referrer-policy"} <= rules
    assert result["network_activity"] is False


def test_web_review_accepts_protective_headers():
    result = WebResponseReviewAgent().run({
        "url": "https://example.com/",
        "headers": {
            "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "camera=()",
        },
    })
    assert result["findings"] == []


def test_web_review_checks_cookie_attributes_without_exposing_values():
    result = WebResponseReviewAgent().run({
        "url": "https://example.com/",
        "headers": {},
        "set_cookie": ["session=secret-value; Path=/"],
    })
    cookie_findings = [item for item in result["findings"] if item["rule_id"].startswith("cookie-")]
    assert len(cookie_findings) == 3
    assert all("secret-value" not in item["evidence"] for item in result["findings"])


def test_web_review_rejects_unsafe_or_malformed_input():
    agent = WebResponseReviewAgent()
    assert agent.run({"url": "file:///etc/passwd", "headers": {}})["status"] == "rejected"
    assert agent.run({"url": "https://user:pass@example.com", "headers": {}})["status"] == "rejected"
    assert agent.run({"url": "https://example.com", "headers": []})["status"] == "rejected"
    assert agent.run({"url": "https://example.com", "headers": {"Set-Cookie": "a=b"}, "set_cookie": 7})["status"] == "rejected"


def test_http_snapshot_does_not_require_hsts():
    result = WebResponseReviewAgent().run({"url": "http://example.com", "headers": {}})
    assert "missing-hsts" not in {item["rule_id"] for item in result["findings"]}


def test_web_review_rejects_invalid_status_and_header_field_syntax():
    agent = WebResponseReviewAgent()
    assert agent.run({"url": "https://example.com", "headers": {}, "status_code": 99})["status"] == "rejected"
    assert agent.run({"url": "https://example.com", "headers": {}, "status_code": True})["status"] == "rejected"
    assert agent.run({"url": "https://example.com", "headers": {"bad name": "x"}})["status"] == "rejected"
    assert agent.run({"url": "https://example.com", "headers": {"x-test": "safe\\x00bad"}})["status"] == "rejected"
