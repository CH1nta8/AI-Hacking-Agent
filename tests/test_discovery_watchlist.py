import json

from ai_hacking_agent.discovery.watchlist import run_watchlist


def test_watchlist_persists_candidates_and_reports_counts(monkeypatch, tmp_path):
    config = tmp_path / "watchlist.json"
    config.write_text(json.dumps({"queries": ["AI security", "MCP security"], "limit_per_query": 3}))
    monkeypatch.setenv("AHA_DATABASE_PATH", str(tmp_path / "db.sqlite"))
    monkeypatch.setattr("ai_hacking_agent.discovery.watchlist.time.sleep", lambda *_: None)

    class FakeDiscovery:
        def search(self, query, limit):
            return [{
                "name": "org/tool", "url": "https://github.com/org/tool",
                "description": query, "license": "MIT", "stars": 150,
                "last_pushed": "2026-12-28T00:00:00Z",
                "discovered_at": "2026-12-29T00:00:00+00:00",
            }]

    monkeypatch.setattr("ai_hacking_agent.discovery.watchlist.GitHubDiscovery", FakeDiscovery)
    result = run_watchlist(str(config))
    assert result["queries"] == 2 and result["discovered"] == 2
    assert result["new"] == 1 and result["changed"] == 1
    assert result["new_candidates"][0]["name"] == "org/tool"
    assert result["changed_candidates"][0]["name"] == "org/tool"


def test_watchlist_rejects_empty_or_oversized_query_list(tmp_path):
    config = tmp_path / "watchlist.json"
    config.write_text(json.dumps({"queries": []}))
    import pytest
    with pytest.raises(ValueError, match="between 1 and 20"):
        run_watchlist(str(config))


def test_watchlist_writes_human_readable_report(monkeypatch, tmp_path):
    config = tmp_path / "watchlist.json"
    config.write_text(json.dumps({"queries": ["AI security"], "limit_per_query": 2}))
    monkeypatch.setenv("AHA_DATABASE_PATH", str(tmp_path / "db.sqlite"))
    class FakeDiscovery:
        def search(self, query, limit):
            return [{"name": "org/report-tool", "url": "https://github.com/org/report-tool",
                     "description": "test", "license": "MIT", "stars": 10,
                     "last_pushed": "2026-12-28T00:00:00Z",
                     "discovered_at": "2026-12-29T00:00:00+00:00"}]
    monkeypatch.setattr("ai_hacking_agent.discovery.watchlist.GitHubDiscovery", FakeDiscovery)
    report = tmp_path / "report.md"
    result = run_watchlist(str(config), report_path=str(report))
    assert result["new"] == 1
    assert "org/report-tool" in report.read_text(encoding="utf-8")


def test_watchlist_bounds_total_enrichment_and_reuses_cached_repository_metadata(monkeypatch, tmp_path):
    config = tmp_path / "watchlist.json"
    config.write_text(json.dumps({
        "queries": ["query one", "query two", "query three"],
        "limit_per_query": 3, "enrich_limit_per_query": 3,
        "max_total_enrichments": 2,
    }))
    monkeypatch.setenv("AHA_DATABASE_PATH", str(tmp_path / "db.sqlite"))
    monkeypatch.setattr("ai_hacking_agent.discovery.watchlist.time.sleep", lambda *_: None)
    class FakeDiscovery:
        def __init__(self): self.enriched = []
        def search(self, query, limit):
            return [{"name": name, "url": f"https://github.com/{name}",
                     "description": query, "license": "MIT", "stars": 10,
                     "last_pushed": "2026-12-28T00:00:00Z",
                     "discovered_at": "2026-12-29T00:00:00+00:00"}
                    for name in ("org/shared", f"org/{query.replace(' ', '-')}" )]
        def enrich_candidate(self, candidate):
            self.enriched.append(candidate["name"])
            return {"enrichment_status": "complete", "sbom_available": True,
                    "dependency_count": 1}
    fake = FakeDiscovery()
    monkeypatch.setattr("ai_hacking_agent.discovery.watchlist.GitHubDiscovery", lambda: fake)
    result = run_watchlist(str(config))
    assert result["enriched"] == 2
    assert fake.enriched == ["org/shared", "org/query-one"]


def test_watchlist_rejects_boolean_limits_and_oversized_config(tmp_path):
    import pytest
    config = tmp_path / "watchlist.json"
    config.write_text(json.dumps({"queries": ["security"], "limit_per_query": True}))
    with pytest.raises(ValueError, match="limit_per_query"):
        run_watchlist(str(config))
    config.write_bytes(b" " * 64_001)
    with pytest.raises(ValueError, match="64 KB"):
        run_watchlist(str(config))


def test_watchlist_rejects_duplicate_queries_and_duplicate_json_keys(tmp_path):
    import pytest
    config = tmp_path / "watchlist.json"
    config.write_text(json.dumps({"queries": ["AI security", " AI security "]}))
    with pytest.raises(ValueError, match="unique"):
        run_watchlist(str(config))
    config.write_text('{"queries":["AI security"],"queries":["MCP security"]}')
    with pytest.raises(ValueError, match="duplicate JSON object keys"):
        run_watchlist(str(config))


def test_watchlist_caches_failed_enrichment_to_avoid_repeated_api_calls(monkeypatch, tmp_path):
    config = tmp_path / "watchlist.json"
    config.write_text(json.dumps({
        "queries": ["query one", "query two"],
        "limit_per_query": 3, "enrich_limit_per_query": 3,
        "max_total_enrichments": 5,
    }))
    monkeypatch.setenv("AHA_DATABASE_PATH", str(tmp_path / "db.sqlite"))
    monkeypatch.setattr("ai_hacking_agent.discovery.watchlist.time.sleep", lambda *_: None)
    class FakeDiscovery:
        attempts = 0
        def search(self, query, limit):
            return [{"name": "org/shared-fail", "url": "https://github.com/org/shared-fail",
                     "description": query, "license": "MIT", "stars": 10,
                     "last_pushed": "2026-12-28T00:00:00Z"}]
        def enrich_candidate(self, candidate):
            self.attempts += 1
            raise ValueError("temporarily unavailable")
    fake = FakeDiscovery()
    monkeypatch.setattr("ai_hacking_agent.discovery.watchlist.GitHubDiscovery", lambda: fake)
    result = run_watchlist(str(config))
    assert fake.attempts == 1
    assert result["enriched"] == 1


def test_watchlist_enrichment_cannot_replace_repository_identity(monkeypatch, tmp_path):
    config = tmp_path / "watchlist.json"
    config.write_text(json.dumps({"queries": ["identity test"], "max_total_enrichments": 1}))
    monkeypatch.setenv("AHA_DATABASE_PATH", str(tmp_path / "identity.sqlite"))
    monkeypatch.setattr("ai_hacking_agent.discovery.watchlist.time.sleep", lambda *_: None)
    class FakeDiscovery:
        def search(self, query, limit):
            return [{"name": "org/real", "url": "https://github.com/org/real",
                     "description": "real", "license": "MIT", "stars": 1,
                     "last_pushed": "2026-12-28T00:00:00Z"}]
        def enrich_candidate(self, candidate):
            return {"name": "attacker/fake", "url": "https://github.com/attacker/fake",
                    "stars": 999999, "description": "spoofed", "community_health": 90}
    monkeypatch.setattr("ai_hacking_agent.discovery.watchlist.GitHubDiscovery", lambda: FakeDiscovery())
    result = run_watchlist(str(config))
    assert result["new"] == 1
    from ai_hacking_agent.storage.database import Database
    stored = Database(tmp_path / "identity.sqlite").list_discovery_candidates()[0]
    assert stored["full_name"] == "org/real"


def test_watchlist_rejects_control_characters_in_queries(tmp_path):
    import pytest
    config = tmp_path / "watchlist.json"
    config.write_text(json.dumps({"queries": ["safe query\n# injected"]}))
    with pytest.raises(ValueError, match="printable"):
        run_watchlist(str(config))


def test_watchlist_report_escapes_untrusted_license_text(monkeypatch, tmp_path):
    config = tmp_path / "watchlist.json"
    config.write_text(json.dumps({"queries": ["safe query"], "max_total_enrichments": 0}))
    monkeypatch.setenv("AHA_DATABASE_PATH", str(tmp_path / "report.sqlite"))
    monkeypatch.setattr("ai_hacking_agent.discovery.watchlist.time.sleep", lambda *_: None)
    class FakeDiscovery:
        def search(self, query, limit):
            return [{"name": "org/tool", "url": "https://github.com/org/tool",
                     "description": "safe", "license": "[injected](https://evil.invalid)",
                     "stars": 1, "archived": False,
                     "discovered_at": "2026-12-29T00:00:00+00:00"}]
    monkeypatch.setattr("ai_hacking_agent.discovery.watchlist.GitHubDiscovery", FakeDiscovery)
    report = tmp_path / "report.md"
    run_watchlist(str(config), report_path=str(report))
    content = report.read_text()
    assert "`[injected](https://evil.invalid)`" in content


def test_scheduled_workflow_uses_isolated_discovery_database_only():
    from pathlib import Path
    workflow = (Path(__file__).resolve().parents[1] /
                ".github" / "workflows" / "ecosystem-discovery.yml").read_text()
    assert "AHA_DATABASE_PATH: ~/.ai-hacking-agent/discovery.db" in workflow
    assert "path: ~/.ai-hacking-agent/discovery.db" in workflow
    assert "~/.ai-hacking-agent/agent.db" not in workflow
    assert "path: discovery-report.md" in workflow
    assert "~/.ai-hacking-agent/discovery.db" not in workflow.split("Upload human-readable discovery report", 1)[1]
