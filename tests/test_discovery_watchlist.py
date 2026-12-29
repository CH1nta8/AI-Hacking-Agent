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
