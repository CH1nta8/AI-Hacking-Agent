import pytest
from ai_hacking_agent.cli import build_parser, main


def test_cli_parser_supports_findings_export_and_audit():
    parser = build_parser()
    assert parser.parse_args(["findings", "export", "--output", "out.md"]).findings_command == "export"
    assert parser.parse_args(["audit", "--limit", "25"]).limit == 25


def test_cli_findings_export_uses_local_database(monkeypatch, tmp_path):
    db = tmp_path / "test.sqlite"
    monkeypatch.setenv("AHA_DATABASE_PATH", str(db))
    from ai_hacking_agent.storage.database import Database
    Database(db).add_finding("Test issue", "example.com", "low", "Description", [], "test-key")
    monkeypatch.setattr("sys.argv", ["ai-hacking-agent", "findings", "export", "--output", str(tmp_path / "report.md")])
    main()
    report = (tmp_path / "report.md").read_text()
    assert "Test issue" in report and "example.com" in report


def test_cli_parser_supports_provider_and_discovery_commands():
    parser = build_parser()
    assert parser.parse_args(["ask", "--message", "hello"]).command == "ask"
    args = parser.parse_args(["discover", "--query", "AI security", "--limit", "5", "--save"])
    assert args.limit == 5 and args.save
    assert parser.parse_args(["discovery", "list", "--status", "pending"]).discovery_command == "list"
    reviewed = parser.parse_args(["discovery", "review", "abc", "--decision", "reviewed",
                                  "--actor", "analyst", "--reason", "Source reviewed"])
    assert reviewed.decision == "reviewed"
    assert parser.parse_args(["discovery", "notifications"]).discovery_command == "notifications"
    assert parser.parse_args(["discovery", "acknowledge", "notif-1", "--actor", "analyst"]).notification_id == "notif-1"
    watch = parser.parse_args(["watchlist", "--config", "watchlist.json"])
    assert watch.command == "watchlist" and watch.config == "watchlist.json"


def test_cli_discover_persists_evaluated_results(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("AHA_DATABASE_PATH", str(tmp_path / "db.sqlite"))
    monkeypatch.setattr("sys.argv", ["ai-hacking-agent", "discover", "--query", "test", "--save"])
    monkeypatch.setattr("ai_hacking_agent.cli.GitHubDiscovery.search", lambda *a, **k: [{
        "name": "org/tool", "url": "https://github.com/org/tool", "license": "MIT",
        "stars": 500, "last_pushed": "2026-12-20T00:00:00Z", "discovered_at": "2026-12-29T00:00:00+00:00",
    }])
    main()
    assert '"score"' in capsys.readouterr().out
    from ai_hacking_agent.storage.database import Database
    assert Database(tmp_path / "db.sqlite").list_discovery_candidates()[0]["metadata"]["name"] == "org/tool"


def test_cli_supports_offline_web_review():
    args = build_parser().parse_args(["review-web", "snapshot.json"])
    assert args.command == "review-web" and args.input_json == "snapshot.json"


def test_cli_parser_supports_auth_scope_and_doctor():
    parser = build_parser()
    assert parser.parse_args(["auth", "validate", "--authorization", "auth.json"]).auth_command == "validate"
    assert parser.parse_args(["scope", "check", "--authorization", "auth.json", "--target", "a.test"]).scope_command == "check"
    assert parser.parse_args(["doctor"]).command == "doctor"


def test_dashboard_cli_parser_defaults():
    from ai_hacking_agent.cli import build_parser
    args = build_parser().parse_args(["dashboard"])
    assert args.host == "127.0.0.1"
    assert args.port == 8765


def test_team_cli_parser_requires_authorization_and_assignments():
    import pytest
    from ai_hacking_agent.cli import build_parser
    with pytest.raises(SystemExit):
        build_parser().parse_args(["team", "--target", "example.com"])


def test_cli_supports_offline_network_review(tmp_path, monkeypatch, capsys):
    from ai_hacking_agent.cli import build_parser, main
    xml_path = tmp_path / "scan.xml"
    xml_path.write_text('<nmaprun><host><address addr="93.184.216.34" addrtype="ipv4"/>'
                        '<ports><port protocol="tcp" portid="23"><state state="open"/></port>'
                        '</ports></host></nmaprun>', encoding="utf-8")
    args = build_parser().parse_args(["review-network", str(xml_path)])
    assert args.command == "review-network"
    monkeypatch.setattr("sys.argv", ["ai-hacking-agent", "review-network", str(xml_path)])
    main()
    assert '"open-tcp-port-23"' in capsys.readouterr().out


def test_cli_supports_offline_mobile_review(tmp_path, monkeypatch, capsys):
    import json
    manifest = tmp_path / "AndroidManifest.xml"
    manifest.write_text('<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="cli.test"><application android:debuggable="true"/></manifest>', encoding="utf-8")
    args = build_parser().parse_args(["review-mobile", str(manifest)])
    assert args.command == "review-mobile"
    monkeypatch.setattr("sys.argv", ["ai-hacking-agent", "review-mobile", str(manifest)])
    main()
    output = json.loads(capsys.readouterr().out)
    assert output["status"] == "completed"
    assert output["package"] == "cli.test"


def test_cli_parser_supports_cloud_ad_and_wireless_review():
    from ai_hacking_agent.cli import build_parser
    parser = build_parser()
    assert parser.parse_args(["review-cloud", "main.tf"]).command == "review-cloud"
    assert parser.parse_args(["review-ad", "ad.json"]).command == "review-ad"
    assert parser.parse_args(["review-wireless", "wifi.conf"]).command == "review-wireless"

 
def test_cli_parser_supports_hermes_tools_and_mcp_commands():
    parser = build_parser()
    assert parser.parse_args(["hermes", "status"]).hermes_command == "status"
    assert parser.parse_args(["tools", "list"]).tools_command == "list"
    args = parser.parse_args(["mcp", "validate", "--manifest", "servers.json"])
    assert args.mcp_command == "validate" and args.manifest == "servers.json"


def test_cli_parser_supports_provider_policy_and_ecosystem_discovery():
    parser = build_parser()
    provider = parser.parse_args(["providers", "route", "--task-type", "code_review", "--local"])
    assert provider.providers_command == "route" and provider.task_type == "code_review"
    ecosystem = parser.parse_args(["ecosystem", "discover", "--categories", "mcp", "agents", "--save"])
    assert ecosystem.ecosystem_command == "discover" and ecosystem.categories == ["mcp", "agents"]


def test_cli_parser_supports_finding_verification():
    args = build_parser().parse_args(["findings", "verify", "--status", "triaged"])
    assert args.command == "findings" and args.findings_command == "verify"
    assert args.status == "triaged"

def test_cli_parser_supports_bug_bounty_assess_command():
    from ai_hacking_agent.cli import build_parser
    args = build_parser().parse_args(["bug-bounty", "assess", "program-id",
        "--authorization", "authorization.json", "--input", "assessment.json",
        "--output", "report.md"])
    assert args.bounty_command == "assess"
    assert args.output == "report.md"


def test_cli_parser_supports_vulnerability_intelligence_commands():
    parser = build_parser()
    score = parser.parse_args(["vulnerability", "score", "--vector",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"])
    assert score.vulnerability_command == "score"
    cve = parser.parse_args(["vulnerability", "validate-cve", "CVE-2025-12345"])
    assert cve.vulnerability_command == "validate-cve"

    
def test_cli_parser_supports_local_nvd_mirror():
    parser = build_parser()
    with pytest.raises(SystemExit):
        parser.parse_args(["vulnerability", "sync-nvd"])
    args = parser.parse_args(["vulnerability", "sync-nvd", "--allow-network", "--year", "2026"])
    assert args.vulnerability_command == "sync-nvd" and args.year == [2026]
    assert parser.parse_args(["vulnerability", "db-status"]).vulnerability_command == "db-status"
    assert parser.parse_args(["vulnerability", "search", "CVE-2026-12345"]).query == "CVE-2026-12345"

    
def test_team_cli_exposes_explicit_ai_review_and_cloud_consent():
    args = build_parser().parse_args([
        "team", "--authorization", "auth.json", "--target", "example.com",
        "--assignments", "team.json", "--ai-review", "--allow-cloud-disclosure",
        "--max-ai-tokens", "800"])
    assert args.ai_review is True and args.allow_cloud_disclosure is True
    assert args.max_ai_tokens == 800

    
def test_vulnerability_enrichment_cli_requires_explicit_network_opt_in():
    parser=build_parser()
    with pytest.raises(SystemExit):
        parser.parse_args(["vulnerability","sync-kev"])
    kev=parser.parse_args(["vulnerability","sync-kev","--allow-network"])
    assert kev.vulnerability_command=="sync-kev"
    with pytest.raises(SystemExit):
        parser.parse_args(["vulnerability","lookup-epss","CVE-2026-12345"])
    epss=parser.parse_args(["vulnerability","lookup-epss","CVE-2026-12345","--allow-network"])
    assert epss.cve_ids==["CVE-2026-12345"]


def test_cli_requires_explicit_cloud_disclosure_for_ask_and_provider_routes():
    parser = build_parser()
    ask = parser.parse_args(["ask", "--message", "public advisory summary"])
    assert ask.allow_cloud_disclosure is False
    ask_cloud = parser.parse_args(["ask", "--message", "public advisory summary",
                                   "--allow-cloud-disclosure"])
    assert ask_cloud.allow_cloud_disclosure is True
    route = parser.parse_args(["providers", "route", "--task-type", "general"])
    assert route.allow_cloud_disclosure is False
    route_cloud = parser.parse_args(["providers", "route", "--task-type", "general",
                                     "--allow-cloud-disclosure"])
    assert route_cloud.allow_cloud_disclosure is True
    assert parser.parse_args(["providers", "list"]).providers_command == "list"


def test_cli_provider_selection_flags():
    parser = build_parser()
    ask = parser.parse_args(["ask", "--message", "hello", "--provider", "ollama"])
    assert ask.provider == "ollama"
    team = parser.parse_args(["team", "--target", "example.com", "--authorization", "a.json",
                              "--assignments", "team.json", "--ai-review", "--ai-provider", "gemini"])
    assert team.ai_provider == "gemini"


def test_cli_parser_supports_persistent_mcp_governance_commands():
    parser = build_parser()
    assert parser.parse_args(["mcp", "import", "--manifest", "servers.json"]).mcp_command == "import"
    assert parser.parse_args(["mcp", "list"]).mcp_command == "list"
    review = parser.parse_args(["mcp", "review", "local-server", "--decision", "approved",
                                "--actor", "reviewer", "--reason", "Reviewed"])
    assert review.mcp_command == "review" and review.decision == "approved"


def test_provider_route_cli_uses_default_local_ollama_policy(monkeypatch, capsys):
    import json
    monkeypatch.delenv("AHA_ENABLED_PROVIDERS", raising=False)
    monkeypatch.setattr("sys.argv", ["ai-hacking-agent", "providers", "route",
                                     "--task-type", "general"])
    main()
    result = json.loads(capsys.readouterr().out)
    assert result["privacy"] == "local_only"
    assert result["candidates"][0]["provider"] == "ollama"
    assert result["automatic_execution"] is False


def test_cli_mcp_import_list_and_review_are_persistent(monkeypatch, tmp_path, capsys):
    import json
    database = tmp_path / "cli-mcp.sqlite"
    manifest = tmp_path / "servers.json"
    manifest.write_text(json.dumps({"servers": [
        {"name": "cli-review", "command": "/usr/bin/echo", "args": ["safe"]}
    ]}), encoding="utf-8")
    monkeypatch.setenv("AHA_DATABASE_PATH", str(database))
    monkeypatch.setattr("sys.argv", ["ai-hacking-agent", "mcp", "import",
                                    "--manifest", str(manifest)])
    main()
    imported = json.loads(capsys.readouterr().out)
    assert imported["servers"][0]["status"] == "pending"

    monkeypatch.setattr("sys.argv", ["ai-hacking-agent", "mcp", "review", "cli-review",
                                    "--decision", "approved", "--actor", "tester",
                                    "--reason", "Reviewed for catalog only."])
    main()
    reviewed = json.loads(capsys.readouterr().out)
    assert reviewed["status"] == "approved"
    assert reviewed["auto_start"] is False

    monkeypatch.setattr("sys.argv", ["ai-hacking-agent", "mcp", "list"])
    main()
    listed = json.loads(capsys.readouterr().out)
    assert listed[0]["name"] == "cli-review"
    assert listed[0]["reviewed_by"] == "tester"


def test_cli_parser_supports_explicit_mcp_tool_invocation():
    args = build_parser().parse_args(["mcp", "call", "local-mcp", "echo",
                                      "--arguments", '{"message":"hello"}', "--approve-run"])
    assert args.mcp_command == "call" and args.approve_run is True


def test_cli_parser_supports_sqlite_backup_commands():
    parser = build_parser()
    assert parser.parse_args(["backup", "verify", "--source", "db.sqlite"]).backup_command == "verify"
    restore = parser.parse_args(["backup", "restore", "--source", "backup.sqlite",
                                 "--destination", "db.sqlite", "--confirm-offline"])
    assert restore.confirm_offline is True


def test_cli_provider_attempt_budgets_default_to_one_and_are_explicit():
    parser = build_parser()
    ask = parser.parse_args(["ask", "--message", "hello"])
    assert ask.max_attempts == 1
    ask = parser.parse_args(["ask", "--message", "hello", "--allow-cloud-disclosure",
                             "--max-attempts", "3"])
    assert ask.max_attempts == 3
    team = parser.parse_args(["team", "--authorization", "auth.json", "--target", "example.com",
                              "--assignments", "assignments.json", "--ai-review"])
    assert team.max_ai_attempts == 1
    team = parser.parse_args(["team", "--authorization", "auth.json", "--target", "example.com",
                              "--assignments", "assignments.json", "--ai-review",
                              "--max-ai-attempts", "2"])
    assert team.max_ai_attempts == 2


def test_cli_mcp_call_forwards_explicit_per_run_approval(monkeypatch, tmp_path, capsys):
    import json
    calls = []
    def fake_invoke(self, name, tool_name, arguments, *, user_approved=False):
        calls.append((name, tool_name, arguments, user_approved))
        return {"status": "completed" if user_approved else "rejected"}
    monkeypatch.setenv("AHA_DATABASE_PATH", str(tmp_path / "cli-mcp-call.sqlite"))
    monkeypatch.setattr("ai_hacking_agent.tools.mcp.MCPServerCatalog.invoke", fake_invoke)
    monkeypatch.setattr("sys.argv", ["ai-hacking-agent", "mcp", "call", "reviewed-server",
                                    "echo", "--arguments", '{"message":"hello"}'])
    main()
    assert json.loads(capsys.readouterr().out)["status"] == "rejected"
    assert calls[-1] == ("reviewed-server", "echo", {"message": "hello"}, False)

    monkeypatch.setattr("sys.argv", ["ai-hacking-agent", "mcp", "call", "reviewed-server",
                                    "echo", "--arguments", '{"message":"hello"}', "--approve-run"])
    main()
    assert json.loads(capsys.readouterr().out)["status"] == "completed"
    assert calls[-1] == ("reviewed-server", "echo", {"message": "hello"}, True)


def test_cli_ask_wires_metadata_only_provider_audit(monkeypatch, tmp_path, capsys):
    import json
    from ai_hacking_agent.storage.database import Database
    database_path = tmp_path / "provider-ask-audit.sqlite"
    monkeypatch.setenv("AHA_DATABASE_PATH", str(database_path))
    class FakeClient:
        def __init__(self, audit_callback=None):
            self.audit_callback = audit_callback
        def complete_with_fallback(self, *args, **kwargs):
            self.audit_callback({
                "event_type": "provider.request",
                "message": "provider=ollama; model=llama3.2; task_type=general; disclosure=local_only; outcome=success",
                "timestamp": "2026-12-29T00:00:00+00:00",
            })
            return {"provider": "ollama", "content": "answer"}
    monkeypatch.setattr("ai_hacking_agent.cli.ModelClient", FakeClient)
    monkeypatch.setattr("sys.argv", ["ai-hacking-agent", "ask", "--message", "do not persist this prompt"])
    main()
    assert json.loads(capsys.readouterr().out)["content"] == "answer"
    events = Database(database_path).list_audit_events()
    provider_event = next(event for event in events if event["event_type"] == "provider.request")
    assert "do not persist this prompt" not in provider_event["message"]


def test_ecosystem_cli_accepts_every_discovery_category():
    from ai_hacking_agent.cli import build_parser
    args = build_parser().parse_args([
        "ecosystem", "discover", "--categories", "industry-releases"])
    assert args.categories == ["industry-releases"]


def test_agent_engine_cli_exposes_bounded_worker_count():
    from ai_hacking_agent.cli import build_parser
    parser = build_parser()
    run = parser.parse_args(["engine", "run", "--authorization", "a.json",
        "--target", "example.com", "--assignments", "plan.json", "--workers", "4"])
    resume = parser.parse_args(["engine", "resume", "run-1", "--authorization",
        "a.json", "--target", "example.com", "--workers", "2"])
    assert run.workers == 4 and resume.workers == 2
