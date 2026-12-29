from ai_hacking_agent.cli import build_parser, main

def test_cli_parser_supports_findings_export_and_audit():
    parser=build_parser()
    assert parser.parse_args(["findings","export","--output","out.md"]).findings_command=="export"
    assert parser.parse_args(["audit","--limit","25"]).limit==25

def test_cli_findings_export_uses_local_database(monkeypatch,tmp_path):
    db=tmp_path/"test.sqlite"; monkeypatch.setenv("AHA_DATABASE_PATH",str(db))
    from ai_hacking_agent.storage.database import Database
    Database(db).add_finding("Test issue","example.com","low","Description",[],"test-key")
    monkeypatch.setattr("sys.argv",["ai-hacking-agent","findings","export","--output",str(tmp_path/"report.md")])
    main()
    report=(tmp_path/"report.md").read_text()
    assert "Test issue" in report and "example.com" in report


def test_cli_parser_supports_provider_and_discovery_commands():
    parser=build_parser()
    assert parser.parse_args(["ask","--message","hello"]).command=="ask"
    args=parser.parse_args(["discover","--query","AI security","--limit","5"])
    assert args.limit==5
