from ai_hacking_agent.config import database_path, ensure_data_directory


def test_database_path_expands_home(monkeypatch, tmp_path):
    monkeypatch.setenv("AHA_DATABASE_PATH", "~/test-agent/db.sqlite")
    assert database_path().endswith("/test-agent/db.sqlite")


def test_ensure_data_directory_creates_parent(monkeypatch, tmp_path):
    path = tmp_path / "nested" / "agent.sqlite"
    monkeypatch.setenv("AHA_DATABASE_PATH", str(path))
    ensure_data_directory()
    assert path.parent.is_dir()
