import sqlite3

import pytest

from ai_hacking_agent.storage.backup import (
    DatabaseBackupError,
    backup_sqlite_database,
    restore_sqlite_database,
    verify_sqlite_database,
)


def _db(path, value):
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE IF NOT EXISTS sample(value TEXT)")
        db.execute("DELETE FROM sample")
        db.execute("INSERT INTO sample(value) VALUES(?)", (value,))


def test_backup_is_consistent_and_verifiable(tmp_path):
    source = tmp_path / "source.sqlite"
    destination = tmp_path / "backup.sqlite"
    _db(source, "before")
    result = backup_sqlite_database(source, destination)
    assert result["integrity"] == "ok"
    assert verify_sqlite_database(destination)["quick_check"] == "ok"
    with sqlite3.connect(destination) as db:
        assert db.execute("SELECT value FROM sample").fetchone()[0] == "before"


def test_restore_requires_offline_confirmation_and_keeps_pre_restore_copy(tmp_path):
    source = tmp_path / "source.sqlite"
    backup = tmp_path / "backup.sqlite"
    _db(source, "snapshot")
    backup_sqlite_database(source, backup)
    _db(source, "newer")
    with pytest.raises(DatabaseBackupError, match="workers are stopped"):
        restore_sqlite_database(backup, source)
    result = restore_sqlite_database(backup, source, confirm_offline=True)
    assert result["restored_integrity"] == "ok"
    assert result["pre_restore_backup"]
    assert (tmp_path / result["pre_restore_backup"].split("/")[-1]).exists()
    with sqlite3.connect(source) as db:
        assert db.execute("SELECT value FROM sample").fetchone()[0] == "snapshot"
    with sqlite3.connect(result["pre_restore_backup"]) as db:
        assert db.execute("SELECT value FROM sample").fetchone()[0] == "newer"


def test_backup_rejects_same_path_and_invalid_database(tmp_path):
    source = tmp_path / "source.sqlite"
    _db(source, "valid")
    with pytest.raises(DatabaseBackupError, match="different files"):
        backup_sqlite_database(source, source)
    corrupt = tmp_path / "corrupt.sqlite"
    corrupt.write_text("not a sqlite database", encoding="utf-8")
    with pytest.raises(DatabaseBackupError):
        verify_sqlite_database(corrupt)


def test_restore_rejects_corrupt_backup_without_changing_destination(tmp_path):
    destination = tmp_path / "destination.sqlite"
    _db(destination, "keep")
    corrupt = tmp_path / "bad.sqlite"
    corrupt.write_text("bad", encoding="utf-8")
    with pytest.raises(DatabaseBackupError):
        restore_sqlite_database(corrupt, destination, confirm_offline=True)
    with sqlite3.connect(destination) as db:
        assert db.execute("SELECT value FROM sample").fetchone()[0] == "keep"


def test_backup_cli_create_verify_and_restore(tmp_path, monkeypatch, capsys):
    import json
    from ai_hacking_agent.cli import main
    source = tmp_path / "source.sqlite"
    backup = tmp_path / "backup.sqlite"
    _db(source, "original")
    monkeypatch.setattr("sys.argv", ["ai-hacking-agent", "backup", "create",
                                    "--source", str(source), "--destination", str(backup)])
    main()
    assert json.loads(capsys.readouterr().out)["integrity"] == "ok"
    monkeypatch.setattr("sys.argv", ["ai-hacking-agent", "backup", "verify", "--source", str(backup)])
    main()
    assert json.loads(capsys.readouterr().out)["quick_check"] == "ok"
    _db(source, "changed")
    monkeypatch.setattr("sys.argv", ["ai-hacking-agent", "backup", "restore",
        "--source", str(backup), "--destination", str(source), "--confirm-offline"])
    main()
    assert json.loads(capsys.readouterr().out)["restored_integrity"] == "ok"
    with sqlite3.connect(source) as db:
        assert db.execute("SELECT value FROM sample").fetchone()[0] == "original"
