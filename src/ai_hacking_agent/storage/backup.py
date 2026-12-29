"""Consistent SQLite backup, verification and offline restore utilities."""
from __future__ import annotations

import os
import sqlite3
import tempfile
from datetime import datetime, timezone
from pathlib import Path


class DatabaseBackupError(RuntimeError):
    pass


def _integrity_check(path: Path) -> dict:
    if not path.is_file():
        raise DatabaseBackupError("SQLite database file does not exist.")
    try:
        with sqlite3.connect(str(path), timeout=30) as db:
            result = db.execute("PRAGMA integrity_check").fetchone()[0]
            if result != "ok":
                raise DatabaseBackupError("SQLite integrity check failed.")
            quick = db.execute("PRAGMA quick_check").fetchone()[0]
            if quick != "ok":
                raise DatabaseBackupError("SQLite quick check failed.")
            page_count = db.execute("PRAGMA page_count").fetchone()[0]
            schema_version = db.execute("PRAGMA schema_version").fetchone()[0]
    except sqlite3.DatabaseError:
        raise DatabaseBackupError("File is not a readable SQLite database.") from None
    return {"integrity": result, "quick_check": quick,
            "page_count": page_count, "schema_version": schema_version}


def verify_sqlite_database(path: str | Path) -> dict:
    return _integrity_check(Path(path).expanduser())


def backup_sqlite_database(source: str | Path, destination: str | Path) -> dict:
    src = Path(source).expanduser().resolve()
    dst = Path(destination).expanduser().resolve()
    if src == dst:
        raise DatabaseBackupError("Backup source and destination must be different files.")
    if not src.is_file():
        raise DatabaseBackupError("Backup source database does not exist.")
    dst.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temp_name = tempfile.mkstemp(prefix=dst.name + ".tmp-", dir=dst.parent)
    os.close(fd)
    temp = Path(temp_name)
    try:
        try:
            with sqlite3.connect(str(src), timeout=30) as source_db, sqlite3.connect(str(temp), timeout=30) as target_db:
                source_db.backup(target_db, pages=256, sleep=0.05)
                check = target_db.execute("PRAGMA integrity_check").fetchone()[0]
                if check != "ok":
                    raise DatabaseBackupError("Backup snapshot failed SQLite integrity check.")
        except sqlite3.DatabaseError:
            raise DatabaseBackupError("Could not create a consistent SQLite backup.") from None
        if os.name == "posix":
            os.chmod(temp, 0o600)
        os.replace(temp, dst)
        return {"source": str(src), "destination": str(dst),
                "bytes": dst.stat().st_size, **_integrity_check(dst)}
    finally:
        try:
            temp.unlink(missing_ok=True)
        except OSError:
            pass


def restore_sqlite_database(backup: str | Path, destination: str | Path, *,
                            confirm_offline: bool = False) -> dict:
    if type(confirm_offline) is not bool or confirm_offline is not True:
        raise DatabaseBackupError("Restore requires explicit confirmation that all workers are stopped.")
    src = Path(backup).expanduser().resolve()
    dst = Path(destination).expanduser().resolve()
    if src == dst:
        raise DatabaseBackupError("Restore source and destination must be different files.")
    source_check = _integrity_check(src)
    dst.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    pre_restore = None
    if dst.exists():
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        pre_restore = dst.with_name(dst.name + ".pre-restore-" + stamp)
        backup_sqlite_database(dst, pre_restore)
    restored = backup_sqlite_database(src, dst)
    # Offline restore: remove stale WAL sidecars belonging to the replaced database.
    for suffix in ("-wal", "-shm"):
        try:
            Path(str(dst) + suffix).unlink(missing_ok=True)
        except OSError:
            raise DatabaseBackupError("Could not remove stale SQLite sidecar; keep workers stopped and inspect manually.") from None
    return {"backup": str(src), "destination": str(dst),
            "pre_restore_backup": str(pre_restore) if pre_restore else None,
            "source_integrity": source_check["integrity"],
            "restored_integrity": restored["integrity"],
            "bytes": restored["bytes"]}
