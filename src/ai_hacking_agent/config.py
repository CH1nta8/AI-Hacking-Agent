"""Environment-based configuration and private local data directory."""
import os
from pathlib import Path


def database_path() -> str:
    configured = os.getenv("AHA_DATABASE_PATH")
    return str(Path(configured).expanduser()) if configured else str(
        Path.home() / ".ai-hacking-agent" / "agent.db"
    )


def ensure_data_directory() -> None:
    directory = Path(database_path()).expanduser().parent
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name == "posix":
        try:
            directory.chmod(0o700)
        except OSError:
            pass
