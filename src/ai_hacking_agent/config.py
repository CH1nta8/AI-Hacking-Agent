"""Environment-based configuration. Secrets are never read from committed files."""
import os
from pathlib import Path


def database_path() -> str:
    configured = os.getenv("AHA_DATABASE_PATH")
    return str(Path(configured).expanduser()) if configured else str(
        Path.home() / ".ai-hacking-agent" / "agent.db"
    )


def ensure_data_directory() -> None:
    Path(database_path()).expanduser().parent.mkdir(parents=True, exist_ok=True)
