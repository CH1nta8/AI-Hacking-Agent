"""Per-program context backed by a dedicated database path."""
from dataclasses import dataclass, field
from pathlib import Path
from uuid import UUID, uuid4

@dataclass
class ProgramContext:
    name: str
    authorization_id: str
    program_id: str = field(default_factory=lambda: str(uuid4()))
    metadata: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name.strip():
            raise ValueError("Program name is required.")
        if not isinstance(self.authorization_id, str) or not self.authorization_id.strip():
            raise ValueError("Authorization ID is required.")
        try:
            self.program_id = str(UUID(self.program_id))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("program_id must be a UUID.") from exc

    def namespace(self) -> str:
        return self.program_id

    def database_path(self, root: str | Path) -> Path:
        return Path(root).expanduser() / self.program_id / "agent.sqlite3"
