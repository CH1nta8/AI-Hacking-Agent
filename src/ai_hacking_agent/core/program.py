"""Isolated program context for future parallel engagements."""
from dataclasses import dataclass, field
from uuid import uuid4

@dataclass
class ProgramContext:
    name: str
    authorization_id: str
    program_id: str = field(default_factory=lambda: str(uuid4()))
    metadata: dict[str, str] = field(default_factory=dict)

    def namespace(self) -> str:
        return self.program_id
