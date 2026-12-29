"""Shared data models."""
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

@dataclass
class ScopeDecision:
    allowed: bool
    reason: str
    normalized_target: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

@dataclass
class AuditEvent:
    event_type: str
    message: str
    created_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
