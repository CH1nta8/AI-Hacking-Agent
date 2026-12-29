"""Shared, serializable data models."""
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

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
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    event_id: str = field(default_factory=lambda: str(uuid4()))

@dataclass
class AuthorizationRecord:
    """A user-supplied record of permission; it is not proof by itself."""
    organization: str
    authorized_by: str
    evidence_reference: str
    in_scope: list[str]
    out_of_scope: list[str] = field(default_factory=list)
    starts_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    expires_at: str = ""
    authorization_id: str = field(default_factory=lambda: str(uuid4()))

    def validate(self) -> None:
        if not self.organization.strip():
            raise ValueError("Authorization organization is required.")
        if not self.authorized_by.strip():
            raise ValueError("Authorizing contact is required.")
        if not self.evidence_reference.strip():
            raise ValueError("A reference to written authorization is required.")
        if not self.in_scope:
            raise ValueError("At least one explicit in-scope target is required.")
        try:
            start = datetime.fromisoformat(self.starts_at)
            expiry = datetime.fromisoformat(self.expires_at)
        except ValueError as exc:
            raise ValueError("Authorization start and expiry must be ISO-8601 timestamps.") from exc
        if start.tzinfo is None or expiry.tzinfo is None:
            raise ValueError("Authorization timestamps must include a timezone.")
        if expiry <= start:
            raise ValueError("Authorization expiry must be later than its start.")
