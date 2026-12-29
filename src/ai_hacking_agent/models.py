"""Shared data models."""
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

@dataclass
class ScopeDecision:
    allowed: bool
    reason: str
    normalized_target: str
    def to_dict(self) -> dict[str, Any]: return asdict(self)

@dataclass
class AuditEvent:
    event_type: str
    message: str
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    event_id: str = field(default_factory=lambda: str(uuid4()))

@dataclass
class AuthorizationRecord:
    """User-supplied permission record; not proof by itself."""
    organization: str
    authorized_by: str
    evidence_reference: str
    in_scope: list[str]
    out_of_scope: list[str] = field(default_factory=list)
    starts_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    expires_at: str = ""
    authorization_id: str = field(default_factory=lambda: str(uuid4()))

    def validate(self) -> None:
        for name in ("organization", "authorized_by", "evidence_reference", "starts_at", "expires_at"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"Authorization {name.replace('_', ' ')} is required.")
        if not isinstance(self.in_scope, list) or not self.in_scope:
            raise ValueError("At least one explicit in-scope target is required.")
        if not all(isinstance(x, str) and x.strip() for x in self.in_scope):
            raise ValueError("Every in-scope target must be a non-empty string.")
        if not isinstance(self.out_of_scope, list):
            raise ValueError("out_of_scope must be a list.")
        if not all(isinstance(x, str) and x.strip() for x in self.out_of_scope):
            raise ValueError("Every out-of-scope target must be a non-empty string.")
        try:
            start, expiry = datetime.fromisoformat(self.starts_at), datetime.fromisoformat(self.expires_at)
        except ValueError as exc:
            raise ValueError("Authorization timestamps must be ISO-8601.") from exc
        if start.tzinfo is None or expiry.tzinfo is None:
            raise ValueError("Authorization timestamps must include a timezone.")
        if expiry <= start:
            raise ValueError("Authorization expiry must be later than its start.")
