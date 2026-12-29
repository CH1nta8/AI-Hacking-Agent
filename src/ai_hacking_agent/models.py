"""Shared validated data models."""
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
    """User-supplied permission record; not proof of authorization by itself."""
    organization: str
    authorized_by: str
    evidence_reference: str
    in_scope: list[str]
    out_of_scope: list[str] = field(default_factory=list)
    starts_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    expires_at: str = ""
    authorization_id: str = field(default_factory=lambda: str(uuid4()))

    def validate(self) -> None:
        from ai_hacking_agent.policy.scope import normalize_scope_rule

        for name in ("organization", "authorized_by", "evidence_reference",
                     "starts_at", "expires_at", "authorization_id"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"Authorization {name.replace('_', ' ')} is required.")
            if len(value) > 2048:
                raise ValueError(f"Authorization {name.replace('_', ' ')} is too long.")
        if not isinstance(self.in_scope, list) or not self.in_scope:
            raise ValueError("At least one explicit in-scope target is required.")
        if len(self.in_scope) > 500:
            raise ValueError("At most 500 in-scope rules are supported.")
        if not all(isinstance(x, str) and x.strip() for x in self.in_scope):
            raise ValueError("Every in-scope target must be a non-empty string.")
        if not isinstance(self.out_of_scope, list):
            raise ValueError("out_of_scope must be a list.")
        if len(self.out_of_scope) > 500:
            raise ValueError("At most 500 out-of-scope rules are supported.")
        if not all(isinstance(x, str) and x.strip() for x in self.out_of_scope):
            raise ValueError("Every out-of-scope target must be a non-empty string.")
        # Compare canonical rules, not raw spelling: case, trailing dots and IDNA
        # must not create duplicate entries that behave as the same permission.
        normalized_in = [normalize_scope_rule(rule) for rule in self.in_scope]
        normalized_out = [normalize_scope_rule(rule) for rule in self.out_of_scope]
        if len(set(normalized_in)) != len(normalized_in):
            raise ValueError("Duplicate canonical in-scope rules are not allowed.")
        if len(set(normalized_out)) != len(normalized_out):
            raise ValueError("Duplicate canonical out-of-scope rules are not allowed.")
        try:
            start_text = self.starts_at[:-1] + "+00:00" if self.starts_at.endswith("Z") else self.starts_at
            expiry_text = self.expires_at[:-1] + "+00:00" if self.expires_at.endswith("Z") else self.expires_at
            start, expiry = datetime.fromisoformat(start_text), datetime.fromisoformat(expiry_text)
        except ValueError as exc:
            raise ValueError("Authorization timestamps must be ISO-8601.") from exc
        if start.tzinfo is None or start.utcoffset() is None or expiry.tzinfo is None or expiry.utcoffset() is None:
            raise ValueError("Authorization timestamps must include a valid timezone.")
        if expiry <= start:
            raise ValueError("Authorization expiry must be later than its start.")

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AuthorizationRecord":
        if not isinstance(data, dict):
            raise ValueError("Authorization JSON must contain an object.")
        allowed = {"organization", "authorized_by", "evidence_reference", "in_scope",
                   "out_of_scope", "starts_at", "expires_at", "authorization_id"}
        unknown = set(data) - allowed
        if unknown:
            raise ValueError("Unknown authorization field(s): " + ", ".join(sorted(unknown)))
        try:
            record = cls(**data)
        except TypeError as exc:
            raise ValueError(f"Invalid authorization fields: {exc}") from exc
        record.validate()
        return record

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
