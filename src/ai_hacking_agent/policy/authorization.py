"""Authorization record validation and time-window checks."""
from datetime import datetime, timezone

from ai_hacking_agent.models import AuthorizationRecord


def validate_authorization(record: AuthorizationRecord, now: datetime | None = None) -> None:
    if not isinstance(record, AuthorizationRecord):
        raise ValueError("A valid AuthorizationRecord is required.")
    record.validate()
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None or current.utcoffset() is None:
        raise ValueError("Current validation time must include a valid timezone.")
    start_text = record.starts_at[:-1] + "+00:00" if record.starts_at.endswith("Z") else record.starts_at
    expiry_text = record.expires_at[:-1] + "+00:00" if record.expires_at.endswith("Z") else record.expires_at
    start = datetime.fromisoformat(start_text)
    expiry = datetime.fromisoformat(expiry_text)
    if current < start:
        raise ValueError("Authorization is not active yet.")
    if current >= expiry:
        raise ValueError("Authorization has expired.")
