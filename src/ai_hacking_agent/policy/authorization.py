"""Authorization record validation and time-window checks."""
from datetime import datetime, timezone

from ai_hacking_agent.models import AuthorizationRecord


def validate_authorization(
    record: AuthorizationRecord, now: datetime | None = None
) -> None:
    record.validate()
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None or current.utcoffset() is None:
        raise ValueError("Current validation time must include a timezone.")
    start = datetime.fromisoformat(record.starts_at)
    expiry = datetime.fromisoformat(record.expires_at)
    if start.tzinfo is None or expiry.tzinfo is None:
        raise ValueError("Authorization timestamps must include a timezone.")
    if current < start:
        raise ValueError("Authorization is not active yet.")
    if current >= expiry:
        raise ValueError("Authorization has expired.")
