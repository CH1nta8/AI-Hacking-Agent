"""Fail-closed target scope policy."""
from urllib.parse import urlparse
from ai_hacking_agent.models import ScopeDecision

def normalize_host(value: str) -> str:
    candidate = value.strip()
    parsed = urlparse(candidate if "://" in candidate else f"//{candidate}")
    host = (parsed.hostname or "").strip(".").lower()
    if not host or any(ch.isspace() for ch in host):
        raise ValueError(f"Invalid hostname or URL: {value!r}")
    return host

def _matches(host: str, rule: str) -> bool:
    rule = rule.strip().lower()
    if rule.startswith("*."):
        base = normalize_host(rule[2:])
        return host == base or host.endswith("." + base)
    normalized = normalize_host(rule)
    return host == normalized or host.endswith("." + normalized)

class ScopePolicy:
    """Evaluate targets against an explicit authorization scope."""
    def check(
        self, target: str, in_scope: list[str],
        out_of_scope: list[str] | None = None, authorized: bool = False,
    ) -> ScopeDecision:
        try:
            host = normalize_host(target)
            if not authorized:
                return ScopeDecision(False, "Documented authorization is required.", host)
            if any(_matches(host, rule) for rule in (out_of_scope or [])):
                return ScopeDecision(False, "Target explicitly excluded from scope.", host)
            if not in_scope or not any(_matches(host, rule) for rule in in_scope):
                return ScopeDecision(False, "Target is not explicitly included in scope.", host)
            return ScopeDecision(True, "Target matches the authorized scope.", host)
        except ValueError as exc:
            return ScopeDecision(False, str(exc), target)
