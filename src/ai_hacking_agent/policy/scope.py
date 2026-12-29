"""Fail-closed target scope policy."""
import ipaddress
import re
from urllib.parse import urlparse

from ai_hacking_agent.models import ScopeDecision

_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def normalize_host(value: str) -> str:
    """Extract and validate a hostname/IP from a bare host or HTTP(S) URL."""
    if not isinstance(value, str):
        raise ValueError("Target must be a hostname, IP address, or HTTP(S) URL.")
    candidate = value.strip()
    if not candidate or any(ch.isspace() for ch in candidate):
        raise ValueError("Target must be a valid hostname, IP address, or HTTP(S) URL.")
    parsed = urlparse(candidate if "://" in candidate else f"//{candidate}")
    if parsed.scheme and parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("Only HTTP(S) URLs or bare hostnames are accepted.")
    if parsed.username or parsed.password:
        raise ValueError("URLs containing embedded credentials are not accepted.")
    try:
        parsed.port
    except ValueError as exc:
        raise ValueError("Target contains an invalid port.") from exc
    host = (parsed.hostname or "").strip(".").lower()
    if not host:
        raise ValueError("Target does not contain a valid hostname.")
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("Target contains an invalid internationalized hostname.") from exc
    if len(host) > 253 or any(not _LABEL.fullmatch(label) for label in host.split(".")):
        raise ValueError("Target does not contain a valid hostname.")
    return host


def _matches(host: str, rule: str) -> bool:
    rule = rule.strip().lower()
    wildcard = rule.startswith("*.")
    normalized = normalize_host(rule[2:] if wildcard else rule)
    if wildcard:
        return host.endswith("." + normalized)
    return host == normalized or host.endswith("." + normalized)


class ScopePolicy:
    """Evaluate targets against explicit include/exclude rules."""

    def check(
        self,
        target: str,
        in_scope: list[str],
        out_of_scope: list[str] | None = None,
        authorized: bool = False,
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
        except (ValueError, AttributeError, TypeError) as exc:
            return ScopeDecision(False, str(exc), "[invalid-target]")
