"""Fail-closed target scope policy with explicit wildcard semantics."""
import ipaddress
import re
from urllib.parse import urlsplit

from ai_hacking_agent.models import ScopeDecision

_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def normalize_host(value: str) -> str:
    """Extract and validate a hostname/IP from a bare host or absolute HTTP(S) URL."""
    if not isinstance(value, str):
        raise ValueError("Target must be a hostname, IP address, or HTTP(S) URL.")
    candidate = value.strip()
    if len(candidate) > 2048:
        raise ValueError("Target exceeds the maximum accepted length.")
    if not candidate or any(ch.isspace() for ch in candidate):
        raise ValueError("Target must be a valid hostname, IP address, or HTTP(S) URL.")
    try:
        parsed = urlsplit(candidate if "://" in candidate else "//" + candidate)
        if parsed.scheme and parsed.scheme.lower() not in {"http", "https"}:
            raise ValueError("Only HTTP(S) URLs or bare hostnames are accepted.")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("URLs containing embedded credentials are not accepted.")
        if parsed.port is not None and not 1 <= parsed.port <= 65535:
            raise ValueError("Target contains an invalid port.")
        host = (parsed.hostname or "").rstrip(".").lower()
    except ValueError as exc:
        if "port" in str(exc).lower():
            raise ValueError("Target contains an invalid port.") from exc
        raise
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


def normalize_scope_rule(rule: str) -> tuple[str, bool]:
    """Return normalized host and wildcard flag; wildcard only matches subdomains."""
    if not isinstance(rule, str) or not rule.strip():
        raise ValueError("Scope rules must be non-empty strings.")
    candidate = rule.strip()
    if len(candidate) > 2048:
        raise ValueError("Scope rule exceeds the maximum accepted length.")
    wildcard = candidate.startswith("*.")
    if "*" in candidate[2:] if wildcard else "*" in candidate:
        raise ValueError("Wildcards are only supported as a leading '*.' prefix.")
    host = normalize_host(candidate[2:] if wildcard else candidate)
    try:
        ipaddress.ip_address(host)
        if wildcard:
            raise ValueError("IP addresses cannot use wildcard scope rules.")
    except ValueError as exc:
        if str(exc) == "IP addresses cannot use wildcard scope rules.":
            raise
    return host, wildcard


def _matches(host: str, rule: str) -> bool:
    normalized, wildcard = normalize_scope_rule(rule)
    if wildcard:
        return host.endswith("." + normalized)
    return host == normalized


class ScopePolicy:
    """Evaluate targets against explicit include/exclude rules; exclusions always win."""

    def check(self, target: str, in_scope: list[str],
              out_of_scope: list[str] | None = None,
              authorized: bool = False) -> ScopeDecision:
        try:
            host = normalize_host(target)
            if not authorized:
                return ScopeDecision(False, "Documented authorization is required.", host)
            if not isinstance(in_scope, list) or not in_scope:
                return ScopeDecision(False, "At least one explicit in-scope rule is required.", host)
            if out_of_scope is not None and not isinstance(out_of_scope, list):
                return ScopeDecision(False, "Out-of-scope rules must be a list.", host)
            # Validate every rule, including non-matching rules, before granting access.
            include_rules = [normalize_scope_rule(rule) for rule in in_scope]
            exclude_rules = [normalize_scope_rule(rule) for rule in (out_of_scope or [])]
            if any(self._match_normalized(host, rule) for rule in exclude_rules):
                return ScopeDecision(False, "Target explicitly excluded from scope.", host)
            if not any(self._match_normalized(host, rule) for rule in include_rules):
                return ScopeDecision(False, "Target is not explicitly included in scope.", host)
            return ScopeDecision(True, "Target matches the authorized scope.", host)
        except (ValueError, AttributeError, TypeError) as exc:
            return ScopeDecision(False, str(exc), "[invalid-target]")

    @staticmethod
    def _match_normalized(host: str, rule: tuple[str, bool]) -> bool:
        base, wildcard = rule
        return host.endswith("." + base) if wildcard else host == base
