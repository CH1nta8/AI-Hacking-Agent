"""Governed registry for reviewed local tool adapters."""
from __future__ import annotations

import json
import re
import threading
import time
from collections import defaultdict, deque
from typing import Any

from ai_hacking_agent.models import AuthorizationRecord, ScopeDecision
from ai_hacking_agent.policy.scope import normalize_host
from ai_hacking_agent.policy.safe_json import validate_json_structure
from ai_hacking_agent.tools.base import ToolAdapter


class ToolRegistry:
    """Explicit adapter registry with approval, scope, size and rate gates."""
    MAX_ARGUMENT_BYTES = 64_000
    MAX_RESULT_BYTES = 256_000
    WINDOW_SECONDS = 60

    def __init__(self, audit_callback=None, scope_checker=None) -> None:
        self._adapters: dict[str, ToolAdapter] = {}
        self._metadata: dict[str, dict[str, Any]] = {}
        self._source_approvals: dict[str, tuple[Any, str]] = {}
        self._calls: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.RLock()
        self._audit = audit_callback
        if scope_checker is not None and not callable(scope_checker):
            raise ValueError("scope_checker must be callable.")
        self._scope_checker = scope_checker

    def register(self, adapter: ToolAdapter, *, description: str, category: str = "general",
                 risk: str = "low", network_access: bool = False, requires_scope: bool = False,
                 approved: bool = False, calls_per_minute: int = 10) -> None:
        name = getattr(adapter, "name", None)
        if not isinstance(adapter, ToolAdapter):
            raise TypeError("Only ToolAdapter implementations can be registered.")
        if not isinstance(name, str) or not re.fullmatch(r"[a-z][a-z0-9-]{1,63}", name):
            raise ValueError("Tool name must be a lowercase identifier.")
        if risk not in {"low", "medium", "high"} or not isinstance(description, str) or not description.strip():
            raise ValueError("Tool description and risk classification are required.")
        if any(type(flag) is not bool for flag in (network_access, requires_scope, approved)):
            raise ValueError("Tool policy flags must be booleans.")
        if not isinstance(category, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{1,40}", category):
            raise ValueError("Tool category must be a bounded lowercase identifier.")
        if not isinstance(calls_per_minute, int) or isinstance(calls_per_minute, bool) or not 1 <= calls_per_minute <= 120:
            raise ValueError("Tool rate limit must be between 1 and 120 calls per minute.")
        if network_access and not requires_scope:
            raise ValueError("Network-capable tools must require an authorization scope decision.")
        if network_access and self._audit is None:
            raise ValueError("Network-capable tools require an audit callback.")
        scope_target_argument = getattr(adapter, "scope_target_argument", "target")
        if requires_scope and (not isinstance(scope_target_argument, str)
                or not re.fullmatch(r"[a-z][a-z0-9_]{0,39}", scope_target_argument)):
            raise ValueError("Scoped tools must declare a valid scope_target_argument.")
        with self._lock:
            if name in self._adapters:
                raise ValueError(f"Duplicate tool adapter: {name}")
            self._adapters[name] = adapter
            self._metadata[name] = {"name": name, "description": description.strip(),
                "category": category, "risk": risk, "network_access": bool(network_access),
                "requires_scope": bool(requires_scope), "approved": bool(approved),
                "calls_per_minute": calls_per_minute, "enabled": bool(approved),
                "scope_target_argument": scope_target_argument if requires_scope else None}

    def register_discovered(self, adapter: ToolAdapter, database, candidate_id: str, *,
                            description: str, category: str = "general", risk: str = "medium",
                            network_access: bool = False, requires_scope: bool = False,
                            calls_per_minute: int = 10) -> None:
        """Register adapter code only after its source repository was approved.

        Repository approval is not execution approval: the adapter is added
        disabled and still needs code-review approval plus per-run approval.
        """
        candidate = database.get_discovery_candidate(candidate_id)
        if candidate is None or candidate.get("review_status") != "approved":
            raise PermissionError("Source repository must be reviewed and approved before adapter integration.")
        self.register(adapter, description=description, category=category, risk=risk,
                      network_access=network_access, requires_scope=requires_scope, approved=False,
                      calls_per_minute=calls_per_minute)
        name = adapter.name
        with self._lock:
            self._metadata[name]["source_candidate_id"] = candidate_id
            self._metadata[name]["source_repository"] = candidate["full_name"]
            self._source_approvals[name] = (database, candidate_id)
        if self._audit:
            self._audit({"event": "tool.integration_registered",
                         "tool": name, "status": "pending_code_review",
                         "source_candidate_id": candidate_id,
                         "source_repository": candidate["full_name"]})

    def list_tools(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(item) for item in self._metadata.values()]

    def approve(self, name: str, approved: bool = True, *, actor: str = "operator",
                reason: str = "Manual adapter code review.") -> None:
        if type(approved) is not bool:
            raise ValueError("Tool approval must be a boolean.")
        if not isinstance(actor, str) or not actor.strip() or len(actor) > 120:
            raise ValueError("Tool reviewer must contain 1 to 120 characters.")
        if not isinstance(reason, str) or not reason.strip() or len(reason) > 1000:
            raise ValueError("Tool review reason must contain 1 to 1000 characters.")
        with self._lock:
            if name not in self._metadata:
                raise KeyError(f"Unknown tool: {name}")
            status = "approved" if approved else "revoked"
            if not self._emit_audit({"event": "tool.adapter_reviewed", "tool": name,
                                     "status": status, "actor": actor.strip(),
                                     "reason": reason.strip()[:1000]}):
                raise RuntimeError("Tool review could not be audited; approval state was not changed.")
            self._metadata[name]["approved"] = approved
            self._metadata[name]["enabled"] = approved

    def _emit_audit(self, event: dict[str, Any]) -> bool:
        if self._audit is None:
            return True
        try:
            self._audit(event)
            return True
        except Exception:
            return False

    def _record_invocation(self, name: str, status: str) -> bool:
        return self._emit_audit({"event": "tool.invocation", "tool": name, "status": status})

    def invoke(self, name: str, arguments: dict[str, Any], *,
               authorization: AuthorizationRecord | None = None, target: str | None = None,
               user_approved: bool = False) -> dict[str, Any]:
        with self._lock:
            if name not in self._adapters:
                result = {"status": "rejected", "reason": "Tool is not registered."}
                self._record_invocation(str(name)[:64], result["status"])
                return result
            meta = self._metadata[name]
            if (type(user_approved) is not bool or user_approved is not True
                    or not meta["approved"] or not meta["enabled"]):
                result = {"status": "rejected",
                          "reason": "Tool requires catalog approval, enablement and explicit per-run approval."}
                self._record_invocation(name, result["status"])
                return result
            if meta["requires_scope"]:
                if (self._scope_checker is None or not isinstance(authorization, AuthorizationRecord)
                        or not isinstance(target, str) or not target.strip() or len(target) > 2048):
                    result = {"status": "blocked",
                              "reason": "A trusted authorization record and scope checker are required."}
                    self._record_invocation(name, result["status"])
                    return result
                argument_target = arguments.get(meta["scope_target_argument"]) if isinstance(arguments, dict) else None
                try:
                    normalized_argument_target = normalize_host(argument_target)
                    normalized_requested_target = normalize_host(target)
                except (TypeError, ValueError):
                    normalized_argument_target = normalized_requested_target = None
                if (normalized_argument_target is None
                        or normalized_argument_target != normalized_requested_target):
                    result = {"status": "blocked",
                              "reason": "The tool target argument must match the separately authorized target."}
                    self._record_invocation(name, result["status"])
                    return result
                try:
                    decision = self._scope_checker(authorization, argument_target)
                except Exception:
                    decision = None
                if not isinstance(decision, ScopeDecision) or decision.allowed is not True:
                    result = {"status": "blocked",
                              "reason": "The authorization scope checker did not approve this target."}
                    self._record_invocation(name, result["status"])
                    return result
            source_binding = self._source_approvals.get(name)
            if source_binding is not None:
                source_database, source_candidate_id = source_binding
                source_candidate = source_database.get_discovery_candidate(source_candidate_id)
                if source_candidate is None or source_candidate.get("review_status") != "approved":
                    result = {"status": "blocked",
                              "reason": "The source repository approval is no longer valid; re-review the source before execution."}
                    self._record_invocation(name, result["status"])
                    if self._audit:
                        self._audit({"event": "tool.source_approval_revoked", "tool": name,
                                     "source_candidate_id": source_candidate_id, "status": "blocked"})
                    return result
            if not isinstance(arguments, dict):
                result = {"status": "rejected", "reason": "Tool arguments must be a JSON object."}
                self._record_invocation(name, result["status"])
                return result
            try:
                validate_json_structure(arguments)
                encoded = json.dumps(arguments, ensure_ascii=False, allow_nan=False,
                                     separators=(",", ":")).encode("utf-8")
            except (TypeError, ValueError, RecursionError, UnicodeError):
                result = {"status": "rejected", "reason": "Tool arguments must be JSON-safe."}
                self._record_invocation(name, result["status"])
                return result
            if len(encoded) > self.MAX_ARGUMENT_BYTES:
                result = {"status": "rejected", "reason": "Tool arguments exceed the 64 KB limit."}
                self._record_invocation(name, result["status"])
                return result
            now = time.monotonic()
            calls = self._calls[name]
            while calls and now - calls[0] >= self.WINDOW_SECONDS:
                calls.popleft()
            if len(calls) >= meta["calls_per_minute"]:
                result = {"status": "blocked", "reason": "Tool rate limit reached."}
                self._record_invocation(name, result["status"])
                return result
            if not self._record_invocation(name, "started"):
                return {"status": "blocked",
                        "reason": "Tool invocation could not be audited before execution."}
            calls.append(now)
            adapter = self._adapters[name]
        try:
            result = adapter.run(arguments)
            if not isinstance(result, dict):
                raise TypeError("Tool adapter must return an object.")
            output = json.dumps(result, ensure_ascii=False, allow_nan=False,
                                separators=(",", ":")).encode("utf-8")
            if len(output) > self.MAX_RESULT_BYTES:
                result = {"status": "error", "reason": "Tool output exceeded the 256 KB limit."}
        except Exception as exc:
            result = {"status": "error", "reason": "Tool adapter failed.",
                      "error_type": type(exc).__name__}
        if not self._record_invocation(name, str(result.get("status", "completed"))):
            return {"status": "error",
                    "reason": "Tool ran, but its final audit event could not be persisted; outcome is unconfirmed.",
                    "audit_status": "outcome_unrecorded"}
        return result
