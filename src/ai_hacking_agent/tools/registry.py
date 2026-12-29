"""Governed registry for reviewed local tool adapters."""
from __future__ import annotations

import json
import re
import threading
import time
from collections import defaultdict, deque
from typing import Any

from ai_hacking_agent.tools.base import ToolAdapter


class ToolRegistry:
    """Explicit adapter registry with approval, scope, size and rate gates."""
    MAX_ARGUMENT_BYTES = 64_000
    MAX_RESULT_BYTES = 256_000
    WINDOW_SECONDS = 60

    def __init__(self, audit_callback=None) -> None:
        self._adapters: dict[str, ToolAdapter] = {}
        self._metadata: dict[str, dict[str, Any]] = {}
        self._calls: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.RLock()
        self._audit = audit_callback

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
        if not isinstance(calls_per_minute, int) or not 1 <= calls_per_minute <= 120:
            raise ValueError("Tool rate limit must be between 1 and 120 calls per minute.")
        if network_access and not requires_scope:
            raise ValueError("Network-capable tools must require an authorization scope decision.")
        with self._lock:
            if name in self._adapters:
                raise ValueError(f"Duplicate tool adapter: {name}")
            self._adapters[name] = adapter
            self._metadata[name] = {"name": name, "description": description.strip(),
                "category": category, "risk": risk, "network_access": bool(network_access),
                "requires_scope": bool(requires_scope), "approved": bool(approved),
                "calls_per_minute": calls_per_minute, "enabled": False}

    def list_tools(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(item) for item in self._metadata.values()]

    def approve(self, name: str, approved: bool = True) -> None:
        with self._lock:
            if name not in self._metadata:
                raise KeyError(f"Unknown tool: {name}")
            self._metadata[name]["approved"] = bool(approved)

    def invoke(self, name: str, arguments: dict[str, Any], *, scope_decision=None,
               user_approved: bool = False) -> dict[str, Any]:
        with self._lock:
            if name not in self._adapters:
                return {"status": "rejected", "reason": "Tool is not registered."}
            meta = self._metadata[name]
            if not meta["approved"] or not user_approved:
                return {"status": "rejected", "reason": "Tool requires catalog approval and explicit per-run approval."}
            if meta["requires_scope"] and (scope_decision is None or not getattr(scope_decision, "allowed", False)):
                return {"status": "blocked", "reason": "A successful authorization scope decision is required."}
            if not isinstance(arguments, dict):
                return {"status": "rejected", "reason": "Tool arguments must be a JSON object."}
            try:
                encoded = json.dumps(arguments, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            except (TypeError, ValueError):
                return {"status": "rejected", "reason": "Tool arguments must be JSON-safe."}
            if len(encoded) > self.MAX_ARGUMENT_BYTES:
                return {"status": "rejected", "reason": "Tool arguments exceed the 64 KB limit."}
            now = time.monotonic()
            calls = self._calls[name]
            while calls and now - calls[0] >= self.WINDOW_SECONDS:
                calls.popleft()
            if len(calls) >= meta["calls_per_minute"]:
                return {"status": "blocked", "reason": "Tool rate limit reached."}
            calls.append(now)
            adapter = self._adapters[name]
        try:
            result = adapter.run(arguments)
            if not isinstance(result, dict):
                raise TypeError("Tool adapter must return an object.")
            output = json.dumps(result, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            if len(output) > self.MAX_RESULT_BYTES:
                return {"status": "error", "reason": "Tool output exceeded the 256 KB limit."}
        except Exception as exc:
            result = {"status": "error", "reason": "Tool adapter failed.", "error_type": type(exc).__name__}
        if self._audit:
            self._audit({"event": "tool.invoked", "tool": name, "status": result.get("status", "completed")})
        return result
