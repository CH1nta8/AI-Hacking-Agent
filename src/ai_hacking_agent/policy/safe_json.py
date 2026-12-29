"""Bounded validation for untrusted Python values crossing JSON tool boundaries."""
from __future__ import annotations

import math
from typing import Any


def validate_json_structure(value: Any, *, max_depth: int = 32,
                            max_nodes: int = 10_000) -> None:
    """Raise ValueError for cycles, excessive nesting, or non-JSON values."""
    if (not isinstance(max_depth, int) or isinstance(max_depth, bool) or max_depth < 0
            or not isinstance(max_nodes, int) or isinstance(max_nodes, bool) or max_nodes < 1):
        raise ValueError("JSON structure limits are invalid.")
    stack = [(value, 0, False)]
    active: set[int] = set()
    nodes = 0
    while stack:
        current, depth, leaving = stack.pop()
        if leaving:
            active.remove(id(current))
            continue
        nodes += 1
        if nodes > max_nodes:
            raise ValueError("JSON structure contains too many values.")
        if depth > max_depth:
            raise ValueError("JSON structure is nested too deeply.")
        if isinstance(current, dict):
            if len(current) > max_nodes:
                raise ValueError("JSON object contains too many keys.")
            identity = id(current)
            if identity in active:
                raise ValueError("JSON structure contains a cycle.")
            active.add(identity)
            stack.append((current, depth, True))
            items = list(current.items())
            for key, child in reversed(items):
                if not isinstance(key, str):
                    raise ValueError("JSON object keys must be strings.")
                try:
                    key.encode("utf-8")
                except UnicodeError:
                    raise ValueError("JSON object keys must be valid UTF-8.") from None
                stack.append((child, depth + 1, False))
        elif isinstance(current, list):
            if len(current) > max_nodes:
                raise ValueError("JSON array contains too many items.")
            identity = id(current)
            if identity in active:
                raise ValueError("JSON structure contains a cycle.")
            active.add(identity)
            stack.append((current, depth, True))
            for child in reversed(current):
                stack.append((child, depth + 1, False))
        elif isinstance(current, str):
            try:
                current.encode("utf-8")
            except UnicodeError:
                raise ValueError("JSON strings must be valid UTF-8.") from None
        elif current is None or isinstance(current, (bool, int)):
            continue
        elif isinstance(current, float):
            if not math.isfinite(current):
                raise ValueError("JSON numbers must be finite.")
        else:
            raise ValueError("Value contains a non-JSON type.")
