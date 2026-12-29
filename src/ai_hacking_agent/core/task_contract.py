"""Validated dependency-aware plans for bounded specialist collaboration."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class PlannedAssignment:
    assignment_id: str
    agent: str
    task: dict[str, Any]
    depends_on: tuple[str, ...] = ()


def validate_team_plan(assignments: Any) -> list[PlannedAssignment]:
    if not isinstance(assignments, list) or not assignments or len(assignments) > 12:
        raise ValueError("Provide 1 to 12 specialist assignments.")
    prepared: list[PlannedAssignment] = []
    seen: set[str] = set()
    for index, item in enumerate(assignments):
        if not isinstance(item, dict):
            raise ValueError("Each assignment must be an object.")
        agent = item.get("agent")
        task = item.get("task", {})
        assignment_id = item.get("id", f"task-{index + 1}")
        deps = item.get("depends_on", [])
        if not isinstance(agent, str) or not re.fullmatch(r"[a-z][a-z0-9-]{1,63}", agent):
            raise ValueError("Each assignment requires a valid agent identifier.")
        if not isinstance(assignment_id, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", assignment_id):
            raise ValueError("Assignment IDs must be 1 to 64 safe characters.")
        if assignment_id in seen:
            raise ValueError("Assignment IDs must be unique.")
        if not isinstance(task, dict) or not isinstance(deps, list) or len(deps) > 12:
            raise ValueError("Each assignment requires a task object and bounded dependency list.")
        try:
            encoded = json.dumps(task, ensure_ascii=False, allow_nan=False).encode("utf-8")
        except (TypeError, ValueError):
            raise ValueError("Each task must contain JSON-safe values.") from None
        if len(encoded) > 200_000:
            raise ValueError("Each specialist task is limited to 200 KB.")
        if any(not isinstance(dep, str) or dep == assignment_id for dep in deps):
            raise ValueError("Dependencies must reference other assignment IDs.")
        prepared.append(PlannedAssignment(assignment_id, agent, task, tuple(deps)))
        seen.add(assignment_id)
    ids = {item.assignment_id for item in prepared}
    if any(dep not in ids for item in prepared for dep in item.depends_on):
        raise ValueError("Every dependency must reference an assignment in this plan.")
    # Stable topological ordering; reject cycles before any specialist is run.
    remaining = list(prepared)
    ordered: list[PlannedAssignment] = []
    completed: set[str] = set()
    while remaining:
        ready = [item for item in remaining if set(item.depends_on) <= completed]
        if not ready:
            raise ValueError("Team plan contains a dependency cycle.")
        for item in ready:
            ordered.append(item)
            completed.add(item.assignment_id)
            remaining.remove(item)
    return ordered
