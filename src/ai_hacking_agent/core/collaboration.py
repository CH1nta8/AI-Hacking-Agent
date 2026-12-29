"""Bounded specialist teamwork with policy gates and a final finding-quality review."""
import json
from datetime import datetime, timezone
from typing import Any
from ai_hacking_agent.models import AuthorizationRecord


class CollaborationController:
    def __init__(self, orchestrator):
        self.orchestrator = orchestrator

    def run_team(self, target: str, authorization: AuthorizationRecord,
                 assignments: list[dict[str, Any]]) -> dict[str, Any]:
        if not isinstance(assignments, list) or not assignments or len(assignments) > 12:
            return {"status": "rejected", "reason": "Provide 1 to 12 specialist assignments."}
        results = []
        for assignment in assignments:
            if (not isinstance(assignment, dict)
                    or not isinstance(assignment.get("agent"), str)
                    or not isinstance(assignment.get("task", {}), dict)):
                return {"status": "rejected", "reason": "Each assignment requires an agent and task object."}
            try:
                size = len(json.dumps(assignment["task"], ensure_ascii=False, allow_nan=False))
            except (TypeError, ValueError):
                return {"status": "rejected", "reason": "Each task must contain JSON-safe values."}
            if size > 200_000:
                return {"status": "rejected", "reason": "Each specialist task is limited to 200 KB."}
            result = self.orchestrator.run_scoped(
                assignment["agent"], target, authorization, assignment.get("task", {}))
            results.append({"agent": assignment["agent"], "result": result})
            if result.get("status") == "blocked":
                return {"status": "blocked", "results": results,
                        "reason": "Scope gate blocked a specialist; remaining assignments were stopped."}

        ids = []
        for item in results:
            ids.extend(item["result"].get("persisted_finding_ids", []))
        finding_ids = list(dict.fromkeys(ids))
        findings = []
        for finding_id in finding_ids[:1000]:
            finding = self.orchestrator.controller.database.get_finding(finding_id)
            if finding is not None:
                findings.append(finding)
        review = self.orchestrator.registry.run("finding-review", {"findings": findings})
        statuses = [item["result"].get("status", "error") for item in results]
        overall = "completed" if all(status == "completed" for status in statuses) else "partial"
        self.orchestrator.controller.database.add_audit_event(
            "team." + overall,
            f"target={target[:300]}; specialists={len(results)}; findings={len(finding_ids)}",
            datetime.now(timezone.utc).isoformat())
        return {
            "status": overall,
            "target": target,
            "results": results,
            "finding_ids": finding_ids,
            "finding_review": review,
            "collaboration_mode": "sequential_policy_gated_with_final_review",
            "note": "Specialists run sequentially; each assignment passes authorization and scope checks. Final review checks completeness only, not exploitability.",
        }
