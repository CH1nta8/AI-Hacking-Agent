"""Dependency-aware specialist teamwork with policy gates and final review."""
from datetime import datetime, timezone
from typing import Any
from ai_hacking_agent.models import AuthorizationRecord
from ai_hacking_agent.core.task_contract import validate_team_plan


class CollaborationController:
    def __init__(self, orchestrator):
        self.orchestrator = orchestrator

    def run_team(self, target: str, authorization: AuthorizationRecord,
                 assignments: list[dict[str, Any]]) -> dict[str, Any]:
        try:
            plan = validate_team_plan(assignments)
        except (TypeError, ValueError) as exc:
            return {"status": "rejected", "reason": str(exc)}

        results = []
        statuses: dict[str, str] = {}
        has_dependencies = any(item.depends_on for item in plan)
        for assignment in plan:
            if any(statuses.get(dep) != "completed" for dep in assignment.depends_on):
                result = {"status": "skipped", "reason": "A prerequisite assignment did not complete."}
            else:
                result = self.orchestrator.run_scoped(
                    assignment.agent, target, authorization, assignment.task)
            statuses[assignment.assignment_id] = result.get("status", "error")
            results.append({"assignment_id": assignment.assignment_id,
                            "agent": assignment.agent, "result": result})
            if result.get("status") == "blocked":
                for remaining in plan[len(results):]:
                    statuses[remaining.assignment_id] = "skipped"
                    results.append({"assignment_id": remaining.assignment_id,
                        "agent": remaining.agent,
                        "result": {"status": "skipped", "reason": "Stopped after a scope-gate denial."}})
                return {"status": "blocked", "results": results,
                        "assignment_statuses": statuses,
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
        overall = "completed" if all(value in {"completed", "skipped"} for value in statuses.values()) and all(
            value == "completed" for key, value in statuses.items()
            if not any(key in item.depends_on for item in plan)) else "partial"
        if any(value in {"rejected", "error"} for value in statuses.values()):
            overall = "partial"
        self.orchestrator.controller.database.add_audit_event(
            "team." + overall,
            f"target={target[:300]}; specialists={len(plan)}; findings={len(finding_ids)}",
            datetime.now(timezone.utc).isoformat())
        mode = ("dependency_aware_sequential_policy_gated_with_final_review" if has_dependencies
                else "sequential_policy_gated_with_final_review")
        return {"status": overall, "target": target, "results": results,
                "assignment_statuses": statuses, "finding_ids": finding_ids,
                "finding_review": review, "collaboration_mode": mode,
                "note": "Assignments are topologically ordered; failed prerequisites skip dependants. Each executed specialist passes authorization and scope checks. Final review checks completeness only, not exploitability."}
