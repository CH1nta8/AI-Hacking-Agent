"""Dependency-aware specialist teamwork with policy gates and final review."""
import json
from datetime import datetime, timezone
from typing import Any
from ai_hacking_agent.models import AuthorizationRecord
from ai_hacking_agent.core.task_contract import validate_team_plan
from ai_hacking_agent.providers.client import ModelClient, ProviderError


def ai_review_findings(findings: list[dict[str, Any]], *, allow_cloud_disclosure: bool = False,
                       provider: str | None = None, max_tokens: int = 1200,
                       client: ModelClient | None = None) -> dict[str, Any]:
    """Request an optional AI synthesis using only bounded finding metadata.

    Local-only routing is mandatory unless the operator explicitly allows
    sanitized metadata to be disclosed to an enabled cloud provider.
    """
    if type(allow_cloud_disclosure) is not bool:
        raise ValueError("allow_cloud_disclosure must be a boolean.")
    if not isinstance(max_tokens, int) or isinstance(max_tokens, bool) or not 1 <= max_tokens <= 4096:
        raise ValueError("AI review token budget must be between 1 and 4096.")
    if not isinstance(findings, list) or len(findings) > 100:
        raise ValueError("AI review accepts at most 100 finding summaries.")
    summaries = []
    for item in findings:
        if not isinstance(item, dict):
            raise ValueError("Finding summaries must be objects.")
        title, severity, status = item.get("title"), item.get("severity"), item.get("status")
        if not isinstance(title, str) or not isinstance(severity, str) or not isinstance(status, str):
            raise ValueError("Each finding summary requires title, severity and status text.")
        summaries.append({"title": title[:200], "severity": severity[:20], "status": status[:30]})
    messages = [
        {"role": "system", "content": (
            "You are an independent security assessment reviewer. Review only the supplied "
            "finding metadata. Do not invent evidence, claim exploitability, confirm findings, "
            "change lifecycle state, suggest out-of-scope actions, or invoke tools. Identify "
            "possible duplicates, triage gaps and questions for a human analyst. State uncertainty."
        )},
        {"role": "user", "content": json.dumps({"finding_summaries": summaries}, ensure_ascii=False)},
    ]
    result = (client or ModelClient()).complete(
        "security_research", messages,
        prefer_local=not allow_cloud_disclosure,
        sensitive=not allow_cloud_disclosure,
        max_tokens=max_tokens,
        allow_cloud_disclosure=allow_cloud_disclosure,
        provider=provider,
    )
    return {"status": "completed", "provider": result.get("provider"),
            "model": result.get("model"), "analysis": str(result.get("content", ""))[:20000],
            "data_disclosure": "cloud_metadata_consent" if allow_cloud_disclosure else "local_only",
            "finding_count": len(summaries),
            "note": "Advisory synthesis only. It does not verify, confirm, modify or execute findings."}


class CollaborationController:
    def __init__(self, orchestrator):
        self.orchestrator = orchestrator

    def run_team(self, target: str, authorization: AuthorizationRecord,
                 assignments: list[dict[str, Any]], *, ai_review: bool = False,
                 allow_cloud_disclosure: bool = False, ai_provider: str | None = None,
                 ai_max_tokens: int = 1200) -> dict[str, Any]:
        if type(ai_review) is not bool or type(allow_cloud_disclosure) is not bool:
            return {"status": "rejected", "reason": "AI review and disclosure flags must be booleans."}
        if allow_cloud_disclosure and not ai_review:
            return {"status": "rejected", "reason": "Cloud disclosure consent requires --ai-review."}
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
                assignment_target = assignment.task.get("target", target)
                if assignment.agent == "recon-aggregate":
                    result = self.orchestrator.aggregate_recon(
                        assignment_target, authorization, assignment.task)
                else:
                    result = self.orchestrator.run_scoped(
                        assignment.agent, assignment_target, authorization, assignment.task)
            statuses[assignment.assignment_id] = result.get("status", "error")
            results.append({"assignment_id": assignment.assignment_id,
                            "agent": assignment.agent, "result": result})
            if result.get("status") == "blocked":
                for remaining in plan[len(results):]:
                    statuses[remaining.assignment_id] = "skipped"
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
        ai_assistance = None
        if ai_review:
            try:
                ai_assistance = ai_review_findings(findings, allow_cloud_disclosure=allow_cloud_disclosure,
                                                   provider=ai_provider, max_tokens=ai_max_tokens)
            except (RuntimeError, ValueError, ProviderError) as exc:
                ai_assistance = {"status": "unavailable", "reason": str(exc),
                                 "data_disclosure": "cloud_metadata_consent" if allow_cloud_disclosure else "local_only"}
        root_ids = {item.assignment_id for item in plan if not item.depends_on}
        overall = "completed" if all(statuses.get(item_id) == "completed" for item_id in root_ids) else "partial"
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
                "finding_review": review, "ai_assistance": ai_assistance, "collaboration_mode": mode,
                "note": "Assignments are topologically ordered; failed prerequisites skip dependants. Each executed specialist passes authorization and scope checks. Final review checks completeness only, not exploitability."}
