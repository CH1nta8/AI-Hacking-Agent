"""Policy-gated orchestration for registered offline specialist agents."""
import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from ai_hacking_agent.agents.api_review import APIReviewAgent
from ai_hacking_agent.agents.code_review import CodeReviewAgent
from ai_hacking_agent.agents.recon import PassiveReconAgent
from ai_hacking_agent.agents.registry import AgentRegistry
from ai_hacking_agent.agents.report_review import FindingReviewAgent
from ai_hacking_agent.core.controller import MasterController
from ai_hacking_agent.models import AuthorizationRecord


class Orchestrator:
    def __init__(self, controller: MasterController | None = None) -> None:
        self.controller = controller or MasterController()
        self.registry = AgentRegistry()
        for agent in (PassiveReconAgent(), CodeReviewAgent(), APIReviewAgent(), FindingReviewAgent()):
            self.registry.register(agent)

    def _persist_findings(self, agent_name: str, target: str, result: dict[str, Any]) -> list[str]:
        """Persist structured agent findings with stable, per-program-independent dedup keys."""
        stored = []
        findings = result.get("findings", [])
        if not isinstance(findings, list):
            return stored
        for item in findings:
            if not isinstance(item, dict):
                continue
            title = str(item.get("title") or item.get("rule_id") or "Unclassified finding")
            severity = str(item.get("severity", "informational")).lower()
            if severity not in {"informational", "low", "medium", "high", "critical"}:
                severity = "informational"
            description = str(item.get("description") or "No description supplied.")
            evidence = []
            if item.get("evidence") is not None:
                evidence.append({"value": str(item["evidence"])[:1000]})
            if item.get("line") is not None:
                evidence.append({"line": item["line"]})
            fingerprint_data = {
                "agent": agent_name,
                "target": target,
                "rule_id": item.get("rule_id", title),
                "path": item.get("path"),
                "method": item.get("method"),
                "line": item.get("line"),
            }
            fingerprint = hashlib.sha256(
                json.dumps(fingerprint_data, sort_keys=True).encode("utf-8")
            ).hexdigest()
            stored.append(self.controller.database.add_finding(
                title=title,
                target=target,
                severity=severity,
                description=description,
                evidence=evidence,
                deduplication_key=fingerprint,
            ))
        return stored

    def run_scoped(
        self,
        agent_name: str,
        target: str,
        authorization: AuthorizationRecord,
        task: dict[str, Any],
    ) -> dict[str, Any]:
        decision = self.controller.check_authorized_target(authorization, target)
        if not decision.allowed:
            return {"status": "blocked", "policy": decision.to_dict(), "agent": agent_name}
        result = self.registry.run(agent_name, {**task, "target": decision.normalized_target})
        stored_ids = self._persist_findings(agent_name, decision.normalized_target, result)
        self.controller.database.add_audit_event(
            "agent.run",
            f"agent={agent_name}; target={decision.normalized_target}; "
            f"status={result.get('status')}; findings_saved={len(stored_ids)}",
            datetime.now(timezone.utc).isoformat(),
        )
        return {
            "status": "completed",
            "policy": decision.to_dict(),
            "agent_result": result,
            "persisted_finding_ids": stored_ids,
        }

    def list_agents(self) -> list[dict[str, str]]:
        return self.registry.list_agents()
