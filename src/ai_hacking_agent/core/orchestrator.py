"""Policy-gated orchestration for registered offline specialist agents."""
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
        self.controller.database.add_audit_event(
            "agent.run",
            f"agent={agent_name}; target={decision.normalized_target}; status={result.get('status')}",
            datetime.now(timezone.utc).isoformat(),
        )
        return {"status": "completed", "policy": decision.to_dict(), "agent_result": result}

    def list_agents(self) -> list[dict[str, str]]:
        return self.registry.list_agents()
