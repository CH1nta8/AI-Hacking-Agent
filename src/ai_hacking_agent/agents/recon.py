"""Passive reconnaissance agent placeholder."""
from typing import Any
from ai_hacking_agent.agents.base import BaseAgent

class PassiveReconAgent(BaseAgent):
    name = "passive-recon"

    def run(self, task: dict[str, Any]) -> dict[str, Any]:
        target = task.get("target")
        if not target:
            return {"status": "rejected", "reason": "A target is required."}
        return {"status": "not_implemented", "mode": "passive", "target": target,
                "message": "This scaffold does not execute reconnaissance."}
