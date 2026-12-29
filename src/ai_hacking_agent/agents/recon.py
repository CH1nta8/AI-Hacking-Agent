"""Passive asset inventory agent. It never sends network traffic."""
from typing import Any
from ai_hacking_agent.agents.base import BaseAgent
from ai_hacking_agent.policy.scope import normalize_host

class PassiveReconAgent(BaseAgent):
    name = "passive-recon"
    description = "Normalizes and classifies a user-supplied asset inventory; no network requests."

    def run(self, task: dict[str, Any]) -> dict[str, Any]:
        raw = task.get("assets", [])
        if not isinstance(raw, list):
            return {"status": "rejected", "reason": "assets must be a list"}
        assets, rejected = [], []
        for item in raw:
            try:
                host = normalize_host(str(item))
                if host not in assets:
                    assets.append(host)
            except ValueError:
                rejected.append(str(item))
        return {"status": "completed", "mode": "offline-inventory",
                "assets": assets, "rejected": rejected,
                "network_activity": False}
