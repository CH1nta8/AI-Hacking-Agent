"""Passive asset inventory agent. It never sends network traffic."""
from typing import Any
from ai_hacking_agent.agents.base import BaseAgent
from ai_hacking_agent.policy.scope import normalize_host


class PassiveReconAgent(BaseAgent):
    name = "passive-recon"
    description = "Normalizes and classifies a user-supplied asset inventory; no network requests."

    def run(self, task: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(task, dict):
            return {"status": "rejected", "reason": "task must be an object"}
        raw = task.get("assets", [])
        if not isinstance(raw, list) or len(raw) > 5000:
            return {"status": "rejected", "reason": "assets must be a list containing at most 5000 entries"}
        assets, rejected = [], []
        for item in raw:
            if not isinstance(item, str) or len(item) > 2048:
                rejected.append("[invalid asset entry]")
                continue
            try:
                host = normalize_host(item)
                if host not in assets:
                    assets.append(host)
            except ValueError:
                rejected.append(item[:200])
        return {"status": "completed", "mode": "offline-inventory",
                "assets": assets, "rejected": rejected, "network_activity": False}
