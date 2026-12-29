"""Normalize passive asset observations and attach stable provenance metadata.

This module is deliberately offline. It never queries providers or contacts assets.
Authorization is applied by Orchestrator after aggregation, per discovered asset.
"""
from __future__ import annotations

import hashlib
from typing import Any

from ai_hacking_agent.agents.base import BaseAgent
from ai_hacking_agent.agents.recon import PassiveReconAgent


class ReconAggregationAgent(BaseAgent):
    name = "recon-aggregate"
    description = "Merges passive inventory, CT and DNS exports into a deduplicated asset graph."

    MAX_ASSETS = 5000

    def run(self, task: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(task, dict):
            return {"status": "rejected", "reason": "Task must be an object."}
        result = PassiveReconAgent().run(task)
        if result.get("status") != "completed":
            return result

        for asset in result.get("asset_details", []):
            canonical = asset["asset"].encode("utf-8")
            asset["asset_id"] = hashlib.sha256(canonical).hexdigest()
            asset["scope_status"] = "unverified"
            asset["authorized"] = False
            asset["provenance"] = [
                {
                    "source": observation.get("source", "unknown"),
                    "observation_type": observation.get("type", "unknown"),
                    "observed_at": observation.get("observed_at"),
                    "confidence": observation.get("confidence", 0.0),
                }
                for observation in asset.get("observations", [])
            ]
        result["asset_graph"] = {
            "nodes": len(result.get("asset_details", [])),
            "edges": len(result.get("relationships", [])),
            "deduplication": "canonical-hostname-or-ip",
            "scope_default": "unverified",
        }
        result["authorization_note"] = (
            "Aggregated observations are leads only. The orchestrator must independently "
            "evaluate every asset against the active authorization before any assessment."
        )
        result["network_activity"] = False
        return result
