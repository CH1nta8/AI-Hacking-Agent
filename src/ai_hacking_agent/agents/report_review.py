"""Independent consistency review for structured findings."""
from typing import Any
from ai_hacking_agent.agents.base import BaseAgent

class FindingReviewAgent(BaseAgent):
    name = "finding-review"
    description = "Checks finding completeness and evidence presence; does not certify exploitability."

    def run(self, task: dict[str, Any]) -> dict[str, Any]:
        items = task.get("findings", [])
        if not isinstance(items, list):
            return {"status": "rejected", "reason": "findings must be a list"}
        reviewed = []
        for item in items:
            if not isinstance(item, dict):
                continue
            missing = [key for key in ("title", "target", "severity", "description") if not item.get(key)]
            evidence = item.get("evidence", [])
            reviewed.append({"title": item.get("title", "Untitled"),
                             "review_status": "needs-evidence" if not evidence else
                                              ("incomplete" if missing else "ready-for-human-review"),
                             "missing_fields": missing, "evidence_count": len(evidence) if isinstance(evidence, list) else 0,
                             "note": "Human verification is mandatory before submission."})
        return {"status": "completed", "reviews": reviewed}
