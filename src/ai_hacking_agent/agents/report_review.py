"""Independent consistency review for structured findings."""
from typing import Any
from ai_hacking_agent.agents.base import BaseAgent


class FindingReviewAgent(BaseAgent):
    name = "finding-review"
    description = "Checks finding completeness and evidence presence; does not certify exploitability."

    def run(self, task: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(task, dict):
            return {"status": "rejected", "reason": "task must be an object"}
        items = task.get("findings", [])
        if not isinstance(items, list) or len(items) > 1000:
            return {"status": "rejected", "reason": "findings must be a list containing at most 1000 items"}
        reviewed = []
        for index, item in enumerate(items):
            if not isinstance(item, dict):
                reviewed.append({"index": index, "review_status": "invalid",
                                 "missing_fields": ["finding object"], "evidence_count": 0,
                                 "note": "Finding must be an object."})
                continue
            missing = [key for key in ("title", "target", "severity", "description")
                       if not isinstance(item.get(key), str) or not item.get(key, "").strip()]
            evidence = item.get("evidence", [])
            evidence_valid = isinstance(evidence, list)
            reviewed.append({"index": index, "title": str(item.get("title", "Untitled"))[:300],
                             "review_status": "needs-evidence" if not evidence_valid or not evidence else
                                              ("incomplete" if missing else "ready-for-human-review"),
                             "missing_fields": missing,
                             "evidence_count": len(evidence) if evidence_valid else 0,
                             "note": "Human verification is mandatory before submission."})
        return {"status": "completed", "reviews": reviewed,
                "ready_for_human_review": sum(x["review_status"] == "ready-for-human-review" for x in reviewed)}
