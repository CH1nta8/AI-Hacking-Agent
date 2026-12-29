"""Sequential multi-specialist workflow; every assignment passes the scope gate."""
from typing import Any
from ai_hacking_agent.models import AuthorizationRecord
class CollaborationController:
    def __init__(self,orchestrator): self.orchestrator=orchestrator
    def run_team(self,target:str,authorization:AuthorizationRecord,assignments:list[dict[str,Any]])->dict[str,Any]:
        if not isinstance(assignments,list) or not assignments or len(assignments)>12:
            return {"status":"rejected","reason":"Provide 1 to 12 specialist assignments."}
        results=[]
        for assignment in assignments:
            if not isinstance(assignment,dict) or not isinstance(assignment.get("agent"),str) or not isinstance(assignment.get("task",{}),dict):
                return {"status":"rejected","reason":"Each assignment requires an agent and task object."}
            result=self.orchestrator.run_scoped(assignment["agent"],target,authorization,assignment.get("task",{}))
            results.append({"agent":assignment["agent"],"result":result})
            if result.get("status")=="blocked":
                return {"status":"blocked","results":results,"reason":"Scope gate blocked a specialist; remaining assignments were stopped."}
        ids=[]
        for item in results: ids.extend(item["result"].get("persisted_finding_ids",[]))
        return {"status":"completed","target":target,"results":results,"finding_ids":list(dict.fromkeys(ids)),"collaboration_mode":"sequential_policy_gated","note":"Specialists share only the authorized target and findings store; no autonomous tool execution."}
