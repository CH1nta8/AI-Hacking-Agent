"""Policy-gated orchestration for specialist agents."""
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from ai_hacking_agent.agents.api_review import APIReviewAgent
from ai_hacking_agent.agents.code_review import CodeReviewAgent
from ai_hacking_agent.agents.recon import PassiveReconAgent
from ai_hacking_agent.agents.recon_aggregator import ReconAggregationAgent
from ai_hacking_agent.agents.registry import AgentRegistry
from ai_hacking_agent.agents.report_review import FindingReviewAgent
from ai_hacking_agent.agents.verification import FindingVerificationAgent
from ai_hacking_agent.agents.web_review import WebResponseReviewAgent
from ai_hacking_agent.agents.network_review import NetworkReviewAgent
from ai_hacking_agent.agents.mobile_review import MobileReviewAgent
from ai_hacking_agent.agents.cloud_review import CloudConfigReviewAgent
from ai_hacking_agent.agents.active_directory_review import ActiveDirectoryReviewAgent
from ai_hacking_agent.agents.wireless_review import WirelessSecurityReviewAgent
from ai_hacking_agent.agents.live_web import LiveWebAssessmentAgent
from ai_hacking_agent.agents.live_api import LiveAPIAssessmentAgent
from ai_hacking_agent.agents.network_probe import LiveNetworkProbeAgent
from ai_hacking_agent.agents.dns_intelligence import DNSIntelligenceAgent
from ai_hacking_agent.agents.ct_intelligence import CertificateTransparencyAgent
from ai_hacking_agent.agents.rdap_intelligence import RDAPIntelligenceAgent
from ai_hacking_agent.integrations.hermes import HermesBridgeAgent
from ai_hacking_agent.tools.registry import ToolRegistry
from ai_hacking_agent.core.controller import MasterController
from ai_hacking_agent.core.program import ProgramContext
from ai_hacking_agent.models import AuthorizationRecord


class Orchestrator:
    def __init__(self, controller: MasterController | None = None) -> None:
        self.controller = controller or MasterController()
        self.program_context: ProgramContext | None = None
        self.registry = AgentRegistry()
        self.tool_registry = ToolRegistry(audit_callback=lambda event: self.controller.database.add_audit_event(
            event.get("event", "tool.event"),
            f"tool={event.get('tool')}; status={event.get('status')}",
            datetime.now(timezone.utc).isoformat()))
        for agent in (PassiveReconAgent(), ReconAggregationAgent(), CodeReviewAgent(), APIReviewAgent(),
                      WebResponseReviewAgent(), NetworkReviewAgent(), MobileReviewAgent(),
                      CloudConfigReviewAgent(), ActiveDirectoryReviewAgent(), WirelessSecurityReviewAgent(),
                      LiveWebAssessmentAgent(), LiveAPIAssessmentAgent(), LiveNetworkProbeAgent(),
                      DNSIntelligenceAgent(), CertificateTransparencyAgent(), RDAPIntelligenceAgent(),
                      FindingReviewAgent(), FindingVerificationAgent(), HermesBridgeAgent()):
            self.registry.register(agent)

    @classmethod
    def for_program(cls, context: ProgramContext, data_root: str | Path) -> "Orchestrator":
        """Create a program-specific orchestrator with a private SQLite directory."""
        db_path = context.database_path(data_root)
        db_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            db_path.parent.chmod(0o700)
        except OSError:
            pass
        instance = cls(MasterController(str(db_path)))
        instance.program_context = context
        return instance

    def _persist_findings(self, agent_name: str, target: str, result: dict[str, Any]) -> list[str]:
        stored = []
        findings = result.get("findings", [])
        if not isinstance(findings, list):
            return stored
        for item in findings[:2000]:
            if not isinstance(item, dict):
                continue
            title = str(item.get("title") or item.get("rule_id") or "Unclassified finding")
            severity = str(item.get("severity", "informational")).lower()
            if severity not in {"informational", "low", "medium", "high", "critical"}:
                severity = "informational"
            evidence = []
            if item.get("evidence") is not None:
                evidence.append({"value": str(item["evidence"])[:1000]})
            if item.get("line") is not None:
                evidence.append({"line": item["line"]})
            fingerprint_data = {"agent": agent_name, "target": target,
                "rule_id": item.get("rule_id", title), "path": item.get("path"),
                "method": item.get("method"), "line": item.get("line")}
            fingerprint = hashlib.sha256(json.dumps(fingerprint_data, sort_keys=True).encode()).hexdigest()
            stored.append(self.controller.database.add_finding(title=title, target=target,
                severity=severity, description=str(item.get("description") or "No description supplied."),
                evidence=evidence, deduplication_key=fingerprint))
        return stored

    def run_scoped(self, agent_name: str, target: str,
                   authorization: AuthorizationRecord, task: dict[str, Any]) -> dict[str, Any]:
        if self.program_context and authorization.authorization_id != self.program_context.authorization_id:
            self.controller.database.add_audit_event(
                "authorization.program_mismatch",
                f"program={self.program_context.program_id}; authorization_id_mismatch=True",
                datetime.now(timezone.utc).isoformat(),
            )
            return {"status": "blocked", "reason": "Authorization record does not belong to this program.",
                    "agent": agent_name}
        decision = self.controller.check_authorized_target(authorization, target)
        if not decision.allowed:
            return {"status": "blocked", "policy": decision.to_dict(), "agent": agent_name}
        try:
            result = self.registry.run(agent_name, {**task, "target": decision.normalized_target})
        except KeyError as exc:
            self.controller.database.add_audit_event("agent.rejected", f"unknown_agent={agent_name}",
                                                     datetime.now(timezone.utc).isoformat())
            return {"status": "rejected", "reason": str(exc), "agent": agent_name}
        except Exception as exc:
            self.controller.database.add_audit_event(
                "agent.error", f"agent={agent_name}; error_type={type(exc).__name__}",
                datetime.now(timezone.utc).isoformat())
            return {"status": "error", "reason": "Specialist execution failed; inspect local logs.",
                    "error_type": type(exc).__name__, "agent": agent_name}
        agent_status = result.get("status", "completed")
        if agent_status not in {"completed", "rejected", "blocked", "error"}:
            agent_status = "error"
            result = {"status": "error", "reason": "Agent returned an unsupported status."}
        stored_ids = self._persist_findings(agent_name, decision.normalized_target, result) if agent_status == "completed" else []
        self.controller.database.add_audit_event(
            "agent.run" if agent_status == "completed" else "agent." + agent_status,
            f"agent={agent_name}; target={decision.normalized_target}; status={agent_status}; "
            f"network_activity={bool(result.get('network_activity', False))}; findings_saved={len(stored_ids)}",
            datetime.now(timezone.utc).isoformat())
        return {"status": agent_status, "policy": decision.to_dict(),
                "agent_result": result, "persisted_finding_ids": stored_ids}

    def aggregate_recon(self, target: str, authorization: AuthorizationRecord,
                        task: dict[str, Any]) -> dict[str, Any]:
        """Aggregate offline observations, then scope-check every resulting asset."""
        outcome = self.run_scoped("recon-aggregate", target, authorization, task)
        if outcome.get("status") != "completed":
            return outcome
        payload = outcome["agent_result"]
        counts = {"in_scope": 0, "out_of_scope": 0, "unverified": 0}
        for asset in payload.get("asset_details", []):
            decision = self.controller.check_authorized_target(authorization, asset["asset"])
            status = "in_scope" if decision.allowed else "out_of_scope"
            asset["scope_status"] = status
            asset["authorized"] = bool(decision.allowed)
            asset["scope_reason"] = decision.reason
            counts[status] += 1
        payload["scope_summary"] = counts
        payload["authorization_note"] = (
            "Every normalized asset was checked independently. Only assets marked in_scope "
            "passed this authorization record; out_of_scope assets must not be assessed."
        )
        namespace = self.program_context.program_id if self.program_context else authorization.authorization_id
        history = self.controller.database.upsert_asset_graph(
            namespace, payload.get("asset_details", []))
        payload["asset_history"] = {
            "namespace": namespace,
            "discovered": history["discovered"],
            "changed": history["changed"],
            "unchanged": history["unchanged"],
            "total_current_assets": len(self.controller.database.list_asset_graph(namespace, 5000)),
        }
        self.controller.database.add_audit_event(
            "recon.scope_classification",
            f"target={outcome['policy']['normalized_target']}; "
            f"in_scope={counts['in_scope']}; out_of_scope={counts['out_of_scope']}",
            datetime.now(timezone.utc).isoformat(),
        )
        self.controller.database.add_audit_event(
            "recon.asset_graph_snapshot",
            f"namespace={namespace}; discovered={history['discovered']}; "
            f"changed={history['changed']}; unchanged={history['unchanged']}",
            datetime.now(timezone.utc).isoformat(),
        )
        return outcome

    def list_agents(self) -> list[dict[str, str]]:
        return self.registry.list_agents()
