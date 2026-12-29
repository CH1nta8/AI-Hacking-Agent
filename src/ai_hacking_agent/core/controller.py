"""Master controller foundation and policy gate."""
from datetime import datetime
from ai_hacking_agent.models import AuthorizationRecord, ScopeDecision
from ai_hacking_agent.policy.authorization import validate_authorization
from ai_hacking_agent.policy.scope import ScopePolicy
from ai_hacking_agent.providers.catalog import list_providers
from ai_hacking_agent.storage.database import Database

class MasterController:
    def __init__(self, database_path: str = "ai_hacking_agent.db") -> None:
        self.scope_policy = ScopePolicy()
        self.database = Database(database_path)

    def check_authorized_target(
        self, record: AuthorizationRecord, target: str,
        now: datetime | None = None,
    ) -> ScopeDecision:
        """Validate permission first, then apply explicit include/exclude rules."""
        try:
            validate_authorization(record, now=now)
            decision = self.scope_policy.check(
                target=target, in_scope=record.in_scope,
                out_of_scope=record.out_of_scope, authorized=True,
            )
        except ValueError as exc:
            decision = ScopeDecision(False, str(exc), target)
        self.database.add_audit_event(
            "authorization.scope_check",
            f"target={target}; allowed={decision.allowed}; reason={decision.reason}",
            now.isoformat() if now else datetime.now().astimezone().isoformat(),
        )
        return decision

    def status(self) -> dict[str, object]:
        return {
            "project": "AI Hacking Agent",
            "stage": "offline-mvp-foundation",
            "implemented": [
                "authorization record and expiry validation",
                "fail-closed hostname include/exclude policy",
                "SQLite audit and findings storage with deduplication",
                "policy-gated specialist-agent registry and orchestration",
                "offline asset inventory normalization",
                "local heuristic source-code review",
                "offline OpenAPI document review",
                "finding completeness review and Markdown report generation",
                "disabled-by-default provider configuration and routing selection",
                "ecosystem candidate review checklist",
            ],
            "not_implemented": [
                "live network reconnaissance and DNS/CT integrations",
                "active vulnerability checks and exploit verification",
                "real LLM API calls and multi-provider collaboration",
                "web dashboard, task queue, and production deployment hardening",
                "automatic ecosystem monitoring and updates",
            ],
            "providers": list_providers(),
            "safety_note": "Offline MVP only; human review required. Authorization evidence is not independently authenticated.",
        }
