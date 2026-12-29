"""Master controller foundation and policy gate."""
from datetime import datetime, timezone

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
        self, record: AuthorizationRecord, target: str, now: datetime | None = None
    ) -> ScopeDecision:
        """Validate permission first, then apply explicit include/exclude rules."""
        try:
            validate_authorization(record, now=now)
            decision = self.scope_policy.check(
                target=target,
                in_scope=record.in_scope,
                out_of_scope=record.out_of_scope,
                authorized=True,
            )
        except (ValueError, TypeError) as exc:
            decision = ScopeDecision(False, str(exc), "[not-evaluated]")
        self.database.add_audit_event(
            "authorization.scope_check",
            f"target={decision.normalized_target}; allowed={decision.allowed}; "
            f"reason={decision.reason}",
            now.astimezone(timezone.utc).isoformat() if now and now.tzinfo else
            datetime.now(timezone.utc).isoformat(),
        )
        return decision

    def status(self) -> dict[str, object]:
        return {
            "project": "AI Hacking Agent",
            "stage": "offline-mvp-foundation",
            "implemented": [
                "validated authorization records with timezone-aware start and expiry",
                "fail-closed exact-host and explicit wildcard scope matching; exclusions win",
                "SQLite audit log and findings lifecycle with deduplication",
                "policy-gated specialist registry and offline orchestration",
                "offline asset inventory normalization",
                "local heuristic source-code review (no code execution)",
                "offline OpenAPI document review (no endpoint contact)",
                "structured finding persistence and Markdown draft reports",
                "disabled-by-default provider configuration and explicit HTTP API adapters",
                "read-only GitHub repository discovery with manual candidate review",
                "optional Hermes bridge adapter (disabled by default; explicit reviewed shim required)",
                "governed tool adapter registry and offline MCP manifest catalog",
                "CLI authorization validation, audited scope checks, and runtime diagnostics",
            ],
            "not_implemented": [
                "independent authentication of authorization evidence",
                "live network reconnaissance and DNS/certificate-transparency integrations",
                "active vulnerability checks and safe exploit verification",
                "multi-model collaboration, task-aware provider fallback, budgets, and retries",
                "web dashboard, background task queue, and deployment hardening",
                "scheduled ecosystem monitoring and update notifications",
                "parallel program execution, per-program secrets isolation, and durable job queues",
                "mobile, cloud, and network specialist assessment adapters",
                "MCP server launch, package installation, and MCP tool invocation",
            ],
            "providers": list_providers(),
            "safety_note": (
                "Offline MVP only; human review required. Authorization evidence is not "
                "independently authenticated."
            ),
        }
