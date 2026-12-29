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
                target=target, in_scope=record.in_scope,
                out_of_scope=record.out_of_scope, authorized=True,
            )
        except (ValueError, TypeError) as exc:
            decision = ScopeDecision(False, str(exc), "[not-evaluated]")
        # Keep the evidence reference and full authorization document out of the
        # audit trail. Stable ID + expiry make each decision attributable without
        # copying sensitive operator-supplied evidence into logs.
        authorization_id = getattr(record, "authorization_id", "[invalid-record]")
        expires_at = getattr(record, "expires_at", "[unknown]")
        self.database.add_audit_event(
            "authorization.scope_check",
            f"authorization_id={str(authorization_id)[:128]}; expires_at={str(expires_at)[:64]}; "
            f"target={decision.normalized_target}; allowed={decision.allowed}; "
            f"reason={decision.reason[:240]}",
            now.astimezone(timezone.utc).isoformat() if now and now.tzinfo else datetime.now(timezone.utc).isoformat(),
        )
        return decision

    def status(self) -> dict[str, object]:
        return {
            "project": "AI Hacking Agent",
            "stage": "local-supervised-build",
            "implemented": [
                "time-bounded authorization validation and fail-closed scope checks; exclusions win",
                "SQLite persistence, deduplicated findings, lifecycle transitions and hash-chained audit",
                "policy-gated specialist orchestration, dependency-aware teamwork and bounded parallel programs",
                "per-program UUID identities and isolated SQLite databases",
                "durable agent run/step checkpoints, cooperative cancellation and ambiguous-step reconciliation",
                "offline code, OpenAPI, web-response, network-inventory, Android APK, cloud-config and mobile-manifest review",
                "passive recon aggregation, namespaced asset graph, local scheduler and notification outbox",
                "loopback dashboard with password-gated viewer/operator roles, CSRF and audited local actions",
                "explicit provider adapters for OpenAI, Anthropic, Gemini, DeepSeek and local Ollama",
                "optional local-first AI synthesis in specialist teamwork; cloud disclosure requires separate opt-in",
                "reviewed GitHub ecosystem discovery, governed tool catalog and offline MCP manifest validation",
                "optional reviewed Hermes bridge; no automatic tool installation or MCP server launch",
                "CVSS v3.1 and v4.0 Base Score scoring, NVD single-CVE lookup, verified local NVD feed mirror, CISA KEV sync and FIRST EPSS small-batch lookup",
                "CLI diagnostics, installation/security documentation and CI tests on Python 3.10, 3.11 and 3.12",
            ],
            "not_implemented": [
                "independent verification of user-supplied authorization evidence",
                "full daily EPSS bulk mirror and product/version CPE correlation",
                "analyst-reviewed CVE-to-finding association and complete vulnerability-report enrichment",
                "authenticated browser assessment, deeper API business-logic testing and safe exploit verification",
                "distributed worker leases, multi-host queue ownership and external tracing",
                "per-user dashboard accounts and persistent session revocation",
                "always-on supervised service/OS scheduler and distributed notification delivery",
                "multi-model consensus, automatic paid fallback, provider budgets and retry policy",
                "authenticated asset/relationship annotations and cross-program intelligence",
                "native iOS binary assessment and MCP server launch/tool invocation",
            ],
            "providers": list_providers(),
            "safety_note": (
                "Local supervised build; human review is required. Authorization evidence is user-supplied "
                "and is not independently authenticated. The dashboard is loopback-only and this build "
                "is not approved for public internet exposure."
            ),
        }
