"""Command-line interface."""
import argparse
import json
from pathlib import Path

from ai_hacking_agent import __version__
from ai_hacking_agent.config import database_path, ensure_data_directory
from ai_hacking_agent.vulnerability_intelligence import score_cvss_vector, validate_cve_id
from ai_hacking_agent.nvd_client import NVDClient, NVDLookupError
from ai_hacking_agent.vulnerability_database import NVDFeedClient, VulnerabilityDatabase, CVEFeedError
from ai_hacking_agent.vulnerability_enrichment import CISAKEVClient, EPSSClient
from ai_hacking_agent.core.controller import MasterController
from ai_hacking_agent.core.orchestrator import Orchestrator
from ai_hacking_agent.models import AuthorizationRecord
from ai_hacking_agent.policy.authorization import validate_authorization
from ai_hacking_agent.reporting.markdown import render_report
from ai_hacking_agent.providers.client import ModelClient, ProviderError
from ai_hacking_agent.providers.policy import ProviderPolicy
from ai_hacking_agent.discovery.ecosystem import discover_ecosystem
from ai_hacking_agent.discovery.github import GitHubDiscovery, DiscoveryError
from ai_hacking_agent.discovery.evaluator import evaluate_candidate
from ai_hacking_agent.core.collaboration import CollaborationController
from ai_hacking_agent.core.cve_association import CVEFindingAssociationService
from ai_hacking_agent.storage.database import Database
from ai_hacking_agent.core.agent_engine import AgentEngine, AgentRunStore
from ai_hacking_agent.core.parallel import run_parallel_programs
from ai_hacking_agent.core.bug_bounty import BugBountyController, BugBountyStore
from ai_hacking_agent.dashboard import serve_dashboard
from ai_hacking_agent.tools.mcp import MCPServerCatalog, MCPManifestError
from ai_hacking_agent.core.recon_automation import (
    create_schedule, list_schedules, set_schedule_enabled, run_due_schedules,
    list_notifications, mark_notifications_delivered, retention,
)


def _schedule_consent(args):
    consent = {}
    for flag, key in (
        ("allow_external_dns", "external_dns_opt_in"),
        ("allow_external_ct", "external_ct_opt_in"),
        ("allow_external_rdap", "external_rdap_opt_in"),
    ):
        if getattr(args, flag, False) is True:
            consent[key] = True
    if getattr(args, "dns_record_types", None):
        consent["record_types"] = args.dns_record_types
    return consent


def _read_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SystemExit(f"Could not read JSON file {path}: {exc}") from exc


def build_parser():
    parser = argparse.ArgumentParser(prog="ai-hacking-agent",
        description="Authorization-first security assessment assistant")
    parser.add_argument("--version", action="version", version=f"ai-hacking-agent {__version__}")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("status")
    auth = sub.add_parser("auth", help="Validate an authorization record")
    auth_sub = auth.add_subparsers(dest="auth_command", required=True)
    auth_validate = auth_sub.add_parser("validate")
    auth_validate.add_argument("--authorization", required=True)
    scope_group = sub.add_parser("scope", help="Check a target against an authorization record")
    scope_sub = scope_group.add_subparsers(dest="scope_command", required=True)
    scope_check = scope_sub.add_parser("check")
    scope_check.add_argument("--authorization", required=True)
    scope_check.add_argument("--target", required=True)
    sub.add_parser("doctor", help="Check local runtime readiness")
    dashboard = sub.add_parser("dashboard", help="Start the local read-only dashboard")
    dashboard.add_argument("--host", default="127.0.0.1")
    dashboard.add_argument("--port", type=int, default=8765)
    team = sub.add_parser("team", help="Run a policy-gated team of specialist agents")
    team.add_argument("--authorization", required=True)
    team.add_argument("--target", required=True)
    team.add_argument("--assignments", required=True, help="JSON list of {agent, task} objects")
    team.add_argument("--ai-review", action="store_true", help="Request optional AI synthesis of finding metadata")
    team.add_argument("--allow-cloud-disclosure", action="store_true", help="Allow sanitized finding metadata to be sent to an enabled cloud AI provider")
    team.add_argument("--ai-provider", choices=["openai", "anthropic", "gemini", "deepseek", "ollama"],
                      help="Select one explicitly enabled provider for optional AI review")
    team.add_argument("--max-ai-tokens", type=int, default=1200)
    team.add_argument("--max-ai-attempts", type=int, default=1,
                      help="Maximum ordered provider attempts; defaults to one to avoid extra usage")
    engine = sub.add_parser("engine", help="Run and inspect durable specialist agent workflows")
    engine_sub = engine.add_subparsers(dest="engine_command", required=True)
    engine_run = engine_sub.add_parser("run", help="Start a durable policy-gated agent plan")
    engine_run.add_argument("--authorization", required=True)
    engine_run.add_argument("--target", required=True)
    engine_run.add_argument("--assignments", required=True)
    engine_run.add_argument("--timeout", type=int, default=900)
    engine_run.add_argument("--max-steps", type=int, default=12)
    engine_run.add_argument("--workers", type=int, default=3,
                            help="Bounded concurrent specialist workers (1-5)")
    engine_resume = engine_sub.add_parser("resume", help="Resume only safe pending steps")
    engine_resume.add_argument("run_id")
    engine_resume.add_argument("--authorization", required=True)
    engine_resume.add_argument("--target", required=True)
    engine_resume.add_argument("--timeout", type=int, default=900)
    engine_resume.add_argument("--max-steps", type=int, default=12)
    engine_resume.add_argument("--workers", type=int, default=3,
                               help="Bounded concurrent specialist workers (1-5)")
    engine_list = engine_sub.add_parser("list", help="List recent durable agent runs")
    engine_list.add_argument("--limit", type=int, default=50)
    engine_reconcile = engine_sub.add_parser("reconcile", help="Manually resolve an expired worker step lease")
    engine_reconcile.add_argument("run_id")
    engine_reconcile.add_argument("assignment_id")
    engine_reconcile.add_argument("--decision", choices=["retry", "mark_completed", "mark_failed"], required=True)
    engine_reconcile.add_argument("--actor", required=True)
    engine_reconcile.add_argument("--reason", required=True)
    parallel = sub.add_parser("parallel", help="Run isolated authorized bug-bounty programs concurrently")
    parallel.add_argument("input_json", help="JSON list of program jobs with authorization objects")
    parallel.add_argument("--workers", type=int, default=3)
    bounty = sub.add_parser("bug-bounty", help="Manage isolated authorized bug-bounty programs")
    bounty_sub = bounty.add_subparsers(dest="bounty_command", required=True)
    bounty_register = bounty_sub.add_parser("register")
    bounty_register.add_argument("--name", required=True)
    bounty_register.add_argument("--target", required=True)
    bounty_register.add_argument("--authorization", required=True)
    bounty_list = bounty_sub.add_parser("list")
    bounty_list.add_argument("--limit", type=int, default=100)
    bounty_run = bounty_sub.add_parser("run")
    bounty_run.add_argument("program_id")
    bounty_run.add_argument("--authorization", required=True)
    bounty_run.add_argument("--assignments", required=True)
    bounty_assess = bounty_sub.add_parser("assess", help="Run the offline recon-to-report assessment pipeline")
    bounty_assess.add_argument("program_id")
    bounty_assess.add_argument("--authorization", required=True)
    bounty_assess.add_argument("--input", required=True, help="JSON object with recon and offline modules")
    bounty_assess.add_argument("--output", help="Optional path for the private Markdown draft report")
    bounty_parallel = bounty_sub.add_parser("parallel")
    bounty_parallel.add_argument("input_json")
    bounty_parallel.add_argument("--workers", type=int, default=3)
    bounty_runs = bounty_sub.add_parser("runs")
    bounty_runs.add_argument("--program")
    bounty_runs.add_argument("--limit", type=int, default=100)
    bounty_intel = bounty_sub.add_parser("intelligence", help="List opaque cross-program duplicate fingerprints")
    bounty_intel.add_argument("--limit", type=int, default=100)
    bounty_state = bounty_sub.add_parser("state", help="Change a program lifecycle state")
    bounty_state.add_argument("program_id")
    bounty_state.add_argument("--value", choices=["active", "paused", "archived"], required=True)
    bounty_events = bounty_sub.add_parser("events", help="Show lifecycle transition history")
    bounty_events.add_argument("program_id")
    bounty_events.add_argument("--limit", type=int, default=100)
    bounty_queue = bounty_sub.add_parser("queue", help="Manage durable per-program workflow jobs")
    queue_sub = bounty_queue.add_subparsers(dest="queue_command", required=True)
    queue_enqueue = queue_sub.add_parser("enqueue")
    queue_enqueue.add_argument("program_id")
    queue_enqueue.add_argument("--authorization", required=True)
    queue_enqueue.add_argument("--assignments", required=True)
    queue_list = queue_sub.add_parser("list")
    queue_list.add_argument("program_id")
    queue_list.add_argument("--limit", type=int, default=100)
    queue_process = queue_sub.add_parser("process")
    queue_process.add_argument("program_id")
    queue_process.add_argument("--authorization", required=True)
    queue_process.add_argument("--limit", type=int, default=10)
    queue_process.add_argument("--workers", type=int, default=1)
    queue_reconcile = queue_sub.add_parser("reconcile")
    queue_reconcile.add_argument("program_id")
    queue_reconcile.add_argument("job_id")
    queue_reconcile.add_argument("--decision", choices=["inspect", "requeue", "abandon"], required=True)
    queue_cancel = queue_sub.add_parser("cancel")
    queue_cancel.add_argument("program_id")
    queue_cancel.add_argument("job_id")
    queue_retry = queue_sub.add_parser("retry")
    queue_retry.add_argument("program_id")
    queue_retry.add_argument("job_id")
    vulnerability = sub.add_parser("vulnerability", help="CVE identifier and CVSS scoring utilities")
    vulnerability_sub = vulnerability.add_subparsers(dest="vulnerability_command", required=True)
    vulnerability_score = vulnerability_sub.add_parser("score", help="Calculate CVSS v3.1 or v4.0 Base Score from a complete vector")
    vulnerability_score.add_argument("--vector", required=True)
    vulnerability_cve = vulnerability_sub.add_parser("validate-cve", help="Validate CVE identifier syntax only")
    vulnerability_cve.add_argument("cve_id")
    vulnerability_lookup = vulnerability_sub.add_parser("lookup-cve", help="Fetch one CVE from NVD; network use must be explicit")
    vulnerability_lookup.add_argument("cve_id")
    vulnerability_lookup.add_argument("--allow-network", action="store_true", required=True)
    vulnerability_lookup.add_argument("--timeout", type=float, default=10.0)
    vulnerability_sync = vulnerability_sub.add_parser("sync-nvd", help="Import or update the local NVD CVE database")
    vulnerability_sync.add_argument("--allow-network", action="store_true", required=True)
    vulnerability_sync.add_argument("--year", action="append", type=int, help="Limit sync to a CVE year; repeatable")
    vulnerability_sync.add_argument("--timeout", type=float, default=30.0)
    vulnerability_status = vulnerability_sub.add_parser("db-status", help="Show local CVE mirror status")
    vulnerability_search = vulnerability_sub.add_parser("search", help="Search the local CVE database without network access")
    vulnerability_search.add_argument("query")
    vulnerability_search.add_argument("--limit", type=int, default=50)
    vulnerability_kev = vulnerability_sub.add_parser("sync-kev", help="Sync the CISA Known Exploited Vulnerabilities catalog")
    vulnerability_kev.add_argument("--allow-network", action="store_true", required=True)
    vulnerability_epss = vulnerability_sub.add_parser("lookup-epss", help="Look up EPSS for one or more CVE IDs")
    vulnerability_epss.add_argument("cve_ids", nargs="+")
    vulnerability_epss.add_argument("--allow-network", action="store_true", required=True)
    cve_suggest = vulnerability_sub.add_parser("associate-suggest", help="Create exact-CPE CVE candidates for a finding; never auto-accept")
    cve_suggest.add_argument("--findings-db", required=True, help="Path to the isolated findings database")
    cve_suggest.add_argument("--finding-id", required=True)
    cve_suggest.add_argument("--cpe", required=True, help="Exact CPE 2.3 product and version")
    cve_suggest.add_argument("--evidence-reference", required=True, help="Local evidence identifier or URI")
    cve_suggest.add_argument("--estimated-cvss-vector", help="Optional complete vector used only when no exact CVE match exists")
    cve_review = vulnerability_sub.add_parser("associate-review", help="Accept or reject a pending CVE candidate")
    cve_review.add_argument("--findings-db", required=True)
    cve_review.add_argument("--association-id", required=True)
    cve_review.add_argument("--decision", choices=["accepted", "rejected"], required=True)
    cve_review.add_argument("--actor", required=True)
    cve_review.add_argument("--reason", required=True)
    cve_list = vulnerability_sub.add_parser("associate-list", help="List CVE associations for a finding")
    cve_list.add_argument("--findings-db", required=True)
    cve_list.add_argument("--finding-id", required=True)
    backup = sub.add_parser("backup", help="Verify, back up or restore SQLite state databases")
    backup_sub = backup.add_subparsers(dest="backup_command", required=True)
    backup_create = backup_sub.add_parser("create")
    backup_create.add_argument("--source", required=True)
    backup_create.add_argument("--destination", required=True)
    backup_verify = backup_sub.add_parser("verify")
    backup_verify.add_argument("--source", required=True)
    backup_restore = backup_sub.add_parser("restore")
    backup_restore.add_argument("--source", required=True)
    backup_restore.add_argument("--destination", required=True)
    backup_restore.add_argument("--confirm-offline", action="store_true",
                                help="Confirm every worker using the destination database is stopped")
    scope = sub.add_parser("check-scope", help="Scope diagnostic only; not an authorization record")
    scope.add_argument("--target", required=True)
    scope.add_argument("--in-scope", nargs="*", default=[])
    scope.add_argument("--out-of-scope", nargs="*", default=[])
    scope.add_argument("--authorized", action="store_true")
    code = sub.add_parser("review-code")
    code.add_argument("path")
    api = sub.add_parser("review-api")
    api.add_argument("input_json")
    web = sub.add_parser("review-web", help="Review an HTTP response snapshot offline")
    web.add_argument("input_json", help="JSON with url, headers, and optional set_cookie")
    network = sub.add_parser("review-network", help="Review an Nmap XML export offline")
    network.add_argument("input_xml", help="Path to an Nmap XML export")
    mobile = sub.add_parser("review-mobile", help="Review an Android APK or manifest offline")
    mobile.add_argument("input_path", help="Path to an APK or UTF-8 AndroidManifest.xml")
    cloud = sub.add_parser("review-cloud", help="Review cloud/IaC configuration offline")
    cloud.add_argument("input_path")
    ad = sub.add_parser("review-ad", help="Review imported Active Directory posture JSON offline")
    ad.add_argument("input_json")
    wireless = sub.add_parser("review-wireless", help="Review wireless configuration/export offline")
    wireless.add_argument("input_path")
    inventory = sub.add_parser("inventory")
    inventory.add_argument("input_json")
    recon = sub.add_parser("recon", help="Aggregate passive asset intelligence with per-asset scope checks")
    recon_sub = recon.add_subparsers(dest="recon_command", required=True)
    recon_aggregate = recon_sub.add_parser("aggregate")
    recon_aggregate.add_argument("--authorization", required=True)
    recon_aggregate.add_argument("--target", required=True)
    recon_aggregate.add_argument("--input", required=True, help="JSON object with assets/CT/DNS observations")
    recon_collect = recon_sub.add_parser("collect", help="Run explicitly opted-in passive DNS, CT and RDAP collection")
    recon_collect.add_argument("--authorization", required=True)
    recon_collect.add_argument("--target", required=True)
    recon_collect.add_argument("--input", help="Optional imported inventory/observation JSON object")
    recon_collect.add_argument("--allow-external-dns", action="store_true", help="Consent to disclose target hostname to Google Public DNS")
    recon_collect.add_argument("--allow-external-ct", action="store_true", help="Consent to disclose target domain to crt.sh")
    recon_collect.add_argument("--allow-external-rdap", action="store_true", help="Consent to disclose target domain to rdap.org")
    recon_collect.add_argument("--dns-record-types", nargs="+", choices=["A", "AAAA", "CNAME", "MX", "NS", "TXT", "CAA"])
    recon_history = recon_sub.add_parser("history", help="List the current persisted asset graph")
    recon_history.add_argument("--namespace", required=True, help="Authorization ID or isolated program UUID")
    recon_history.add_argument("--limit", type=int, default=500)
    recon_changes = recon_sub.add_parser("changes", help="List discovered or changed assets")
    recon_changes.add_argument("--namespace", required=True, help="Authorization ID or isolated program UUID")
    recon_changes.add_argument("--limit", type=int, default=100)
    recon_edges = recon_sub.add_parser("edges", help="List persisted relationships between scoped graph assets")
    recon_edges.add_argument("--namespace", required=True)
    recon_edges.add_argument("--limit", type=int, default=1000)
    recon_schedule = recon_sub.add_parser("schedule", help="Create or manage local passive collection schedules")
    schedule_sub = recon_schedule.add_subparsers(dest="schedule_command", required=True)
    schedule_add = schedule_sub.add_parser("add")
    schedule_add.add_argument("--namespace", required=True)
    schedule_add.add_argument("--target", required=True)
    schedule_add.add_argument("--authorization", required=True)
    schedule_add.add_argument("--every-seconds", type=int, default=3600)
    schedule_add.add_argument("--allow-external-dns", action="store_true")
    schedule_add.add_argument("--allow-external-ct", action="store_true")
    schedule_add.add_argument("--allow-external-rdap", action="store_true")
    schedule_add.add_argument("--dns-record-types", nargs="+", choices=["A","AAAA","CNAME","MX","NS","TXT","CAA"])
    schedule_add.add_argument("--enable", action="store_true", help="Enable immediately; otherwise schedule is paused")
    schedule_sub.add_parser("list")
    schedule_enable = schedule_sub.add_parser("enable")
    schedule_enable.add_argument("schedule_id")
    schedule_disable = schedule_sub.add_parser("disable")
    schedule_disable.add_argument("schedule_id")
    schedule_run = schedule_sub.add_parser("run-due")
    schedule_run.add_argument("--limit", type=int, default=10)
    notify = recon_sub.add_parser("notifications", help="Inspect local asset change notifications")
    notify.add_argument("--namespace")
    notify.add_argument("--all", action="store_true")
    notify.add_argument("--limit", type=int, default=200)
    notify.add_argument("--mark-delivered", nargs="*")
    retention_cmd = recon_sub.add_parser("retention", help="Preview or apply notification-only cleanup")
    retention_cmd.add_argument("--days", type=int, default=90)
    retention_cmd.add_argument("--apply", action="store_true", help="Delete eligible delivered notification envelopes")
    run = sub.add_parser("run")
    run.add_argument("--authorization", required=True)
    run.add_argument("--target", required=True)
    run.add_argument("--agent", required=True)
    run.add_argument("--task", required=True)
    report = sub.add_parser("report")
    report.add_argument("input_json")
    report.add_argument("--output", default="security-report.md")
    report.add_argument("--program", default="Unspecified")
    findings = sub.add_parser("findings")
    fs = findings.add_subparsers(dest="findings_command", required=True)
    listing = fs.add_parser("list")
    listing.add_argument("--status")
    review = fs.add_parser("review")
    review.add_argument("--status")
    verify = fs.add_parser("verify", help="Score evidence quality and flag manual triage")
    verify.add_argument("--status")
    export = fs.add_parser("export")
    export.add_argument("--output", default="security-report.md")
    export.add_argument("--program", default="Unspecified")
    update = fs.add_parser("update")
    update.add_argument("finding_id")
    update.add_argument("--status", required=True,
        choices=["new", "triaged", "confirmed", "false-positive", "accepted", "submitted", "closed"])
    update.add_argument("--actor", default="operator")
    update.add_argument("--reason", default="")
    finding_history = fs.add_parser("history", help="Show a finding's status transition history")
    finding_history.add_argument("finding_id")
    finding_history.add_argument("--limit", type=int, default=100)
    audit = sub.add_parser("audit")
    audit.add_argument("--limit", type=int, default=100)
    audit.add_argument("--verify", action="store_true", help="Verify the audit hash chain")
    ask = sub.add_parser("ask", help="Send a prompt to an explicitly enabled AI provider")
    ask.add_argument("--task-type", default="general")
    ask.add_argument("--message", required=True)
    ask.add_argument("--local", action="store_true")
    ask.add_argument("--sensitive", action="store_true")
    ask.add_argument("--allow-cloud-disclosure", action="store_true",
                     help="Explicitly consent to sending this prompt to an enabled cloud provider")
    ask.add_argument("--provider", choices=["openai", "anthropic", "gemini", "deepseek", "ollama"],
                     help="Select one explicitly enabled provider")
    ask.add_argument("--max-tokens", type=int, default=1200)
    ask.add_argument("--max-attempts", type=int, default=1,
                     help="Maximum ordered provider attempts; defaults to one")
    discover = sub.add_parser("discover", help="Search GitHub for candidate security tools and projects")
    discover.add_argument("--query", required=True)
    discover.add_argument("--limit", type=int, default=10)
    discover.add_argument("--save", action="store_true", help="Persist results and track metadata changes")
    discovery = sub.add_parser("discovery", help="Review the local open-source candidate catalog")
    ds = discovery.add_subparsers(dest="discovery_command", required=True)
    dlist = ds.add_parser("list")
    dlist.add_argument("--status", choices=["pending", "reviewed", "approved", "rejected"])
    dchanges = ds.add_parser("changes")
    dchanges.add_argument("--repository")
    dchanges.add_argument("--limit", type=int, default=100)
    dreview = ds.add_parser("review")
    dreview.add_argument("candidate_id")
    dreview.add_argument("--decision", required=True, choices=["reviewed", "approved", "rejected"])
    dreview.add_argument("--actor", required=True)
    dreview.add_argument("--reason", required=True)
    dnotifications = ds.add_parser("notifications", help="List persisted ecosystem discovery notifications")
    dnotifications.add_argument("--all", action="store_true", help="Include already acknowledged notifications")
    dnotifications.add_argument("--limit", type=int, default=100)
    dack = ds.add_parser("acknowledge", help="Acknowledge a discovery notification")
    dack.add_argument("notification_id")
    dack.add_argument("--actor", required=True)
    hermes = sub.add_parser("hermes", help="Inspect the optional Hermes runtime bridge")
    hermes_sub = hermes.add_subparsers(dest="hermes_command", required=True)
    hermes_sub.add_parser("status")
    tools = sub.add_parser("tools", help="Inspect reviewed tool adapters")
    tools_sub = tools.add_subparsers(dest="tools_command", required=True)
    tools_sub.add_parser("list")
    mcp = sub.add_parser("mcp", help="Validate offline MCP server manifests")
    mcp_sub = mcp.add_subparsers(dest="mcp_command", required=True)
    mcp_validate = mcp_sub.add_parser("validate")
    mcp_validate.add_argument("--manifest", required=True)
    mcp_import = mcp_sub.add_parser("import", help="Persist validated MCP servers as pending review entries")
    mcp_import.add_argument("--manifest", required=True)
    mcp_sub.add_parser("list", help="List persisted MCP server definitions")
    mcp_review = mcp_sub.add_parser("review", help="Approve or reject an imported MCP server definition")
    mcp_review.add_argument("name")
    mcp_review.add_argument("--decision", choices=["approved", "rejected"], required=True)
    mcp_review.add_argument("--actor", required=True)
    mcp_review.add_argument("--reason", required=True)
    mcp_call = mcp_sub.add_parser("call", help="Invoke one reviewed offline MCP tool in a Docker sandbox")
    mcp_call.add_argument("name")
    mcp_call.add_argument("tool")
    mcp_call.add_argument("--arguments", default="{}", help="JSON object passed to the MCP tool")
    mcp_call.add_argument("--approve-run", action="store_true",
                          help="Explicitly approve this single tool invocation")
    provider_cmd = sub.add_parser("providers", help="Inspect task-aware provider routing policy")
    provider_sub = provider_cmd.add_subparsers(dest="providers_command", required=True)
    provider_sub.add_parser("list", help="List provider configuration and opt-in state")
    provider_routes = provider_sub.add_parser("route")
    provider_routes.add_argument("--task-type", default="general")
    provider_routes.add_argument("--sensitive", action="store_true")
    provider_routes.add_argument("--local", action="store_true")
    provider_routes.add_argument("--allow", nargs="*")
    provider_routes.add_argument("--max-attempts", type=int, default=3)
    provider_routes.add_argument("--allow-cloud-disclosure", action="store_true",
                                 help="Include enabled cloud providers in the routing preview")
    watchlist = sub.add_parser("watchlist", help="Run a saved recurring GitHub ecosystem watchlist")
    watchlist.add_argument("--config", required=True)
    watchlist.add_argument("--limit", type=int)
    watchlist.add_argument("--report")
    ecosystem = sub.add_parser("ecosystem", help="Discover open-source security ecosystem projects")
    ecosystem_sub = ecosystem.add_subparsers(dest="ecosystem_command", required=True)
    ecosystem_discover = ecosystem_sub.add_parser("discover")
    ecosystem_discover.add_argument("--categories", nargs="*", choices=["agents","models","mcp","kali-tools","vulnerability-research","techniques","frameworks","datasets","advisories","industry-releases"])
    ecosystem_discover.add_argument("--limit", type=int, default=5)
    ecosystem_discover.add_argument("--enrich-limit", type=int, default=5,
                                    help="Enrich up to this many top repositories (extra GitHub API calls)")
    ecosystem_discover.add_argument("--save", action="store_true")
    return parser


def main():
    args = build_parser().parse_args()
    ensure_data_directory()
    controller = MasterController(database_path())
    orchestrator = Orchestrator(controller)
    if args.command == "bug-bounty":
        root = Path(database_path()).expanduser().parent / "bug-bounty"
        store = BugBountyStore(root / "master.sqlite3")
        bounty_engine = BugBountyController(store, root / "programs")
        if args.bounty_command == "list":
            print(json.dumps(store.list_programs(args.limit), indent=2))
        elif args.bounty_command == "intelligence":
            print(json.dumps(store.list_cross_program_intelligence(args.limit), indent=2))
        elif args.bounty_command == "state":
            print(json.dumps(store.set_program_state(args.program_id, args.value), indent=2))
        elif args.bounty_command == "events":
            print(json.dumps(store.list_program_events(args.program_id, args.limit), indent=2))
        elif args.bounty_command == "queue":
            if args.queue_command == "enqueue":
                authorization = AuthorizationRecord.from_dict(_read_json(args.authorization))
                assignments = _read_json(args.assignments)
                if not isinstance(assignments, list):
                    raise SystemExit("Assignments JSON must contain a list.")
                print(json.dumps(bounty_engine.enqueue_program_job(args.program_id, authorization, assignments), indent=2))
            elif args.queue_command == "list":
                print(json.dumps(bounty_engine.list_program_queue(args.program_id, args.limit), indent=2))
            elif args.queue_command == "process":
                authorization = AuthorizationRecord.from_dict(_read_json(args.authorization))
                print(json.dumps(bounty_engine.process_program_queue(args.program_id, authorization, args.limit, args.workers), indent=2))
            elif args.queue_command == "reconcile":
                print(json.dumps(bounty_engine.reconcile_program_queue(args.program_id, args.job_id, args.decision), indent=2))
            elif args.queue_command == "cancel":
                print(json.dumps(bounty_engine.cancel_program_queue_job(args.program_id, args.job_id), indent=2))
            elif args.queue_command == "retry":
                print(json.dumps(bounty_engine.retry_program_queue_job(args.program_id, args.job_id), indent=2))
        elif args.bounty_command == "runs":
            print(json.dumps(store.list_runs(args.program, args.limit), indent=2))
        elif args.bounty_command == "register":
            authorization = AuthorizationRecord.from_dict(_read_json(args.authorization))
            print(json.dumps(store.register(args.name, args.target, authorization), indent=2))
        elif args.bounty_command == "run":
            authorization = AuthorizationRecord.from_dict(_read_json(args.authorization))
            assignments = _read_json(args.assignments)
            if not isinstance(assignments, list):
                raise SystemExit("Assignments JSON must contain a list.")
            print(json.dumps(bounty_engine.run_program(args.program_id, authorization, assignments), indent=2))
        elif args.bounty_command == "assess":
            authorization = AuthorizationRecord.from_dict(_read_json(args.authorization))
            payload = _read_json(args.input)
            result = bounty_engine.run_assessment_pipeline(args.program_id, authorization, payload)
            pipeline_result = result.get("assessment_pipeline")
            if args.output and isinstance(pipeline_result, dict):
                output_path = Path(args.output).expanduser()
                output_path.write_text(pipeline_result.pop("draft_report"), encoding="utf-8")
                try:
                    output_path.chmod(0o600)
                except OSError:
                    pass
                pipeline_result["report_path"] = str(output_path)
            print(json.dumps(result, indent=2))
        elif args.bounty_command == "parallel":
            raw_jobs = _read_json(args.input_json)
            if not isinstance(raw_jobs, list):
                raise SystemExit("Parallel program input must contain a list.")
            jobs = []
            for raw in raw_jobs:
                if not isinstance(raw, dict):
                    raise SystemExit("Each program job must be an object.")
                job = dict(raw)
                job["authorization"] = AuthorizationRecord.from_dict(job.get("authorization"))
                jobs.append(job)
            print(json.dumps(bounty_engine.run_parallel(jobs, args.workers), indent=2))
    elif args.command == "dashboard":
        serve_dashboard(args.host, args.port)
    elif args.command == "hermes" and args.hermes_command == "status":
        print(json.dumps(orchestrator.registry.get("hermes-agent").readiness(), indent=2))
    elif args.command == "tools" and args.tools_command == "list":
        print(json.dumps(orchestrator.tool_registry.list_tools(), indent=2))
    elif args.command == "mcp" and args.mcp_command == "validate":
        try:
            entries = MCPServerCatalog().import_manifest(_read_json(args.manifest))
        except (MCPManifestError, OSError, ValueError) as exc:
            raise SystemExit(f"MCP manifest invalid: {exc}") from exc
        print(json.dumps({"servers": entries,
            "note": "Offline validation only. No server was installed, started, or executed."}, indent=2))
    elif args.command == "mcp" and args.mcp_command == "import":
        try:
            entries = MCPServerCatalog(controller.database).import_manifest(_read_json(args.manifest))
        except (MCPManifestError, OSError, ValueError) as exc:
            raise SystemExit(f"MCP manifest invalid: {exc}") from exc
        print(json.dumps({"servers": entries,
            "note": "Definitions persisted as pending review. No package was installed and no server was started."}, indent=2))
    elif args.command == "mcp" and args.mcp_command == "list":
        print(json.dumps(controller.database.list_mcp_servers(), indent=2))
    elif args.command == "mcp" and args.mcp_command == "review":
        try:
            result = controller.database.review_mcp_server(args.name, args.decision, args.actor, args.reason)
        except ValueError as exc:
            raise SystemExit(str(exc)) from exc
        if result is None:
            raise SystemExit("MCP server not found.")
        print(json.dumps(result, indent=2))
    elif args.command == "mcp" and args.mcp_command == "call":
        try:
            arguments = json.loads(args.arguments)
            if not isinstance(arguments, dict):
                raise ValueError("MCP arguments must be a JSON object.")
            result = MCPServerCatalog(controller.database).invoke(
                args.name, args.tool, arguments, user_approved=args.approve_run)
        except (json.JSONDecodeError, ValueError) as exc:
            raise SystemExit(f"Invalid MCP invocation: {exc}") from exc
        print(json.dumps(result, indent=2))
    elif args.command == "providers" and args.providers_command == "list":
        from ai_hacking_agent.providers.catalog import list_providers
        print(json.dumps(list_providers(), indent=2))
    elif args.command == "providers" and args.providers_command == "route":
        try:
            result = ProviderPolicy().route(args.task_type, sensitive=args.sensitive,
                prefer_local=args.local, allowed_providers=args.allow, max_attempts=args.max_attempts,
                allow_cloud_disclosure=args.allow_cloud_disclosure)
        except (ValueError, RuntimeError) as exc:
            raise SystemExit(str(exc)) from exc
        print(json.dumps(result, indent=2))
    elif args.command == "ecosystem" and args.ecosystem_command == "discover":
        try:
            result = discover_ecosystem(args.categories, limit=args.limit, enrich_limit=args.enrich_limit)
        except (ValueError, DiscoveryError) as exc:
            raise SystemExit(str(exc)) from exc
        if args.save:
            saved = []
            for item in result["results"]:
                saved.append(controller.database.save_discovery_candidate(item, item["evaluation"]))
            result["saved"] = saved
        print(json.dumps(result, indent=2))
    elif args.command == "engine":
        run_store = AgentRunStore(Path(database_path()).expanduser().with_name("agent-runs.db"))
        engine_runtime = AgentEngine(orchestrator, run_store)
        if args.engine_command == "list":
            print(json.dumps(run_store.list_runs(args.limit), indent=2))
        elif args.engine_command == "reconcile":
            try:
                result = run_store.resolve_step_reconciliation(
                    args.run_id, args.assignment_id, args.decision, args.actor, args.reason)
            except ValueError as exc:
                raise SystemExit(str(exc)) from exc
            print(json.dumps(result, indent=2))
        elif args.engine_command == "run":
            auth_data = _read_json(args.authorization)
            assignments = _read_json(args.assignments)
            if not isinstance(auth_data, dict) or not isinstance(assignments, list):
                raise SystemExit("Authorization must be an object and assignments must be a JSON list.")
            try:
                authorization = AuthorizationRecord.from_dict(auth_data)
            except (TypeError, ValueError) as exc:
                raise SystemExit(f"Invalid authorization record: {exc}") from exc
            print(json.dumps(engine_runtime.run(args.target, authorization, assignments,
                timeout_seconds=args.timeout, max_steps=args.max_steps,
                max_workers=args.workers), indent=2))
        elif args.engine_command == "resume":
            auth_data = _read_json(args.authorization)
            if not isinstance(auth_data, dict):
                raise SystemExit("Authorization JSON must contain an object.")
            try:
                authorization = AuthorizationRecord.from_dict(auth_data)
            except (TypeError, ValueError) as exc:
                raise SystemExit(f"Invalid authorization record: {exc}") from exc
            print(json.dumps(engine_runtime.resume(args.run_id, args.target, authorization,
                timeout_seconds=args.timeout, max_steps=args.max_steps,
                max_workers=args.workers), indent=2))
    elif args.command == "recon" and args.recon_command == "aggregate":
        auth_data = _read_json(args.authorization)
        payload = _read_json(args.input)
        if not isinstance(auth_data, dict) or not isinstance(payload, dict):
            raise SystemExit("Authorization and recon input must both be JSON objects.")
        try:
            authorization = AuthorizationRecord.from_dict(auth_data)
        except (TypeError, ValueError) as exc:
            raise SystemExit(f"Invalid authorization record: {exc}") from exc
        print(json.dumps(orchestrator.aggregate_recon(args.target, authorization, payload), indent=2))
    elif args.command == "recon" and args.recon_command == "collect":
        auth_data = _read_json(args.authorization)
        payload = _read_json(args.input) if args.input else {}
        if not isinstance(auth_data, dict) or not isinstance(payload, dict):
            raise SystemExit("Authorization and optional recon input must both be JSON objects.")
        try:
            authorization = AuthorizationRecord.from_dict(auth_data)
        except (TypeError, ValueError) as exc:
            raise SystemExit(f"Invalid authorization record: {exc}") from exc
        payload.update({
            "external_dns_opt_in": args.allow_external_dns,
            "external_ct_opt_in": args.allow_external_ct,
            "external_rdap_opt_in": args.allow_external_rdap,
        })
        if args.dns_record_types:
            payload["record_types"] = args.dns_record_types
        print(json.dumps(orchestrator.collect_recon_intelligence(args.target, authorization, payload), indent=2))
    elif args.command == "recon" and args.recon_command == "history":
        print(json.dumps(controller.database.list_asset_graph(args.namespace, args.limit), indent=2))
    elif args.command == "recon" and args.recon_command == "changes":
        print(json.dumps(controller.database.list_asset_graph_events(args.namespace, args.limit), indent=2))
    elif args.command == "recon" and args.recon_command == "edges":
        print(json.dumps(controller.database.list_asset_graph_edges(args.namespace, args.limit), indent=2))
    elif args.command == "recon" and args.recon_command == "schedule":
        if args.schedule_command == "add":
            consent = _schedule_consent(args)
            print(json.dumps(create_schedule(controller.database, args.namespace, args.target,
                args.authorization, args.every_seconds, consent, args.enable), indent=2))
        elif args.schedule_command == "list":
            print(json.dumps(list_schedules(controller.database), indent=2))
        elif args.schedule_command in {"enable", "disable"}:
            changed = set_schedule_enabled(controller.database, args.schedule_id,
                                           args.schedule_command == "enable")
            if not changed:
                raise SystemExit("Schedule ID not found.")
            print(json.dumps({"schedule_id": args.schedule_id, "enabled": args.schedule_command == "enable"}, indent=2))
        elif args.schedule_command == "run-due":
            print(json.dumps(run_due_schedules(orchestrator, args.limit), indent=2))
    elif args.command == "recon" and args.recon_command == "notifications":
        if args.mark_delivered:
            print(json.dumps(mark_notifications_delivered(controller.database, args.mark_delivered), indent=2))
        else:
            print(json.dumps(list_notifications(controller.database, args.namespace,
                pending_only=not args.all, limit=args.limit), indent=2))
    elif args.command == "recon" and args.recon_command == "retention":
        print(json.dumps(retention(controller.database, args.days, args.apply), indent=2))
    elif args.command == "team":
        auth_data, assignments = _read_json(args.authorization), _read_json(args.assignments)
        authorization = AuthorizationRecord.from_dict(auth_data)
        print(json.dumps(CollaborationController(orchestrator).run_team(
            args.target, authorization, assignments, ai_review=args.ai_review,
            allow_cloud_disclosure=args.allow_cloud_disclosure, ai_provider=args.ai_provider,
            ai_max_tokens=args.max_ai_tokens, ai_max_attempts=args.max_ai_attempts), indent=2))
    elif args.command == "parallel":
        jobs = _read_json(args.input_json)
        if not isinstance(jobs, list): raise SystemExit("Parallel input must be a list of program jobs.")
        prepared = []
        for job in jobs:
            if not isinstance(job, dict): raise SystemExit("Each parallel job must be an object.")
            job = dict(job)
            job["authorization"] = AuthorizationRecord.from_dict(job.get("authorization"))
            prepared.append(job)
        print(json.dumps(run_parallel_programs(prepared, Path(database_path()).parent / "programs", args.workers), indent=2))
    elif args.command in (None, "status"):
        data = controller.status()
        data["agents"] = orchestrator.list_agents()
        print(json.dumps(data, indent=2))
    elif args.command == "auth" and args.auth_command == "validate":
        try:
            authorization = AuthorizationRecord.from_dict(_read_json(args.authorization))
            validate_authorization(authorization)
        except (ValueError, SystemExit) as exc:
            raise SystemExit(f"Authorization invalid: {exc}") from exc
        print(json.dumps({"valid": True, "authorization_id": authorization.authorization_id,
            "organization": authorization.organization, "in_scope_rules": authorization.in_scope,
            "out_of_scope_rules": authorization.out_of_scope, "starts_at": authorization.starts_at,
            "expires_at": authorization.expires_at,
            "warning": "Evidence is user-supplied and is not independently authenticated."}, indent=2))
    elif args.command == "backup":
        from ai_hacking_agent.storage.backup import (
            DatabaseBackupError, backup_sqlite_database,
            restore_sqlite_database, verify_sqlite_database,
        )
        try:
            if args.backup_command == "create":
                result = backup_sqlite_database(args.source, args.destination)
            elif args.backup_command == "verify":
                result = verify_sqlite_database(args.source)
            else:
                result = restore_sqlite_database(args.source, args.destination,
                                                  confirm_offline=args.confirm_offline)
        except (DatabaseBackupError, OSError, ValueError) as exc:
            raise SystemExit(f"Database backup operation failed: {exc}") from exc
        print(json.dumps(result, indent=2))
    elif args.command == "scope" and args.scope_command == "check":
        try:
            authorization = AuthorizationRecord.from_dict(_read_json(args.authorization))
        except (ValueError, SystemExit) as exc:
            raise SystemExit(f"Authorization invalid: {exc}") from exc
        decision = controller.check_authorized_target(authorization, args.target)
        print(json.dumps(decision.to_dict(), indent=2))
        if not decision.allowed:
            raise SystemExit(2)
    elif args.command == "doctor":
        import os, platform, sys
        db_file = Path(database_path()).expanduser()
        checks = {"python_supported": sys.version_info >= (3, 10),
            "database_parent_writable": db_file.parent.exists() and os.access(db_file.parent, os.W_OK),
            "database_exists": db_file.exists(), "registered_agents": len(orchestrator.list_agents())}
        print(json.dumps({"version": __version__, "python": platform.python_version(),
            "database": str(db_file), "checks": checks,
            "ready": all(v for v in checks.values() if isinstance(v, bool)),
            "note": "Does not verify provider credentials or live assessment capability."}, indent=2))
    elif args.command == "vulnerability" and args.vulnerability_command == "score":
        try:
            result = score_cvss_vector(args.vector)
        except ValueError as exc:
            raise SystemExit(str(exc)) from exc
        print(json.dumps(result, indent=2))
    elif args.command == "vulnerability" and args.vulnerability_command == "lookup-cve":
        try:
            result = NVDClient(timeout=args.timeout).lookup_cve(args.cve_id)
        except (ValueError, NVDLookupError) as exc:
            raise SystemExit(str(exc)) from exc
        print(json.dumps(result, indent=2))
    elif args.command == "vulnerability" and args.vulnerability_command == "sync-nvd":
        db_path = Path(database_path()).expanduser().with_name("vulnerability-intelligence.sqlite3")
        try:
            result = NVDFeedClient(timeout=args.timeout).sync(
                VulnerabilityDatabase(db_path), years=args.year)
        except (ValueError, CVEFeedError) as exc:
            raise SystemExit(str(exc)) from exc
        print(json.dumps(result, indent=2))
    elif args.command == "vulnerability" and args.vulnerability_command == "sync-kev":
        db_path = Path(database_path()).expanduser().with_name("vulnerability-intelligence.sqlite3")
        try:
            result = CISAKEVClient().sync(VulnerabilityDatabase(db_path))
        except (ValueError, CVEFeedError) as exc:
            raise SystemExit(str(exc)) from exc
        print(json.dumps(result, indent=2))
    elif args.command == "vulnerability" and args.vulnerability_command == "lookup-epss":
        db_path = Path(database_path()).expanduser().with_name("vulnerability-intelligence.sqlite3")
        try:
            result = EPSSClient().lookup(VulnerabilityDatabase(db_path), args.cve_ids)
        except (ValueError, CVEFeedError) as exc:
            raise SystemExit(str(exc)) from exc
        print(json.dumps(result, indent=2))
    elif args.command == "vulnerability" and args.vulnerability_command == "db-status":
        db_path = Path(database_path()).expanduser().with_name("vulnerability-intelligence.sqlite3")
        print(json.dumps(VulnerabilityDatabase(db_path).status(), indent=2))
    elif args.command == "vulnerability" and args.vulnerability_command == "search":
        db_path = Path(database_path()).expanduser().with_name("vulnerability-intelligence.sqlite3")
        try:
            result = VulnerabilityDatabase(db_path).search(args.query, args.limit)
        except ValueError as exc:
            raise SystemExit(str(exc)) from exc
        print(json.dumps({"results": result, "count": len(result),
            "source": "local NVD mirror; no network request made"}, indent=2))
    elif args.command == "vulnerability" and args.vulnerability_command in {"associate-suggest", "associate-review", "associate-list"}:
        db_path = Path(database_path()).expanduser().with_name("vulnerability-intelligence.sqlite3")
        try:
            association = CVEFindingAssociationService(Database(args.findings_db),
                VulnerabilityDatabase(db_path))
            if args.vulnerability_command == "associate-suggest":
                result = association.suggest(args.finding_id, args.cpe,
                    args.evidence_reference, args.estimated_cvss_vector)
            elif args.vulnerability_command == "associate-review":
                result = association.review(args.association_id, args.decision,
                    args.actor, args.reason)
            else:
                result = {
                    "finding_id": args.finding_id,
                    "associations": association.list_for_finding(args.finding_id),
                    "accepted_associations": association.findings.list_accepted_cve_associations(args.finding_id),
                    "provisional_cvss_estimates": association.findings.list_finding_cvss_estimates(args.finding_id),
                }
        except (ValueError, OSError) as exc:
            raise SystemExit(str(exc)) from exc
        print(json.dumps(result, indent=2))
    elif args.command == "vulnerability" and args.vulnerability_command == "validate-cve":
        try:
            cve_id = validate_cve_id(args.cve_id)
        except ValueError as exc:
            raise SystemExit(str(exc)) from exc
        print(json.dumps({"cve_id": cve_id, "syntax_valid": True,
            "existence_verified": False, "note": "Syntax validation does not verify CVE existence."}, indent=2))
    elif args.command == "check-scope":
        print(json.dumps(controller.scope_policy.check(
            args.target, args.in_scope, args.out_of_scope, args.authorized).to_dict(), indent=2))
    elif args.command == "review-code":
        print(json.dumps(orchestrator.registry.run("code-review", {"path": args.path}), indent=2))
    elif args.command == "review-api":
        print(json.dumps(orchestrator.registry.run("api-review", {"spec": _read_json(args.input_json)}), indent=2))
    elif args.command == "review-network":
        try:
            xml_text = Path(args.input_xml).read_text(encoding="utf-8")
        except OSError as exc:
            raise SystemExit(f"Could not read Nmap XML file {args.input_xml}: {exc}") from exc
        print(json.dumps(orchestrator.registry.run("network-review", {"xml": xml_text}), indent=2))
    elif args.command == "review-cloud":
        path = Path(args.input_path)
        try:
            content = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            raise SystemExit(f"Could not read cloud input: {type(exc).__name__}.") from exc
        try:
            task = {"posture": json.loads(content)}
        except json.JSONDecodeError:
            task = {"content": content}
        print(json.dumps(orchestrator.registry.run("cloud-review", task), indent=2))
    elif args.command == "review-ad":
        print(json.dumps(orchestrator.registry.run("active-directory-review", {"data": _read_json(args.input_json)}), indent=2))
    elif args.command == "review-wireless":
        path = Path(args.input_path)
        try:
            content = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            raise SystemExit(f"Could not read wireless input: {type(exc).__name__}.") from exc
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            data = content
        print(json.dumps(orchestrator.registry.run("wireless-review", {"data": data}), indent=2))
    elif args.command == "review-mobile":
        path = Path(args.input_path).expanduser()
        try:
            if path.suffix.lower() == ".apk":
                task = {"apk_path": str(path)}
            else:
                task = {"manifest_xml": path.read_text(encoding="utf-8")}
        except (OSError, UnicodeError) as exc:
            raise SystemExit(f"Could not read mobile input: {type(exc).__name__}.") from exc
        print(json.dumps(orchestrator.registry.run("mobile-review", task), indent=2))
    elif args.command == "review-web":
        payload = _read_json(args.input_json)
        if not isinstance(payload, dict):
            raise SystemExit("Web response snapshot JSON must contain an object.")
        print(json.dumps(orchestrator.registry.run("web-review", payload), indent=2))
    elif args.command == "inventory":
        print(json.dumps(orchestrator.registry.run("passive-recon", {"assets": _read_json(args.input_json)}), indent=2))
    elif args.command == "run":
        auth_data, task = _read_json(args.authorization), _read_json(args.task)
        if not isinstance(auth_data, dict) or not isinstance(task, dict):
            raise SystemExit("Authorization and task JSON files must contain objects.")
        try:
            authorization = AuthorizationRecord.from_dict(auth_data)
        except (TypeError, ValueError) as exc:
            raise SystemExit(f"Invalid authorization record: {exc}") from exc
        print(json.dumps(orchestrator.run_scoped(args.agent, args.target, authorization, task), indent=2))
    elif args.command == "report":
        data = _read_json(args.input_json)
        if not isinstance(data, list) or not all(isinstance(x, dict) for x in data):
            raise SystemExit("Input JSON must be a list of finding objects.")
        Path(args.output).write_text(render_report("Security Assessment Report", args.program, data), encoding="utf-8")
        print(f"Report written to {args.output}")
    elif args.command == "findings" and args.findings_command == "list":
        print(json.dumps(controller.database.list_findings(args.status), indent=2))
    elif args.command == "findings" and args.findings_command == "review":
        items = controller.database.list_findings(args.status)
        print(json.dumps(orchestrator.registry.run("finding-review", {"findings": items}), indent=2))
    elif args.command == "findings" and args.findings_command == "verify":
        items = controller.database.list_findings(args.status)
        print(json.dumps(orchestrator.registry.run("finding-verification", {"findings": items}), indent=2))
    elif args.command == "findings" and args.findings_command == "export":
        items = controller.database.list_findings()
        for item in items:
            finding_id = item["finding_id"]
            item["cve_associations"] = controller.database.list_accepted_cve_associations(finding_id)
            item["provisional_cvss_estimates"] = controller.database.list_finding_cvss_estimates(finding_id)
        Path(args.output).write_text(render_report("Security Assessment Report", args.program, items), encoding="utf-8")
        print(f"Exported {len(items)} findings to {args.output}")
    elif args.command == "findings" and args.findings_command == "update":
        if not controller.database.update_finding_status(args.finding_id, args.status,
                actor=args.actor, reason=args.reason):
            raise SystemExit("Finding ID not found.")
        print(json.dumps(controller.database.get_finding(args.finding_id), indent=2))
    elif args.command == "findings" and args.findings_command == "history":
        print(json.dumps(controller.database.list_finding_status_events(args.finding_id, args.limit), indent=2))
    elif args.command == "audit":
        if args.verify:
            print(json.dumps(controller.database.verify_audit_chain(), indent=2))
        else:
            print(json.dumps(controller.database.list_audit_events(args.limit), indent=2))
    elif args.command == "ask":
        try:
            model_client = ModelClient(audit_callback=lambda event: controller.database.add_audit_event(
                event["event_type"], event["message"], event["timestamp"]))
            result = model_client.complete_with_fallback(args.task_type, [{"role": "user", "content": args.message}],
                prefer_local=args.local, sensitive=args.sensitive, max_tokens=args.max_tokens,
                allow_cloud_disclosure=args.allow_cloud_disclosure, provider=args.provider,
                max_attempts=args.max_attempts)
        except (RuntimeError, ValueError, ProviderError) as exc:
            raise SystemExit(str(exc)) from exc
        print(json.dumps(result, indent=2))
    elif args.command == "discover":
        try:
            results = GitHubDiscovery().search(args.query, args.limit)
        except (ValueError, DiscoveryError) as exc:
            raise SystemExit(str(exc)) from exc
        enriched = []
        saved = []
        for item in results:
            item["evaluation"] = evaluate_candidate(item)
            enriched.append(item)
            if args.save:
                saved.append(controller.database.save_discovery_candidate(item, item["evaluation"]))
        print(json.dumps({"results": enriched, "saved": saved,
            "note": "Metadata-only heuristic triage. Review provenance, license, dependencies and security manually. Nothing was cloned, installed or executed."}, indent=2))
    elif args.command == "discovery" and args.discovery_command == "list":
        print(json.dumps(controller.database.list_discovery_candidates(args.status), indent=2))
    elif args.command == "discovery" and args.discovery_command == "changes":
        print(json.dumps(controller.database.list_discovery_changes(args.repository, args.limit), indent=2))
    elif args.command == "discovery" and args.discovery_command == "review":
        try:
            changed = controller.database.review_discovery_candidate(
                args.candidate_id, args.decision, args.actor, args.reason)
        except ValueError as exc:
            raise SystemExit(str(exc)) from exc
        if not changed:
            raise SystemExit("Candidate ID not found.")
        print(json.dumps({"candidate_id": args.candidate_id, "review_status": args.decision}, indent=2))
    elif args.command == "discovery" and args.discovery_command == "notifications":
        print(json.dumps(controller.database.list_discovery_notifications(
            unread_only=not args.all, limit=args.limit), indent=2))
    elif args.command == "discovery" and args.discovery_command == "acknowledge":
        changed = controller.database.acknowledge_discovery_notification(
            args.notification_id, args.actor)
        if not changed:
            raise SystemExit("Notification not found or already acknowledged.")
        print(json.dumps({"notification_id": args.notification_id, "acknowledged": True}, indent=2))
    elif args.command == "watchlist":
        from ai_hacking_agent.discovery.watchlist import run_watchlist
        try:
            result = run_watchlist(args.config, limit_override=args.limit, report_path=args.report)
        except (ValueError, DiscoveryError) as exc:
            raise SystemExit(str(exc)) from exc
        print(json.dumps(result, indent=2))
