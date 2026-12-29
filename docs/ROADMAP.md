# Roadmap and implementation status

This repository currently provides an **offline MVP foundation**, not a production-ready autonomous testing platform.

## Delivered foundation
- [x] Python package, CLI, configuration, and GitHub Actions matrix
- [x] Authorization structure, timezone validation, and fail-closed scope gate
- [x] SQLite audit log and findings lifecycle with deduplication and status updates
- [x] Policy-gated specialist registry and offline orchestration
- [x] Offline asset inventory normalization
- [x] Local heuristic source-code review; source files are never executed
- [x] Offline OpenAPI review; API endpoints are never contacted
- [x] Finding review, persistence, and Markdown reports
- [x] CLI findings list/review/export, audit inspection, and scoped agent execution
- [x] Per-program orchestrator factory with dedicated SQLite files and authorization-record binding
- [x] Disabled-by-default provider selection configuration
- [x] Read-only GitHub repository metadata discovery
- [x] Explainable candidate triage for license, repository freshness, archived state and adoption signals
- [x] SQLite candidate catalog with deduplication, first/last seen, metadata-change history and review reset
- [x] Manual candidate review lifecycle; approval never installs or executes a project

## Remaining engineering phases
### Real model integrations
[x] Implement opt-in HTTP adapters for OpenAI, Anthropic, Gemini, DeepSeek, and Ollama with bounded requests and local-only routing for sensitive task classes. Remaining: task-aware collaboration, budgets, retries, health checks, and provider-specific integration validation.

### Reviewed assessment adapters
Add passive DNS, certificate-transparency and asset intelligence; approved web, API, network, mobile, cloud, and code-analysis adapters; safe verification, evidence capture, rate limits, and human approval.

### Multi-agent operations
Add durable task queue, resumable jobs, independent review, true secrets isolation, dashboard, access control, observability, and backups.

### Ecosystem intelligence and production readiness
Add scheduled GitHub/MCP/tool discovery, richer security-advisory and dependency checks, integration tests, deployment hardening, and release packaging.

## Safety
Network-facing assessment must remain within documented authorization and explicit scope. Authorization records are user-provided assertions and are not independently authenticated. No destructive testing, persistence, credential theft, data exfiltration, or out-of-scope activity.
