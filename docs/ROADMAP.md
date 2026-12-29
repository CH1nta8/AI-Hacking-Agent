# Roadmap and implementation status

This repository currently provides an **offline MVP foundation**, not a production-ready autonomous testing platform.

## Delivered foundation
- [x] Python package, CLI, configuration, and GitHub Actions matrix
- [x] Authorization structure, timezone validation, and fail-closed scope gate
- [x] SQLite audit log and findings lifecycle with deduplication and status updates
- [x] Policy-gated specialist registry and offline orchestration
- [x] Offline asset inventory normalization
- [x] Local heuristic source-code review; source files are never executed
- [x] Offline OpenAPI document review; API endpoints are never contacted
- [x] Offline HTTP response snapshot review for security headers and cookie attributes; no target traffic
- [x] Finding review, persistence, and Markdown reports
- [x] CLI findings lifecycle, audit inspection, and scoped agent execution
- [x] Per-program orchestrator factory with dedicated SQLite files and authorization-record binding
- [x] Disabled-by-default provider selection and opt-in provider clients
- [x] Read-only GitHub repository metadata discovery, candidate evaluation, and manual review catalog

## Remaining engineering phases
### Reviewed assessment adapters
Next: carefully reviewed passive DNS/certificate-transparency enrichment and safe live HTTP metadata collection behind strict authorization, target binding, rate limits, timeouts, audit records and explicit user approval. Do not enable active testing by default.

### Real model integrations
Implemented opt-in HTTP adapters for OpenAI, Anthropic, Gemini, DeepSeek and Ollama. Remaining: task-aware collaboration, budgets, retries, health checks and provider-specific integration validation.

### Multi-agent operations
Add durable task queue, resumable jobs, independent review, true secrets isolation, dashboard, access control, observability and backups.

### Ecosystem intelligence and production readiness
Add richer security-advisory/dependency checks, scheduled MCP/tool discovery, integration tests, deployment hardening and release packaging.

## Safety
Network-facing assessment must remain within documented authorization and explicit scope. Authorization records are user-provided assertions and are not independently authenticated. No destructive testing, persistence, credential theft, data exfiltration or out-of-scope activity.
