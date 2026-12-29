# Roadmap and implementation status

The repository currently provides an **offline MVP foundation**, not a production-ready autonomous testing platform.

## Delivered in the current repository
- [x] Python package, CLI, configuration, and GitHub Actions test workflow
- [x] Authorization record structure, timestamp validation, and fail-closed scope gate
- [x] SQLite audit log and finding lifecycle (deduplication, status updates, retrieval)
- [x] Policy-gated specialist registry and offline orchestration
- [x] Offline asset inventory normalization
- [x] Local heuristic source-code review; source files are not executed
- [x] Offline OpenAPI document review; APIs are not contacted
- [x] Finding review, persistence, and Markdown report drafts
- [x] Disabled-by-default provider selection configuration

## Remaining engineering phases
### Phase 2 — Real model integrations
- Implement and test selected provider SDK adapters
- Add task-aware routing, privacy controls, budgets, retries, and provider health checks
- Add optional local Ollama runtime integration

### Phase 3 — Reviewed security assessment adapters
- Passive DNS, certificate-transparency, and asset-intelligence adapters
- Approved web, API, network, mobile, cloud, and code-analysis adapters
- Safe verification, evidence capture, rate limits, and human approval gates

### Phase 4 — Multi-agent and program operations
- Durable task queue and resumable jobs
- True per-program storage and secrets isolation
- Independent review agents and controlled parallel execution
- Web dashboard, access control, observability, and backups

### Phase 5 — Production readiness
- Threat model, security review, dependency/license scanning
- Cross-platform installation and reproducible integration tests
- Operational documentation, packaging, and release process

## Safety constraints
All network-facing assessment must remain within documented authorization and explicit scope. Authorization records are user-provided assertions and are not independently authenticated by this software. Do not run destructive tests, persistence, credential theft, data exfiltration, or out-of-scope activity.
