# Roadmap and implementation status

This repository is an **early integrated MVP**. Automated unit tests cover the implemented local workflows, but live provider, real target, device and cloud-account integrations are not production-validated.

## Delivered foundation

- [x] Python package, CLI, configuration and Python 3.10/3.11/3.12 CI matrix
- [x] Time-bounded authorization records, timezone validation, exact/wildcard scope and fail-closed checks
- [x] SQLite findings lifecycle, deduplication, evidence bounds and status updates
- [x] SHA-256 linked audit events with a local chain verification command (tamper-evident, not tamper-proof)
- [x] Specialist registry and policy-gated orchestration with explicit result statuses
- [x] Passive user-supplied asset inventory normalization and classification hints
- [x] Local heuristic source-code review; source files are never executed
- [x] Expanded offline OpenAPI specification review for operation security, responses, IDs, server URLs and metadata
- [x] Offline HTTP response snapshot review for security headers and cookie attributes
- [x] Bounded offline Nmap XML review with Nmap-root/IP validation, down-host filtering, service hints and host/port budgets; it does not scan
- [x] Bounded offline Android APK review: ZIP safety budgets, binary/text manifest parsing, selected network-security config checks and DEX string-indicator triage; no extraction or execution
- [x] Offline Terraform/Kubernetes and normalized cloud posture review; no cloud account API access\n- [x] Offline normalized Active Directory posture review with identity hashing and no LDAP/SMB or credential operations\n- [x] Offline wireless configuration/export review for legacy authentication and insecure settings; no RF activity
- [x] Bounded OpenAPI-derived live API metadata checks: at most ten static GET/HEAD routes, HEAD only, parameterized routes skipped, public DNS pinned, no bodies/credentials/redirects.\n- [x] One bounded, authorization-gated live HTTP HEAD metadata check; no crawling, body reads or redirects
- [x] Bounded TCP reachability checks on at most eight allowlisted ports for globally routable scope-approved targets
- [x] Specialist team runner with per-agent scope checks and final finding-completeness review
- [x] Bounded parallel program runner with canonical UUIDs and per-program SQLite isolation
- [x] Read-only loopback dashboard
- [x] Finding review, Markdown report generation and CLI findings lifecycle
- [x] Read-only GitHub metadata discovery, heuristic candidate scoring, change history and manual approval workflow
- [x] Disabled-by-default explicit clients for OpenAI, Anthropic, Gemini, DeepSeek and Ollama

## Recently delivered infrastructure modules

- [x] Optional Hermes bridge adapter: disabled by default, explicit executable configuration, shell-free launch, bounded JSON protocol, timeout and output limits. A reviewed bridge shim is required; native Hermes CLI syntax is not assumed.
- [x] Tool adapter governance: explicit registration, duplicate prevention, manual catalog and per-run approval, mandatory scope decisions for network tools, bounded JSON payloads, per-tool rate limits and audit callback.
- [x] Offline MCP server manifest validation: bounded stdio-only catalog, environment secret rejection, duplicate-name checks and manual approval state. Server launch, package installation and MCP tool execution remain disabled pending a separately reviewed transport/runtime module.

## Recently delivered infrastructure modules (continued)

- [x] Finding evidence verification and false-positive triage: bounded evidence metadata review, provenance/source checks, conservative quality scoring, secret-like excerpt redaction and explicit human-review-only dispositions.

- [x] Task-aware provider routing policy: deterministic task preferences, local-only routing for sensitive/code tasks, explicit provider allowlists and bounded candidate plans. No provider is enabled or called automatically.
- [x] Dependency-aware specialist collaboration: validated assignment IDs, bounded JSON tasks, dependency graph cycle checks, stable topological order, failed-prerequisite skipping and independent scope gates for every executed agent.
- [x] Category-based ecosystem discovery: curated searches for AI agents/models, MCP, Kali tools, vulnerability research, techniques, frameworks, datasets and advisories; repository deduplication, heuristic scoring and manual review. No cloning, installation or execution.

## Remaining engineering phases

### Recon intelligence
- [x] Add opt-in, authorization-gated DNS-over-HTTPS record collection for one exact hostname with explicit external disclosure consent and bounded query/response budgets.
- [x] Add opt-in, scope-gated Certificate Transparency enrichment via bounded crt.sh metadata queries; discovered names remain unverified and are never probed.\n- [x] Add opt-in, scope-gated RDAP registration metadata lookup with HTTPS-only bounded redirects and contact-PII minimization.\n- Add additional passive source adapters.
- Persist asset provenance, first/last-seen history, confidence and source timestamps.
- Add rate limits, caching and source-specific privacy controls.

### Live web/API assessment
- Expand from one HEAD request and bounded TCP reachability checks to carefully reviewed, low-impact HTTP metadata and API checks.
- Add explicit per-request endpoint gates, durable rate limits, configurable request budgets and richer audit evidence; current live API checks are a limited HEAD-only foundation.
- Add dedicated integration tests against controlled local test services. Do not add exploit or destructive testing.

### Network, mobile and cloud
- Add richer offline Nmap service/configuration review and supported export formats (current parser is a bounded first-pass triage, not a full Nmap schema validator).
- Extend Android APK review with DEX control-flow analysis, resource resolution, signing-certificate verification and additional platform coverage; current implementation is bounded string-level triage.
- Expand cloud support with provider-specific posture import adapters and stronger structured IaC parsing; consider cloud APIs only after credential isolation and approval controls.\n- Expand AD evidence adapters and wireless vendor export compatibility while preserving offline-first privacy controls.

### Multi-agent and parallel operations
- Add optional model-assisted planning, independent reviewer roles, typed agent hand-offs and bounded retries.
- Add durable job state, cancellation, resumability, quotas, crash recovery and stronger per-program secrets isolation.
- The current team is sequential; the current parallel runner is a bounded local thread-pool, not a distributed scheduler.

### Dashboard and production hardening
- Add authenticated program management, job progress, finding detail and controlled review actions.
- Add RBAC, secure secret management, independently verifiable authorization evidence, external audit checkpoints, backup/restore and deployment hardening.
- Validate real provider endpoints, local Ollama, installation on supported operating systems and controlled live-target behavior before release.

## Safety

Network-facing assessment must remain within documented authorization and explicit scope. Authorization records are user-provided assertions and are not independently authenticated. No destructive testing, persistence, credential theft, data exfiltration or out-of-scope activity.
