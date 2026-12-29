# Architecture

## Runtime flow
1. CLI or API constructs a task.
2. MasterController validates the user-supplied authorization record and its time window.
3. ScopePolicy normalizes the hostname and applies exact-host or explicit wildcard rules. A base domain does not implicitly include subdomains; wildcard rules match subdomains but not the apex. Exclusions always win.
4. Orchestrator dispatches only to a registered agent after the policy gate.
5. Audit events and findings are stored locally in SQLite.
6. Human analyst reviews evidence, severity and report before any external submission.

## Components
- `models.py`: authorization and audit data models.
- `policy/`: authorization-window and target-scope policy.
- `core/controller.py`: central authorization gate and status.
- `core/orchestrator.py`: policy-gated specialist dispatch.
- `agents/`: offline inventory, source review, OpenAPI review, HTTP response snapshot review, and finding review.
- `providers/router.py`: disabled-by-default provider configuration and routing selection.
- `discovery/`: read-only GitHub metadata search, candidate evaluation and watchlist.
- `storage/database.py`: local audit, findings and discovery catalog persistence.
- `reporting/`: Markdown draft report generation.

## Offline web response review
The `web-review` specialist accepts a caller-supplied response URL, status, headers and optional Set-Cookie values. It performs no DNS lookup, socket operation, browser request or HTTP request. It checks a conservative set of browser security headers and cookie attributes. Cookie values are excluded from finding evidence. Header presence is not a configuration audit: CSP directives, HSTS policy strength, proxy behavior, application context and browser compatibility still require human review.

Use `ai-hacking-agent review-web response-snapshot.json` for standalone offline review, or dispatch it through `ai-hacking-agent run` so the Master Controller enforces the supplied authorization record and target scope.

## Ecosystem discovery lifecycle
1. Run `ai-hacking-agent discover --query "..." --save` to retrieve GitHub metadata and persist candidates.
2. Review `ai-hacking-agent discovery list --status pending` and inspect source repositories independently.
3. Mark a candidate `reviewed`, then optionally `approved` or `rejected`; approval is a human catalog decision only.
4. Re-run searches to track repository metadata changes and inspect history.

Scores are heuristic triage, not security certifications. No candidate is cloned, installed, or executed.

## Trust boundaries
Model output, repository metadata, source code, tool output and supplied authorization data are untrusted. Authorization fields, scope syntax and time bounds are validated but evidence is not independently authenticated. The legacy check-scope diagnostic flag is not an authorization mechanism. Offline web findings are heuristics, not proof of exploitability.

## Future integrations
Network-facing recon and active checks must be separate reviewed adapters. Every adapter must receive a policy decision from the controller, use strict target allowlists, enforce timeouts/rate limits, avoid state-changing requests, redact sensitive output, and stop on scope ambiguity. Unknown tools and repositories must never be installed or executed automatically.

## Hermes runtime bridge and tool governance

The optional `hermes-agent` is registered but disabled unless `AHA_ENABLE_HERMES=1` and an absolute executable is supplied through `AHA_HERMES_BRIDGE_COMMAND` as a JSON string array. The executable is a reviewed bridge shim implementing the JSON stdin/stdout v1 contract; the project does not assume Hermes CLI flags. The bridge receives only the scoped task passed after the orchestrator authorization gate. Launch uses `shell=False`, a minimal environment, a timeout, and bounded input/output. A shim's own behavior still requires review.

`ToolRegistry` accepts only explicit `ToolAdapter` implementations. Tools require catalog approval and per-run approval; network-capable tools must additionally receive an allowed scope decision. Arguments/results are JSON-bounded and each tool has a per-minute call budget. Adapters are not auto-discovered or installed.

`MCPServerCatalog` validates offline JSON manifests for stdio server definitions and records them as pending. It rejects remote transports and secret-like environment keys. It does not launch servers, install packages, discover tools, or execute MCP calls; those capabilities require a separately reviewed runtime transport and secret-management layer.


## Task-aware AI provider routing

`ProviderPolicy` creates an explainable ordered route from the configured provider catalog. Code/source/private-data tasks are local-only; other task types use deterministic provider preferences and require an enabled provider plus cloud credentials. Explicit provider allowlists and a bounded candidate count are supported. The route inspection command does not call a model. `ModelClient` uses the policy to select its first eligible provider. It does not automatically fail over, retry, estimate provider prices, or enable paid providers; those controls remain explicit future work.

## Dependency-aware specialist collaboration

Team plans accept up to twelve assignments with unique IDs, bounded JSON task payloads and optional `depends_on` references. Plans are validated and topologically ordered before any agent runs; missing references and cycles reject the whole plan. Every executed specialist independently passes the normal authorization/scope gate. If a prerequisite is not completed, dependants are skipped. Current execution remains sequential, not model-planned or distributed.

## Ecosystem discovery coverage

The ecosystem discovery catalog searches selected categories for AI agents, models, MCP servers, Kali tools, vulnerability research, techniques, frameworks, datasets and advisories. Results are deduplicated by repository and scored using public metadata only. Discovery never clones, installs or executes candidate code; human source, license and dependency review remains mandatory.


## Finding evidence verification and false-positive triage

`FindingVerificationAgent` reviews stored evidence metadata with bounded finding/evidence counts, accepted evidence types, source-reference checks, conservative completeness scoring and common secret-like value redaction. User-supplied mitigation or not-applicable dispositions are escalated for manual triage, never accepted as proof. The agent never contacts a target, changes database status, or emits a confirmed/false-positive decision. Evidence scores describe package quality only, not vulnerability validity or severity correctness.


## Explicit DNS intelligence adapter

`DNSIntelligenceAgent` is registered behind the ordinary authorization/scope gate and additionally requires a per-run `external_dns_opt_in=true` acknowledgement. It queries one exact hostname through Google Public DNS-over-HTTPS, supports bounded A/AAAA/CNAME/MX/NS/TXT/CAA requests, rejects IP literals and reserved/internal suffixes, rejects redirects, limits each response to 64 KiB and 100 answers, and never follows CNAMEs or contacts returned addresses. The queried hostname is disclosed to the external DNS provider. No subdomain guessing, zone transfer or brute force is implemented.
