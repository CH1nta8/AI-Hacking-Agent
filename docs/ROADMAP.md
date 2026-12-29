### Universal Agent Engine
- [x] Durable local run and step checkpoints, typed dependency-plan validation, lifecycle event history, bounded execution, cooperative cancellation, deadline checks, safe pending-step resume and ambiguous-step replay protection.
- [x] Recon aggregation is routed through per-asset scope classification and namespaced asset/relationship persistence in both teamwork and durable Agent Engine dispatch; per-step targets are preserved and checked.
- [x] Exclusive SQLite scheduler leases, per-step leases/heartbeats/fencing, bounded 1-5 worker pool, fail-stop wave scheduling and manual CLI reconciliation are implemented.
- [ ] Streaming transport, external tracing backend and dashboard reconciliation controls remain production-hardening work.

### Web Response and Live HTTP Assessment
- [x] Offline response-header and cookie review with bounded URL/header/status inputs, strict header syntax, query-string redaction, cookie prefix validation and `SameSite=None`/`Secure` consistency.
- [x] CSP script policy (including script element/attribute directives), HSTS max-age semantic checks, X-Frame-Options validation and default-src fallback handling.
- [x] Live checks reject query-bearing URLs, malformed percent encodings, encoded separators/control characters, double-encoding markers and dot-segment traversal before DNS.
- [x] Automated tests verify no DNS/network activity occurs for rejected paths.
- [ ] Authenticated browser workflow, CSP semantic parser, and broader passive HTTP policy analysis remain future work.

### API Security Specification Review
- [x] Offline OpenAPI 3.0/3.1 structural review, endpoint inventory, security requirement checks, and bounded parameter planning.
- [x] Detect URL query secrets/API keys, undefined security scheme references, legacy HTTP Basic, deprecated OAuth implicit/password grants, insecure OpenID Connect discovery URLs, insecure OAuth endpoint transport, malformed scheme definitions and missing required OAuth endpoints.
- [x] Bound intermediate findings, validate OAuth flow endpoint URLs/scope definitions, reject malformed explicit operation security, and flag undeclared OAuth scopes, anonymous security alternatives, and scopes attached to non-OAuth schemes.
- [x] Review HTTP bearer scheme syntax and surface missing bearer-format documentation as informational only.
- [x] Automated tests; no API endpoint is contacted by the offline reviewer.
- [ ] Deeper schema-level authorization and business-logic analysis remain future work.

### Passive Recon Intelligence Aggregator
- [x] Merge user inventories, exported CT/DNS observations and generic observations through bounded passive normalization.
- [x] Canonical deduplication, stable asset IDs, source provenance, confidence/timestamps, relationships and service hints.
- [x] Fail-closed root authorization plus independent per-asset scope classification and audit events.
- [x] CLI, focused automated tests and operator documentation.
- [x] Provider collection scheduling, persistent historical asset graph, provider health controls and a read-only GUI projection are implemented across the Recon and Dashboard modules.
- [ ] User-reviewed asset/relationship annotations and authenticated approval controls remain future work.

### Persistent Passive Recon Asset Intelligence
- [x] Namespaced SQLite asset graph snapshots per authorization or isolated program.
- [x] Append-only discovery/material-change events with previous/current normalized snapshots.
- [x] Idempotent repeated snapshots, last-observed tracking, strict input bounds and scope consistency.
- [x] Historical storage excludes raw observation values such as DNS TXT payloads.
- [x] CLI history/changes inspection, automated tests and documentation.
- [x] Scheduled provider collection, notification retention, bounded relationship visualization and read-only dashboard views are implemented.
- [ ] Asset review annotations and richer compaction/retention policies remain future work.

- [x] On-demand sequential DNS/CT/RDAP provider orchestration with per-provider explicit external-disclosure consent, root scope gate, independent result handling and final per-asset scope classification.
- [x] Explicit local due-run scheduling, cross-run provider pacing, health/backoff and circuit-breaker state are implemented.
- [ ] Operator consent UI and an always-on scheduler service remain future work.


### Recon Automation & Intelligence Monitoring
- [x] Persistent local schedules with explicit enablement, bounded intervals, authorization-file revalidation on every run, and transactional due-work claims.
- [x] Persistent per-namespace/provider pacing, exponential cooldown, and circuit breaker after repeated provider failures; no automatic in-run retries.
- [x] Local notification outbox for newly discovered/materially changed assets, with manual delivery acknowledgement.
- [x] Dry-run-first retention cleanup limited to delivered notification envelopes; asset history, findings, pending notifications and audit events are preserved.
- [x] CLI, automated tests and operator documentation.
- [ ] Always-on service/OS scheduler integration, GUI notifications, and multi-process distributed leases remain future work.


### Recon Asset Intelligence Dashboard
- [x] Namespace-scoped, bounded, read-only asset graph and change timeline view.
- [x] Provider cooldown/circuit-breaker health, schedule status, and notification inbox view.
- [x] Privacy-minimized dashboard API; authorization file paths and raw notification payloads are excluded.
- [x] Automated tests and operator documentation.
- [x] Bounded SVG relationship graph with keyboard-selectable nodes and scope-aware visual states.
- [x] Findings API metadata-only projection; raw evidence and descriptions are withheld from the unauthenticated dashboard.
- [x] Read-only Agent Engine run and step status monitor with bounded metadata projection and payload-free lifecycle timeline.
- [x] Loopback Host/Origin validation to reduce DNS-rebinding and cross-origin access risks.
- [x] Program-scoped read-only findings explorer with catalog membership validation and isolated SQLite read-only access.
- [x] Password-authenticated operator sessions with CSRF-protected schedule, notification, ecosystem review and finding lifecycle controls; mutations append audit events.


### Persisted Asset Graph Relationships
- [x] Namespaced relationship edge storage with endpoint membership checks and strict relationship-type allowlist.
- [x] First-seen/last-observed tracking and bounded edge listing CLI.
- [x] Read-only dashboard relationship view and automated tests.
- [x] Bounded, accessible SVG relationship graph with keyboard-selectable nodes and scope-aware visual states.
- [x] Password-authenticated operator controls for finding lifecycle/evidence review, recon schedule enable/pause, notification acknowledgement and ecosystem candidate review.
- [ ] User-reviewed recon asset/relationship edge annotations remain future work.


### Master Bug Bounty Engine
- [x] Metadata-only master program catalog with UUID identities and run history.
- [x] Explicit authorization binding and target scope validation at registration and every run.
- [x] Per-program isolated SQLite databases and specialist assignment orchestration.
- [x] Batch prevalidation, bounded parallel execution (up to 20 programs / 5 workers), stable result ordering.
- [x] Opaque cross-program finding fingerprint index supports duplicate candidate detection without copying raw evidence.
- [ ] Full cross-program finding intelligence, shared lifecycle controls and durable queued/resumable batch runs remain future work.

- [x] Cross-program opaque finding fingerprints and duplicate occurrence counts; no raw evidence or finding descriptions copied into the master catalog.

- [x] Program lifecycle controls (ready/active/paused/archived), fail-closed execution blocking, and append-only transition history.

- [x] Durable per-program SQLite job queues, transactional claims, explicit crash reconciliation and operator-controlled requeue/abandon; no automatic replay.

- [x] Finding lifecycle transition policy, explicit reopen paths, atomic status history and CLI inspection; no automated finding is marked confirmed without operator action.

- [x] Bounded per-program queue concurrency (1-5 workers), transactional batch claims, stable result ordering and fail-closed lifecycle checks.

- [x] Operator queue cancellation for unclaimed work and explicit retry of failed/blocked jobs with attempt history preserved.

- [x] Program-level offline recon-to-report pipeline with per-module authorization checks, embedded web/API/network target preflight, evidence-quality verification, secret-redacted bounded Markdown draft reports and human-review gates.

- [x] Read-only bug-bounty dashboard panel for program lifecycle, run summaries and queue-state counts; metadata-only projection with no authorization records, job plans or evidence.


### Program Findings Analytics Dashboard
- [x] Per-program severity and status aggregate counts derived only from the isolated program database.
- [x] Read-only severity distribution and title/target/severity/status filters.
- [x] Expandable metadata-only detail view; no descriptions, evidence payloads, or cross-program records.
- [x] Automated tests for authorization fixture scope, aggregate counts, privacy boundary, and UI controls.
- [x] Global finding evidence review and lifecycle mutations require authenticated operator role, CSRF protection and audit events.
- [ ] Per-program evidence review and lifecycle mutations remain to be wired into the program-specific dashboard namespace.


### Dashboard Authentication Foundation
- [x] Optional password-gated dashboard data APIs with a local sign-in UI.
- [x] Scrypt password verification, random opaque in-memory sessions, HttpOnly/SameSite cookies, expiry, and restart invalidation.
- [x] Per-client login throttling, mandatory same-origin POST checks, CSRF-protected logout, and viewer/operator role primitives.
- [x] Automated tests for unauthenticated access denial, login, cookie session, CSRF, logout, expiry, throttling, and role checks.
- [x] Audit-integrated login/logout events and role-scoped, CSRF-protected operator mutations.
- [ ] Per-user accounts and persistent session revocation remain future work.


- [x] Successful dashboard login/logout events are appended to the existing hash-chained audit log without credentials or session secrets.
- [x] Tests verify authentication events and audit-chain integrity.


### CVE and CVSS Vulnerability Intelligence
- [x] Offline CVE identifier syntax validation (existence is not implied).
- [x] CVSS v3.1 Base Score calculation from complete supplied vectors, including scope-dependent PR weights and severity bands.
- [x] Automated reference-vector, invalid-input and severity-threshold tests.
- [x] Explicit, single-CVE NVD API lookup with HTTPS-only request, redirect blocking, timeout/response bounds, identity validation and separate CVSS metric provenance.
- [x] Cached NVD yearly and modified-feed sync with metadata-based skip, integrity verification and transactional local updates.
- [x] CWE extraction, CISA KEV full-catalog sync and FIRST EPSS small-batch lookup with source attribution and local SQLite persistence.
- [x] CVSS v4.0 Base Score calculator using the Red Hat Product Security CVSS library with a reference-vector test.
- [ ] Full daily EPSS bulk mirror, product/version CPE matching and analyst-reviewed finding association.


- [x] Local NVD CVE JSON 2.0 mirror foundation: metadata-first feed sync, bounded HTTPS downloads, redirect rejection, uncompressed size/SHA-256 verification, streaming record parsing, atomic SQLite upserts, CVSS/CWE/CPE extraction, and offline search. Initial full mirror requires explicit network consent.


- [x] Authenticated operator dashboard controls for finding lifecycle/evidence review, local recon schedule enable/pause, notification acknowledgement, and ecosystem candidate review. Mutations require an operator session, CSRF token, same-origin request and append-only audit event.


- [x] Optional AI synthesis integrated into specialist teamwork; local-only by default, cloud disclosure requires a separate explicit flag, and only bounded finding metadata is sent.


- [x] End-to-end offline program assessment pipeline: authorization/program preflight, per-asset scoped recon, isolated specialist findings, quality review, verification, redacted draft report, audit event and opaque cross-program fingerprint indexing. Live network workflows remain separately consent-gated.
