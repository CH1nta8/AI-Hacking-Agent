### Universal Agent Engine
- [x] Durable local run and step checkpoints, typed dependency-plan validation, lifecycle event history, bounded execution, cooperative cancellation, deadline checks, safe pending-step resume and ambiguous-step replay protection.
- [ ] Distributed leases/worker pool, streaming transport, external tracing backend and operator reconciliation UI remain production-hardening work.

### Passive Recon Intelligence Aggregator
- [x] Merge user inventories, exported CT/DNS observations and generic observations through bounded passive normalization.
- [x] Canonical deduplication, stable asset IDs, source provenance, confidence/timestamps, relationships and service hints.
- [x] Fail-closed root authorization plus independent per-asset scope classification and audit events.
- [x] CLI, focused automated tests and operator documentation.
- [ ] Provider collection scheduling, persistent historical asset graph and GUI review/approval remain later integration work.

### Persistent Passive Recon Asset Intelligence
- [x] Namespaced SQLite asset graph snapshots per authorization or isolated program.
- [x] Append-only discovery/material-change events with previous/current normalized snapshots.
- [x] Idempotent repeated snapshots, last-observed tracking, strict input bounds and scope consistency.
- [x] Historical storage excludes raw observation values such as DNS TXT payloads.
- [x] CLI history/changes inspection, automated tests and documentation.
- [ ] Scheduled provider collection, retention/compaction policy, graph visualization and GUI review remain future work.

- [x] On-demand sequential DNS/CT/RDAP provider orchestration with per-provider explicit external-disclosure consent, root scope gate, independent result handling and final per-asset scope classification.
- [ ] Background scheduling, rate-limit coordination across runs, provider health/backoff and operator consent UI remain future work.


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
- [x] Read-only Agent Engine run and step status monitor with bounded metadata projection.
- [ ] Authenticated operator sessions and CSRF-protected schedule/notification controls remain future work.


### Persisted Asset Graph Relationships
- [x] Namespaced relationship edge storage with endpoint membership checks and strict relationship-type allowlist.
- [x] First-seen/last-observed tracking and bounded edge listing CLI.
- [x] Read-only dashboard relationship view and automated tests.
- [x] Bounded, accessible SVG relationship graph with keyboard-selectable nodes and scope-aware visual states.
- [ ] User-reviewed edge annotation and authenticated operator controls remain future work.
