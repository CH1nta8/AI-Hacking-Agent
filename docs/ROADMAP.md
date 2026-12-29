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
