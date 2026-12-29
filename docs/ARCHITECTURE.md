# Architecture

## Design principles
- Authorization and scope policy are enforced before task execution.
- Passive operations are the default.
- Active non-destructive checks require explicit approval.
- Tool integrations are modular, reviewed adapters; unknown tools are never run automatically.
- Provider credentials are optional and must never be committed.
- Findings retain evidence, provenance, deduplication keys and verification state.

## Initial components
- MasterController: top-level coordination entry point.
- ScopePolicy: fail-closed hostname inclusion/exclusion check.
- PassiveReconAgent: placeholder contract; performs no network activity.
- Provider catalog: lists candidate providers without enabling integrations.

## Planned components
Agent registry, authorization store, audit log, findings database, provider router,
tool registry, task queue, evidence manager and report generator.

## Trust boundaries
Targets, tool output, repository content and model output are untrusted input.
Every task must be checked against authorization and scope before any adapter runs.
