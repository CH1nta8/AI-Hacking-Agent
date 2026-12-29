# Architecture

## Runtime flow
1. CLI or API constructs a task.
2. MasterController validates the user-supplied authorization record and its time window.
3. ScopePolicy normalizes the hostname and applies explicit inclusion/exclusion rules (exclusions win).
4. Orchestrator dispatches only to a registered agent after the policy gate.
5. Audit events and findings are stored locally in SQLite.
6. Human analyst reviews evidence, severity and report before any external submission.

## Components
- `models.py`: authorization and audit data models.
- `policy/`: authorization-window and target-scope policy.
- `core/controller.py`: central authorization gate and status.
- `core/orchestrator.py`: policy-gated specialist dispatch.
- `agents/`: offline asset inventory, source heuristics, OpenAPI document review, finding review.
- `providers/router.py`: disabled-by-default provider configuration and routing selection.
- `discovery/github.py`: read-only GitHub repository metadata search.
- `discovery/evaluator.py`: explainable license, freshness, archive and adoption triage heuristics.
- `storage/database.py`: local audit, findings, discovery-candidate and metadata-change persistence.
- `reporting/`: Markdown draft report generation.

## Ecosystem discovery lifecycle
1. Run `ai-hacking-agent discover --query "..." --save` to retrieve GitHub metadata and persist candidates.
2. Review `ai-hacking-agent discovery list --status pending` and inspect source repositories independently.
3. Mark a candidate `reviewed`, then optionally `approved` or `rejected`; approval is a human catalog decision only.
4. Run the search again later. Changed repository metadata is recorded in discovery history and resets the candidate to pending review.
5. Inspect history with `ai-hacking-agent discovery changes`.

Scores are heuristic triage, not security certifications. Stars are only a weak adoption signal. License compatibility, provenance, dependencies, vulnerabilities, runtime permissions and compatibility still require manual review. No candidate is cloned, installed, or executed.

## Trust boundaries
Model output, repository metadata, source code, tool output and supplied authorization data are untrusted. The current authorization model validates required fields and time bounds but does not prove the evidence reference is genuine. No live network scanner or exploit runner is included in this MVP.

## Future integrations
Network-facing recon and active checks must be separate reviewed adapters. Every adapter must receive a policy decision from the controller, use strict target allowlists, enforce timeouts/rate limits, avoid state-changing requests, redact sensitive output, and stop on scope ambiguity. Unknown tools and repositories must never be installed or executed automatically.
