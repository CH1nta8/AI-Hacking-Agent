

## Universal Agent Engine (durable lifecycle runtime)

`core/agent_engine.py` provides a framework-neutral execution harness for registered specialists. It validates the full dependency graph before execution, stores plans/step states/results/events in a private SQLite checkpoint database, dispatches each step through the authorization-gated Orchestrator. The `recon-aggregate` step uses `Orchestrator.aggregate_recon` so per-asset scope classification, namespace-specific asset history, relationship persistence and audit events are part of the same run; other specialists use `Orchestrator.run_scoped`. Per-step task targets are preserved and independently scope-checked. The engine records lifecycle events for UI/API subscribers.

The engine supports bounded plans (maximum 12 steps), a configurable soft wall-clock deadline, cooperative cancellation between steps, prerequisite-aware skips, event hooks, run inspection, and safe continuation of pending work. Every step is claimed transactionally before dispatch. A process interruption that leaves a step in `running` is treated as ambiguous: the engine marks the run `needs_reconciliation` and never blindly replays it. Target and authorization identity must match on resume; the orchestrator revalidates the authorization time window and target scope before every specialist dispatch.

The engine deliberately does not infer authority from model output, auto-call providers, auto-approve tools, or retry uncertain operations. Existing provider routing, ToolRegistry approvals, MCP catalog, Hermes bridge, and specialist adapters remain independent governed subsystems. Execution is sequential; the separate parallel-program runner remains responsible for isolated program concurrency.

Known boundaries: timeout/cancellation are cooperative between specialist calls; a currently running adapter must enforce its own network/process timeout. The SQLite checkpoint is local single-host state, not a distributed queue or multi-worker lease service. A crashed in-flight step requires operator reconciliation before a new run is created or the run is otherwise resolved.


## End-to-end assessment integration

The program assessment path is coordinated by `BugBountyController.run_assessment_pipeline` and `CollaborationController.run_team`:

1. Validate the authorization record, its time window, the registered program binding and the root target.
2. Pre-validate the complete bounded plan before creating a run. The assessment pipeline accepts offline artifact-review modules only and validates embedded URLs, OpenAPI server hosts and imported Nmap host references.
3. Execute the recon aggregation step through `Orchestrator.aggregate_recon`; every discovered asset is independently classified against the authorization and stored in the program UUID namespace.
4. Execute dependent specialist modules through `Orchestrator.run_scoped`, preserving each module's target and persisting bounded, deduplicated findings in the isolated program database.
5. Run the finding-quality review, then the separate verification specialist. Verification output is advisory evidence review; it does not silently confirm findings.
6. Generate a secret-redacted Markdown draft report, record the report-generation audit event and index opaque finding fingerprints in the master cross-program catalog.
7. Keep human approval as the final gate for confirmation and external actions.

The durable Agent Engine shares the same policy-gated dispatch paths. It checkpoints each step and refuses to replay an ambiguous in-flight step after a crash. Live web/API/network agents and passive external providers remain separate opt-in workflows; they are not silently invoked by the offline assessment pipeline.

The CVE/NVD/KEV/EPSS intelligence store remains a separately synchronized local intelligence database. It does not automatically attach a CVE to a finding: product/version evidence and reviewed CPE matching are still required before that association can be trusted.
