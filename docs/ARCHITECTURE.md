

## Universal Agent Engine (durable lifecycle runtime)

`core/agent_engine.py` provides a framework-neutral execution harness for registered specialists. It validates the full dependency graph before execution, stores plans/step states/results/events in a private SQLite checkpoint database, dispatches each step only through `Orchestrator.run_scoped`, and records lifecycle events for UI/API subscribers.

The engine supports bounded plans (maximum 12 steps), a configurable soft wall-clock deadline, cooperative cancellation between steps, prerequisite-aware skips, event hooks, run inspection, and safe continuation of pending work. Every step is claimed transactionally before dispatch. A process interruption that leaves a step in `running` is treated as ambiguous: the engine marks the run `needs_reconciliation` and never blindly replays it. Target and authorization identity must match on resume; the orchestrator revalidates the authorization time window and target scope before every specialist dispatch.

The engine deliberately does not infer authority from model output, auto-call providers, auto-approve tools, or retry uncertain operations. Existing provider routing, ToolRegistry approvals, MCP catalog, Hermes bridge, and specialist adapters remain independent governed subsystems. Execution is sequential; the separate parallel-program runner remains responsible for isolated program concurrency.

Known boundaries: timeout/cancellation are cooperative between specialist calls; a currently running adapter must enforce its own network/process timeout. The SQLite checkpoint is local single-host state, not a distributed queue or multi-worker lease service. A crashed in-flight step requires operator reconciliation before a new run is created or the run is otherwise resolved.
