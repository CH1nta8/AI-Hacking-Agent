# Durable Agent Engine and Worker Pool

The Agent Engine stores run plans, step checkpoints and lifecycle events in a
separate file-backed SQLite database (`agent-runs.db`). Lease tokens are never
exposed through run inspection output.

## Bounded worker pool

`engine run` and `engine resume` support `--workers` from 1 to 5 (default 3).
Independent DAG steps run concurrently in bounded waves. A new wave is not
dispatched until every step in the current wave has reported an outcome. If a
step blocks, errors or is rejected, no later wave is started; remaining pending
steps are marked skipped after already-running work finishes. Dependencies are
only dispatched after all prerequisites are completed.

Each run has an exclusive scheduler lease. Each step has its own worker lease,
heartbeat and fencing token. Scheduler and step leases are renewed while work
is active. A stale scheduler cannot claim the same run, and a stale step worker
cannot commit a result after its lease token expires or is replaced.

## Interruption and reconciliation

An expired step lease is an uncertain outcome, not proof that the step did not
execute. The engine therefore does not replay it automatically. The run moves
to `needs_reconciliation`; an operator must inspect side effects and choose one
of `retry`, `mark_completed` or `mark_failed`. Reconciliation is blocked while
either the run scheduler lease or the step lease remains active. Decisions are
recorded in the durable run event history.

Cancellation and run deadlines stop new dispatch. Already-running workers are
allowed to report their outcomes; pending work remains resumable. The engine
does not forcibly terminate an in-flight specialist operation.

## Commands

```bash
ai-hacking-agent engine run --authorization authorization.json --target example.com --assignments plan.json --workers 3
ai-hacking-agent engine resume RUN_ID --authorization authorization.json --target example.com --workers 2
ai-hacking-agent engine list
ai-hacking-agent engine reconcile RUN_ID ASSIGNMENT_ID --decision retry --actor operator --reason 'Reviewed side effects'
```

The worker pool remains policy-gated: every specialist is dispatched through
Orchestrator.run_scoped (or the scoped recon aggregator). This feature adds
bounded local parallelism and cross-process scheduler exclusion; it does not
yet provide a remote worker transport, external tracing exporter, or dashboard
reconciliation controls.