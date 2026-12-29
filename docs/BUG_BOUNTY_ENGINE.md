# Bug Bounty Engine

The Master Bug Bounty Controller manages multiple authorized programs with
separate UUID identities, authorization bindings and SQLite databases.

## Register and run
Authorization JSON must explicitly include the target. Only metadata and
authorization ID are stored in the master catalog; authorization evidence is
supplied again for every run.

```bash
ai-hacking-agent bug-bounty register --name "Example Program" --target example.com --authorization authorization.json
ai-hacking-agent bug-bounty list
ai-hacking-agent bug-bounty run PROGRAM_UUID --authorization authorization.json --assignments assignments.json
ai-hacking-agent bug-bounty runs --program PROGRAM_UUID
```

Assignments use the dependency-aware `team` JSON format.

## Parallel programs
A JSON list of jobs contains unique `program_id` UUID, `program_name`,
exact `target`, `authorization` object and `assignments` list. All jobs
are validated before registration or execution. Up to 20 programs and 5
workers are supported.

```bash
ai-hacking-agent bug-bounty parallel programs.json --workers 3
```

## Safety and limitations
- Valid authorization and in-scope target required at registration and every run.
- Authorization ID is bound to each program and rechecked on every run.
- Every specialist independently passes its own scope gate.
- Each program has a separate UUID-namespaced SQLite database.
- Authorization evidence and raw finding evidence are not stored in the master catalog.
- No autonomous program selection, legal acceptance, report submission or destructive testing.
- Durable per-step recovery uses Agent Engine; resumable batch queues and a
  cross-program finding index remain future work.

## Cross-program finding intelligence
After a run, the controller reads each program's local findings database in
read-only mode and computes a SHA-256 fingerprint from normalized title,
target and severity. The master catalog stores only the opaque fingerprint,
program/finding identifiers and aggregate counts. It never copies finding
descriptions, evidence, request/response data or raw secrets. Re-indexing is
idempotent. Use `ai-hacking-agent bug-bounty intelligence` to list only
fingerprints that appear in more than one program.

## Program lifecycle and audit trail
New programs begin in `ready`. Operators may set a program to `active`,
`paused`, or `archived`. Paused and archived programs are blocked from
single and parallel execution. A paused program may be resumed; archived
programs are terminal. Each successful state transition is stored as a
metadata-only event in the master catalog. Run completion does not alter
the operator-controlled lifecycle state.

```bash
ai-hacking-agent bug-bounty state PROGRAM_UUID --value active
ai-hacking-agent bug-bounty state PROGRAM_UUID --value paused
ai-hacking-agent bug-bounty state PROGRAM_UUID --value archived
ai-hacking-agent bug-bounty events PROGRAM_UUID
```

## Durable per-program queue
Queue jobs are stored in a private SQLite database inside the corresponding
program directory; assignment plans never enter the master catalog and
authorization records are never persisted. Every processing call requires the
operator to supply the authorization again. Jobs are claimed transactionally
and are not automatically replayed after a crash: a running job must first be
marked `needs_reconciliation`, then an operator explicitly chooses `requeue`
or `abandon`. The queue stores only result summaries, not finding evidence.

```bash
ai-hacking-agent bug-bounty queue enqueue PROGRAM_UUID --authorization authorization.json --assignments assignments.json
ai-hacking-agent bug-bounty queue list PROGRAM_UUID
ai-hacking-agent bug-bounty queue process PROGRAM_UUID --authorization authorization.json --limit 10
ai-hacking-agent bug-bounty queue reconcile PROGRAM_UUID JOB_UUID --decision inspect
ai-hacking-agent bug-bounty queue reconcile PROGRAM_UUID JOB_UUID --decision requeue
```

## Finding lifecycle and review history
Finding status changes are now transition-checked and recorded atomically.
The supported flow is `new -> triaged -> confirmed -> submitted -> closed`,
with `false-positive` and `accepted` branches. A false-positive, accepted or
closed finding can be reopened to `triaged` when new evidence warrants review.
Transitions cannot skip required review stages. Each event records the prior
and new status, operator-supplied actor label, optional reason and timestamp.
The history is local to the program's own findings database.

```bash
ai-hacking-agent findings update FINDING_ID --status triaged --actor reviewer --reason "Initial review"
ai-hacking-agent findings update FINDING_ID --status confirmed --actor reviewer --reason "Evidence verified"
ai-hacking-agent findings history FINDING_ID
```

## Bounded queue workers
Queue processing supports an operator-selected worker count from 1 to 5.
Jobs are transactionally claimed before dispatch, results retain claim order,
and each job still revalidates the program authorization and lifecycle state
before specialist execution. A paused/archived program leaves queued work
untouched. Concurrent central finding indexing takes an immediate SQLite
write transaction to avoid duplicate-index races.

```bash
ai-hacking-agent bug-bounty queue process PROGRAM_UUID --authorization authorization.json --limit 20 --workers 3
```

### Queue cancellation and retry
Queued jobs can be cancelled before a worker claims them. Failed or blocked
jobs may be explicitly retried while the program is ready/active; attempt
counts are preserved and authorization is revalidated when the queue is
processed. Running jobs cannot be force-cancelled; use reconciliation after
a crash rather than risking duplicate execution.

```bash
ai-hacking-agent bug-bounty queue cancel PROGRAM_UUID JOB_UUID
ai-hacking-agent bug-bounty queue retry PROGRAM_UUID JOB_UUID
```

## Offline recon-to-report assessment pipeline
The program assessment command combines an inventory/observation recon input
with explicitly supplied offline artifact modules. Supported reviewers are
OpenAPI, HTTP response snapshots, Nmap XML, Android APK/manifest, cloud/IaC,
Active Directory posture, wireless configuration, and local source files.
The recon stage runs first; dependent reviews stop if it does not complete.
Every module declares its own target and passes the authorization scope gate.
Web URL hosts, OpenAPI server hosts, and every host/address in Nmap XML are
preflighted against the same authorization record before any specialist runs.
Live agents are not accepted by this workflow. It sends no probes and makes no
external provider requests. Findings are locally verified for evidence quality
only (never automatically confirmed), and a Markdown report is generated as a
draft requiring human review. Evidence and reports remain in the program's
isolated database/runtime; optional CLI output files are created with private
permissions on POSIX systems.

Example input JSON:
```json
{
  "recon": {"assets": ["example.com"]},
  "modules": [
    {
      "id": "web-headers",
      "agent": "web-review",
      "target": "example.com",
      "task": {"url": "https://example.com", "headers": {}, "status_code": 200}
    }
  ]
}
```

```bash
ai-hacking-agent bug-bounty assess PROGRAM_UUID \
  --authorization authorization.json --input assessment.json \
  --output assessment-draft.md
```
