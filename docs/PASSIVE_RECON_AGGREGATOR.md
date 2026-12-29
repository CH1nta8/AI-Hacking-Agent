# Passive Recon Intelligence Aggregator and Asset History

The `recon-aggregate` specialist combines user-provided asset inventories, exported
Certificate Transparency records, exported DNS records, and generic observations.
It emits a deduplicated asset graph with stable SHA-256 asset identifiers,
observation provenance, confidence, timestamps, relationships, and service hints.

## Authorization model

Aggregation is offline and all assets initially have `scope_status=unverified`
and `authorized=false`. The `Orchestrator.aggregate_recon` entry point first
checks the supplied root target, then evaluates every normalized asset against
the active authorization record. Only exact scope matches become `in_scope`.
Explicit exclusions and non-matching assets become `out_of_scope`. A discovered
subdomain is never implicitly authorized because it appeared in CT or DNS data.

Every per-asset scope check is audited. The workflow does not perform DNS,
HTTP, port, or vulnerability probes. Only normalized metadata is persisted;
raw observation values (including TXT payloads) are intentionally omitted from
the historical snapshot to reduce accidental retention of sensitive data.

## Persistent asset history

Each database stores the current asset snapshot and an append-only event record
for first discovery or material metadata/scope changes. Repeated identical
snapshots update last-observed time without generating duplicate change events.
Asset records and events are isolated by namespace: normal CLI runs use the
authorization ID; program-specific orchestrators use the program UUID and their
separate SQLite database.

The snapshot stores canonical asset ID, type/role, authorization classification,
confidence, first-seen, sources, and sanitized provenance. Events contain the
previous and current normalized snapshots for changed assets. This is local
history, not proof of ownership, reachability, or vulnerability.

## CLI

Aggregate a supplied export:

```bash
ai-hacking-agent recon aggregate \
  --authorization authorization.json \
  --target example.com \
  --input recon-export.json
```

Read the current graph and change history:

```bash
ai-hacking-agent recon history --namespace AUTHORIZATION_ID --limit 500
ai-hacking-agent recon changes --namespace AUTHORIZATION_ID --limit 100
```

Use the program UUID as namespace when inspecting a program-specific database.
The namespace is a local storage selector, not an authorization credential.

## Limits

Each snapshot is capped at 5,000 assets, each serialized asset snapshot at 100 KB,
and history queries are bounded. No provider collection scheduler, public-suffix
database, graph visualization, or GUI approval workflow is included yet.

## Explicit provider collection orchestration

The `recon collect` command can call the existing DNS, CT, and RDAP specialists
before building the same scope-classified asset graph. No provider is called by
default. Each provider requires its own explicit command-line consent flag:
`--allow-external-dns`, `--allow-external-ct`, or `--allow-external-rdap`.
The root target is checked against the authorization record before any provider
request; each specialist is then invoked through the normal scoped orchestrator.
Provider failures are reported independently and do not erase imported inventory
or successful provider results.

Example (each flag discloses the exact target/domain to that public provider):

```bash
ai-hacking-agent recon collect \
  --authorization authorization.json \
  --target example.com \
  --allow-external-dns --dns-record-types A AAAA MX CAA \
  --allow-external-ct \
  --allow-external-rdap
```

The providers run sequentially with their existing per-request timeouts and
response bounds. This is an on-demand collector, not a scheduler. It does not
follow discovered names, resolve CNAME targets, probe hosts, or automatically
authorize CT/DNS-derived assets. The final aggregate independently classifies
every asset and persists the snapshot under the authorization/program namespace.


## Scheduled collection, provider controls, and change notifications

Schedules are stored locally in SQLite and are **paused by default**. Creating
one records only the authorization-file path, target, interval, and explicit
provider-consent flags; the authorization document is reloaded and validated at
each execution. Expired, not-yet-valid, or out-of-scope authorization fails
closed before provider calls. Schedules run only when an operator explicitly
invokes `recon schedule run-due`; no hidden daemon, cron entry, cloud worker,
or automatic network activity is installed.

Intervals are bounded from 5 minutes to 7 days. A transactional due-work claim
prevents duplicate concurrent claims. Provider requests are sequential and
paced per namespace/provider; a persistent failure counter applies exponential
cooldown and opens a circuit after repeated failures. There are no automatic
retries inside a run. The next scheduled run is separately bounded by its
configured interval.

Successful collection adds local notification-outbox entries for discovered
and changed asset events. Notifications contain only the asset label, event
type, scope status, and confidence; they do not send data to an external
notification service. Operators can list pending entries and mark them
delivered after integrating a future GUI/desktop notification adapter.

Examples:

```bash
ai-hacking-agent recon schedule add --namespace AUTH_ID --target example.com \
  --authorization authorization.json --every-seconds 3600 \
  --allow-external-ct
ai-hacking-agent recon schedule list
ai-hacking-agent recon schedule enable SCHEDULE_UUID
ai-hacking-agent recon schedule run-due
ai-hacking-agent recon notifications --namespace AUTH_ID
ai-hacking-agent recon notifications --mark-delivered NOTIFICATION_UUID
```

Notification retention defaults to a dry-run. Applying cleanup deletes only
already-delivered notification envelopes older than the chosen retention
window. Pending notifications, asset snapshots, append-only asset change
events, findings, and audit events are preserved.

```bash
ai-hacking-agent recon retention --days 90
ai-hacking-agent recon retention --days 90 --apply
```

Provider pacing and the local outbox are not a substitute for upstream provider
quotas. They are conservative local coordination controls. The schedule runner
is an operator-invoked local primitive, not a production background scheduler.


## Local dashboard: read-only asset intelligence

The loopback-only dashboard now includes a namespace-scoped Recon Asset
Intelligence view. Enter the authorization ID or isolated program UUID to
inspect bounded asset snapshots, discovery/change timeline, provider cooldown
and circuit-breaker state, enabled schedules, and local notifications. The API
returns a privacy-minimized projection and never exposes authorization file
paths or raw notification payload JSON.

Start the dashboard with:

```bash
ai-hacking-agent dashboard --host 127.0.0.1 --port 8765
```

The page and API remain read-only: no scan, provider request, schedule change,
notification acknowledgement, or retention deletion can be initiated from the
browser. Use the CLI for explicit operator actions. Mutating browser controls
are deferred until a separate authenticated operator/session and CSRF design
is implemented.


## Persisted relationship edges

The asset graph also stores bounded lexical parent-candidate relationships when
both endpoint assets exist in the same authorization/program namespace. Edges
are namespaced and carry first-seen/last-observed timestamps. Unsupported
relationship types and missing endpoints are rejected or skipped; a lexical
relationship is only a naming hint, not proof of DNS delegation, control, or
reachability.

Inspect stored edges with:

```bash
ai-hacking-agent recon edges --namespace AUTHORIZATION_ID --limit 1000
```

The local dashboard includes a read-only relationship list alongside the asset
inventory and change timeline.
