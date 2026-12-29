### Universal Agent Engine

The durable specialist lifecycle runtime is available as a Python API:

```python
from pathlib import Path
from ai_hacking_agent.core.agent_engine import AgentEngine, AgentRunStore
from ai_hacking_agent.core.orchestrator import Orchestrator
from ai_hacking_agent.models import AuthorizationRecord

orchestrator = Orchestrator()
store = AgentRunStore(Path.home() / ".ai-hacking-agent" / "runs.db")
engine = AgentEngine(orchestrator, store)
authorization = AuthorizationRecord.from_dict({...})  # validated authorization record

result = engine.run("example.com", authorization, [
    {"id": "inventory", "agent": "passive-recon", "task": {"assets": ["example.com"]}},
    {"id": "review", "agent": "api-review", "task": {"spec": {}},
     "depends_on": ["inventory"]},
], timeout_seconds=900)
print(result)
```

Runs and lifecycle events are persisted in SQLite. Inspect a run with `store.get(run_id)` or recent runs with `store.list_runs()`. A pending run can be resumed with `engine.resume(run_id, target, authorization)`; authorization and target identity are rechecked. If a process stops after a step was claimed, the engine refuses automatic replay and returns `needs_reconciliation` to prevent duplicate side effects. Cancellation uses a caller-owned `threading.Event` and is checked between specialist calls. The deadline is also cooperative; adapters must enforce their own I/O timeouts.

The engine validates DAG dependencies before any execution, stops on blocked/error/rejected steps, skips dependants, enforces per-run step and time budgets, and emits structured lifecycle events through an optional callback. It does not call models automatically, invent plans, bypass tool approvals, or claim distributed execution.

### Passive Recon Intelligence Aggregator

The `recon-aggregate` specialist merges supplied asset inventories, CT exports,
DNS exports and generic observations into a deduplicated asset graph. It adds
stable asset identifiers, provenance and timestamps. Use the authorization-aware
orchestrator entry point or CLI so every discovered hostname is independently
checked against the active scope:

```bash
ai-hacking-agent recon aggregate \
  --authorization authorization.json \
  --target example.com \
  --input recon-export.json
```

New observations default to `unverified` and `authorized=false`. Only exact
scope matches become `in_scope`; exclusions always win. This aggregation is
offline and does not probe hosts. See [the aggregator guide](docs/PASSIVE_RECON_AGGREGATOR.md).

### Persistent Passive Recon Asset History

Every authorization-aware `recon aggregate` run now stores a namespaced asset
snapshot and tracks first discovery or material changes. Repeated identical
snapshots update last-observed timestamps without creating duplicate events.
Raw observation values (such as DNS TXT payloads) are omitted from historical
records. Normal runs use the authorization ID as namespace; isolated program
runs use the program UUID and their separate database.

```bash
ai-hacking-agent recon history --namespace AUTHORIZATION_ID --limit 500
ai-hacking-agent recon changes --namespace AUTHORIZATION_ID --limit 100
```

See [the asset history guide](docs/PASSIVE_RECON_AGGREGATOR.md).

### On-demand Passive Provider Collection

The `recon collect` workflow runs DNS, CT and RDAP providers only when their
individual external-disclosure flags are explicitly enabled. The authorized
root target is checked before any provider request, and all resulting assets
are independently scope-classified before persistence.

```bash
ai-hacking-agent recon collect --authorization authorization.json --target example.com \
  --allow-external-dns --dns-record-types A AAAA MX CAA \
  --allow-external-ct --allow-external-rdap
```

No provider runs by default. This is an on-demand sequential workflow, not a
background scheduler; discovered hostnames remain unverified until separately
checked against scope. See [the recon guide](docs/PASSIVE_RECON_AGGREGATOR.md).


### Scheduled Passive Recon Monitoring

Schedules are paused by default and require an explicit enable action. The local
runner re-reads and validates the authorization file before every due run; each
provider still requires its own consent flag. No background daemon or automatic
network activity is installed.

```bash
ai-hacking-agent recon schedule add --namespace AUTHORIZATION_ID --target example.com \
  --authorization authorization.json --every-seconds 3600 --allow-external-ct
ai-hacking-agent recon schedule enable SCHEDULE_UUID
ai-hacking-agent recon schedule run-due
ai-hacking-agent recon notifications --namespace AUTHORIZATION_ID
ai-hacking-agent recon retention --days 90
ai-hacking-agent recon retention --days 90 --apply
```

The local notification outbox tracks asset discoveries and changes. Retention
cleanup is dry-run by default and removes only old delivered notification
envelopes; append-only asset events, findings and audit history are retained.
See [the recon automation guide](docs/PASSIVE_RECON_AGGREGATOR.md).


### Local Operations Dashboard

Start the loopback-only dashboard (viewer mode by default):

~~~bash
ai-hacking-agent dashboard --host 127.0.0.1 --port 8765
~~~

It includes findings, agents, audit integrity, namespace-scoped Recon Asset
Intelligence, operator-reviewed ecosystem candidates, and Agent Engine run/step
status. The viewer API exposes finding metadata only. To enable local operator
actions, set a strong AHA_DASHBOARD_PASSWORD and AHA_DASHBOARD_ROLE=operator;
the authenticated operator UI can review redacted evidence, change finding
lifecycle status, enable/pause local recon schedules, acknowledge notifications,
and review ecosystem candidates. Mutations require CSRF protection and are
audited. The server still binds only to loopback; do not expose it through a
reverse proxy or public interface. See the dashboard guide (docs/DASHBOARD.md).


Inspect persisted asset graph relationships (only when both endpoints exist
inside the same authorization/program namespace):

```bash
ai-hacking-agent recon edges --namespace AUTHORIZATION_ID --limit 1000
```


### Offline OpenAPI Security Review

Review a parsed OpenAPI 3.0/3.1 JSON document without contacting the API:

```bash
ai-hacking-agent review-api openapi.json
```

The offline reviewer checks authentication declarations, security requirement references, insecure server/discovery URLs, URL query secret placement, deprecated OAuth grants, duplicate operation IDs, and basic endpoint/parameter metadata. It is specification triage only, not proof of a runtime vulnerability. See [the API review guide](docs/API_REVIEW.md).


### Web Response Security Review

Review a saved HTTP response snapshot offline:

```bash
ai-hacking-agent review-web response.json
```

The JSON object accepts `url`, `headers`, optional `status_code`, and optional `set_cookie` (an array of individual Set-Cookie lines). The review checks security-header presence and selected CSP/HSTS semantics, cookie flags and prefix invariants. Query strings are redacted from returned URLs, cookie values are never returned, and header/cookie inputs are bounded. It does not contact the target or prove runtime exploitability. See [the Web Response Review guide](docs/WEB_REVIEW.md) for input shape, checks and limitations.

The separate `live-web` specialist is authorization-gated and performs bounded HEAD-only checks on explicit paths. It rejects query-bearing URLs and ambiguous/unsafe path encodings before DNS resolution; it does not crawl, follow redirects, or read response bodies.


### Optional AI synthesis in specialist teamwork

The `team` workflow can request an independent AI synthesis after the deterministic
specialist and finding-review stages. It sends only bounded finding title, severity
and status metadata; evidence, descriptions and target values are excluded.

```bash
# Local-only AI review; requires an explicitly enabled local Ollama provider.
ai-hacking-agent team --authorization authorization.json --target example.com \
  --assignments assignments.json --ai-review

# Cloud metadata disclosure requires a separate explicit opt-in.
ai-hacking-agent team --authorization authorization.json --target example.com \
  --assignments assignments.json --ai-review --allow-cloud-disclosure
```

AI synthesis is advisory only: it cannot confirm findings, change status, or invoke
tools. Without `--ai-review`, no model request is made. Cloud providers remain
disabled until explicitly configured.


### Security, deployment and vulnerability data

- [Security audit and residual risks](docs/SECURITY_AUDIT.md)
- [Installation and deployment readiness](docs/DEPLOYMENT.md)
- [Local NVD, CISA KEV and FIRST EPSS database](docs/CVE_DATABASE.md)
- [AI providers, privacy routing and explicit fallback](docs/PROVIDERS.md)


### End-to-end program assessment

The program assessment workflow ties together authorization validation, recon aggregation and per-asset scope classification, isolated specialist execution, finding persistence and review, verification, a secret-redacted draft report, audit events and opaque cross-program duplicate indexing. It is offline-artifact-first; live testing and external provider collection require their separate explicit consent paths.

See [the end-to-end integration guide](docs/END_TO_END_INTEGRATION.md) for the complete sequence, supported boundaries and verification coverage.


### Governed ecosystem and integration discovery

- [Scheduled GitHub ecosystem discovery, scoring and notification inbox](docs/ECOSYSTEM_DISCOVERY.md)
- [Reviewed tool adapter registry and authorization binding](docs/TOOL_REGISTRY.md)
- [Offline MCP manifest review and sandboxed invocation](docs/MCP_INTEGRATION.md)
