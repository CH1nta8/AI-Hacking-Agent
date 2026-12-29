# Operations guide

## Local setup

Use Python 3.10+. On macOS, install a current Python 3 release and verify with \`python3 --version\`.

\`\`\`bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e ".[dev]"
pytest -q
ai-hacking-agent status
\`\`\`

## Data and audit

SQLite is stored at \`~/.ai-hacking-agent/agent.db\` by default. Set \`AHA_DATABASE_PATH\` to change it. On POSIX systems, database/WAL/SHM files are restricted to owner read/write where supported. Back up the database before upgrades.

Audit events are linked by a SHA-256 hash chain. Run \`ai-hacking-agent audit --verify\` to detect accidental or unsophisticated modification. This is tamper-evident, not tamper-proof: an administrator who can rewrite the entire database can rebuild the chain. Export checkpoints to separately controlled storage for stronger assurance.

## Offline assessment agents

- \`passive-recon\`: normalizes and classifies user-supplied host/IP inventory. It does not query DNS, CT logs or WHOIS.
- \`code-review\`: reads bounded local source files and applies heuristic checks; it does not execute code.
- \`api-review\`: checks a supplied OpenAPI document.
- \`web-review\`: reviews supplied HTTP response headers/cookies offline.
- \`network-review\`: reviews supplied Nmap XML; it does not scan.
- \`mobile-review\`: reviews textual AndroidManifest.xml; binary APK/DEX analysis is not implemented.
- \`cloud-review\`: scans supplied Terraform/Kubernetes text for selected risky patterns; it does not connect to a cloud account.

These agents are heuristic and require human validation. They do not constitute comprehensive penetration testing.

## Offline Android APK review

Run `ai-hacking-agent review-mobile app.apk` to review a local APK, or pass an extracted UTF-8 manifest XML file. The agent applies strict archive-entry, total-uncompressed-size, compression-ratio and DEX budgets; parses Android binary XML manifests; checks selected permissions, exported components, debuggable/backup/cleartext settings and text/binary network security configuration; and inspects bounded DEX string tables for heuristic WebView/TLS/secret indicators. It does not extract files, install or execute the APK, contact the network, validate APK signatures, analyze DEX control flow or inspect native code. Treat all results as triage leads.

## Passive recon input

The `inventory` command accepts JSON with `assets`, `observations`, `certificate_transparency` and `dns_records` arrays. CT entries follow the common `name_value` / `entry_timestamp` export shape; DNS records use `name`, `type`, `value`, optional `source`, `observed_at` and `confidence`. Timestamps must include a timezone. Data is parsed locally; no passive-intelligence provider is contacted. Source confidence is provenance metadata, not a vulnerability score.

## Live web metadata check

The \`live-web\` agent is available only through the authorization-gated \`run\` command. It sends HEAD requests to at most ten caller-supplied paths on an exact scope-checked hostname, allows standard HTTP/HTTPS ports only, pins a DNS-resolved globally routable address, rejects private/non-public resolutions, reads no response bodies, and never follows redirects. It does not crawl or guess paths. It does not crawl, fuzz, authenticate, exploit, or perform comprehensive API testing. Use only with explicit written authorization.

Example task JSON:
\`\`\`json
{"url":"https://app.example.com/","target":"app.example.com","paths":["/","/health","/api/status"]}
\`\`\`
Run it with \`ai-hacking-agent run --authorization authorization.json --target app.example.com --agent live-web --task head-task.json\`.

Run with `ai-hacking-agent run --authorization authorization.json --target api.example.com --agent live-api --task live-api.json`. The task contains `base_url` and a parsed OpenAPI `spec`; no credentials or request bodies are accepted.\n\n## Collaboration and parallel programs

\`team\` runs a bounded list of specialist tasks sequentially; each task independently passes the authorization/scope gate. \`parallel\` runs up to five program jobs concurrently, each with a unique UUID program ID and dedicated SQLite database. Program jobs must carry their own AuthorizationRecord. These are orchestration foundations, not autonomous agent-to-agent reasoning or a production-grade distributed scheduler.

## Bounded network reachability

The `network-probe` agent validates host/IP syntax, caps DNS answers at 32, connects to the selected numeric public IP (not a second hostname lookup), deduplicates ports and accepts at most eight unique allowlisted ports. It accepts a JSON task such as `{"ports":[80,443]}`. It checks at most eight allowlisted ports, uses a 1.5-second per-port timeout, rejects private/non-public DNS results and records network activity in the audit event. This is not a full port scan, service fingerprint or vulnerability test.

## Dashboard

Run \`ai-hacking-agent dashboard\` and open \`http://127.0.0.1:8765\`. The dashboard binds only to loopback. It is read-only for anonymous users and viewers; password-authenticated operators can use the bounded, CSRF-protected, audited local actions documented in DASHBOARD.md. Do not expose it through a reverse proxy or public interface.

## Providers

Provider configuration is disabled by default. Credentials belong in local environment variables or a secret manager, never source control. Real provider credentials/runtime are not part of CI tests.

## Authorization and scope

Use \`ai-hacking-agent auth validate --authorization authorization.json\` and \`ai-hacking-agent scope check --authorization authorization.json --target app.example.com\`. Exact host entries match only that host. Explicit \`*.example.com\` matches subdomains but not the apex. Exclusions always win. Authorization evidence is user-supplied and is not independently authenticated by this tool.

## Optional Hermes bridge

Hermes is not started automatically. Review a bridge shim and configure its absolute executable as a JSON array, for example:

```bash
export AHA_ENABLE_HERMES=1
export AHA_HERMES_BRIDGE_COMMAND='["/absolute/path/to/hermes-bridge"]'
ai-hacking-agent hermes status
```

The shim reads one UTF-8 JSON object from stdin:
`{"protocol":"json-stdin-stdout-v1","task":{...}}`
and writes one JSON object to stdout with a `status` of `completed`, `rejected`, `blocked`, or `error`. Do not put credentials in the task. The process is launched without a shell, with a minimal environment, a 45-second default timeout, a 128 KB input limit and a 1 MB output limit. This is a bridge contract, not a claim of native Hermes CLI compatibility.

## Tool and MCP governance

Tool adapters must be implemented and registered explicitly in code. Catalog approval and explicit per-run approval are both required. Any network-capable adapter must require and receive an allowed authorization scope decision. Per-tool rate limits and JSON payload limits are enforced centrally.

Validate an MCP manifest with:

```bash
ai-hacking-agent mcp validate --manifest mcp-servers.json
```

The current catalog accepts stdio definitions only. Use `mcp import` to persist definitions as pending review entries, `mcp list` to inspect them, and `mcp review` to record an approval/rejection with reviewer and reason. A configuration change resets prior approval to pending. Validation and import do not install packages, launch servers, read secret values from the environment, or execute MCP tools. The optional `mcp call` path is limited to digest-pinned, pre-pulled Docker images. It uses `--network=none`, a read-only root filesystem, no host mounts, dropped capabilities, no-new-privileges, bounded memory/CPU/PIDs, no injected environment values, and a per-run approval flag. No image is pulled automatically. Network-capable MCP execution and host-process stdio execution remain disabled; networked tools must use separately reviewed native adapters with scope enforcement.


## Optional AI-assisted team synthesis

The `team --ai-review` option adds an advisory AI review after specialist execution.
It sends only finding title, severity and status; evidence, descriptions and target
values are excluded. Local-only routing is enforced by default and requires an
explicitly enabled Ollama provider. Sending this metadata to a cloud provider
requires the separate `--allow-cloud-disclosure` flag and an enabled provider with
credentials. No AI request occurs unless `--ai-review` is present. AI output never
changes finding status or triggers tools.


## Vulnerability intelligence sync

~~~bash
ai-hacking-agent vulnerability sync-nvd --allow-network
ai-hacking-agent vulnerability sync-kev --allow-network
ai-hacking-agent vulnerability lookup-epss CVE-2026-12345 --allow-network
ai-hacking-agent vulnerability db-status
ai-hacking-agent vulnerability search CVE-2026-12345
~~~

NVD and CISA feed imports are explicit network actions. FIRST EPSS is queried
only for supplied CVE IDs; it receives no targets, evidence, findings or
inventories. See CVE_DATABASE.md for provenance and limits.


## CVSS scoring

The offline scorer accepts complete CVSS v3.1 and v4.0 vectors:

~~~bash
ai-hacking-agent vulnerability score --vector 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'
ai-hacking-agent vulnerability score --vector 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:N'
~~~

Scores are calculated from the supplied vector. They are not automatically
verified against an official CVE record and do not represent environment-specific
business risk or exploitation probability.


### MCP server governance commands

~~~bash
ai-hacking-agent mcp validate --manifest mcp-servers.json
ai-hacking-agent mcp import --manifest mcp-servers.json
ai-hacking-agent mcp list
ai-hacking-agent mcp review local-review --decision approved \\
  --actor security-reviewer --reason 'Manifest and provenance reviewed'
~~~

A repository discovered through the ecosystem monitor must first be reviewed
and approved in the discovery catalog. A code adapter registered from that
repository then starts unapproved and needs a separate adapter code review and
per-run approval. Repository approval never installs or executes its source.


### Sandboxed offline MCP invocation

A manifest may include a digest-pinned image:

~~~json
{
  "servers": [{
    "name": "local-review",
    "transport": "stdio",
    "command": "python",
    "args": ["-m", "review_server"],
    "env": {},
    "image": "registry.example/review-server@sha256:REPLACE_WITH_64_HEX_DIGEST"
  }]
}
~~~

The image must already exist locally; the runtime uses `--pull=never` and
starts no container until the server is approved and a user explicitly runs:

~~~bash
ai-hacking-agent mcp call local-review list_findings \\
  --arguments '{"limit":10}' --approve-run
~~~

The runtime performs MCP initialize, tools/list, tools/call and shutdown over
stdio Content-Length frames. It refuses tools not advertised by that server.
No host files, network, environment secrets or Docker socket are mounted into
the container. This sandbox is an isolation boundary, not a proof that a
third-party image is trustworthy; image provenance and digest must still be
reviewed before approval.


## Ecosystem discovery and intelligence enrichment

The scheduled GitHub watchlist covers AI agents/models, MCP servers, Kali and
security tools, bug-bounty automation, vulnerability research/advisories,
frameworks, methodologies and datasets. For a bounded subset of each query it
collects repository metadata, latest release, GitHub community health, public
security-advisory availability and dependency SBOM availability. Unavailable
security or dependency endpoints are recorded as unknown—not as zero findings.

The evaluator combines license, maintenance, archive state, adoption, release,
community, published advisory and SBOM signals. Its score is a triage heuristic,
not a security certification. New and materially changed repositories are
reported in a human-readable Markdown artifact; changes reset prior review to
pending. No repository is cloned, installed or executed. Integration still
requires discovery approval, adapter code review and per-run approval.


### Durable agent worker recovery

Agent execution steps use SQLite leases with worker IDs, random fencing tokens,
lease expiry and heartbeats. A concurrent resume cannot steal an active lease.
Expired work is never replayed automatically because external side effects may
already have occurred. Operators must inspect and explicitly reconcile the step:

~~~bash
ai-hacking-agent engine reconcile RUN_ID ASSIGNMENT_ID \\
  --decision retry --actor operator \\
  --reason 'Confirmed the previous worker stopped and side effects were checked'
~~~

Other supported decisions are `mark_completed` and `mark_failed`. Reconciliation
is rejected while the previous worker lease is still active. The operator
choice is persisted in the run event history.


## Database backup and restore

The `backup` command uses SQLite's online backup API to create a consistent
snapshot, verifies integrity and applies private file permissions. It works
for the master registry, per-program databases, agent run checkpoints and
per-program queue databases:

~~~bash
ai-hacking-agent backup create --source /path/to/agent.sqlite3 \\
  --destination /secure/backups/agent-2026-12-29.sqlite3
ai-hacking-agent backup verify --source /secure/backups/agent-2026-12-29.sqlite3
~~~

Restore is deliberately offline-only. Stop every process using the target
first; the command creates a pre-restore backup before replacing the database:

~~~bash
ai-hacking-agent backup restore --source /secure/backups/agent-2026-12-29.sqlite3 \\
  --destination /path/to/agent.sqlite3 --confirm-offline
~~~

SQLite worker leases support multiple local processes sharing the same local
SQLite database. They are not a cross-host consensus backend: do not place
SQLite WAL databases on generic network filesystems. Cross-host workers need a
shared transactional database backend (for example PostgreSQL) before that
deployment mode can be considered supported.
