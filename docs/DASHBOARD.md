# Local Operations Dashboard

The dashboard is a local, loopback-only, read-only web interface for reviewing
security findings, agent registrations, audit-chain integrity, recon asset
intelligence, and open-source ecosystem discovery metadata.

## Start

```bash
ai-hacking-agent dashboard --host 127.0.0.1 --port 8765
```

Open `http://127.0.0.1:8765` on the same machine. The dashboard refuses
non-loopback bind addresses. It supports IPv4 loopback and IPv6 loopback.
The server uses no external frontend CDN or third-party scripts.

## Views

- **Findings:** filter stored findings by title/target and status.
- **Agents:** inspect registered specialist agents.
- **Audit:** inspect recent audit events and verify the local hash chain.
- **Recon Asset Intelligence:** select an existing authorization ID or isolated
  program UUID; inspect asset scope classifications, timestamps, change events,
  provider cooldown/circuit-breaker status, schedules, and notification history.
- **Ecosystem Discovery:** inspect repository candidates and their review state,
  plus recent metadata changes. Candidates are not automatically approved,
  cloned, installed, or executed.

Recon namespace suggestions come from local asset/schedule/notification tables.
A namespace is a storage selector only; it does not grant authorization.

## Operator and mutation boundary

The dashboard is read-only for anonymous users and authenticated viewers.
Authenticated operators may use a bounded set of local workflow actions:
change finding lifecycle status, enable or pause an existing recon schedule,
acknowledge notification envelopes, and review ecosystem candidates.

All mutations require a password-authenticated operator session, same-origin
request validation, and a per-session CSRF token. Each mutation is audited.
Recon schedule and notification updates are constrained by the selected
authorization/program namespace in the SQL update predicate. Invalid or unknown
IDs fail closed.

No dashboard action starts a scan, calls an external provider, executes an
exploit, installs a tool, or deletes findings. Recon schedules run only through
the separate scheduler and re-read authorization and provider consent before
each due run.

## API

- `GET /api/findings` (metadata-only; no descriptions or evidence blobs)
- `GET /api/engine/runs` (bounded run/step metadata; no task or result payloads)
- `GET /api/agents`
- `GET /api/audit`
- `GET /api/audit/verify`
- `GET /api/recon/namespaces`
- `GET /api/recon?namespace=AUTHORIZATION_ID`
- `GET /api/ecosystem`
- `POST /api/auth/login` and `POST /api/auth/logout` (same-origin; logout is CSRF-protected)
- Operator-only, CSRF-protected `POST /api/findings/status`, `/api/recon/schedule`,
  `/api/recon/notifications/deliver`, and `/api/ecosystem/review`

Recon responses are namespace-scoped and bounded. They omit authorization file
paths and raw notification payload JSON. Ecosystem responses expose only a
minimal projection of candidate metadata and review state, not full imported
metadata or evaluation internals.

The handler also validates the `Host` header against loopback aliases and rejects mismatched browser `Origin` headers to reduce DNS-rebinding and cross-origin access risks. This is defense in depth, not user authentication.

Responses include `Cache-Control: no-store`, `X-Content-Type-Options`,
`X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`,
`Cross-Origin-Resource-Policy`, and a restrictive Content Security Policy.

## Data location and privacy

The dashboard's findings API exposes metadata only: title, target, severity, status, timestamps, and evidence count. It never returns finding descriptions or raw evidence. Full evidence review remains a local CLI/database workflow until authenticated operator sessions are available.

The dashboard also includes a read-only Agent Engine run/step monitor with a payload-free lifecycle timeline. It reads the separate run store in SQLite read-only mode.

The Recon section includes a bounded SVG relationship graph (up to 60 assets and 100 stored edges). Nodes are keyboard-selectable and use distinct scope-state colors; selecting a node shows its metadata. The graph is a visualization of stored candidate relationships, not proof of a technical relationship.

The dashboard reads the same local SQLite database selected by
`AHA_DATABASE_PATH` (or the default private data directory). It does not send
database contents to a remote service. Keep the host machine and local user
account secure; loopback binding is not a substitute for OS account security.

## Validation

Automated tests cover loopback binding, port validation, namespace isolation,
bounded data projections, read-only HTTP methods, required namespace handling,
security response headers, the ecosystem review projection, metadata-only finding responses, and the bounded interactive SVG graph.

Real browser/manual workflow testing is deferred until the complete application
GUI is ready.


### Findings privacy boundary

The unauthenticated loopback dashboard exposes finding metadata only (title, target, severity, status, timestamps, and evidence count). Raw evidence and descriptions are deliberately excluded from the dashboard API. Use the local CLI/database workflow for full evidence review until authenticated operator sessions and per-user authorization are implemented.


## Agent Engine monitor

The dashboard reads the durable `agent-runs.db` store in SQLite read-only mode. It shows up to 50 recent runs and up to 12 step metadata rows per run. Task JSON, result JSON, plan payloads, authorization identifiers, and event payloads are not exposed. A bounded lifecycle timeline includes only event names and timestamps. If the run database does not exist or cannot be read, the endpoint returns an unavailable/empty projection without creating or modifying the store.


## Dashboard experience

The dashboard uses a responsive, dependency-free interface with a sticky section
navigation bar, compact security overview metrics, responsive program/run cards,
accessible focus states, reduced-motion support, and a visible last-refresh time.
It remains a loopback-only, read-only operations console; the visual refresh does
not introduce browser-side scan execution or mutation endpoints.

The dashboard sections are Overview, Findings, Bug Bounty Programs, Agent Engine
Runs, Registered Agents/Audit, Ecosystem Discovery, and Recon Asset Intelligence.
All user-controlled and API-derived text is inserted through DOM text APIs rather
than interpreted as HTML. No third-party frontend CDN or remote script is loaded.

## Program-specific findings explorer

The Bug Bounty section includes a program selector and findings explorer.
`GET /api/bug-bounty/findings?program_id=<UUID>` first confirms the UUID exists
in the metadata-only master catalog, then opens only that program's `agent.sqlite3`
database in SQLite read-only mode. It returns up to 500 finding metadata rows and
severity/status counts. Descriptions, evidence JSON, authorization records, and
other programs' findings are never returned. Unknown or malformed identifiers
fail closed. Status changes and evidence review remain unavailable until
authenticated operator sessions and per-program authorization are implemented.


## Findings analytics and metadata filters

The program findings explorer includes per-program severity and status aggregates,
a compact severity distribution, and client-side filters for severity, status,
title, and target. The metadata disclosure expands only finding ID, creation and
update timestamps, and evidence count. It does not reveal finding descriptions,
evidence contents, authorization material, or other programs' records. All values
are rendered as text nodes; the explorer remains read-only.


## Optional dashboard authentication

Set `AHA_DASHBOARD_PASSWORD` to a password of at least 12 characters before
starting the dashboard to require sign-in for all dashboard data APIs. The
login screen remains local; the password is never returned by an API. Sessions
are held in memory, use random opaque HttpOnly/SameSite=Strict cookies, expire
after eight hours by default, and are invalidated on server restart. Login
attempts are throttled per loopback client. Logout requires a per-session CSRF
token and same-origin POST request. Set `AHA_DASHBOARD_ROLE=viewer` (default)
or `operator`; role checks are available for future operator-only actions.
The dashboard currently exposes no mutating operations, so the operator role
does not grant scan or finding-management capabilities.

If no password is configured, the dashboard preserves its existing loopback-only,
read-only metadata mode. This is not a substitute for operating-system account
security or a TLS reverse proxy for remote access; remote binding remains
prohibited.


Successful dashboard sign-ins and sign-outs append metadata-only events to the
existing tamper-evident local audit chain. No password, cookie, CSRF token, or
request payload is written to the audit record. Failed login attempts are
throttled but are not individually persisted, avoiding an unauthenticated audit
log amplification path.


## Authenticated operator actions

Set a strong local dashboard password and explicitly grant the operator role:

```bash
export AHA_DASHBOARD_PASSWORD='use-a-long-unique-local-password'
export AHA_DASHBOARD_ROLE=operator
ai-hacking-agent dashboard --host 127.0.0.1 --port 8765
```

The default role is `viewer`. Only an authenticated `operator` session with
a valid CSRF token can change finding lifecycle status, enable/disable local
recon schedules, acknowledge notification envelopes, or review ecosystem
candidates. Recon schedule and notification mutations require the currently
selected namespace and include it in the database update predicate, preventing
an operator action for one program from modifying another program's records.
These mutations are local-only, bounded, audited, and still obey the underlying
lifecycle validation. No dashboard endpoint starts a scan or
initiates external network activity. Use `AHA_DASHBOARD_ROLE=viewer` for
read-only access.


Authenticated operators can select **Review evidence** on a finding row. The
detail endpoint is unavailable to viewers, requires an operator session, and
returns bounded, secret-redacted descriptions/evidence. Lifecycle changes remain
separate and are validated by the database transition policy. The detail view is
for human inspection; it does not automatically confirm a finding.
