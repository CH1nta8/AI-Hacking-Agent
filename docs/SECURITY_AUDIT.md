# Security audit and residual risk register

**Review date:** 2026-12-29  
**Scope:** Source-level review of authorization/scope gates, local storage,
provider adapters, dashboard routes, NVD feed mirror and automated tests.
This is not an external penetration test, formal certification, or proof that
every runtime configuration is secure.

## Overall assessment

The project has an authorization-first foundation and multiple fail-closed
controls. It is suitable for controlled local development and supervised
assessment workflows when configured as documented. It is **not approved for
public internet exposure or unattended production deployment**. The residual
risks below are material.

## Verified controls

- Authorization records are validated for required fields and time windows;
  specialist execution routes through the orchestrator scope gate. Explicit
  exclusions take precedence over in-scope rules. Scope rules are canonicalized
  before duplicate detection (including case, trailing-dot and IDNA equivalents),
  and target/rule input lengths are bounded.
- Scope-decision and specialist-execution audit events include the authorization
  ID and expiry for attribution while deliberately omitting the evidence
  reference and full authorization document.
- Parallel bounty programs use distinct UUID identities and per-program
  SQLite databases. Master catalog entries avoid copying raw evidence across
  program boundaries.
- Durable agent steps are checkpointed; ambiguous in-flight steps are not
  blindly replayed. Queue recovery requires explicit operator reconciliation.
- The dashboard binds only to loopback, validates Host/Origin, uses a password
  gate when configured, scrypt password verification, opaque in-memory
  sessions, throttling, HttpOnly/SameSite cookies, and CSRF-protected mutations.
- Dashboard mutations require the operator role, are limited to local lifecycle,
  schedule, notification and candidate-review actions, and append audit events.
  Evidence details are operator-only and secret-redacted.
- SQLite files are owner-restricted on POSIX where supported. The audit log is
  hash chained and has a verification command; this is tamper-evident, not
  tamper-proof.
- Cloud provider adapters enforce HTTPS and provider host allowlists. Providers
  are disabled by default. Sensitive AI teamwork synthesis is local-only unless
  a separate cloud-disclosure flag is supplied.
- NVD bulk feed sync requires explicit network opt-in, checks feed metadata
  before download, bounds compressed/expanded input, rejects redirects, and
  verifies official uncompressed size and SHA-256 before transactional upserts.
- Network-capable recon providers and active metadata checks require explicit
  consent and authorization/scope validation. The platform does not
  automatically exploit, persist, steal credentials, or exfiltrate data.

## Residual risks / not yet complete

| Area | Residual risk | Required before production |
|---|---|---|
| Authorization evidence and revocation | Authorization records remain operator-supplied. Canonical scope validation and expiry checks are enforced at each policy gate, but the evidence reference is not independently authenticated and there is no central trusted revocation authority. | Integrate a trusted program/organization verification source and durable, centrally enforced revocation before unattended use. |
| Dashboard identity | Shared password, one configured role, in-memory sessions; no per-user accounts or persistent revocation. | Per-user identity, durable revocation, audit attribution and recovery. |
| Dashboard transport | HTTP is supported only for loopback use; no public reverse-proxy deployment model. | Keep loopback-only or design and review a TLS deployment with trusted proxy rules. |
| Distributed execution | No distributed worker leases, multi-host queue ownership, or external tracing backend. | Add leases, ownership/idempotency, reconciliation UI and fault-injection tests. |
| AI providers | No automatic multi-model consensus or paid fallback; provider execution is opt-in. | Add explicit budgets and human-reviewed multi-model comparison if required. |
| Vulnerability intelligence | Local NVD mirror and CISA KEV sync exist; FIRST EPSS is on-demand for small CVE batches. Exact CPE 2.3 product/version matching now creates pending finding associations; only positively vulnerable, exact-version NVD CPE criteria are retained. Analyst review is required before acceptance. A platform CVSS estimate is clearly labeled provisional and is generated only when no exact CVE candidate exists. CVSS v4 scoring uses the Red Hat Product Security library and is covered by a reference-vector test. | Complete the dashboard workflow, scheduled feed freshness checks and independent validation of the full CPE matching lifecycle. |
| Assessment depth | Authenticated browser testing, deeper API business-logic analysis and safe exploit verification remain incomplete. | Add bounded, scope-gated workflows and independent safety review. |
| Scheduling | Local due-run scheduler exists; always-on service and distributed scheduling are not provided. | Package a supervised service with health monitoring and safe shutdown. |

## Authorization and scope hardening completed in this review

- Canonical duplicate detection prevents equivalent case/trailing-dot/IDNA
  scope rules from being represented as separate entries.
- Scope target and rule strings are length-bounded before URL/IDNA parsing.
- Every scope decision records the authorization ID and expiry, and specialist
  execution records the same attribution. Evidence references and authorization
  documents are intentionally not copied into audit messages.
- Exact exclusions continue to override all inclusions; wildcard rules match
  subdomains only, never the apex; malformed rules fail closed.
- Active HTTP and TCP agents require a successful authorization gate, validate
  the requested host against the normalized target, reject non-global DNS
  answers, pin connections to the selected resolved address, and do not follow
  redirects. These controls are covered by mocked regression tests.

These changes strengthen local policy enforcement but do not authenticate the
legal validity of user-supplied evidence or provide an organization-wide
revocation feed. Those remain explicit release blockers for unattended or
multi-tenant production deployment.


## CVE association workflow

The local NVD mirror retains only CPE entries marked vulnerable with an exact
version and no version-range qualifiers. Finding association requires an exact
CPE 2.3 string plus an evidence reference. Product-name similarity and finding
title similarity are never used. Matches are stored as pending candidates;
only an explicit analyst accept/reject decision changes their review state.
Official NVD record provenance and the CVSS metric source/type are retained
separately. If there is no exact CVE candidate, an optional supplied CVSS vector
may be scored as a provisional platform estimate; it is never labeled official.

For an isolated findings database, use:

```bash
ai-hacking-agent vulnerability associate-suggest \
  --findings-db /path/to/program/agent.sqlite3 \
  --finding-id FINDING_UUID \
  --cpe 'cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*' \
  --evidence-reference 'evidence://inventory/component-1'

ai-hacking-agent vulnerability associate-review \
  --findings-db /path/to/program/agent.sqlite3 \
  --association-id ASSOCIATION_UUID --decision accepted \
  --actor analyst --reason 'Exact product and version confirmed from evidence'
```

The vulnerability mirror is local; candidate generation does not transmit
finding content or target details to NVD. The evidence reference should point
to operator-controlled evidence and must not contain credentials or secrets.

## Deployment guardrails

1. Bind the dashboard to 127.0.0.1; do not publish it or place it behind an
   unreviewed reverse proxy.
2. Keep the dashboard role at viewer unless an operator needs mutation access.
   Use a unique password of at least 12 characters.
3. Keep provider credentials in environment variables or a secret manager;
   never commit them to Git or include them in task payloads.
4. Back up the main database, per-program databases and agent checkpoints
   before upgrades. Restrict filesystem access to the service account.
5. Run tests and the local doctor command after installation. Validate each
   authorization record and target scope before network-capable workflows.
6. Run the first NVD import only with explicit network opt-in and sufficient
   disk space. Check feed sync timestamps before treating local data as current.
7. Treat AI output, scanner observations, CPE overlaps and vulnerability
   matches as leads for human review—not confirmed vulnerabilities.

## Verification evidence

The CI workflow runs the automated test suite on Python 3.10, 3.11 and 3.12.
Check the latest GitHub Actions run before release. Automated tests use mocked
providers and fixture data; they do not validate real provider credentials, a
full NVD import, or live target behavior.


## AI provider privacy and disclosure gate

All model requests are local-only by default, even for non-sensitive tasks. A cloud provider can be selected for a request only when the caller explicitly sets `allow_cloud_disclosure=True` (CLI: `--allow-cloud-disclosure`). Sensitive tasks and `prefer_local` requests remain local-only even when that flag is present. Provider enablement is a separate explicit opt-in through `AHA_ENABLED_PROVIDERS`; credentials are read from provider-specific environment variables. The provider catalog reports configured enablement and credential presence without exposing secret values. No automatic provider retries or paid usage occur.

CLI examples:

```bash
# Inspect configured providers and current opt-in state
ai-hacking-agent providers list

# Local-only route preview (default)
ai-hacking-agent providers route --task-type general

# Cloud route preview requires explicit disclosure consent
ai-hacking-agent providers route --task-type general --allow-cloud-disclosure

# Cloud model request requires both provider enablement/credentials and per-request consent
ai-hacking-agent ask --task-type general --message 'Summarize this public advisory' --allow-cloud-disclosure
```


## MCP server and tool execution controls

MCP manifest import is offline and never installs or starts a server. Entries
remain pending until a reviewer records an approval decision and reason; each
tool invocation also requires a separate per-run approval. The current runtime
accepts only digest-pinned, pre-pulled Docker images and applies network-none,
read-only-root, non-root, dropped-capability, no-new-privileges and resource
limits. Manifest environment values are disabled until a dedicated secret
manager exists. Invocation attempts, including rejected attempts, are audited.
See `docs/MCP_SECURITY.md` for the detailed lifecycle and limitations.
