# AI Hacking Agent

Authorization-first modular security assessment assistant for assets you own or are explicitly authorized to assess.

## Current state

This repository is an **early integrated MVP**, not a complete autonomous penetration-testing platform or production-ready service.

Implemented:
- Time-bounded authorization records, explicit exact/wildcard scope rules, exclusions, fail-closed checks and audit events.
- SQLite findings lifecycle, deduplication, evidence storage, private local database files and a verifiable SHA-256 audit chain.
- Specialist agents for provenance-aware passive inventory, imported Certificate Transparency and DNS observations, local source-code heuristics, OpenAPI specification review, HTTP response snapshot review, Nmap XML review, Android APK archive, binary/text manifest and bounded DEX string triage, Terraform/Kubernetes and imported cloud posture review, normalized Active Directory posture review, and wireless configuration review.
- An opt-in, authorization-gated CT intelligence agent that collects bounded crt.sh certificate metadata and unverified DNS names without probing discovered hosts.\n- An opt-in, authorization-gated RDAP intelligence agent that extracts privacy-minimized registrar, nameserver, status, DNSSEC and registration lifecycle metadata.\n- A bounded live-api agent deriving at most ten static GET/HEAD routes from OpenAPI and performing HEAD-only checks (parameterized routes skipped); plus a bounded live-web metadata agent that performs up to ten scope-gated HTTP HEAD requests to caller-supplied paths on an exact authorized hostname, plus a bounded TCP reachability agent limited to eight allowlisted ports on a globally routable target.
- Policy-gated specialist teamwork with a final findings-completeness review.
- Bounded parallel bug-bounty program jobs with distinct UUID namespaces and per-program SQLite databases.
- Read-only loopback dashboard for findings, registered agents and audit events.
- Markdown report generation, finding completeness review, evidence-quality verification/false-positive triage, CLI workflows and read-only GitHub project discovery.
- Disabled-by-default explicit provider clients for OpenAI, Anthropic, Gemini, DeepSeek and local Ollama.
- Optional Hermes runtime bridge with explicit opt-in, no-shell process launch, bounded JSON I/O and a reviewed shim contract.
- Governed tool adapter registry with manual approval, per-run approval, scope gates for network tools, input/output budgets and rate limits.
- Offline MCP stdio manifest catalog with manual review status; it never installs, starts or executes servers.

## Install

Requires Python 3.10 or newer.

\`\`\`bash
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e ".[dev]"
pytest -q
ai-hacking-agent doctor
ai-hacking-agent status
ai-hacking-agent auth validate --authorization authorization.json
ai-hacking-agent scope check --authorization authorization.json --target api.example.com
\`\`\`

## CLI

\`\`\`bash
ai-hacking-agent status
ai-hacking-agent review-code ./src/example.py
ai-hacking-agent review-api openapi.json
ai-hacking-agent review-web response-snapshot.json\nai-hacking-agent review-network nmap-export.xml
ai-hacking-agent review-mobile app.apk\nai-hacking-agent review-cloud infrastructure.tf\nai-hacking-agent review-ad ad-posture.json\nai-hacking-agent review-wireless wifi-export.json
ai-hacking-agent inventory assets.json
ai-hacking-agent run --authorization authorization.json --target example.com --agent web-review --task web-response.json
ai-hacking-agent run --authorization authorization.json --target app.example.com --agent live-web --task live-head.json\nai-hacking-agent run --authorization authorization.json --target api.example.com --agent live-api --task live-api.json
ai-hacking-agent run --authorization authorization.json --target app.example.com --agent network-probe --task ports.json
ai-hacking-agent team --authorization authorization.json --target example.com --assignments team.json
ai-hacking-agent parallel parallel-programs.json --workers 3
ai-hacking-agent dashboard
ai-hacking-agent findings list
ai-hacking-agent findings review
ai-hacking-agent findings export --output report.md --program "Authorized Program"
ai-hacking-agent findings update FINDING_ID --status triaged
ai-hacking-agent audit --verify
ai-hacking-agent ask --message "Explain this security finding" --task-type general
ai-hacking-agent discover --query "AI security agents" --limit 10 --save
ai-hacking-agent discovery list --status pending
\`\`\`

### Passive recon data formats

The \`passive-recon\` inventory accepts simple hostname/IP strings plus structured observations. Structured entries can carry \`source\`, timezone-aware \`observed_at\`, and \`confidence\` (0–1). It can ingest exported CT names and DNS records without contacting those services:

\`\`\`json
{
  "assets": ["api.example.com"],
  "observations": [
    {"asset": "api.example.com", "source": "approved-asset-export",
     "observed_at": "2026-12-20T10:00:00Z", "confidence": 0.95}
  ],
  "certificate_transparency": [
    {"name_value": "*.example.com\\nadmin.example.com",
     "entry_timestamp": "2026-12-22T12:00:00Z"}
  ],
  "dns_records": [
    {"name": "api.example.com", "type": "CNAME", "value": "edge.example.net",
     "source": "dns-export", "confidence": 0.9}
  ]
}
\`\`\`

The output merges duplicate assets, retains source/provenance observations, first/last-seen timestamps, confidence and relationship hints. CT/DNS exports are inputs only; this agent does not query DNS, CT, WHOIS/RDAP or target infrastructure. Parent-domain candidates are lexical hints, not proof of ownership.

### Live web metadata check

The \`live-web\` specialist sends HEAD requests to at most ten caller-supplied paths. Its task file contains:

\`\`\`json
{"url":"https://app.example.com/","target":"app.example.com","paths":["/","/health","/api/status"]}
\`\`\`

The target must be the exact hostname already approved by the scope gate. Only standard HTTP/HTTPS ports are supported. DNS answers must all be globally routable; the selected address is pinned for the request. Redirects are not followed and response bodies are not read. This is not crawling, API fuzzing, authentication testing or a penetration test. Use only with explicit written authorization.

### Live API metadata assessment\n\nThe `live-api` agent accepts a parsed OpenAPI JSON document and a `base_url` on the exact scope-approved hostname. It selects at most ten static routes declared as GET/HEAD, sends HEAD only, skips parameterized routes, reads no bodies, follows no redirects, uses public-DNS pinning and standard-port restrictions, and sends no credentials or parameter values. The task JSON contains `base_url` and `spec`. It does not test authentication, BOLA/BFLA, input validation or business logic.\n\n### Bounded network reachability

The `review-network` command reviews a supplied Nmap XML export offline, validates the Nmap root and IP addresses, skips hosts marked down, and caps host/port counts. It reports selected service hints but cannot prove internet exposure or exploitability.\n\nThe `network-probe` agent performs TCP handshakes only, on at most eight reviewed ports (22, 53, 80, 443, 445, 3389, 5432, 6379, 8080, 8443, 9200 and 27017). It sends no application payloads or banners and accepts only globally routable DNS results. Example task: `{"ports":[80,443,8443]}`. It is not a full port scanner or service enumerator.

### Offline Android APK review

The `mobile-review` agent accepts a local APK path or a textual Android manifest. The offline CLI is `ai-hacking-agent review-mobile app.apk` (or an extracted UTF-8 `AndroidManifest.xml`). APK review validates ZIP entry paths, duplicate names, encryption flags, archive entry/size/compression budgets, parses text or Android binary XML manifests, inspects selected manifest permissions/components/network-security settings, and scans bounded DEX string tables for review indicators. It does not extract files to disk, install or execute the APK, contact the network, inspect DEX control flow, verify signatures, or audit native code. DEX indicators and permission/component findings are heuristic; they require manual review.

### Offline web response review

Provide a JSON snapshot; this command sends no HTTP request:

\`\`\`json
{
  "url": "https://example.com/",
  "status_code": 200,
  "headers": {
    "Content-Type": "text/html",
    "X-Content-Type-Options": "nosniff"
  },
  "set_cookie": ["session=redacted; Path=/; Secure; HttpOnly; SameSite=Lax"]
}
\`\`\`

The reviewer checks HSTS (HTTPS only), CSP, MIME sniffing protection, clickjacking protections, Referrer-Policy, Permissions-Policy and cookie attributes. It deliberately stores only cookie names and attribute-presence evidence, never cookie values.

### Team and parallel programs

Team assignments are a JSON list of \`{"agent":"api-review","task":{"spec":{...}}}\` objects. Each specialist passes the authorization/scope gate; the team stops if a scope check is blocked. The final review checks finding completeness, not exploitability.

Parallel input is a JSON list. Every job must include a unique UUID \`program_id\`, a program name, a complete authorization object, target, agent and task. Each program receives a separate SQLite database. Execution is bounded to 20 jobs and at most five workers. This is a local bounded runner, not a durable distributed scheduler.

### Dashboard

Run \`ai-hacking-agent dashboard\` and open \`http://127.0.0.1:8765\`. It is read-only and binds to loopback only; it does not start scans or expose remote access.

## Authorization and scope

Authorization JSON must match AuthorizationRecord fields, including a written-authorization reference, explicit targets and timezone-aware start/expiry timestamps. Base domains do not implicitly include subdomains: add explicit wildcard entries such as \`*.example.com\` when authorized. Exclusions always win. Authorization evidence is user-supplied and is not independently authenticated. The legacy \`check-scope\` command is diagnostic only; its \`--authorized\` flag is not proof of permission.

## Ecosystem discovery

Discovery uses read-only GitHub repository metadata. Add or edit queries in \`config/discovery_watchlist.json\`. Candidates are scored with conservative, explainable metadata heuristics and stored locally; score is not a security audit. Approval is a human catalog decision only: it never clones, installs or executes a project.

## Provider setup

Providers are disabled by default. Enable only the provider you intend to use:

\`\`\`bash
export AHA_ENABLED_PROVIDERS=ollama
# or: export AHA_ENABLED_PROVIDERS=openai
export OPENAI_API_KEY="your-key-in-your-local-shell"
ai-hacking-agent ask --message "Explain this security finding" --task-type general
\`\`\`

For local-only analysis, configure Ollama and use \`--local\` or \`--sensitive\`. Never paste API keys into chat or commit them to Git. Real provider credentials and a running Ollama service are not validated by the unit-test suite.

## Safety and limitations

Only assess systems you own or are explicitly authorized to assess. Most specialists operate on local files or supplied snapshots. The one live-web agent performs only the bounded HEAD check described above. The TCP reachability agent makes only the explicitly requested bounded connection attempts; the Nmap XML reviewer does not scan. Mobile review parses APK ZIP metadata, Android binary/text manifests and bounded DEX string constants without installing or executing apps. Cloud review does not connect to cloud accounts. GitHub discovery retrieves metadata only. Explicitly invoked AI provider requests use network access. Findings are heuristic and require evidence, context-aware validation and human approval before submission. Never commit secrets or include credentials/personal data in reports.

## Configuration

\`AHA_DATABASE_PATH\` overrides the default database path (\`~/.ai-hacking-agent/agent.db\`). See docs/ARCHITECTURE.md, docs/OPERATIONS.md and docs/ROADMAP.md.

 
### Offline cloud posture review

Run `ai-hacking-agent review-cloud infrastructure.tf` for Terraform/Kubernetes text or a normalized cloud posture JSON export. JSON may contain a top-level `resources` list with `type` and `configuration` fields. Selected checks cover public storage/firewall/database exposure, wildcard IAM actions, encryption, logging, TLS and Kubernetes container settings. This is offline and provider-neutral: it does not authenticate to cloud accounts, parse all IaC semantics, or calculate effective inherited permissions.

### Offline Active Directory posture review

Run `ai-hacking-agent review-ad ad-posture.json` with normalized `users`, `computers`, `domain_policy` and `gpos` evidence. Checks include delegation, SPN/pre-auth metadata, privileged MFA evidence, stale objects, LAPS, SMB/LDAP signing, password policy, legacy LM compatibility and SYSVOL write exposure. Account identifiers are one-way hashed in output. Do not include passwords, hashes, tickets, secrets or unnecessary personal data. No LDAP/SMB bind, domain enumeration, ticket requests or credential cracking occurs.

### Offline wireless security review

Run `ai-hacking-agent review-wireless wifi-export.json` for normalized network metadata, or supply a text supplicant/config export. Checks cover open networks, WEP, TKIP, WPS, PMF settings and legacy WPA. Credential-like values are not echoed. This is file review only: no RF scanning, association, packet capture, handshake collection, cracking or deauthentication.

- Task-aware provider routing policy with privacy-first local-only routing, explicit provider allowlists, deterministic preference order and bounded candidate plans; route inspection does not call models.
- Dependency-aware specialist team plans with stable topological ordering, cycle detection, prerequisite skip behavior and per-specialist authorization gates.
- Category-based ecosystem discovery across agents, models, MCP, Kali tools, vulnerability research, techniques, frameworks, datasets and advisories; deduplicated metadata-only results and manual integration review.


### Finding evidence verification

Run `ai-hacking-agent findings verify` (optionally `--status triaged`) to score stored finding evidence quality, identify missing source references, redact common secret-like strings in returned excerpts, and flag claimed mitigations/false-positive dispositions for manual triage. This metadata-only review does not retest a target, prove exploitability, change finding status, or automatically mark anything confirmed/false-positive. Independent analyst validation remains mandatory.


### Explicit DNS intelligence

The `dns-intel` specialist can be invoked through the authorization-gated `run` command with a task JSON containing `{"external_dns_opt_in":true}`. It queries Google Public DNS-over-HTTPS for one exact in-scope hostname and up to seven selected record types (A, AAAA, CNAME, MX, NS, TXT and CAA). The hostname is disclosed to that external DNS provider, so opt-in is mandatory. It does not enumerate subdomains, follow CNAME targets, connect to returned addresses, or query reserved/internal names. Example task: `{"external_dns_opt_in":true,"record_types":["A","AAAA","MX","TXT"]}`.


### Certificate Transparency intelligence

The `ct-intel` agent is invoked through the standard authorization-gated runner:

```bash
ai-hacking-agent run --authorization authorization.json --target example.com --agent ct-intel --task ct-task.json
```

The task JSON must explicitly consent to public-provider disclosure:

```json
{"external_ct_opt_in": true}
```

The runner checks the exact supplied base domain against the authorization record before the agent contacts crt.sh. The agent uses a bounded HTTPS JSON request, blocks redirects, limits response size and certificate/name counts, normalizes and deduplicates certificate DNS names, and preserves certificate IDs, issuer and validity/observation metadata. Discovered names are inventory leads only: each is marked `scope_status: unverified` and `authorized: false`; the agent never probes them, resolves them, or treats wildcard certificate names as authorization. This is passive CT metadata collection, not proof of ownership or a complete subdomain inventory.


### RDAP domain registration intelligence

The `rdap-intel` agent uses the standard authorization-gated runner and requires explicit consent before disclosing the exact domain to a public RDAP service:

```bash
ai-hacking-agent run --authorization authorization.json --target example.com --agent rdap-intel --task rdap-task.json
```

Task file:

```json
{"external_rdap_opt_in": true}
```

The adapter follows only HTTPS RDAP redirects (maximum five), applies an 8-second timeout and a 1 MiB response cap, and extracts a small allowlist: registrar display name, nameservers, domain statuses, registration/expiration/last-change dates, and DNSSEC delegation status. Contact names, emails, phone numbers, postal addresses and raw vCards are deliberately excluded. It does not resolve nameservers or contact the domain's hosts. RDAP data may be redacted, delayed or incomplete and is not proof of ownership or authorization.
