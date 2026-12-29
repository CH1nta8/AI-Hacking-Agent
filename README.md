# AI Hacking Agent

Authorization-first modular security assessment assistant for assets you own or are explicitly authorized to assess.

## Current state

This repository is an **offline MVP foundation**, not a complete autonomous penetration-testing platform.

Implemented:
- Strict authorization record validation, timezone-aware validity windows, explicit exact/wildcard scope checks, and audit logging.
- SQLite findings lifecycle with deduplication, status updates, and evidence storage.
- Offline specialist registry and authorization-gated orchestration.
- Offline asset inventory normalization, local heuristic source review, OpenAPI review, and HTTP response security-header/cookie review.
- Finding completeness review and Markdown report generation.
- Read-only GitHub project discovery with explainable candidate triage and manual review.
- CLI for local reviews, scoped offline runs, findings lifecycle, audit events, AI provider requests, and GitHub discovery.
- Program-specific orchestrator factory backed by a dedicated SQLite database file and bound to its assigned authorization record.
- Explicit opt-in API clients for OpenAI, Anthropic, Gemini, DeepSeek, and Ollama.

## Install

Requires Python 3.10 or newer.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e ".[dev]"
pytest -q
ai-hacking-agent doctor
ai-hacking-agent status
ai-hacking-agent auth validate --authorization authorization.json
ai-hacking-agent scope check --authorization authorization.json --target api.example.com
```

## CLI

```bash
ai-hacking-agent status
ai-hacking-agent review-code ./src/example.py
ai-hacking-agent review-api openapi.json
ai-hacking-agent review-web response-snapshot.json
ai-hacking-agent inventory assets.json
ai-hacking-agent run --authorization authorization.json --target example.com --agent web-review --task web-response.json
ai-hacking-agent findings list
ai-hacking-agent findings review
ai-hacking-agent findings export --output report.md --program "Authorized Program"
ai-hacking-agent findings update FINDING_ID --status triaged
ai-hacking-agent audit --limit 100
ai-hacking-agent ask --message "Explain this security finding" --task-type general
ai-hacking-agent discover --query "AI security agents" --limit 10 --save
ai-hacking-agent discovery list --status pending
```

### Offline web response review

Provide a JSON snapshot; no HTTP request is made:

```json
{
  "url": "https://example.com/",
  "status_code": 200,
  "headers": {
    "Content-Type": "text/html",
    "X-Content-Type-Options": "nosniff"
  },
  "set_cookie": ["session=redacted; Path=/; Secure; HttpOnly; SameSite=Lax"]
}
```

The reviewer checks HSTS (HTTPS only), CSP, MIME sniffing protection, clickjacking protections, Referrer-Policy, Permissions-Policy, and cookie attributes. It deliberately stores only cookie names and attribute-presence evidence, never cookie values. Findings are heuristic and require context-aware human validation.

Authorization JSON must match AuthorizationRecord fields, including a written-authorization reference, explicit targets, and timezone-aware start/expiry timestamps. Base domains do not implicitly include subdomains: add explicit wildcard entries such as *.example.com when authorized. Exclusions always win. Use auth validate and scope check for authorization-aware checks. The legacy check-scope command is diagnostic only; its --authorized flag is not proof of permission. Agent task JSON depends on the selected specialist.

## Ecosystem discovery

Discovery uses read-only GitHub repository metadata. Add or edit queries in `config/discovery_watchlist.json`. Candidates are scored with conservative, explainable metadata heuristics and stored locally; score is not a security audit. Approval is a human catalog decision only: it never clones, installs, or executes a project.

## Provider setup

Providers are disabled by default. Enable only the provider you intend to use:

```bash
export AHA_ENABLED_PROVIDERS=ollama
# or: export AHA_ENABLED_PROVIDERS=openai
export OPENAI_API_KEY="your-key-in-your-local-shell"
ai-hacking-agent ask --message "Explain this security finding" --task-type general
```

For local-only analysis, configure Ollama and use `--local` or `--sensitive`. Never paste API keys into chat or commit them to Git.

## Safety and limitations

Only assess systems you own or are explicitly authorized to assess. Current assessment agents operate on local files or supplied snapshots and do not send target traffic. GitHub discovery retrieves metadata only. Explicitly invoked AI provider requests use network access. Authorization evidence is a user-supplied assertion, not independently authenticated. Heuristic findings are not proof; validate evidence and impact before submission. Never commit secrets or include credentials/personal data in reports.

## Configuration

`AHA_DATABASE_PATH` overrides the default database path (`~/.ai-hacking-agent/agent.db`). See docs/ARCHITECTURE.md, docs/OPERATIONS.md, and docs/ROADMAP.md.
