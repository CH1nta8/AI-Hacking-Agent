# AI Hacking Agent

Authorization-first modular security assessment assistant for assets you own or are explicitly authorized to assess.

## Current state
This repository is an **offline MVP foundation**, not a complete autonomous penetration-testing platform.

Implemented:
- Authorization record validation, explicit scope checks, and audit logging.
- SQLite findings lifecycle with deduplication, status updates, and evidence storage.
- Offline specialist registry and authorization-gated orchestration.
- Offline asset inventory normalization, local heuristic source review, and OpenAPI document review.
- Finding completeness review and Markdown report generation.
- CLI for status, local reviews, scoped offline runs, findings list/review/export/update, and audit events.
- Program-specific orchestrator factory backed by a dedicated SQLite database file, bound to its assigned authorization record.
- Explicit opt-in API clients for OpenAI-compatible providers, Anthropic, Gemini, and Ollama; no model calls occur unless the client is invoked and a provider is enabled.

## Install
Requires Python 3.10 or newer.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e ".[dev]"
pytest -q
ai-hacking-agent status
```

## CLI
```bash
ai-hacking-agent status
ai-hacking-agent review-code ./src/example.py
ai-hacking-agent review-api openapi.json
ai-hacking-agent inventory assets.json
ai-hacking-agent run --authorization authorization.json --target example.com --agent api-review --task api-task.json
ai-hacking-agent findings list
ai-hacking-agent findings review
ai-hacking-agent findings export --output report.md --program "Authorized Program"
ai-hacking-agent findings update FINDING_ID --status triaged
ai-hacking-agent audit --limit 100
ai-hacking-agent ask --message "Explain this security finding" --task-type general
```

Authorization JSON must match AuthorizationRecord fields, including written-authorization reference, explicit targets, and timezone-aware start/expiry timestamps. Agent task JSON depends on the selected offline specialist.

## Safety
Only assess systems you own or are explicitly authorized to assess. Current agents operate offline and do not send network traffic. Authorization evidence is a user-supplied assertion, not independently authenticated. Heuristic findings are not proof; validate evidence and impact before submission. Never commit secrets or include credentials/personal data in reports.

## Configuration
AHA_DATABASE_PATH overrides the default database path (~/.ai-hacking-agent/agent.db). Provider credentials must be supplied through local environment variables and never committed. Provider configurations are disabled by default; this release makes no model API calls.

See docs/ARCHITECTURE.md, docs/OPERATIONS.md, and docs/ROADMAP.md.
