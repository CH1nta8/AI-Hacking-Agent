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
- Read-only GitHub project discovery; results are metadata only and are never cloned or executed.
- CLI for status, local reviews, scoped offline runs, findings list/review/export/update, audit events, AI provider requests, and GitHub discovery.
- Program-specific orchestrator factory backed by a dedicated SQLite database file, bound to its assigned authorization record.
- Explicit opt-in API clients for OpenAI, Anthropic, Gemini, DeepSeek, and Ollama.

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
ai-hacking-agent discover --query "AI security agents" --limit 10
```

Authorization JSON must match AuthorizationRecord fields, including a written-authorization reference, explicit targets, and timezone-aware start/expiry timestamps. Agent task JSON depends on the selected offline specialist.

## Provider setup

Providers are disabled by default. Enable only the provider you intend to use by setting AHA_ENABLED_PROVIDERS to a comma-separated allowlist, for example:

```bash
export AHA_ENABLED_PROVIDERS=ollama
# or: export AHA_ENABLED_PROVIDERS=openai
export OPENAI_API_KEY="your-key-in-your-local-shell"
ai-hacking-agent ask --message "Explain this security finding" --task-type general
```

For local-only analysis, configure Ollama and use --local or --sensitive. Never paste API keys into chat or commit them to Git.

## Safety

Only assess systems you own or are explicitly authorized to assess. Assessment agents currently operate offline and do not send target traffic. GitHub discovery and explicitly invoked AI provider requests use network access. GitHub discovery retrieves metadata only; it does not clone or execute projects. Authorization evidence is a user-supplied assertion, not independently authenticated. Heuristic findings are not proof; validate evidence and impact before submission. Never commit secrets or include credentials/personal data in reports.

## Configuration

AHA_DATABASE_PATH overrides the default database path (~/.ai-hacking-agent/agent.db). See docs/ARCHITECTURE.md, docs/OPERATIONS.md, and docs/ROADMAP.md.
