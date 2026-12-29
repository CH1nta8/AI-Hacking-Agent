# AI Hacking Agent

Authorization-first modular security assessment assistant for assets you own or are explicitly authorized to assess.

## Current implementation
This repository is an **offline MVP foundation**. It is not yet a complete autonomous penetration-testing platform.

- Authorization record validation and fail-closed host/IP scope gate.
- SQLite audit log and finding lifecycle with deduplication and status updates.
- Policy-gated specialist registry and orchestration.
- Offline asset inventory normalization (no network traffic).
- Local heuristic source-code review (does not execute source files).
- Offline OpenAPI document review (does not contact API endpoints).
- Finding review, persistence, and Markdown draft reports.
- Disabled-by-default provider selection configuration (no LLM SDK/API calls yet).
- GitHub Actions test workflow for Python 3.10, 3.11, and 3.12.

## Quick start
Requires Python 3.10 or newer.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e ".[dev]"
pytest -q
ai-hacking-agent status
```

## CLI workflows
```bash
# Local source review (no execution)
ai-hacking-agent review-code ./src/example.py

# Review a parsed OpenAPI JSON file (no network)
ai-hacking-agent review-api openapi.json

# Normalize a JSON list of hostnames/URLs (no network)
ai-hacking-agent inventory assets.json

# Run an offline specialist behind the authorization/scope gate
ai-hacking-agent run --authorization authorization.json --target example.com --agent api-review --task api-task.json

# List/update findings
ai-hacking-agent findings list
ai-hacking-agent findings update FINDING_ID --status triaged

# Generate a draft report
ai-hacking-agent report findings.json --output report.md --program "Authorized Program"
```

The authorization JSON must contain the fields from `AuthorizationRecord`, including the written-authorization reference, explicit in-scope targets, and timezone-aware start/expiry timestamps. The task JSON format depends on the selected specialist.

## Safety boundary
Only assess systems you own or are explicitly authorized to assess. The current agents operate offline and do not send network traffic. Future network-facing adapters must enforce authorization and scope, conservative rate limits, a documented safe test profile, and human approval. No destructive exploitation, persistence, credential theft, data exfiltration, or out-of-scope activity is supported.

Authorization records are user-provided assertions. The software validates their structure and time window but cannot independently authenticate the underlying permission. Heuristic results are not proof of vulnerabilities; analysts must validate findings and evidence before submission.

## Configuration
- `AHA_DATABASE_PATH`: optional SQLite database path (default: `~/.ai-hacking-agent/agent.db`).
- Provider credentials belong in local environment variables; never commit secrets.
- Providers are disabled by default. No model API is called by the current implementation.

See [Architecture](docs/ARCHITECTURE.md) and [Roadmap](docs/ROADMAP.md).
