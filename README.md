# AI Hacking Agent

Authorization-first modular security assessment assistant for assets you own or are explicitly authorized to assess.

## Current capabilities (MVP foundation)
- Authorization record validation and fail-closed target scope gate.
- SQLite audit-event and findings storage with deduplication.
- Specialist-agent registry and policy-gated orchestration.
- Offline asset inventory normalization (no network traffic).
- Local heuristic source-code review (does not execute code).
- Offline OpenAPI document review (does not contact APIs).
- Finding completeness review and Markdown report generation.
- Optional provider catalog/router (disabled by default; no model calls are made automatically).
- Ecosystem candidate review checklist; no automatic installation or execution.
- GitHub Actions test workflow.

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

## CLI
```bash
ai-hacking-agent status
ai-hacking-agent review-code ./src/example.py
ai-hacking-agent report findings.json --output report.md --program "Authorized Program"
```

## Safety boundary
This project is not an autonomous exploit framework. It only runs the offline/local review features above by default. Any future network-facing adapter must require a valid authorization record, explicit target scope, conservative rate limits, a documented safe test profile, and human approval. Never test third-party systems without explicit permission. No destructive exploitation, persistence, credential theft, data exfiltration, or out-of-scope activity is supported.

Authorization records are user-provided assertions; the software validates their structure and time window but cannot independently authenticate the underlying permission document. Heuristic results are not proof of vulnerabilities.

## Configuration
- `AHA_DATABASE_PATH`: optional SQLite database path (default: `~/.ai-hacking-agent/agent.db`).
- Provider credentials are supplied through environment variables (for example `OPENAI_API_KEY`); never commit secrets.
- Providers are disabled by default. Enable and integrate only after choosing a provider and reviewing privacy/cost implications.

See [Architecture](docs/ARCHITECTURE.md) and [Roadmap](docs/ROADMAP.md).
