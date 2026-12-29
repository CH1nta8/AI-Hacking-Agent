# Operations guide

## Local setup
Use Python 3.10+. On macOS, install a current Python 3 release and verify with `python3 --version`.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e ".[dev]"
pytest -q
ai-hacking-agent status
```

## Data
SQLite is stored at `~/.ai-hacking-agent/agent.db` by default. Set `AHA_DATABASE_PATH` to change it. Back up the database before upgrades.

## Code review
`ai-hacking-agent review-code path/to/file.py` reads a local text file up to 2 MB and applies simple heuristics. It does not execute the file. Review output manually; false positives and false negatives are expected.

## Report
Provide a JSON array of findings to `ai-hacking-agent report findings.json`. Do not include secrets, personal information or customer data in evidence.

## Providers
Provider configuration is intentionally disabled by default. Credentials belong in local environment variables or a secret manager, never source control. No provider request is made by the CLI.


## Authorization and scope

Use `ai-hacking-agent auth validate --authorization authorization.json` to validate the record and its active time window. Use `ai-hacking-agent scope check --authorization authorization.json --target api.example.com` to make an audited authorization-aware scope decision. Failed checks exit with status 2. Exact host entries match only that host. Add an explicit `*.example.com` rule when authorized subdomains are included; it matches subdomains but not the apex. Exclusions always win. The legacy `check-scope` command is diagnostic only and its `--authorized` flag is not an authorization mechanism.

## Local diagnostics and data

Run `ai-hacking-agent doctor` to inspect Python compatibility, local database availability and registered agents. The default application data directory is owner-only where supported. Authorization evidence is user-supplied and is not independently authenticated by this tool.
