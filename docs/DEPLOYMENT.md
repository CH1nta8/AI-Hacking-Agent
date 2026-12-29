# Installation and deployment readiness

## Supported installation

Python 3.10 or newer is required. From a clean checkout:

~~~bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e ".[dev]"
pytest -q
ai-hacking-agent doctor
ai-hacking-agent status
~~~

The runtime dependency cvss>=3.6,<4 provides CVSS v4.0 Base Score calculation.
The development extra installs pytest and Ruff. The CLI entry point is
ai-hacking-agent.

## Local data layout

By default, application state lives under ~/.ai-hacking-agent/. Set
AHA_DATABASE_PATH to select the main SQLite database location. Separate
program databases, agent-run checkpoints and the CVE mirror are stored beside
the configured database. Back up the entire application data directory while
the service is stopped.

## Dashboard

The dashboard binds to loopback only:

~~~bash
ai-hacking-agent dashboard --host 127.0.0.1 --port 8765
~~~

Viewer mode is the default. For operator actions, configure a unique local
password and role before starting the process:

~~~bash
export AHA_DASHBOARD_PASSWORD='a-long-unique-password'
export AHA_DASHBOARD_ROLE=operator
ai-hacking-agent dashboard --host 127.0.0.1 --port 8765
~~~

Do not expose this HTTP server to a LAN, the public internet, or an unreviewed
reverse proxy. Per-user accounts and durable session revocation are not yet
implemented.

## AI providers

Providers remain disabled unless named in AHA_ENABLED_PROVIDERS. Set only the
credential variables for providers you intend to use. Ollama is local and
requires its own local runtime. Team AI synthesis uses local-only routing unless
--allow-cloud-disclosure is explicitly supplied.

## Vulnerability mirror

The initial NVD import is a potentially large network operation and is never
run automatically:

~~~bash
ai-hacking-agent vulnerability sync-nvd --allow-network
ai-hacking-agent vulnerability db-status
~~~

Use offline search after import. CISA KEV catalog sync and FIRST EPSS small-batch lookups are available with explicit network opt-in. A full daily EPSS mirror and product-version correlation are not yet implemented. CVSS v4 Base Score calculation is available through the installed CVSS library.

## Release gate

Do not label a build production-ready until all of the following are true:

- CI passes on every supported Python version.
- Security audit residuals relevant to the deployment are accepted or resolved.
- Authorization evidence, target scope and expiry are verified for each program.
- Database backups and restore procedures have been tested.
- Provider disclosure, credentials, rate limits and budgets are configured.
- Dashboard exposure remains loopback-only unless a separately reviewed
  authenticated TLS deployment is introduced.
- A human operator reviews all findings and generated reports.
