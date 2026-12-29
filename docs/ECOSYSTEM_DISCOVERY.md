# Ecosystem Discovery and Update Intelligence

AI-Hacking-Agent includes a read-only GitHub discovery workflow for security
projects, AI agents/models, MCP servers, Kali/security utilities, bug-bounty
automation, vulnerability research, CVE/KEV/EPSS intelligence, industry releases, frameworks,
methodologies and datasets.

## Scheduled workflow

GitHub Actions runs the configured watchlist every day at 04:17 UTC and can
also be started with **Actions → Ecosystem Discovery → Run workflow**. The
workflow uses the repository's read-only `GITHUB_TOKEN`, restores the local
isolated discovery catalog from the Actions cache, runs the watchlist, checkpoints
SQLite, and publishes a human-readable report to the Actions run summary. The
main application database is never read, cached or uploaded by this workflow.
Only the report is uploaded as a 30-day artifact. It does not install or execute
discovered projects.

The watchlist is maintained in `config/discovery_watchlist.json`. It covers AI
security agents, local models, MCP, Kali/security tools, bug-bounty automation,
vulnerability research, CVE/KEV/EPSS, appsec frameworks, red-team methods,
industry release notes and datasets. The default run searches at most 20 configured queries, returns at
most 10 results per query, enriches at most 3 per query, and caps total unique
repository enrichments at 10. This bounds GitHub API usage. Set
`GITHUB_TOKEN` locally to raise the unauthenticated API quota; no target or
finding data is sent.

Run a watchlist locally:

~~~bash
ai-hacking-agent watchlist --config config/discovery_watchlist.json
~~~

## Candidate evaluation

Each candidate is deduplicated by canonical `owner/repository` identity and
compared with the previous stored metadata. The evaluator provides an explainable
triage score and reasons using license/SPDX, archived state, repository age and
maintenance, stars/forks as adoption signals, release history, community health,
security-advisory availability/count (with a 100-record lower-bound marker), and dependency SBOM availability/count.

A GitHub SBOM is an inventory, not a vulnerability scan. The evaluator never
labels dependencies clean merely because an SBOM exists. A clean dependency
audit contributes positively only when a source and verified status are
explicitly supplied. Compatibility claims require supporting evidence.
Benchmark claims require a positive count and HTTPS reference. Missing evidence
is reported as unknown; stars, scores and benchmark claims are not security
certifications.

GitHub enrichment is best-effort: optional community, release, advisory or SBOM
permission/rate-limit failures preserve other retrieved metadata and mark the
candidate `partial`, rather than discarding the entire result.

## Review and notification inbox

New repositories and meaningful metadata changes create durable local
notifications in the application SQLite database. Metadata changes reset the
candidate's review status to `pending`; an evaluation timestamp alone does not
count as a source change.

~~~bash
# List unread discovery notifications
ai-hacking-agent discovery notifications

# Acknowledge a notification
ai-hacking-agent discovery acknowledge NOTIFICATION_ID --actor analyst

# Review a candidate in two stages
ai-hacking-agent discovery review CANDIDATE_ID --decision reviewed \
  --actor analyst --reason 'Inspected repository, license and maintenance'
ai-hacking-agent discovery review CANDIDATE_ID --decision approved \
  --actor analyst --reason 'Approved for integration evaluation'
~~~

A rejected candidate remains unapproved. If its repository metadata later
changes, it returns to pending review. Review decisions and notification
acknowledgements are audit logged. Notifications are local inbox entries; the
scheduled GitHub workflow surfaces the report in its run summary and artifact.
No third-party webhook or email notification is sent.

## Integration is a separate approval path

Discovery is research only. It never clones repositories, installs packages,
runs code, imports arbitrary Python modules or starts MCP servers.

A discovered tool adapter must be implemented/reviewed as application code,
registered through `ToolRegistry.register_discovered` with its source candidate
ID, separately approved in the tool registry, and explicitly approved per run.
The registry rechecks source-candidate approval on every invocation; a source
metadata change blocks the adapter until re-review.

A discovered MCP server manifest can carry `source_candidate_id`. The source
candidate must already be approved before import; the MCP definition then enters
its own pending review state, requires an independent server/image approval,
and still requires explicit per-run approval. See
[Tool Registry](TOOL_REGISTRY.md) and [MCP Integration](MCP_INTEGRATION.md).

The discovery score is a triage aid only. Human reviewers must verify project
identity, code provenance, license obligations, dependencies, security posture,
compatibility, benchmark methodology and the exact capability being integrated.


The scheduled GitHub Actions workflow uses a dedicated
`~/.ai-hacking-agent/discovery.db` database via `AHA_DATABASE_PATH`. It does
not read, cache, or upload the main application database. Only the human-
readable discovery report is uploaded as a workflow artifact; the isolated
discovery catalog is retained in the Actions cache for the next scheduled run.
