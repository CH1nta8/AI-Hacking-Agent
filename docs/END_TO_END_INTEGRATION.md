# End-to-end module integration

## Supported program assessment path

The integrated workflow is:

`AuthorizationRecord`
→ `BugBountyController`
→ complete plan preflight
→ `CollaborationController`
→ `Orchestrator.aggregate_recon`
→ scoped specialist agents
→ isolated SQLite findings
→ finding-quality review
→ verification review
→ redacted draft report
→ append-only audit event
→ opaque cross-program fingerprint index.

The workflow is invoked through the program assessment pipeline. Its input is a JSON object with a `recon` object and up to ten offline review modules. Each module specifies a unique ID, an offline agent, an authorized target and its task object.

Example shape:

```json
{
  "recon": {
    "assets": ["example.com", "api.example.com"]
  },
  "modules": [
    {
      "id": "web-response",
      "agent": "web-review",
      "target": "example.com",
      "task": {
        "url": "https://example.com/",
        "headers": {},
        "status_code": 200
      }
    },
    {
      "id": "api-spec",
      "agent": "api-review",
      "target": "api.example.com",
      "task": {
        "spec": {
          "openapi": "3.0.3",
          "info": {"title": "Example API", "version": "1.0"},
          "paths": {}
        }
      }
    }
  ]
}
```

The authorization record must explicitly cover every requested target. A subdomain is not implicitly authorized by a root-domain entry unless the authorization scope explicitly permits it (for example, with a supported wildcard rule). Embedded hosts in URLs, OpenAPI server entries and imported Nmap XML are preflighted before any assessment run is created.

## Execution boundaries

- Recon aggregation is offline unless a separate `recon collect` workflow is explicitly invoked with per-provider consent flags.
- The integrated assessment pipeline accepts offline artifact-review modules only. Live web/API/network checks remain separate, authorization-gated workflows.
- Each discovered recon asset is classified independently; an out-of-scope asset is retained as an observation but is never authorized for follow-up testing.
- Findings are stored in the selected program's isolated database. The master catalog indexes opaque fingerprints, not evidence or descriptions.
- Finding review and verification are separate stages. Automated review does not confirm a vulnerability or approve exploitation.
- Reports are drafts, secrets are redacted, and a human operator remains responsible for final confirmation.
- Agent Engine checkpoints each step, preserves per-step target routing, and will not replay a step whose side effects are ambiguous after a crash.
- AI synthesis is optional and advisory. Local-only is the default; cloud metadata disclosure needs a separate explicit flag and enabled provider.
- NVD, CISA KEV and FIRST EPSS data are stored in the local vulnerability-intelligence database. Finding associations require exact CPE 2.3 product/version evidence, an evidence reference and explicit analyst acceptance; title similarity is never used. Non-exact/no-match cases may receive a separately labeled provisional CVSS vector estimate.

## Automated integration coverage

The tests cover:
- Recon aggregation through teamwork and durable Agent Engine dispatch.
- Per-asset scope classification and namespace-specific persistent asset history.
- Per-step target routing and scope gates.
- Specialist finding persistence, quality review and verification.
- Program-isolated database storage and cross-program opaque indexing.
- Redacted draft-report generation and report audit events.
- Out-of-scope preflight rejection before execution.
- Crash reconciliation and no automatic replay of ambiguous steps.

The GitHub Actions workflow runs the test suite on Python 3.10, 3.11 and 3.12, builds a wheel and smoke-tests the installed CLI. These tests use controlled fixtures and mocks; they are not a substitute for supervised testing against assets for which the operator has explicit authorization.

## CVE-to-finding association

The local mirror can produce pending CVE candidates for a finding when the
operator supplies an exact CPE 2.3 product/version and an evidence reference.
Only NVD CPE criteria marked vulnerable with exact versions are eligible.
Candidates remain pending until an analyst accepts or rejects them:

```bash
ai-hacking-agent vulnerability associate-suggest --findings-db PROGRAM_DB \
  --finding-id FINDING_ID --cpe 'cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*' \
  --evidence-reference 'evidence://inventory/component-1'
ai-hacking-agent vulnerability associate-list --findings-db PROGRAM_DB \
  --finding-id FINDING_ID
ai-hacking-agent vulnerability associate-review --findings-db PROGRAM_DB \
  --association-id ASSOCIATION_ID --decision accepted --actor analyst \
  --reason 'Verified affected product and version'
```

This is an explicit operator workflow and does not silently enrich or alter
every finding during a scan. It never guesses a CVE from similar titles.
