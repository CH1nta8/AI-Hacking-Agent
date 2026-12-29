# CVE and CVSS Intelligence

## Current capability: offline CVSS v3.1 calculator

The first vulnerability-intelligence component validates CVE identifier syntax
and calculates CVSS v3.1 Base Scores from a complete supplied base vector.
It implements the eight mandatory base metrics (AV, AC, PR, UI, S, C, I, A),
including scope-dependent Privileges Required weights and CVSS round-up rules.

Examples:

```bash
ai-hacking-agent vulnerability score --vector 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'
ai-hacking-agent vulnerability validate-cve CVE-2025-12345
```

The calculator labels its result as calculated-from-supplied-vector and never
claims that a vector, CVE identifier, or CVE-to-finding association has been
verified against NVD/CVE.org. CVE syntax validation does not prove that a CVE
exists. A supplied vector's score is not automatically treated as an official
score. CVSS Base Score is technical severity, not EPSS or business risk.

## Remaining work

- NVD/CVE.org source integration with explicit network opt-in, caching,
  provenance, freshness and rate limiting.
- Product/CPE/version-aware candidate matching; no CVE assignment based only
  on similar vulnerability names.
- Official CVSS vector/source verification and CVSS v4.0 support.
- CWE, EPSS and CISA KEV enrichment with clear source timestamps.
- Finding/report integration and human review of candidate matches.


## Explicit NVD CVE lookup

A single CVE can be looked up by identifier. The client sends only that CVE ID
to the NVD CVE API; it does not send a target hostname, finding, evidence,
product inventory or authorization data. Network access is explicit:

```bash
ai-hacking-agent vulnerability lookup-cve CVE-2025-12345 --allow-network
```

The client uses HTTPS, blocks redirects, applies a 1–30 second timeout, caps
responses at 2 MB, validates the returned CVE identity, and reports the CVSS
metric source/type separately from the NVD record provenance. An optional
`NVD_API_KEY` environment variable may be used; the key is never printed.
There are no automatic retries. This is a lookup by known CVE ID, not product
matching and not an automatic CVE assignment to a finding.
