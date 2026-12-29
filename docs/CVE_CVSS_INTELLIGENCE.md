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
