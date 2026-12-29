# Local CVE Database

AI-Hacking-Agent can maintain a local SQLite mirror of official NVD CVE JSON 2.0 feeds. It checks each feed's metadata before downloading, verifies uncompressed byte count and SHA-256, and upserts records transactionally by CVE ID.

## Commands

```bash
# Initial full mirror (2002 through current year plus modified feed)
ai-hacking-agent vulnerability sync-nvd --allow-network

# Update one year and modified feed
ai-hacking-agent vulnerability sync-nvd --allow-network --year 2026

# Offline status and search
ai-hacking-agent vulnerability db-status
ai-hacking-agent vulnerability search CVE-2026-12345
ai-hacking-agent vulnerability search 'remote code execution' --limit 25
```

The mirror is stored in `vulnerability-intelligence.sqlite3` beside the configured application database. Initial import can download many large feeds; provide disk space and a reliable connection. Network use is never automatic. The downloader uses HTTPS, rejects redirects, bounds metadata/compressed/expanded sizes, verifies official feed integrity, and never uploads targets, findings, evidence or product inventories.

CVSS metrics preserve version, score, severity, vector, source and metric type. CWE IDs and CPE criteria are stored as enrichment. CPE overlap is only a candidate product match, not proof of vulnerability. CVSS severity, EPSS probability and CISA KEV inclusion are distinct signals; EPSS and KEV values are not fabricated by this mirror. Findings require analyst review before association.


## CISA KEV and FIRST EPSS enrichment

Sync the public CISA Known Exploited Vulnerabilities catalog:

~~~bash
ai-hacking-agent vulnerability sync-kev --allow-network
~~~

Look up one or more CVE IDs against FIRST EPSS (the API is for single/small
batch lookups, not bulk synchronization):

~~~bash
ai-hacking-agent vulnerability lookup-epss CVE-2026-12345 CVE-2025-11111 --allow-network
~~~

Both commands store source-attributed results in the local SQLite mirror.
Offline search returns EPSS probability/percentile/date and CISA KEV membership,
date-added, remediation due date and ransomware-campaign flag when available.
The CISA feed is downloaded as a whole; FIRST requests contain CVE IDs only.
Neither service receives targets, findings, evidence, product inventories or
authorization records. EPSS is a 0–1 exploitation-probability estimate for the
next 30 days, not a severity score; KEV membership indicates CISA has listed
the CVE as known exploited. Absence from KEV is not proof of safety.


## Official source references

- NVD CVE JSON 2.0 feeds: https://nvd.nist.gov/vuln/data-feeds
- CISA Known Exploited Vulnerabilities catalog: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- CISA JSON feed: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
- FIRST EPSS API documentation: https://api.first.org/epss/
- FIRST EPSS data access and daily bulk-feed guidance: https://www.first.org/epss/data.html

FIRST documents its API as appropriate for one CVE or a small batch, not bulk
synchronization; the daily CSV is the intended bulk source. The current
implementation therefore performs bounded on-demand CVE lookups rather than
silently crawling the entire API.


CVSS v4.0 Base Score calculation is available through the Red Hat Product
Security CVSS library dependency. The scorer validates the complete vector,
returns the normalized vector and Base Score/severity, and records that the
score was calculated from supplied input rather than verified against an
official CVE record. NVD feed imports preserve official CVSS v4 metric
provenance when available.


## Evidence-bound CVE association with a finding

CVE candidates are generated only from the local NVD mirror and exact CPE 2.3
formatted strings. The CPE must include an exact vendor, product and version;
NVD records are retained as candidates only when the matching CPE criterion is
marked vulnerable and does not rely on version-range semantics. Product-name or
finding-title similarity is never used. The evidence reference supplied to the
association command must exactly match an `evidence_reference`, `reference`,
`evidence_id`, `id`, or `uri` field (or a string item) already attached to that
finding. The evidence item must itself contain the exact CPE string (under
`cpe`, `cpe23` or `product_cpe`) or exact `part`, `vendor`, `product` and
`version` fields matching the CPE. A reference by itself is insufficient.
References containing query strings or fragments are rejected to avoid storing
secret-bearing URLs. A CVE candidate is never accepted automatically.

Example finding evidence entry:

~~~json
[{
  "evidence_reference": "evidence://inventory/component-1",
  "source": "software-inventory",
  "component": "vendor product 1.0"
}]
~~~

Create candidates and review them explicitly:

~~~bash
ai-hacking-agent vulnerability associate-suggest \\
  --findings-db ./program-findings.sqlite \\
  --finding-id FINDING_UUID \\
  --cpe 'cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*' \\
  --evidence-reference 'evidence://inventory/component-1'

ai-hacking-agent vulnerability associate-review \\
  --findings-db ./program-findings.sqlite \\
  --association-id ASSOCIATION_UUID --decision accepted \\
  --actor analyst --reason 'Verified exact product and version evidence'

ai-hacking-agent vulnerability associate-list \\
  --findings-db ./program-findings.sqlite --finding-id FINDING_UUID
~~~

The NVD mirror preserves bounded HTTPS CVE references with publisher and tags.
Finding associations retain these references and the CVSS vector, metric
source/type, NVD feed key and CVE record last-modified time and the SHA-256 digest of the verified NVD feed.
Reports include only
analyst-accepted associations; pending candidates and rejected associations are
omitted. The report distinguishes an NVD-hosted CVE record from the organization
that actually supplied its CVSS metric.

When no exact CVE candidate exists, a supplied complete CVSS 3.1 or 4.0 vector
may be scored and stored as a **platform provisional estimate**. It is never
labelled as an official CVE score and is shown separately in reports for analyst
validation. No CVE is assigned from a provisional score.
