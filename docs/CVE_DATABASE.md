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
