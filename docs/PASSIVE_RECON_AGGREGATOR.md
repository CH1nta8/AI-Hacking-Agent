# Passive Recon Intelligence Aggregator

The `recon-aggregate` specialist combines user-provided asset inventories, exported
Certificate Transparency records, exported DNS records, and generic observations.
It reuses the existing bounded passive-recon normalizer and emits a deduplicated
asset graph with stable SHA-256 asset identifiers, observation provenance,
confidence, timestamps, relationships, and service-name hints.

## Authorization model

Aggregation is offline and all assets initially have `scope_status=unverified`
and `authorized=false`. The `Orchestrator.aggregate_recon` entry point first
checks the supplied root target, then evaluates every normalized asset against
the active authorization record. Only exact scope matches become `in_scope`.
Explicit exclusions and non-matching assets become `out_of_scope`. A discovered
subdomain is never implicitly authorized because it appeared in CT or DNS data.

Scope checks are audited individually. This workflow does not perform DNS,
HTTP, port, or vulnerability probes and does not persist findings. The output is
an intelligence snapshot for later, separately gated workflows.

## CLI

Prepare an object containing any combination of `assets`, `observations`,
`certificate_transparency`, and `dns_records` arrays:

```bash
ai-hacking-agent recon aggregate \
  --authorization authorization.json \
  --target example.com \
  --input recon-export.json
```

The target must pass the active authorization gate. Use the per-asset
`scope_status` field—not the source or confidence score—to determine whether
an asset can be considered by a later authorized workflow.

## Limits

Each input collection is capped by the passive recon agent; observations and
response values are bounded. Provenance confidence is source metadata, not a
vulnerability probability or ownership assertion. Lexical parent candidates
remain hints without a bundled public-suffix database.
