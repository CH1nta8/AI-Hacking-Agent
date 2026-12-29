# Offline MCP Integration

MCP server definitions are imported as data, not executed during import. The
catalog accepts only stdio transport. Environment values are rejected because a
dedicated secret manager is not yet integrated.

## Manifest

A server image must be pinned by SHA-256 digest. Discovered MCP candidates can
carry their discovery candidate UUID:

~~~json
{
  "servers": [
    {
      "name": "reviewed-local-mcp",
      "transport": "stdio",
      "command": "server",
      "args": [],
      "image": "ghcr.io/example/security-mcp@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "source_candidate_id": "00000000-0000-4000-8000-000000000000"
    }
  ]
}
~~~

For a discovered server, the source repository must first be approved through
the discovery review workflow. Import creates a separate pending MCP catalog
entry; it does not approve the server or run the image.

## Review and invoke

~~~bash
ai-hacking-agent mcp validate --manifest mcp-manifest.json
ai-hacking-agent mcp import --manifest mcp-manifest.json
ai-hacking-agent mcp list
ai-hacking-agent mcp review reviewed-local-mcp --decision approved \
  --actor analyst --reason 'Reviewed source, manifest and image digest'
ai-hacking-agent mcp call reviewed-local-mcp tool-name \
  --arguments '{"target":"example.com"}' --approve-run
~~~

A source candidate is rechecked at invocation. If its repository metadata
changes or its approval is revoked, the MCP server is blocked until source
review is repeated. Server approval and per-run approval remain independent.

## Runtime boundary

The runtime accepts only a catalog-approved server and explicit per-run
approval. It uses a pre-pulled digest-pinned image with `--pull=never`, Docker
network disabled, read-only root filesystem, no host mounts, no environment
secrets, no Docker socket, dropped Linux capabilities, no-new-privileges,
non-root UID, process/memory/CPU limits and a bounded temporary filesystem.
It does not download, install or auto-start arbitrary host commands.

MCP stdio framing, JSON-RPC response IDs, tool catalog size, names, input
schemas, required arguments, nested JSON recursion, request/response byte sizes
and execution time are bounded. Tool outputs are treated as untrusted data.
Invocation outcomes, including rejected attempts, are audit logged. The MCP
server cannot bypass the platform authorization gate or grant itself additional
tools/permissions.

MCP sandboxing is a defense-in-depth boundary, not a proof that an image is
trustworthy. Review source provenance, image digest, license, dependencies and
capabilities before approval. Network access and host integration are not
supported by this runtime.
