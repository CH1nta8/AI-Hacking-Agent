# MCP Server and Tool Security

## Safe discovery and approval lifecycle

MCP manifests are parsed as data only. Importing a manifest does not install,
pull, start, or execute a server. Each entry is stored as pending and requires
a named reviewer, decision, and reason. A changed server definition resets its
approval. Tool invocation requires a separate explicit per-run approval.

Only stdio servers are accepted by the current offline catalog. Network
transports are rejected. Server definitions must use bounded names, commands,
arguments, and manifest sizes. Duplicate names are rejected case-insensitively.
Manifest environment values and credential-like command arguments are rejected entirely: a future secret
manager and explicit secret-injection policy are required before the platform
will accept runtime environment configuration. This prevents secrets from
being persisted in manifest records under misleading environment names.

Discovered MCP integrations must reference a discovery candidate that has
been explicitly approved. That source approval is checked again at invocation
time; revoking the source blocks further use. The MCP definition itself still
requires a separate manual review.

## Runtime isolation

Execution is available only for manually approved entries with a SHA-256
digest-pinned image already present locally. Docker is invoked without a shell,
with image pulling disabled, networking disabled, a read-only root filesystem,
a non-root UID, all Linux capabilities dropped, no-new-privileges, process,
memory and CPU limits, and a bounded no-exec temporary filesystem. No host
mounts, Docker socket, credentials, or manifest environment values are passed
to the container. The server command must be a non-shell executable token.

The runtime implements a bounded MCP stdio JSON-RPC exchange: initialize,
list tools, verify the requested tool is exposed, call that tool, then shut
down. Request frames, response frames, tool arguments, and results are bounded.
One overall deadline bounds the complete initialize/list/call/shutdown exchange,
and a bounded response queue prevents notification floods from consuming
unbounded host memory. The container is killed if it does not exit within the
remaining deadline. Tool output is treated as untrusted data and is not
automatically executed.

## Audit and operator controls

Invocation attempts are recorded when the persistent audit sink is
available, including rejected attempts caused by missing per-run approval,
unregistered or unreviewed servers, revoked source approval, and missing
digest-pinned images. If the initial audit write fails, execution is blocked;
if the final write fails after execution, the outcome is reported as
unconfirmed. Audit messages contain only bounded server/tool labels and
outcome status, not tool arguments or returned data.

## Current limitations

- The runtime is Docker-only and offline; remote MCP transports are not
  supported.
- No secret manager or environment injection is available.
- A server image must already exist locally and be pinned by digest.
- Automated tests use fake Docker processes; they do not execute third-party
  MCP images or constitute a container escape assessment.
- Human review remains mandatory; an approved image is not a blanket approval
  for every tool call or target.


## Local tool registry and scope gates

The local tool registry keeps adapters disabled until an explicit catalog
approval, requires per-run approval, bounds JSON arguments and results, and
applies per-tool rate limits. Network-capable adapters cannot be registered
without a scope requirement. At invocation, the registry requires an
AuthorizationRecord and calls the orchestrator's scope checker for the
requested target; a caller-supplied ScopeDecision object is not accepted as
proof. Every invocation outcome, including rejected and blocked attempts, is
audited without logging arguments or tool output. Revoked discovery-source
approval blocks a previously integrated adapter.


## MCP tool input schema validation

Before a tool call is sent, the runtime validates arguments against a bounded
JSON Schema subset: object properties and required fields, additional
properties, primitive types, enums/constants, array items and uniqueness,
string lengths, and numeric ranges. Unsupported validation keywords (including
remote/local references and arbitrary regular-expression patterns) are
rejected rather than silently ignored. Schema nesting and encoded schema size
are bounded. This validation is defense in depth; the MCP server remains
untrusted and must not be granted target authorization by schema metadata.


## Authorization evidence limitation

The scope gate validates the structure, validity window, and include/exclude
rules of the supplied AuthorizationRecord. It does not independently
authenticate the evidence reference or prove that the named organization
granted permission. User-supplied authorization remains an explicit
production blocker; do not interpret a passing local scope check as independent
proof of authorization.


MCP execution requires a persistent database-backed audit sink. The
in-memory catalog remains useful for offline manifest inspection and review
tests, but cannot launch a tool because it cannot provide durable invocation
audit records. Each approved invocation must first persist a `started` event;
if that fails, the runtime is not called.


The Docker runtime's public `invoke` entry point is intentionally blocked.
The persistent `MCPServerCatalog` is the only supported application path;
it verifies review/source approval, per-run consent, bounded arguments and
durable audit before dispatching to the runtime's internal backend method.
