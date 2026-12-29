# Reviewed Tool Adapter Registry

The tool registry accepts application-owned `ToolAdapter` implementations. It
does not import arbitrary Python files, install discovered packages, execute
GitHub repositories, or dynamically trust a README/manifest.

## Registration and approval

Built-in adapters can be registered with explicit metadata:

~~~python
registry.register(
    reviewed_adapter,
    description="Narrowly scoped capability",
    category="analysis",
    risk="medium",
    network_access=False,
    requires_scope=False,
    approved=False,
)
~~~

A network-capable adapter must declare `network_access=True` and
`requires_scope=True`. The registry must be constructed with a trusted
authorization checker, normally `MasterController.check_authorized_target`.
The invocation must include a real `AuthorizationRecord`, a target, and
`user_approved=True` for that single call. The adapter's explicit
`scope_target_argument` (default `target`) must match the separately checked
target after canonical host normalization. A mismatch is blocked before adapter
execution.

A registered adapter starts disabled unless approved. A reviewer must approve
it with an actor and reason using `registry.approve(...)`; the operator must
still explicitly approve each invocation. Rate, argument-size, JSON-safety and
result-size limits are enforced.

## Discovered repositories

To register code originating from an ecosystem candidate, first approve the
candidate in the discovery review workflow. Then call
`ToolRegistry.register_discovered(adapter, database, candidate_id, ...)`.
This method checks the source repository's current approved status and records
the candidate ID and canonical repository name as provenance. Code review and
registry approval are independent of discovery approval.

The registry rechecks source-candidate approval on every invocation. If the
candidate's repository metadata changes, the discovery database resets its
review status to pending and the adapter is blocked until the source is
re-reviewed. Revocation and rejected invocations are audit events.

Example scope-bound adapter:

~~~python
class MyNetworkAdapter(ToolAdapter):
    name = "my-network-check"
    scope_target_argument = "target"

    def run(self, arguments):
        target = arguments["target"]
        # Perform only the narrow operation implemented in this reviewed adapter.
        return {"status": "completed", "target": target}
~~~

A discovered project is never loaded or run automatically. The developer must
implement or vendor a reviewed adapter and explicitly register it. Tool
registry entries are process-local; this is not a dynamic plugin installer.


## Authorization evidence limitation

The scope checker validates a supplied AuthorizationRecord's fields,
validity window and scope rules. It does not independently authenticate the
evidence reference or verify that the organization granted permission.
Authorization evidence verification remains a production blocker; a passing
local scope check is not independent proof of authorization.


## Audit availability behavior

When an audit callback is configured, approval changes are committed only
after the review event is accepted by the audit sink. Tool execution requires
a successfully recorded `started` event; if that write fails, the adapter is
not called. A failed final audit write returns an unconfirmed outcome instead
of reporting a clean completion. Rejected attempts remain blocked even if
their audit write is unavailable.


Network-capable adapters cannot be registered without an audit callback.
The application wiring supplies the controller's persistent SQLite audit
writer; local-only adapters may still be used in isolated tests without a
database. This prevents a scoped network adapter from silently running with
no invocation audit sink configured.
