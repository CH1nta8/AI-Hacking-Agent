import json
import sys

import pytest

from ai_hacking_agent.integrations.hermes import HermesBridgeAgent
from ai_hacking_agent.tools.base import ToolAdapter
from ai_hacking_agent.tools.registry import ToolRegistry
from ai_hacking_agent.tools.mcp import MCPManifestError, MCPServerCatalog
from ai_hacking_agent.tools.mcp_runtime import MCPDockerRuntime, MCPRuntimeError


class EchoTool(ToolAdapter):
    name = "echo-tool"
    def run(self, arguments):
        return {"status": "completed", "echo": arguments}


class NetworkTool(ToolAdapter):
    name = "network-tool"
    def run(self, arguments):
        return {"status": "completed"}


def test_tool_registry_requires_catalog_and_per_run_approval():
    registry = ToolRegistry()
    registry.register(EchoTool(), description="Test adapter", approved=False)
    assert registry.invoke("echo-tool", {"x": 1}, user_approved=True)["status"] == "rejected"
    registry.approve("echo-tool")
    assert registry.invoke("echo-tool", {"x": 1})["status"] == "rejected"
    assert registry.invoke("echo-tool", {"x": 1}, user_approved=True)["echo"] == {"x": 1}


def test_tool_registry_requires_scope_for_network_tools(tmp_path):
    from datetime import datetime, timedelta, timezone
    from ai_hacking_agent.models import AuthorizationRecord
    from ai_hacking_agent.core.controller import MasterController
    with pytest.raises(ValueError):
        ToolRegistry().register(NetworkTool(), description="Network test", network_access=True)
    controller = MasterController(tmp_path / "scope.sqlite")
    registry = ToolRegistry(
        scope_checker=controller.check_authorized_target,
        audit_callback=lambda event: controller.database.add_audit_event(
            event["event"], f"tool={event['tool']}; status={event['status']}",
            datetime.now(timezone.utc).isoformat()),
    )
    registry.register(NetworkTool(), description="Network test", network_access=True,
                      requires_scope=True, approved=True)
    auth = AuthorizationRecord(
        organization="Test program", authorized_by="Operator",
        evidence_reference="approval://test", in_scope=["example.com"],
        expires_at=(datetime.now(timezone.utc) + timedelta(days=1)).isoformat(),
    )
    assert registry.invoke("network-tool", {}, user_approved=True)["status"] == "blocked"
    assert registry.invoke("network-tool", {"target": "outside.example"}, authorization=auth, target="outside.example",
                           user_approved=True)["status"] == "blocked"
    assert registry.invoke("network-tool", {"target": "example.com"}, authorization=auth, target="example.com",
                           user_approved=True)["status"] == "completed"
    assert registry.invoke("network-tool", {"target": "outside.example"}, authorization=auth,
                           target="example.com", user_approved=True)["status"] == "blocked"
    untrusted_registry = ToolRegistry(audit_callback=lambda event: None)
    untrusted_registry.register(NetworkTool(), description="Network test", network_access=True,
                                requires_scope=True, approved=True)
    assert untrusted_registry.invoke("network-tool", {"target": "example.com"}, authorization=auth, target="example.com",
                                     user_approved=True)["status"] == "blocked"


def test_tool_registry_bounds_arguments_and_rate_limits():
    registry = ToolRegistry()
    registry.register(EchoTool(), description="Test", approved=True, calls_per_minute=1)
    assert registry.invoke("echo-tool", {"x": "a" * 65_000}, user_approved=True)["status"] == "rejected"
    assert registry.invoke("echo-tool", {}, user_approved=True)["status"] == "completed"
    assert registry.invoke("echo-tool", {}, user_approved=True)["status"] == "blocked"


def test_mcp_manifest_catalog_is_offline_and_requires_manual_approval():
    catalog = MCPServerCatalog()
    entries = catalog.import_manifest({"servers": [
        {"name": "local-review", "transport": "stdio", "command": "python",
         "args": ["-m", "review_server"]}
    ]})
    assert entries[0]["status"] == "pending"
    assert entries[0]["auto_start"] is False and entries[0]["auto_install"] is False
    assert catalog.approve("local-review")["status"] == "approved"


@pytest.mark.parametrize("manifest", [
    {"servers": [{"name": "bad", "transport": "http", "command": "x"}]},
    {"servers": [{"name": "bad", "command": "x", "env": {"API_TOKEN": "secret"}}]},
    {"servers": [{"name": "bad", "command": "x"}, {"name": "bad", "command": "y"}]},
])
def test_mcp_manifest_rejects_unsafe_or_ambiguous_entries(manifest):
    with pytest.raises(MCPManifestError):
        MCPServerCatalog().import_manifest(manifest)


def test_hermes_is_disabled_by_default_and_rejects_bad_configuration(monkeypatch):
    monkeypatch.delenv("AHA_ENABLE_HERMES", raising=False)
    agent = HermesBridgeAgent(command=[], enabled=False)
    assert agent.run({"target": "example.com"})["status"] == "rejected"
    assert agent.readiness()["configured"] is False


def test_hermes_bridge_uses_json_protocol_without_shell(tmp_path):
    shim = tmp_path / "bridge.py"
    shim.write_text("import json,sys\ntask=json.load(sys.stdin)['task']\nprint(json.dumps({'status':'completed','echo':task}))\n")
    agent = HermesBridgeAgent(command=[sys.executable, str(shim)], enabled=True)
    result = agent.run({"target": "example.com"})
    assert result["status"] == "completed"
    assert result["external_runtime"] == "hermes"
    assert result["echo"]["target"] == "example.com"


def test_hermes_bridge_rejects_non_json_and_oversized_tasks():
    agent = HermesBridgeAgent(command=[sys.executable, "-c", "print('not-json')"], enabled=True)
    assert agent.run({"x": object()})["status"] == "rejected"
    assert agent.run({"x": "a" * 130_000})["status"] == "rejected"


def test_mcp_catalog_persists_pending_definitions_and_review(tmp_path):
    from ai_hacking_agent.storage.database import Database
    database = Database(tmp_path / "mcp.sqlite")
    catalog = MCPServerCatalog(database)
    entries = catalog.import_manifest({"servers": [
        {"name": "review-server", "command": "/usr/bin/python3", "args": ["-m", "review_server"]}
    ]})
    assert entries[0]["status"] == "pending"
    assert database.list_mcp_servers()[0]["name"] == "review-server"
    reviewed = catalog.approve("review-server", actor="security-reviewer",
                               reason="Manifest reviewed; runtime remains disabled.")
    assert reviewed["status"] == "approved"
    assert reviewed["auto_start"] is False and reviewed["auto_install"] is False
    assert database.verify_audit_chain()["valid"] is True


def test_mcp_catalog_resets_approval_when_configuration_changes(tmp_path):
    from ai_hacking_agent.storage.database import Database
    database = Database(tmp_path / "mcp.sqlite")
    catalog = MCPServerCatalog(database)
    catalog.import_manifest({"servers": [{"name": "changed-server", "command": "/bin/echo"}]})
    catalog.approve("changed-server", actor="reviewer", reason="Initial review.")
    updated = catalog.import_manifest({"servers": [
        {"name": "changed-server", "command": "/bin/echo", "args": ["changed"]}
    ]})
    assert updated[0]["status"] == "pending"


def test_tool_registry_discovered_integration_requires_approved_source_and_separate_code_review(tmp_path):
    from ai_hacking_agent.storage.database import Database
    database = Database(tmp_path / "discovery.sqlite")
    candidate = {"name": "org/tool", "url": "https://github.com/org/tool", "stars": 20,
                 "license": "MIT", "discovered_at": "2026-12-29T00:00:00+00:00"}
    saved = database.save_discovery_candidate(candidate, {"score": 70})
    registry = ToolRegistry()
    with pytest.raises(PermissionError, match="approved"):
        registry.register_discovered(EchoTool(), database, saved["candidate_id"],
                                     description="Discovered adapter")
    database.review_discovery_candidate(saved["candidate_id"], "reviewed")
    database.review_discovery_candidate(saved["candidate_id"], "approved")
    registry.register_discovered(EchoTool(), database, saved["candidate_id"],
                                 description="Discovered adapter")
    metadata = registry.list_tools()[0]
    assert metadata["approved"] is False
    assert metadata["source_repository"] == "org/tool"
    assert registry.invoke("echo-tool", {}, user_approved=True)["status"] == "rejected"
    registry.approve("echo-tool", actor="reviewer", reason="Adapter code audited.")
    assert registry.invoke("echo-tool", {}, user_approved=True)["status"] == "completed"
    candidate["stars"] = 21
    database.save_discovery_candidate(candidate, {"score": 71})
    blocked = registry.invoke("echo-tool", {}, user_approved=True)
    assert blocked["status"] == "blocked" and "source repository approval" in blocked["reason"]


def test_tool_registry_rejects_truthy_non_boolean_run_approval():
    registry = ToolRegistry()
    registry.register(EchoTool(), description="Test adapter", approved=True)
    assert registry.invoke("echo-tool", {}, user_approved="yes")["status"] == "rejected"


def test_mcp_manifest_rejects_unknown_fields_and_case_duplicate_names():
    catalog = MCPServerCatalog()
    with pytest.raises(MCPManifestError):
        catalog.import_manifest({"servers": [{"name": "bad", "command": "echo", "unexpected": True}]})
    with pytest.raises(MCPManifestError):
        catalog.import_manifest({"servers": [
            {"name": "server-one", "command": "echo"},
            {"name": "SERVER-ONE", "command": "echo"},
        ]})


def test_tool_registry_requires_strict_boolean_policy_flags_and_finite_json():
    registry = ToolRegistry()
    with pytest.raises(ValueError, match="booleans"):
        registry.register(EchoTool(), description="Bad", approved="yes")
    registry.register(EchoTool(), description="Finite values only", approved=True)
    assert registry.invoke("echo-tool", {"value": float("nan")}, user_approved=True)["status"] == "rejected"


def _mcp_frame(message):
    payload = json.dumps(message, separators=(",", ":")).encode()
    return f"Content-Length: {len(payload)}\r\n\r\n".encode() + payload


class FakeMCPProcess:
    def __init__(self, frames):
        import io
        self.stdin = io.BytesIO()
        self.stdout = io.BytesIO(b"".join(_mcp_frame(frame) for frame in frames))
        self.returncode = 0
        self.killed = False
    def wait(self, timeout=None): return 0
    def poll(self): return self.returncode
    def kill(self): self.killed = True; self.returncode = -9


def test_mcp_runtime_uses_digest_pinned_network_isolated_docker(monkeypatch):
    import shutil
    server = {"image": "registry.example/mcp@sha256:" + "a" * 64,
              "command": "python", "args": ["-m", "server"], "env": {}, "status": "approved"}
    monkeypatch.setattr(shutil, "which", lambda _: "/usr/bin/docker")
    command = MCPDockerRuntime().docker_command(server)
    assert "--network=none" in command
    assert "--read-only" in command and "--cap-drop=ALL" in command
    assert "--pull=never" in command
    assert not any("volume" in part.lower() for part in command)


def test_mcp_runtime_performs_initialize_list_and_tool_call(monkeypatch):
    import subprocess
    import shutil
    server = {"image": "registry.example/mcp@sha256:" + "b" * 64,
              "command": "python", "args": ["-m", "server"], "env": {}, "status": "approved"}
    frames = [
        {"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2024-11-05"}},
        {"jsonrpc": "2.0", "id": 2, "result": {"tools": [{"name": "echo", "inputSchema": {"type": "object"}}]}},
        {"jsonrpc": "2.0", "id": 3, "result": {"content": [{"type": "text", "text": "ok"}]}},
        {"jsonrpc": "2.0", "id": 4, "result": {}},
    ]
    process = FakeMCPProcess(frames)
    captured = {}
    monkeypatch.setattr(shutil, "which", lambda _: "/usr/bin/docker")
    def fake_popen(command, **kwargs):
        captured["command"] = command
        captured["kwargs"] = kwargs
        return process
    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    result = MCPDockerRuntime(timeout=2)._invoke_approved(server, "echo", {"message": "hello"}, user_approved=True)
    assert result["status"] == "completed"
    assert result["result"]["content"][0]["text"] == "ok"
    assert captured["kwargs"]["shell"] is False
    assert captured["kwargs"]["stderr"] == subprocess.DEVNULL
    assert "--network=none" in captured["command"]


def test_mcp_runtime_rejects_unpinned_images_and_unlisted_tools(monkeypatch):
    import shutil
    monkeypatch.setattr(shutil, "which", lambda _: "/usr/bin/docker")
    runtime = MCPDockerRuntime()
    with pytest.raises(MCPRuntimeError, match="digest"):
        runtime.docker_command({"image": "registry.example/mcp:latest",
                                "command": "python", "args": [], "env": {}, "status": "approved"})
    import subprocess
    server = {"image": "registry.example/mcp@sha256:" + "c" * 64,
              "command": "python", "args": [], "env": {}, "status": "approved"}
    frames = [
        {"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2024-11-05"}},
        {"jsonrpc": "2.0", "id": 2, "result": {"tools": [{"name": "only-this", "inputSchema": {"type": "object"}}]}},
    ]
    monkeypatch.setattr(subprocess, "Popen", lambda *args, **kwargs: FakeMCPProcess(frames))
    with pytest.raises(MCPRuntimeError, match="not exposed"):
        runtime._invoke_approved(server, "not-listed", {}, user_approved=True)


def test_mcp_catalog_requires_server_review_and_per_run_approval(tmp_path):
    from ai_hacking_agent.storage.database import Database
    database = Database(tmp_path / "mcp-runtime.sqlite")
    catalog = MCPServerCatalog(database, runtime=object())
    catalog.import_manifest({"servers": [
        {"name": "sandboxed", "command": "python",
         "image": "registry.example/mcp@sha256:" + "d" * 64}
    ]})
    assert catalog.invoke("sandboxed", "echo", {}, user_approved=True)["status"] == "rejected"
    catalog.approve("sandboxed", actor="reviewer", reason="Image digest reviewed.")
    assert catalog.invoke("sandboxed", "echo", {})["status"] == "rejected"


def test_mcp_server_registration_is_bound_to_approved_discovery_source_and_rechecks_it(tmp_path):
    from ai_hacking_agent.storage.database import Database
    database = Database(tmp_path / "mcp-source.sqlite")
    candidate = {"name": "org/mcp-review", "url": "https://github.com/org/mcp-review",
                 "stars": 20, "license": "MIT", "discovered_at": "2026-12-29T00:00:00+00:00"}
    saved = database.save_discovery_candidate(candidate, {"score": 80})
    source_id = saved["candidate_id"]
    manifest = {"servers": [{
        "name": "discovered-review-server", "command": "review-server",
        "image": "ghcr.io/org/review@sha256:" + "a" * 64,
        "source_candidate_id": source_id,
    }]}
    class FakeRuntime:
        def invoke(self, server, tool_name, arguments, *, user_approved=False):
            assert user_approved is True
            return {"status": "completed", "server": server["name"], "tool": tool_name}
    catalog = MCPServerCatalog(database, runtime=FakeRuntime())
    with pytest.raises(MCPManifestError, match="approved discovery source"):
        catalog.import_manifest(manifest)
    database.review_discovery_candidate(source_id, "reviewed", "analyst", "Reviewed repository.")
    database.review_discovery_candidate(source_id, "approved", "analyst", "Approved source.")
    imported = catalog.import_manifest(manifest)
    assert imported[0]["status"] == "pending"
    catalog.approve("discovered-review-server", actor="analyst", reason="MCP manifest and image reviewed.")
    result = catalog.invoke("discovered-review-server", "review", {}, user_approved=True)
    assert result["status"] == "completed"
    candidate["stars"] = 21
    database.save_discovery_candidate(candidate, {"score": 81})
    blocked = catalog.invoke("discovered-review-server", "review", {}, user_approved=True)
    assert blocked["status"] == "rejected"
    assert "source is no longer approved" in blocked["reason"]


def test_mcp_manifest_rejects_all_environment_values_until_secret_manager_exists():
    with pytest.raises(MCPManifestError, match="secret manager"):
        MCPServerCatalog().import_manifest({"servers": [
            {"name": "env-server", "command": "python", "env": {"MODE": "safe"}}
        ]})


@pytest.mark.parametrize("entry", [
    {"name": "nul-command", "command": "python" + chr(0)},
    {"name": "nul-argument", "command": "python", "args": ["bad" + chr(0) + "arg"]},
])
def test_mcp_manifest_rejects_nul_bytes(entry):
    with pytest.raises(MCPManifestError, match="NUL"):
        MCPServerCatalog().import_manifest({"servers": [entry]})


def test_mcp_catalog_audits_rejected_per_run_invocations(tmp_path):
    from ai_hacking_agent.storage.database import Database
    database = Database(tmp_path / "mcp-invocation-audit.sqlite")
    catalog = MCPServerCatalog(database)
    catalog.import_manifest({"servers": [{"name": "audit-server", "command": "python"}]})
    result = catalog.invoke("audit-server", "echo", {}, user_approved=False)
    assert result["status"] == "rejected"
    events = database.list_audit_events()
    event = next(item for item in events if item["event_type"] == "mcp.tool_invocation")
    assert "server=audit-server" in event["message"]
    assert "tool=echo" in event["message"]
    assert "status=rejected" in event["message"]


def test_tool_registry_approval_controls_enabled_state_and_audits_rejections():
    events = []
    registry = ToolRegistry(audit_callback=events.append)
    registry.register(EchoTool(), description="Test adapter", approved=False)
    assert registry.list_tools()[0]["enabled"] is False
    assert registry.invoke("echo-tool", {}, user_approved=True)["status"] == "rejected"
    assert events[-1]["event"] == "tool.invocation" and events[-1]["status"] == "rejected"
    registry.approve("echo-tool", approved=True, actor="reviewer", reason="Reviewed.")
    assert registry.list_tools()[0]["enabled"] is True
    assert registry.invoke("echo-tool", {}, user_approved=True)["status"] == "completed"
    registry.approve("echo-tool", approved=False, actor="reviewer", reason="Revoked.")
    assert registry.list_tools()[0]["enabled"] is False
    assert registry.invoke("echo-tool", {}, user_approved=True)["status"] == "rejected"


def test_tool_registry_requires_callable_scope_checker():
    with pytest.raises(ValueError, match="scope_checker"):
        ToolRegistry(scope_checker="yes")


def test_mcp_frame_reader_handles_partial_pipe_reads():
    import io
    import queue
    class PartialReader(io.BytesIO):
        def read(self, size=-1):
            return super().read(min(size, 3) if size >= 0 else size)
    payload = _mcp_frame({"jsonrpc": "2.0", "id": 77, "result": {"ok": True}})
    output = queue.Queue()
    MCPDockerRuntime._frame_reader(PartialReader(payload), output)
    response = MCPDockerRuntime(timeout=1)._receive(output)
    assert response == {"jsonrpc": "2.0", "id": 77, "result": {"ok": True}}


def test_tool_registry_rejects_recursively_nested_arguments_without_crashing():
    registry = ToolRegistry()
    registry.register(EchoTool(), description="Bounded JSON", approved=True)
    nested = {}
    cursor = nested
    for _ in range(1200):
        cursor["next"] = {}
        cursor = cursor["next"]
    result = registry.invoke("echo-tool", nested, user_approved=True)
    assert result["status"] == "rejected"
    assert result["reason"] == "Tool arguments must be JSON-safe."


def test_mcp_runtime_rejects_recursively_nested_tool_arguments():
    runtime = MCPDockerRuntime(timeout=1)
    nested = {}
    cursor = nested
    for _ in range(1200):
        cursor["next"] = {}
        cursor = cursor["next"]
    with pytest.raises(ValueError, match="JSON-safe"):
        runtime._invoke_approved({"image": "unused", "command": "python", "args": [], "env": {}},
                       "echo", nested)


def test_hermes_bridge_requires_strict_enablement_and_timeout_types():
    with pytest.raises(ValueError, match="boolean"):
        HermesBridgeAgent(command=[], enabled="false")
    with pytest.raises(ValueError, match="timeout"):
        HermesBridgeAgent(command=[], enabled=False, timeout=True)
    with pytest.raises(ValueError, match="timeout"):
        HermesBridgeAgent(command=[], enabled=False, timeout=0)


def test_hermes_bridge_rejects_nul_command_arguments(tmp_path):
    shim = tmp_path / "bridge.py"
    shim.write_text("print('{}')", encoding="utf-8")
    agent = HermesBridgeAgent(command=[sys.executable, str(shim) + chr(0)], enabled=True)
    result = agent.run({"target": "example.com"})
    assert result["status"] == "rejected"


def test_hermes_bridge_rejects_ambiguous_network_activity_flag(tmp_path):
    shim = tmp_path / "bridge.py"
    shim.write_text("import json; print(json.dumps({'status':'completed','network_activity':'false'}))",
                    encoding="utf-8")
    agent = HermesBridgeAgent(command=[sys.executable, str(shim)], enabled=True)
    result = agent.run({"target": "example.com"})
    assert result["status"] == "error"
    assert "network_activity must be a boolean" in result["reason"]


def test_mcp_runtime_skips_bounded_server_notifications_before_response():
    import queue
    output = queue.Queue()
    output.put(json.dumps({"jsonrpc": "2.0", "method": "notifications/progress",
                           "params": {"progress": 1}}).encode())
    output.put(json.dumps({"jsonrpc": "2.0", "id": 5, "result": {"ok": True}}).encode())
    response = MCPDockerRuntime(timeout=1)._receive(output, expected_id=5)
    assert response["result"]["ok"] is True


def test_mcp_runtime_rejects_wrong_response_id_and_notification_flood():
    import queue
    output = queue.Queue()
    output.put(json.dumps({"jsonrpc": "2.0", "id": 4, "result": {}}).encode())
    with pytest.raises(MCPRuntimeError, match="response ID"):
        MCPDockerRuntime(timeout=1)._receive(output, expected_id=5)
    output = queue.Queue()
    for _ in range(33):
        output.put(json.dumps({"jsonrpc": "2.0", "method": "notifications/progress",
                               "params": {}}).encode())
    with pytest.raises(MCPRuntimeError, match="too many"):
        MCPDockerRuntime(timeout=1)._receive(output, expected_id=5)


def test_mcp_runtime_requires_catalog_and_per_run_approval():
    runtime = MCPDockerRuntime(timeout=1)
    server = {"image": "registry.example/mcp@sha256:" + "e" * 64,
              "command": "python", "args": [], "env": {}, "status": "pending"}
    with pytest.raises(MCPRuntimeError, match="per-run"):
        runtime._invoke_approved(server, "echo", {}, user_approved=False)
    with pytest.raises(MCPRuntimeError, match="catalog-approved"):
        runtime._invoke_approved(dict(server, status="pending"), "echo", {}, user_approved=True)


def test_mcp_runtime_validates_required_tool_schema_before_call(monkeypatch):
    import subprocess
    import shutil
    server = {"image": "registry.example/mcp@sha256:" + "f" * 64,
              "command": "python", "args": [], "env": {}, "status": "approved"}
    frames = [
        {"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2024-11-05"}},
        {"jsonrpc": "2.0", "id": 2, "result": {"tools": [{
            "name": "needs-target", "inputSchema": {"type": "object",
            "required": ["target"], "properties": {"target": {"type": "string"}},
            "additionalProperties": False}}]}},
    ]
    monkeypatch.setattr(shutil, "which", lambda _: "/usr/bin/docker")
    monkeypatch.setattr(subprocess, "Popen", lambda *args, **kwargs: FakeMCPProcess(frames))
    with pytest.raises(MCPRuntimeError, match="missing required"):
        MCPDockerRuntime(timeout=1)._invoke_approved(server, "needs-target", {}, user_approved=True)


@pytest.mark.parametrize("arguments", [
    {"target": 123, "port": 443},
    {"target": "example.com", "port": 70000},
    {"target": "example.com", "port": 443, "unexpected": True},
    {"target": "", "port": 443},
])
def test_mcp_runtime_enforces_tool_schema_types_and_constraints(monkeypatch, arguments):
    import shutil
    import subprocess
    server = {"image": "registry.example/mcp@sha256:" + "1" * 64,
              "command": "python", "args": [], "env": {}, "status": "approved"}
    frames = [
        {"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2024-11-05"}},
        {"jsonrpc": "2.0", "id": 2, "result": {"tools": [{
            "name": "bounded-check", "inputSchema": {
                "type": "object", "required": ["target", "port"],
                "properties": {
                    "target": {"type": "string", "minLength": 1, "maxLength": 253},
                    "port": {"type": "integer", "minimum": 1, "maximum": 65535},
                },
                "additionalProperties": False,
            }}]}},
    ]
    process = FakeMCPProcess(frames)
    monkeypatch.setattr(shutil, "which", lambda _: "/usr/bin/docker")
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: process)
    with pytest.raises(MCPRuntimeError):
        MCPDockerRuntime(timeout=1)._invoke_approved(server, "bounded-check", arguments, user_approved=True)
    sent = process.stdin.getvalue()
    assert b'"id":3' not in sent


def test_mcp_schema_validator_rejects_unsupported_keywords_and_nested_schema_depth():
    schema = {"type": "string", "pattern": ".*"}
    with pytest.raises(MCPRuntimeError, match="unsupported validation"):
        MCPDockerRuntime._validate_schema_value(schema, "hello")
    nested = {"type": "object"}
    cursor = nested
    value = {}
    value_cursor = value
    for _ in range(22):
        child = {"type": "object", "properties": {"next": {}}}
        cursor["properties"] = {"next": child}
        cursor = child
        value_child = {}
        value_cursor["next"] = value_child
        value_cursor = value_child
    with pytest.raises(MCPRuntimeError, match="deeply nested"):
        MCPDockerRuntime._validate_schema_definition(nested)


@pytest.mark.parametrize("schema", [
    {"type": ["string", "null"]},
    {"type": {"object": True}},
    {"type": "object", "properties": {"x": "not-a-schema"}},
])
def test_mcp_schema_definition_rejects_malformed_schema_types(schema):
    with pytest.raises(MCPRuntimeError):
        MCPDockerRuntime._validate_schema_definition(schema)


def test_mcp_manifest_size_limit_also_applies_to_python_objects():
    oversized = {"servers": [
        {"name": f"server-{index:02d}", "command": "python",
         "args": ["x" * 512 for _ in range(32)]}
        for index in range(50)
    ]}
    with pytest.raises(MCPManifestError, match="128 KB"):
        MCPServerCatalog().import_manifest(oversized)


def test_mcp_manifest_rejects_non_json_python_values():
    with pytest.raises(MCPManifestError, match="bounded JSON"):
        MCPServerCatalog().import_manifest({"servers": [], "extra": float("nan")})


def test_tool_registry_fails_closed_if_start_audit_cannot_be_written():
    class CountingTool(ToolAdapter):
        name = "counting-tool"
        calls = 0
        def run(self, arguments):
            self.calls += 1
            return {"status": "completed"}
    def broken_audit(event):
        raise OSError("audit storage unavailable")
    tool = CountingTool()
    registry = ToolRegistry(audit_callback=broken_audit)
    registry.register(tool, description="Must be audited", approved=True)
    result = registry.invoke("counting-tool", {}, user_approved=True)
    assert result["status"] == "blocked"
    assert tool.calls == 0


def test_tool_registry_does_not_enable_approval_when_review_audit_fails():
    def broken_audit(event):
        raise OSError("audit storage unavailable")
    registry = ToolRegistry(audit_callback=broken_audit)
    registry.register(EchoTool(), description="Audited approval", approved=False)
    with pytest.raises(RuntimeError, match="could not be audited"):
        registry.approve("echo-tool", actor="reviewer", reason="Reviewed.")
    assert registry.list_tools()[0]["enabled"] is False


def test_mcp_catalog_validates_arguments_before_custom_runtime():
    class Runtime:
        calls = 0
        def invoke(self, *args, **kwargs):
            self.calls += 1
            return {"status": "completed"}
    runtime = Runtime()
    catalog = MCPServerCatalog(runtime=runtime)
    catalog.import_manifest({"servers": [{
        "name": "bounded-server", "command": "review-server",
        "image": "registry.example/mcp@sha256:" + "2" * 64,
    }]})
    catalog.approve("bounded-server")
    assert catalog.invoke("bounded-server", "echo", ["not", "object"],
                          user_approved=True)["status"] == "rejected"
    assert catalog.invoke("bounded-server", "echo", {"bad": float("nan")},
                          user_approved=True)["status"] == "rejected"
    assert runtime.calls == 0


def test_mcp_catalog_fails_closed_when_pre_execution_audit_fails(tmp_path):
    from ai_hacking_agent.storage.database import Database
    class Runtime:
        calls = 0
        def invoke(self, *args, **kwargs):
            self.calls += 1
            return {"status": "completed"}
    database = Database(tmp_path / "mcp-audit-failure.sqlite")
    runtime = Runtime()
    catalog = MCPServerCatalog(database, runtime=runtime)
    catalog.import_manifest({"servers": [{
        "name": "audit-blocked", "command": "review-server",
        "image": "registry.example/mcp@sha256:" + "3" * 64,
    }]})
    catalog.approve("audit-blocked")
    database.add_audit_event = lambda *args, **kwargs: (_ for _ in ()).throw(OSError("offline"))
    result = catalog.invoke("audit-blocked", "echo", {}, user_approved=True)
    assert result["status"] == "blocked"
    assert runtime.calls == 0


def test_mcp_catalog_without_persistent_audit_database_cannot_execute():
    class Runtime:
        calls = 0
        def invoke(self, *args, **kwargs):
            self.calls += 1
            return {"status": "completed"}
    runtime = Runtime()
    catalog = MCPServerCatalog(runtime=runtime)
    catalog.import_manifest({"servers": [{
        "name": "ephemeral-server", "command": "review-server",
        "image": "registry.example/mcp@sha256:" + "4" * 64,
    }]})
    catalog.approve("ephemeral-server")
    result = catalog.invoke("ephemeral-server", "echo", {}, user_approved=True)
    assert result["status"] == "blocked"
    assert "Persistent audit storage" in result["reason"]
    assert runtime.calls == 0


def test_tool_registry_requires_audit_sink_for_network_capabilities(tmp_path):
    from ai_hacking_agent.core.controller import MasterController
    controller = MasterController(tmp_path / "network-audit-required.sqlite")
    with pytest.raises(ValueError, match="audit callback"):
        ToolRegistry(scope_checker=controller.check_authorized_target).register(
            NetworkTool(), description="Network test", network_access=True,
            requires_scope=True, approved=True)


def test_mcp_receive_honors_expired_overall_deadline():
    import queue
    import time
    output = queue.Queue()
    with pytest.raises(MCPRuntimeError, match="overall invocation deadline"):
        MCPDockerRuntime(timeout=10)._receive(
            output, expected_id=1, deadline=time.monotonic() - 1)


def test_mcp_frame_reader_bounds_queued_response_frames():
    import io
    import queue
    frames = [
        {"jsonrpc": "2.0", "id": 1, "result": {"first": True}},
        {"jsonrpc": "2.0", "id": 2, "result": {"second": True}},
    ]
    output = queue.Queue(maxsize=1)
    MCPDockerRuntime._frame_reader(io.BytesIO(b"".join(_mcp_frame(x) for x in frames)), output)
    queued = output.get_nowait()
    assert isinstance(queued, MCPRuntimeError)
    assert "bounded response queue" in str(queued)


@pytest.mark.parametrize("schema", [None, {"type": "string"}])
def test_mcp_runtime_rejects_missing_or_non_object_tool_schemas(monkeypatch, schema):
    import shutil
    import subprocess
    server = {"image": "registry.example/mcp@sha256:" + "5" * 64,
              "command": "python", "args": [], "env": {}, "status": "approved"}
    tool = {"name": "unsafe-schema"}
    if schema is not None:
        tool["inputSchema"] = schema
    frames = [
        {"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2024-11-05"}},
        {"jsonrpc": "2.0", "id": 2, "result": {"tools": [tool]}},
    ]
    monkeypatch.setattr(shutil, "which", lambda _: "/usr/bin/docker")
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: FakeMCPProcess(frames))
    with pytest.raises(MCPRuntimeError, match="JSON object type"):
        MCPDockerRuntime(timeout=1)._invoke_approved(server, "unsafe-schema", {}, user_approved=True)


def test_mcp_manifest_rejects_duplicate_json_keys():
    manifest = '{"servers":[{"name":"server-one","command":"python","command":"bash"}]}'
    with pytest.raises(MCPManifestError, match="duplicate JSON object keys"):
        MCPServerCatalog().import_manifest(manifest)


def test_mcp_manifest_rejects_surrogate_string_input():
    with pytest.raises(MCPManifestError, match="UTF-8"):
        MCPServerCatalog().import_manifest("\ud800")


def test_mcp_runtime_public_api_requires_catalog_mediation():
    runtime = MCPDockerRuntime(timeout=1)
    server = {"image": "registry.example/mcp@sha256:" + "6" * 64,
              "command": "python", "args": [], "env": {}, "status": "approved"}
    with pytest.raises(MCPRuntimeError, match="through MCPServerCatalog"):
        runtime.invoke(server, "echo", {}, user_approved=True)


def test_tool_registry_reports_unconfirmed_outcome_if_final_audit_fails():
    class CountingTool(ToolAdapter):
        name = "final-audit-tool"
        calls = 0
        def run(self, arguments):
            self.calls += 1
            return {"status": "completed"}
    def flaky_audit(event):
        if event["status"] == "completed":
            raise OSError("audit store unavailable after execution")
    tool = CountingTool()
    registry = ToolRegistry(audit_callback=flaky_audit)
    registry.register(tool, description="Final audit behavior", approved=True)
    result = registry.invoke("final-audit-tool", {}, user_approved=True)
    assert tool.calls == 1
    assert result["status"] == "error"
    assert result["audit_status"] == "outcome_unrecorded"


def test_mcp_catalog_reports_unconfirmed_outcome_if_final_audit_fails(tmp_path):
    from ai_hacking_agent.storage.database import Database
    class Runtime:
        calls = 0
        def invoke(self, *args, **kwargs):
            self.calls += 1
            return {"status": "completed"}
    database = Database(tmp_path / "mcp-final-audit.sqlite")
    runtime = Runtime()
    catalog = MCPServerCatalog(database, runtime=runtime)
    catalog.import_manifest({"servers": [{
        "name": "final-audit-server", "command": "review-server",
        "image": "registry.example/mcp@sha256:" + "7" * 64,
    }]})
    catalog.approve("final-audit-server")
    original = database.add_audit_event
    writes = 0
    def fail_final(event_type, message, timestamp):
        nonlocal writes
        writes += 1
        if writes == 2:
            raise OSError("audit store unavailable after execution")
        return original(event_type, message, timestamp)
    database.add_audit_event = fail_final
    result = catalog.invoke("final-audit-server", "echo", {}, user_approved=True)
    assert runtime.calls == 1
    assert result["status"] == "error"
    assert result["audit_status"] == "outcome_unrecorded"


@pytest.mark.parametrize("manifest", [
    '{"servers":[],"extra":NaN}',
    '{"servers":[],"extra":Infinity}',
    '{"servers":[],"extra":1e999}',
    '{"servers":[],"unexpected":true}',
])
def test_mcp_json_text_rejects_non_finite_values_and_unknown_root_fields(manifest):
    with pytest.raises(MCPManifestError):
        MCPServerCatalog().import_manifest(manifest)


def test_mcp_json_text_enforces_bounded_json_depth():
    nested = '{"servers":[],"x":' + "[" * 40 + "0" + "]" * 40 + "}"
    with pytest.raises(MCPManifestError, match="bounded JSON"):
        MCPServerCatalog().import_manifest(nested)


@pytest.mark.parametrize("schema,value", [
    ({"type": "object", "properties": {"flag": {"enum": [1]}}}, {"flag": True}),
    ({"type": "object", "properties": {"flag": {"const": 0}}}, {"flag": False}),
])
def test_mcp_schema_enum_and_const_do_not_treat_booleans_as_numbers(schema, value):
    with pytest.raises(MCPRuntimeError, match="enum|constant"):
        MCPDockerRuntime._validate_schema_value(schema, value)


def test_mcp_runtime_rejects_duplicate_and_non_finite_jsonrpc_fields():
    import queue
    runtime = MCPDockerRuntime(timeout=1)
    for payload in (
        b'{"jsonrpc":"2.0","id":5,"id":6,"result":{}}',
        b'{"jsonrpc":"2.0","id":5,"result":{"value":NaN}}',
        b'{"jsonrpc":"2.0","id":5,"result":' + b'[' * 40 + b'0' + b']' * 40 + b'}',
    ):
        output = queue.Queue()
        output.put(payload)
        with pytest.raises(MCPRuntimeError, match="invalid or unbounded JSON"):
            runtime._receive(output, expected_id=5)


def test_mcp_frame_reader_rejects_duplicate_content_length_headers():
    import io
    import queue
    output = queue.Queue()
    payload = b"Content-Length: 2\r\ncontent-length: 2\r\n\r\n{}"
    MCPDockerRuntime._frame_reader(io.BytesIO(payload), output)
    error = output.get_nowait()
    assert isinstance(error, MCPRuntimeError)
    assert "duplicate or invalid headers" in str(error)


def test_mcp_manifest_batch_import_uses_atomic_database_batch(tmp_path, monkeypatch):
    from ai_hacking_agent.storage.database import Database
    database = Database(tmp_path / "mcp-manifest-batch.sqlite")
    original = database._append_audit_event
    writes = 0
    def fail_second(db, event_type, message, created_at):
        nonlocal writes
        writes += 1
        if writes == 2:
            raise OSError("audit unavailable during import")
        return original(db, event_type, message, created_at)
    monkeypatch.setattr(database, "_append_audit_event", fail_second)
    catalog = MCPServerCatalog(database)
    with pytest.raises(OSError):
        catalog.import_manifest({"servers": [
            {"name": "batch-one", "command": "python"},
            {"name": "batch-two", "command": "python"},
        ]})
    assert database.list_mcp_servers() == []


def test_mcp_runtime_removes_container_after_attached_client_timeout(monkeypatch):
    import shutil
    import subprocess
    server = {"image": "registry.example/mcp@sha256:" + "8" * 64,
              "command": "python", "args": [], "env": {}, "status": "approved"}
    frames = [
        {"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2024-11-05"}},
        {"jsonrpc": "2.0", "id": 2, "result": {"tools": [{"name": "echo", "inputSchema": {"type": "object"}}]}},
        {"jsonrpc": "2.0", "id": 3, "result": {"content": []}},
        {"jsonrpc": "2.0", "id": 4, "result": {}},
    ]
    class HangingProcess(FakeMCPProcess):
        def wait(self, timeout=None):
            if not self.killed:
                raise subprocess.TimeoutExpired("docker", timeout)
            return self.returncode
        def poll(self):
            return self.returncode if self.killed else None
    process = HangingProcess(frames)
    cleanup = {}
    monkeypatch.setattr(shutil, "which", lambda _: "/usr/bin/docker")
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: process)
    def fake_run(command, **kwargs):
        cleanup["command"] = command
        cleanup["kwargs"] = kwargs
        return type("Result", (), {"returncode": 0, "stdout": b"", "stderr": b""})()
    monkeypatch.setattr(subprocess, "run", fake_run)
    with pytest.raises(MCPRuntimeError, match="did not stop"):
        MCPDockerRuntime(timeout=2)._invoke_approved(
            server, "echo", {}, user_approved=True)
    assert cleanup["command"][:3] == ["/usr/bin/docker", "rm", "-f"]
    assert cleanup["command"][3].startswith("aha-mcp-")
    assert cleanup["kwargs"]["shell"] is False


def test_mcp_runtime_fails_closed_when_daemon_cleanup_cannot_be_confirmed(monkeypatch):
    import subprocess
    monkeypatch.setattr(subprocess, "run",
                        lambda *a, **k: type("Result", (), {
                            "returncode": 1, "stdout": b"", "stderr": b"daemon unavailable"})())
    assert MCPDockerRuntime._remove_container("/usr/bin/docker", "aha-mcp-" + "a" * 32) is False


def test_mcp_runtime_does_not_report_success_when_shutdown_handshake_fails(monkeypatch):
    import shutil
    import subprocess
    server = {"image": "registry.example/mcp@sha256:" + "9" * 64,
              "command": "python", "args": [], "env": {}, "status": "approved"}
    frames = [
        {"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2024-11-05"}},
        {"jsonrpc": "2.0", "id": 2, "result": {"tools": [{"name": "echo", "inputSchema": {"type": "object"}}]}},
        {"jsonrpc": "2.0", "id": 3, "result": {"content": []}},
        {"jsonrpc": "2.0", "id": 4, "error": {"code": -1, "message": "shutdown refused"}},
    ]
    monkeypatch.setattr(shutil, "which", lambda _: "/usr/bin/docker")
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: FakeMCPProcess(frames))
    with pytest.raises(MCPRuntimeError, match="shutdown handshake was not confirmed"):
        MCPDockerRuntime(timeout=2)._invoke_approved(
            server, "echo", {}, user_approved=True)


@pytest.mark.parametrize("args", [
    ["--api-key", "secret-value"],
    ["--access-token=secret-value"],
    ["--header", "Authorization: Bearer abcdefghijklmnop"],
    ["--config", "token=secret-value"],
    ["line1\nline2"],
])
def test_mcp_manifest_rejects_secret_flags_and_control_characters(args):
    with pytest.raises(MCPManifestError, match="arguments"):
        MCPServerCatalog().import_manifest({"servers": [
            {"name": "unsafe-args", "command": "python", "args": args}
        ]})


def test_mcp_docker_command_revalidates_secret_arguments(monkeypatch):
    import shutil
    monkeypatch.setattr(shutil, "which", lambda _: "/usr/bin/docker")
    server = {"image": "registry.example/mcp@sha256:" + "a" * 64,
              "command": "python", "args": ["--token", "secret-value"],
              "env": {}, "status": "approved"}
    with pytest.raises(MCPRuntimeError, match="credentials"):
        MCPDockerRuntime().docker_command(server)


@pytest.mark.parametrize("payload", [
    b'{"jsonrpc":"2.0","id":true,"result":{}}',
    b'{"jsonrpc":"2.0","id":1.0,"result":{}}',
    b'{"jsonrpc":"2.0","result":{}}',
])
def test_mcp_runtime_rejects_non_integer_or_missing_response_ids(payload):
    import queue
    output = queue.Queue()
    output.put(payload)
    with pytest.raises(MCPRuntimeError, match="response ID"):
        MCPDockerRuntime(timeout=1)._receive(output)


def test_mcp_runtime_rejects_malformed_initialize_result(monkeypatch):
    import shutil
    import subprocess
    server = {"image": "registry.example/mcp@sha256:" + "b" * 64,
              "command": "python", "args": [], "env": {}, "status": "approved"}
    monkeypatch.setattr(shutil, "which", lambda _: "/usr/bin/docker")
    monkeypatch.setattr(subprocess, "Popen",
                        lambda *a, **k: FakeMCPProcess([
                            {"jsonrpc": "2.0", "id": 1, "result": []}]))
    with pytest.raises(MCPRuntimeError, match="initialization"):
        MCPDockerRuntime(timeout=1)._invoke_approved(
            server, "echo", {}, user_approved=True)
