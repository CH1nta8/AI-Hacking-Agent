import json
import sys

import pytest

from ai_hacking_agent.integrations.hermes import HermesBridgeAgent
from ai_hacking_agent.tools.base import ToolAdapter
from ai_hacking_agent.tools.registry import ToolRegistry
from ai_hacking_agent.tools.mcp import MCPManifestError, MCPServerCatalog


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


def test_tool_registry_requires_scope_for_network_tools():
    registry = ToolRegistry()
    with pytest.raises(ValueError):
        registry.register(NetworkTool(), description="Network test", network_access=True)
    registry.register(NetworkTool(), description="Network test", network_access=True,
                      requires_scope=True, approved=True)
    assert registry.invoke("network-tool", {}, user_approved=True)["status"] == "blocked"
    class Allowed:
        allowed = True
    assert registry.invoke("network-tool", {}, scope_decision=Allowed(),
                           user_approved=True)["status"] == "completed"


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
         "args": ["-m", "review_server"], "env": {"MODE": "safe"}}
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
