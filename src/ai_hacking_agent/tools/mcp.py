"""Offline MCP server manifest validation and human approval catalog.

This catalog deliberately does not launch servers, install packages, or execute tools.
"""
from __future__ import annotations

import json
import re
from copy import deepcopy
from typing import Any

from ai_hacking_agent.tools.mcp_runtime import MCPDockerRuntime, MCPRuntimeError


class MCPManifestError(ValueError):
    pass


class MCPServerCatalog:
    MAX_MANIFEST_BYTES = 128_000
    MAX_SERVERS = 50

    def __init__(self, database=None, runtime: MCPDockerRuntime | None = None) -> None:
        self.database = database
        self.runtime = runtime or MCPDockerRuntime()
        self._servers: dict[str, dict[str, Any]] = {}

    @staticmethod
    def _validate_server(item: Any) -> dict[str, Any]:
        if not isinstance(item, dict):
            raise MCPManifestError("Each MCP server entry must be an object.")
        unknown = set(item) - {"name", "transport", "command", "args", "env", "image", "source_candidate_id"}
        if unknown:
            raise MCPManifestError("MCP server entry contains unsupported fields.")
        name = item.get("name")
        transport = item.get("transport", "stdio")
        if not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{1,63}", name):
            raise MCPManifestError("MCP server name is invalid.")
        if transport != "stdio":
            raise MCPManifestError("Only stdio MCP manifests are accepted in this offline catalog.")
        command = item.get("command")
        args = item.get("args", [])
        if not isinstance(command, str) or not command.strip() or len(command) > 512:
            raise MCPManifestError("MCP command must be a non-empty executable name.")
        if not isinstance(args, list) or len(args) > 32 or any(not isinstance(x, str) or len(x) > 512 or "\\x00" in x for x in args):
            raise MCPManifestError("MCP args must be a bounded list of strings.")
        env = item.get("env", {})
        if not isinstance(env, dict) or len(env) > 20:
            raise MCPManifestError("MCP environment must be a small object.")
        for key, value in env.items():
            if not isinstance(key, str) or not re.fullmatch(r"[A-Z_][A-Z0-9_]{0,63}", key):
                raise MCPManifestError("MCP environment variable name is invalid.")
            if any(word in key.lower() for word in ("token", "secret", "password", "key", "credential")):
                raise MCPManifestError("Secrets must be injected through a future secret manager, not stored in manifests.")
            if not isinstance(value, str) or len(value) > 1024:
                raise MCPManifestError("MCP environment values must be bounded strings.")
        source_candidate_id = item.get("source_candidate_id")
        if source_candidate_id is not None and (
                not isinstance(source_candidate_id, str) or not re.fullmatch(r"[0-9a-fA-F-]{36}", source_candidate_id)):
            raise MCPManifestError("Source candidate ID must be a UUID.")
        image = item.get("image")
        if image is not None:
            try:
                MCPDockerRuntime.validate_image(image)
            except MCPRuntimeError as exc:
                raise MCPManifestError(str(exc)) from None
            if env:
                raise MCPManifestError("Sandboxed MCP servers cannot receive manifest environment values.")
            if command.lower() in {"sh", "bash", "dash", "zsh", "ash", "busybox"} or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", command):
                raise MCPManifestError("Sandboxed MCP command must be a non-shell executable token.")
        return {"name": name, "transport": "stdio", "command": command,
                "args": list(args), "env": dict(env), "image": image,
                "source_candidate_id": source_candidate_id, "status": "pending",
                "auto_start": False, "auto_install": False, "tools": []}

    def import_manifest(self, data: Any) -> list[dict[str, Any]]:
        if isinstance(data, (str, bytes)):
            raw = data.encode("utf-8") if isinstance(data, str) else data
            if len(raw) > self.MAX_MANIFEST_BYTES:
                raise MCPManifestError("MCP manifest exceeds 128 KB.")
            try:
                data = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise MCPManifestError("MCP manifest must be valid UTF-8 JSON.") from exc
        if not isinstance(data, dict) or not isinstance(data.get("servers"), list):
            raise MCPManifestError("MCP manifest must contain a servers array.")
        if len(data["servers"]) > self.MAX_SERVERS:
            raise MCPManifestError("MCP manifest exceeds the 50-server limit.")
        prepared = [self._validate_server(item) for item in data["servers"]]
        names = [item["name"].casefold() for item in prepared]
        if len(set(names)) != len(names):
            raise MCPManifestError("MCP server names must be unique (case-insensitive).")
        self._servers = {item["name"]: item for item in prepared}
        if self.database is not None:
            for item in prepared:
                source_id = item.get("source_candidate_id")
                if source_id:
                    source = self.database.get_discovery_candidate(source_id)
                    if source is None or source.get("review_status") != "approved":
                        raise MCPManifestError(
                            "MCP integration requires an approved discovery source candidate.")
            for item in prepared:
                self.database.save_mcp_server(item)
            return self.list_servers()
        if any(item.get("source_candidate_id") for item in prepared):
            raise MCPManifestError("A database is required to verify discovered MCP source approval.")
        return self.list_servers()

    def approve(self, name: str, approved: bool = True, *, actor: str = "operator",
                reason: str = "Manual MCP server review.") -> dict[str, Any]:
        if type(approved) is not bool:
            raise ValueError("MCP approval decision must be a boolean.")
        if self.database is not None:
            result = self.database.review_mcp_server(
                name, "approved" if approved else "rejected", actor, reason)
            if result is None:
                raise KeyError(f"Unknown MCP server: {name}")
            return result
        key = next((key for key in self._servers if key.casefold() == name.casefold()), None)
        if key is None:
            raise KeyError(f"Unknown MCP server: {name}")
        self._servers[key]["status"] = "approved" if approved else "rejected"
        return deepcopy(self._servers[key])

    def list_servers(self) -> list[dict[str, Any]]:
        if self.database is not None:
            return self.database.list_mcp_servers()
        return deepcopy(list(self._servers.values()))

    def invoke(self, name: str, tool_name: str, arguments: dict[str, Any], *,
               user_approved: bool = False) -> dict[str, Any]:
        if type(user_approved) is not bool or user_approved is not True:
            return {"status": "rejected", "reason": "Explicit per-run MCP approval is required."}
        if self.database is not None:
            server = self.database.get_mcp_server(name)
        else:
            key = next((key for key in self._servers if key.casefold() == name.casefold()), None)
            server = deepcopy(self._servers[key]) if key is not None else None
        if server is None:
            return {"status": "rejected", "reason": "MCP server is not registered."}
        if server.get("status") != "approved":
            return {"status": "rejected", "reason": "MCP server definition requires review approval."}
        source_id = server.get("source_candidate_id")
        if source_id and self.database is not None:
            source = self.database.get_discovery_candidate(source_id)
            if source is None or source.get("review_status") != "approved":
                self.database.add_audit_event("mcp.source_approval_revoked",
                    f"server={name[:64]}; source_candidate_id={source_id}; tool={tool_name[:128]}",
                    __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat())
                return {"status": "rejected",
                        "reason": "The discovery source is no longer approved; re-review the repository before MCP invocation."}
        if not server.get("image"):
            return {"status": "rejected", "reason": "MCP runtime requires a digest-pinned Docker image."}
        try:
            result = self.runtime.invoke(server, tool_name, arguments)
        except (MCPRuntimeError, ValueError) as exc:
            result = {"status": "error", "reason": str(exc)}
        if self.database is not None:
            self.database.add_audit_event("mcp.tool_invoked",
                f"server={name[:64]}; tool={tool_name[:128]}; status={result.get('status')}",
                __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat())
        return result
