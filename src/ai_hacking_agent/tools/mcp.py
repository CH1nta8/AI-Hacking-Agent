"""Offline MCP server manifest validation and human approval catalog.

This catalog deliberately does not launch servers, install packages, or execute tools.
"""
from __future__ import annotations

import json
import re
from copy import deepcopy
from datetime import datetime, timezone
from typing import Any

from ai_hacking_agent.policy.safe_json import validate_json_structure
from ai_hacking_agent.tools.mcp_runtime import MCPDockerRuntime, MCPRuntimeError


class MCPManifestError(ValueError):
    pass


def _unique_json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise MCPManifestError("MCP manifest contains duplicate JSON object keys.")
        result[key] = value
    return result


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
        if (not isinstance(args, list) or len(args) > 32
                or any(not isinstance(x, str) or len(x) > 512 or chr(0) in x for x in args)):
            raise MCPManifestError("MCP args must be a bounded list of NUL-free strings.")
        if chr(0) in command:
            raise MCPManifestError("MCP command must not contain NUL bytes.")
        env = item.get("env", {})
        if not isinstance(env, dict):
            raise MCPManifestError("MCP environment must be an object.")
        if env:
            raise MCPManifestError(
                "MCP manifest environment values are disabled until a dedicated secret manager is available.")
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
            try:
                raw = data.encode("utf-8") if isinstance(data, str) else data
            except UnicodeError:
                raise MCPManifestError("MCP manifest must be valid UTF-8 JSON.") from None
            if len(raw) > self.MAX_MANIFEST_BYTES:
                raise MCPManifestError("MCP manifest exceeds 128 KB.")
            try:
                data = json.loads(
                    raw.decode("utf-8"),
                    object_pairs_hook=_unique_json_object,
                    parse_constant=lambda value: (_ for _ in ()).throw(
                        MCPManifestError("MCP manifest contains a non-finite JSON number.")),
                )
            except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
                raise MCPManifestError("MCP manifest must be valid UTF-8 JSON.") from exc
            try:
                validate_json_structure(data)
            except ValueError:
                raise MCPManifestError("MCP manifest must be bounded JSON data.") from None
        else:
            try:
                validate_json_structure(data)
                raw = json.dumps(data, ensure_ascii=False, allow_nan=False,
                                 separators=(",", ":")).encode("utf-8")
            except (TypeError, ValueError, RecursionError, UnicodeError):
                raise MCPManifestError("MCP manifest must be bounded JSON data.") from None
            if len(raw) > self.MAX_MANIFEST_BYTES:
                raise MCPManifestError("MCP manifest exceeds 128 KB.")
        if (not isinstance(data, dict) or set(data) != {"servers"}
                or not isinstance(data.get("servers"), list)):
            raise MCPManifestError("MCP manifest must contain only a servers array.")
        if len(data["servers"]) > self.MAX_SERVERS:
            raise MCPManifestError("MCP manifest exceeds the 50-server limit.")
        prepared = [self._validate_server(item) for item in data["servers"]]
        names = [item["name"].casefold() for item in prepared]
        if len(set(names)) != len(names):
            raise MCPManifestError("MCP server names must be unique (case-insensitive).")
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
            self._servers = {item["name"]: item for item in prepared}
            return self.list_servers()
        if any(item.get("source_candidate_id") for item in prepared):
            raise MCPManifestError("A database is required to verify discovered MCP source approval.")
        self._servers = {item["name"]: item for item in prepared}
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

    def _audit_invocation(self, name: Any, tool_name: Any, status: str) -> bool:
        if self.database is None:
            return True
        safe_server = re.sub(r"[^A-Za-z0-9_.-]", "_", str(name))[:64]
        safe_tool = re.sub(r"[^A-Za-z0-9_.-]", "_", str(tool_name))[:128]
        safe_status = re.sub(r"[^A-Za-z0-9_.-]", "_", str(status))[:32]
        try:
            self.database.add_audit_event(
                "mcp.tool_invocation",
                f"server={safe_server}; tool={safe_tool}; status={safe_status}",
                datetime.now(timezone.utc).isoformat(),
            )
            return True
        except Exception:
            return False

    def invoke(self, name: str, tool_name: str, arguments: dict[str, Any], *,
               user_approved: bool = False) -> dict[str, Any]:
        def reject(status: str, reason: str) -> dict[str, Any]:
            self._audit_invocation(name, tool_name, status)
            return {"status": status, "reason": reason}

        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{1,63}", name):
            return reject("rejected", "MCP server name is invalid.")
        if not isinstance(tool_name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", tool_name):
            return reject("rejected", "MCP tool name is invalid.")
        if type(user_approved) is not bool or user_approved is not True:
            return reject("rejected", "Explicit per-run MCP approval is required.")
        if not isinstance(arguments, dict):
            return reject("rejected", "MCP tool arguments must be a JSON object.")
        try:
            validate_json_structure(arguments)
            encoded = json.dumps(arguments, ensure_ascii=False, allow_nan=False,
                                 separators=(",", ":")).encode("utf-8")
        except (TypeError, ValueError, RecursionError, UnicodeError):
            return reject("rejected", "MCP tool arguments must be bounded JSON data.")
        if len(encoded) > 64_000:
            return reject("rejected", "MCP tool arguments exceed 64 KB.")
        if self.database is None:
            return {"status": "blocked",
                    "reason": "Persistent audit storage is required before MCP tool execution."}
        try:
            if self.database is not None:
                server = self.database.get_mcp_server(name)
            else:
                key = next((key for key in self._servers if key.casefold() == name.casefold()), None)
                server = deepcopy(self._servers[key]) if key is not None else None
        except Exception:
            return reject("blocked", "MCP server approval state could not be verified.")
        if not isinstance(server, dict):
            return reject("rejected", "MCP server is not registered.")
        if server.get("status") != "approved":
            return reject("rejected", "MCP server definition requires review approval.")
        source_id = server.get("source_candidate_id")
        if source_id:
            if self.database is None:
                return reject("blocked", "A database is required to verify MCP source approval.")
            try:
                source = self.database.get_discovery_candidate(source_id)
            except Exception:
                return reject("blocked", "MCP source approval state could not be verified.")
            if source is None or source.get("review_status") != "approved":
                self._audit_invocation(name, tool_name, "source_approval_revoked")
                return reject("rejected",
                              "The discovery source is no longer approved; re-review the repository before MCP invocation.")
        if not server.get("image"):
            return reject("rejected", "MCP runtime requires a digest-pinned Docker image.")
        if not self._audit_invocation(name, tool_name, "started"):
            return {"status": "blocked",
                    "reason": "MCP invocation could not be audited before execution."}
        try:
            if isinstance(self.runtime, MCPDockerRuntime):
                result = self.runtime._invoke_approved(
                    server, tool_name, arguments, user_approved=True)
            else:
                result = self.runtime.invoke(server, tool_name, arguments, user_approved=True)
            if not isinstance(result, dict):
                result = {"status": "error", "reason": "MCP runtime returned an invalid result."}
        except Exception as exc:
            result = {"status": "error", "reason": "MCP runtime invocation failed.",
                      "error_type": type(exc).__name__}
        if not self._audit_invocation(name, tool_name, str(result.get("status", "unknown"))):
            return {"status": "error",
                    "reason": "MCP tool ran, but its final audit event could not be persisted; outcome is unconfirmed.",
                    "audit_status": "outcome_unrecorded"}
        return result
