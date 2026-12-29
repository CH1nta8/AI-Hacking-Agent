"""One-shot MCP stdio client inside a network-isolated Docker sandbox.

Only digest-pinned, pre-pulled images are accepted. The container receives no
host mounts, secrets, Docker socket, or network. This runtime is intentionally
limited to local/offline MCP tools.
"""
from __future__ import annotations

import json
import math
import os
import queue
import re
import shutil
import subprocess
import threading
import time
from typing import Any
from uuid import uuid4

from ai_hacking_agent.policy.safe_json import validate_json_structure


class MCPRuntimeError(RuntimeError):
    """Safe MCP runtime error."""


def _unique_json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise MCPRuntimeError("MCP server returned duplicate JSON object keys.")
        result[key] = value
    return result


def _reject_json_constant(value):
    raise MCPRuntimeError("MCP server returned a non-finite JSON number.")


class MCPDockerRuntime:
    MAX_FRAME_BYTES = 1_000_000
    MAX_RESULT_BYTES = 256_000

    def __init__(self, docker_executable: str = "docker", timeout: int = 20):
        if not isinstance(timeout, int) or isinstance(timeout, bool) or not 1 <= timeout <= 120:
            raise ValueError("MCP runtime timeout must be between 1 and 120 seconds.")
        self.docker_executable = docker_executable
        self.timeout = timeout

    @staticmethod
    def validate_args(args: Any) -> list[str]:
        if not isinstance(args, list) or len(args) > 32:
            raise MCPRuntimeError("MCP container arguments are invalid or exceed their bounds.")
        sensitive_flag = re.compile(
            r"(?i)^--?[a-z0-9_-]*(?:api[-_]?key|access[-_]?token|auth(?:orization)?|"
            r"client[-_]?secret|password|passwd|token|secret)(?:=|$)")
        secret_value = re.compile(
            r"(?i)(?:\bbearer\s+\S+|(?:api[-_]?key|access[-_]?token|"
            r"authorization|password|passwd|token|secret)\s*[:=]\s*\S+|"
            r"\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|"
            r"AKIA[A-Z0-9]{16})\b)")
        previous_secret_flag = False
        for item in args:
            if (not isinstance(item, str) or len(item) > 512
                    or any(ord(char) < 32 or ord(char) == 127 for char in item)):
                raise MCPRuntimeError("MCP container arguments must be bounded, NUL-free and control-free strings.")
            if previous_secret_flag or sensitive_flag.match(item) or secret_value.search(item):
                raise MCPRuntimeError(
                    "MCP manifest arguments cannot be used to pass credentials or secret values.")
            previous_secret_flag = bool(sensitive_flag.match(item))
        return list(args)

    @staticmethod
    def validate_image(image: str) -> str:
        if not isinstance(image, str) or len(image) > 255 or not re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9._/:+-]{0,190}@sha256:[a-fA-F0-9]{64}", image
        ):
            raise MCPRuntimeError("MCP runtime requires an image pinned by a SHA-256 digest.")
        return image

    def docker_command(self, server: dict[str, Any], *,
                       container_name: str | None = None) -> list[str]:
        image = self.validate_image(server.get("image"))
        if container_name is None:
            container_name = "aha-mcp-" + uuid4().hex
        if not isinstance(container_name, str) or not re.fullmatch(r"aha-mcp-[a-f0-9]{32}", container_name):
            raise MCPRuntimeError("MCP container name is invalid.")
        command = server.get("command")
        args = server.get("args", [])
        if (not isinstance(command, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", command)
                or command.lower() in {"sh", "bash", "dash", "zsh", "ash", "busybox"}):
            raise MCPRuntimeError("Container command must be a non-shell executable token.")
        args = self.validate_args(args)
        if server.get("env"):
            raise MCPRuntimeError("MCP runtime does not inject environment values or secrets.")
        executable = shutil.which(self.docker_executable)
        if not executable:
            raise MCPRuntimeError("Docker is not installed or is not available on PATH.")
        return [
            executable, "run", "--rm", "--name", container_name, "-i", "--pull=never",
            "--network=none", "--read-only", "--user=65532:65532", "--cap-drop=ALL",
            "--security-opt=no-new-privileges", "--pids-limit=64",
            "--memory=512m", "--cpus=1",
            "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
            image, command, *args,
        ]

    @staticmethod
    def _remove_container(docker_executable: str, container_name: str) -> bool:
        """Best-effort daemon-side cleanup after the attached Docker client is killed."""
        try:
            result = subprocess.run(
                [docker_executable, "rm", "-f", container_name],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                timeout=5, check=False, shell=False,
                env={"PATH": os.defpath, "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"},
            )
        except (OSError, subprocess.TimeoutExpired):
            return False
        if result.returncode == 0:
            return True
        output = (result.stdout or b"") + (result.stderr or b"")
        if isinstance(output, str):
            output = output.encode("utf-8", "replace")
        return b"no such container" in output.lower()

    @staticmethod
    def _queue_output(output: queue.Queue, payload: Any) -> bool:
        try:
            output.put_nowait(payload)
            return True
        except queue.Full:
            # Drop the queued frames and replace them with one terminal error.
            # This bounds memory even if a server floods unsolicited messages.
            while True:
                try:
                    output.get_nowait()
                except queue.Empty:
                    break
            try:
                output.put_nowait(MCPRuntimeError("MCP server exceeded the bounded response queue."))
            except queue.Full:
                pass
            return False

    @staticmethod
    def _frame_reader(stream, output: queue.Queue) -> None:
        try:
            while True:
                headers: dict[str, str] = {}
                header_size = 0
                while True:
                    line = stream.readline(8193)
                    if not line:
                        MCPDockerRuntime._queue_output(output, None)
                        return
                    header_size += len(line)
                    if header_size > 8192:
                        MCPDockerRuntime._queue_output(output, MCPRuntimeError("MCP response headers exceeded 8 KB."))
                        return
                    if line in (b"\r\n", b"\n"):
                        break
                    if b":" not in line:
                        MCPDockerRuntime._queue_output(output, MCPRuntimeError("MCP response contains malformed headers."))
                        return
                    key, value = line.decode("ascii", "strict").split(":", 1)
                    normalized_key = key.strip().lower()
                    if not normalized_key or normalized_key in headers:
                        MCPDockerRuntime._queue_output(
                            output, MCPRuntimeError("MCP response contains duplicate or invalid headers."))
                        return
                    headers[normalized_key] = value.strip()
                length_text = headers.get("content-length")
                if not length_text or not length_text.isdigit():
                    MCPDockerRuntime._queue_output(output, MCPRuntimeError("MCP response is missing Content-Length."))
                    return
                length = int(length_text)
                if not 1 <= length <= MCPDockerRuntime.MAX_FRAME_BYTES:
                    MCPDockerRuntime._queue_output(output, MCPRuntimeError("MCP response frame size is invalid."))
                    return
                body_parts = []
                remaining = length
                while remaining:
                    chunk = stream.read(remaining)
                    if not chunk:
                        MCPDockerRuntime._queue_output(output, MCPRuntimeError("MCP response frame was truncated."))
                        return
                    body_parts.append(chunk)
                    remaining -= len(chunk)
                if not MCPDockerRuntime._queue_output(output, b"".join(body_parts)):
                    return
        except Exception as exc:
            MCPDockerRuntime._queue_output(output, MCPRuntimeError(f"MCP response reader failed ({type(exc).__name__})."))

    @staticmethod
    def _send(stream, message: dict[str, Any]) -> None:
        payload = json.dumps(message, ensure_ascii=False, separators=(",", ":"),
                             allow_nan=False).encode("utf-8")
        if not 1 <= len(payload) <= MCPDockerRuntime.MAX_FRAME_BYTES:
            raise MCPRuntimeError("MCP request frame size is invalid.")
        stream.write(f"Content-Length: {len(payload)}\r\n\r\n".encode("ascii") + payload)
        stream.flush()

    def _receive(self, output: queue.Queue, expected_id: int | None = None,
                 deadline: float | None = None) -> dict[str, Any]:
        skipped_notifications = 0
        while True:
            timeout = self.timeout if deadline is None else deadline - time.monotonic()
            if timeout <= 0:
                raise MCPRuntimeError("MCP server exceeded the overall invocation deadline.")
            try:
                payload = output.get(timeout=timeout)
            except queue.Empty:
                raise MCPRuntimeError("MCP server response timed out.") from None
            if payload is None:
                raise MCPRuntimeError("MCP server closed its output unexpectedly.")
            if isinstance(payload, MCPRuntimeError):
                raise payload
            try:
                result = json.loads(payload.decode("utf-8"),
                                    object_pairs_hook=_unique_json_object,
                                    parse_constant=_reject_json_constant)
                validate_json_structure(result, max_depth=32, max_nodes=10_000)
            except (UnicodeDecodeError, json.JSONDecodeError, RecursionError,
                    ValueError, MCPRuntimeError):
                raise MCPRuntimeError("MCP server returned invalid or unbounded JSON.") from None
            if not isinstance(result, dict) or result.get("jsonrpc") != "2.0":
                raise MCPRuntimeError("MCP server response violated the JSON-RPC 2.0 contract.")
            # MCP servers may send progress/log notifications before the
            # response to a request. Ignore a bounded number of notifications.
            if "method" in result and "id" not in result:
                skipped_notifications += 1
                if skipped_notifications > 32:
                    raise MCPRuntimeError("MCP server emitted too many unsolicited notifications.")
                continue
            response_id = result.get("id")
            if type(response_id) is not int or response_id < 0:
                raise MCPRuntimeError("MCP server response ID must be a non-negative integer.")
            if expected_id is not None and response_id != expected_id:
                raise MCPRuntimeError("MCP server response ID did not match the outstanding request.")
            return result

    @staticmethod
    def _schema_values_equal(left: Any, right: Any) -> bool:
        """Compare JSON values without Python's bool/int equality ambiguity."""
        if isinstance(left, bool) or isinstance(right, bool):
            return type(left) is bool and type(right) is bool and left is right
        if isinstance(left, (int, float)) and isinstance(right, (int, float)):
            return left == right
        if type(left) is not type(right):
            return False
        if isinstance(left, dict):
            return (left.keys() == right.keys()
                    and all(MCPDockerRuntime._schema_values_equal(left[key], right[key])
                            for key in left))
        if isinstance(left, list):
            return (len(left) == len(right)
                    and all(MCPDockerRuntime._schema_values_equal(a, b)
                            for a, b in zip(left, right)))
        return left == right

    @staticmethod
    def _validate_schema_definition(schema: dict[str, Any], *, depth: int = 0) -> None:
        """Validate schema structure even when an argument omits optional fields."""
        if depth > 20 or not isinstance(schema, dict):
            raise MCPRuntimeError("MCP tool input schema is malformed or too deeply nested.")
        allowed = {
            "type", "required", "properties", "additionalProperties", "items",
            "enum", "const", "minimum", "maximum", "exclusiveMinimum",
            "exclusiveMaximum", "minLength", "maxLength", "minItems",
            "maxItems", "uniqueItems", "title", "description", "default",
            "examples", "$schema", "$id",
        }
        if set(schema) - allowed:
            raise MCPRuntimeError("MCP tool input schema uses unsupported validation keywords.")
        if "type" in schema and (
                not isinstance(schema["type"], str) or schema["type"] not in {
                    "object", "array", "string", "boolean", "integer", "number", "null"
                }):
            raise MCPRuntimeError("MCP tool input schema declares an unsupported type.")
        required = schema.get("required", [])
        properties = schema.get("properties", {})
        additional = schema.get("additionalProperties", True)
        if (not isinstance(required, list) or any(not isinstance(k, str) for k in required)
                or not isinstance(properties, dict) or not isinstance(additional, (bool, dict))):
            raise MCPRuntimeError("MCP tool object schema is malformed.")
        for child in properties.values():
            MCPDockerRuntime._validate_schema_definition(child, depth=depth + 1)
        if isinstance(additional, dict):
            MCPDockerRuntime._validate_schema_definition(additional, depth=depth + 1)
        items = schema.get("items")
        if items is not None:
            MCPDockerRuntime._validate_schema_definition(items, depth=depth + 1)
        for key in ("minLength", "maxLength", "minItems", "maxItems"):
            limit = schema.get(key)
            if limit is not None and (not isinstance(limit, int) or isinstance(limit, bool) or limit < 0):
                raise MCPRuntimeError("MCP tool input schema has an invalid length or item-count bound.")
        for key in ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"):
            bound = schema.get(key)
            if bound is not None and (not isinstance(bound, (int, float)) or isinstance(bound, bool)
                                      or not math.isfinite(bound)):
                raise MCPRuntimeError("MCP tool input schema has an invalid numeric bound.")
        if "enum" in schema and not isinstance(schema["enum"], list):
            raise MCPRuntimeError("MCP tool input schema enum must be an array.")
        if "uniqueItems" in schema and type(schema["uniqueItems"]) is not bool:
            raise MCPRuntimeError("MCP tool input schema uniqueItems must be a boolean.")

    @staticmethod
    def _validate_schema_value(schema: dict[str, Any], value: Any, *, depth: int = 0) -> None:
        """Validate the bounded JSON Schema subset supported by this MCP client.

        Unsupported validation keywords fail closed rather than silently
        treating an unvalidated server-supplied schema as a valid contract.
        """
        if depth > 20 or not isinstance(schema, dict):
            raise MCPRuntimeError("MCP tool input schema is malformed or too deeply nested.")
        allowed = {
            "type", "required", "properties", "additionalProperties", "items",
            "enum", "const", "minimum", "maximum", "exclusiveMinimum",
            "exclusiveMaximum", "minLength", "maxLength", "minItems",
            "maxItems", "uniqueItems", "title", "description", "default",
            "examples", "$schema", "$id",
        }
        if set(schema) - allowed:
            raise MCPRuntimeError("MCP tool input schema uses unsupported validation keywords.")
        expected = schema.get("type")
        checks = {
            "object": lambda v: isinstance(v, dict),
            "array": lambda v: isinstance(v, list),
            "string": lambda v: isinstance(v, str),
            "boolean": lambda v: isinstance(v, bool),
            "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
            "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool)
                              and (not isinstance(v, float) or math.isfinite(v)),
            "null": lambda v: v is None,
        }
        if expected is not None:
            if not isinstance(expected, str) or expected not in checks:
                raise MCPRuntimeError("MCP tool input schema declares an unsupported type.")
            if not checks[expected](value):
                raise MCPRuntimeError(f"MCP tool argument does not match schema type '{expected}'.")
        if "enum" in schema:
            choices = schema["enum"]
            if (not isinstance(choices, list)
                    or not any(MCPDockerRuntime._schema_values_equal(value, choice)
                               for choice in choices)):
                raise MCPRuntimeError("MCP tool argument is not an allowed enum value.")
        if ("const" in schema
                and not MCPDockerRuntime._schema_values_equal(value, schema["const"])):
            raise MCPRuntimeError("MCP tool argument does not match its schema constant.")
        if isinstance(value, dict):
            required = schema.get("required", [])
            properties = schema.get("properties", {})
            additional = schema.get("additionalProperties", True)
            if (not isinstance(required, list) or any(not isinstance(k, str) for k in required)
                    or not isinstance(properties, dict)
                    or not isinstance(additional, (bool, dict))):
                raise MCPRuntimeError("MCP tool object schema is malformed.")
            if any(key not in value for key in required):
                raise MCPRuntimeError("MCP tool arguments are missing required fields.")
            for key, item in value.items():
                if key in properties:
                    MCPDockerRuntime._validate_schema_value(properties[key], item, depth=depth + 1)
                elif additional is False:
                    raise MCPRuntimeError("MCP tool arguments contain unsupported properties.")
                elif isinstance(additional, dict):
                    MCPDockerRuntime._validate_schema_value(additional, item, depth=depth + 1)
        if isinstance(value, list):
            items = schema.get("items")
            if items is not None:
                if not isinstance(items, dict):
                    raise MCPRuntimeError("MCP tool array item schema is malformed.")
                for item in value:
                    MCPDockerRuntime._validate_schema_value(items, item, depth=depth + 1)
            if schema.get("uniqueItems") is True:
                try:
                    encoded_items = [json.dumps(x, sort_keys=True, allow_nan=False) for x in value]
                except (TypeError, ValueError, RecursionError):
                    raise MCPRuntimeError("MCP tool array contains invalid JSON values.") from None
                if len(encoded_items) != len(set(encoded_items)):
                    raise MCPRuntimeError("MCP tool array contains duplicate items.")
        if isinstance(value, str):
            for key, comparator in (("minLength", lambda a, b: a >= b),
                                     ("maxLength", lambda a, b: a <= b)):
                limit = schema.get(key)
                if limit is not None and (not isinstance(limit, int) or isinstance(limit, bool)
                                          or not comparator(len(value), limit)):
                    raise MCPRuntimeError("MCP tool string argument violates its length constraint.")
        if isinstance(value, list):
            for key, comparator in (("minItems", lambda a, b: a >= b),
                                     ("maxItems", lambda a, b: a <= b)):
                limit = schema.get(key)
                if limit is not None and (not isinstance(limit, int) or isinstance(limit, bool)
                                          or not comparator(len(value), limit)):
                    raise MCPRuntimeError("MCP tool array argument violates its item-count constraint.")
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            if isinstance(value, float) and not math.isfinite(value):
                raise MCPRuntimeError("MCP tool numeric argument must be finite.")
            for key, comparator in (
                ("minimum", lambda a, b: a >= b), ("maximum", lambda a, b: a <= b),
                ("exclusiveMinimum", lambda a, b: a > b),
                ("exclusiveMaximum", lambda a, b: a < b),
            ):
                bound = schema.get(key)
                if bound is not None and (not isinstance(bound, (int, float)) or isinstance(bound, bool)
                                          or not comparator(value, bound)):
                    raise MCPRuntimeError("MCP tool numeric argument violates its range constraint.")

    def invoke(self, server: dict[str, Any], tool_name: str,
               arguments: dict[str, Any], *, user_approved: bool = False) -> dict[str, Any]:
        """Public calls must pass through the persistent approval catalog."""
        raise MCPRuntimeError(
            "MCPDockerRuntime is an internal backend; invoke tools through MCPServerCatalog.")

    def _invoke_approved(self, server: dict[str, Any], tool_name: str,
                         arguments: dict[str, Any], *,
                         user_approved: bool = False) -> dict[str, Any]:
        if not isinstance(tool_name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", tool_name):
            raise ValueError("MCP tool name is invalid.")
        if not isinstance(arguments, dict):
            raise ValueError("MCP tool arguments must be a JSON object.")
        try:
            validate_json_structure(arguments)
            encoded = json.dumps(arguments, ensure_ascii=False, allow_nan=False).encode("utf-8")
        except (TypeError, ValueError, RecursionError, UnicodeError):
            raise ValueError("MCP tool arguments must be JSON-safe.") from None
        if len(encoded) > 64_000:
            raise ValueError("MCP tool arguments exceed 64 KB.")
        if type(user_approved) is not bool or user_approved is not True:
            raise MCPRuntimeError("Explicit per-run MCP runtime approval is required.")
        if not isinstance(server, dict) or server.get("status") != "approved":
            raise MCPRuntimeError("MCP runtime accepts only catalog-approved server definitions.")
        container_name = "aha-mcp-" + uuid4().hex
        command = self.docker_command(server, container_name=container_name)
        process = None
        force_cleanup = False
        deadline = time.monotonic() + self.timeout
        try:
            process = subprocess.Popen(
                command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, shell=False, bufsize=0,
                env={"PATH": os.defpath, "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"},
            )
            if process.stdin is None or process.stdout is None:
                raise MCPRuntimeError("MCP container pipes could not be created.")
            responses: queue.Queue = queue.Queue(maxsize=16)
            reader = threading.Thread(target=self._frame_reader,
                args=(process.stdout, responses), daemon=True)
            reader.start()
            self._send(process.stdin, {
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                           "clientInfo": {"name": "AI-Hacking-Agent", "version": "0.2.0"}},
            })
            initialized = self._receive(responses, expected_id=1, deadline=deadline)
            init_result = initialized.get("result")
            if (initialized.get("id") != 1 or "error" in initialized
                    or not isinstance(init_result, dict)
                    or not isinstance(init_result.get("protocolVersion"), str)):
                raise MCPRuntimeError("MCP initialization was rejected.")
            self._send(process.stdin, {
                "jsonrpc": "2.0", "method": "notifications/initialized", "params": {},
            })
            self._send(process.stdin, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            listed = self._receive(responses, expected_id=2, deadline=deadline)
            list_result = listed.get("result")
            if listed.get("id") != 2 or "error" in listed or not isinstance(list_result, dict):
                raise MCPRuntimeError("MCP server tool catalog could not be read.")
            tools = list_result.get("tools")
            if not isinstance(tools, list) or len(tools) > 256:
                raise MCPRuntimeError("MCP server tool catalog exceeded 256 tools or was malformed.")
            tool_schemas: dict[str, dict[str, Any]] = {}
            for item in tools:
                if not isinstance(item, dict) or not isinstance(item.get("name"), str):
                    raise MCPRuntimeError("MCP server returned a malformed tool definition.")
                exposed_name = item["name"]
                if not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", exposed_name) or exposed_name in tool_schemas:
                    raise MCPRuntimeError("MCP server returned an invalid or duplicate tool name.")
                schema = item.get("inputSchema")
                if not isinstance(schema, dict) or schema.get("type") != "object":
                    raise MCPRuntimeError("MCP tool input schema must declare a JSON object type.")
                try:
                    schema_bytes = json.dumps(schema, ensure_ascii=False, allow_nan=False).encode("utf-8")
                except (TypeError, ValueError, RecursionError):
                    raise MCPRuntimeError("MCP tool input schema is not valid bounded JSON.") from None
                if len(schema_bytes) > 32_000:
                    raise MCPRuntimeError("MCP tool input schema exceeded 32 KB.")
                tool_schemas[exposed_name] = schema
            if tool_name not in tool_schemas:
                raise MCPRuntimeError("Requested tool is not exposed by the approved MCP server.")
            schema = tool_schemas[tool_name]
            self._validate_schema_definition(schema)
            self._validate_schema_value(schema, arguments)
            self._send(process.stdin, {
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {"name": tool_name, "arguments": arguments},
            })
            called = self._receive(responses, expected_id=3, deadline=deadline)
            if called.get("id") != 3 or "error" in called:
                raise MCPRuntimeError("MCP tool call failed.")
            result = called.get("result")
            if not isinstance(result, dict):
                raise MCPRuntimeError("MCP tool returned an invalid result.")
            if result.get("isError") is True:
                raise MCPRuntimeError("MCP tool reported an execution error.")
            try:
                result_bytes = json.dumps(result, ensure_ascii=False, allow_nan=False).encode("utf-8")
            except (TypeError, ValueError, RecursionError):
                raise MCPRuntimeError("MCP tool output was not bounded JSON.") from None
            if len(result_bytes) > self.MAX_RESULT_BYTES:
                raise MCPRuntimeError("MCP tool output exceeded 256 KB.")
            shutdown_confirmed = False
            try:
                self._send(process.stdin, {"jsonrpc": "2.0", "id": 4, "method": "shutdown"})
                shutdown = self._receive(responses, expected_id=4, deadline=deadline)
                if (shutdown.get("id") != 4 or "error" in shutdown
                        or not isinstance(shutdown.get("result"), dict)):
                    raise MCPRuntimeError("MCP server shutdown handshake failed.")
                self._send(process.stdin, {"jsonrpc": "2.0", "method": "exit"})
                shutdown_confirmed = True
            except (MCPRuntimeError, BrokenPipeError, OSError):
                pass
            process.stdin.close()
            try:
                process.wait(timeout=max(0.01, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                process.kill()
                force_cleanup = True
                process.wait(timeout=5)
                raise MCPRuntimeError("MCP container did not stop after tool execution.")
            if process.returncode != 0:
                raise MCPRuntimeError("MCP container exited with a non-zero status.")
            if not shutdown_confirmed:
                raise MCPRuntimeError(
                    "MCP tool response was received, but the server shutdown handshake was not confirmed.")
            return {"status": "completed", "tool": tool_name, "result": result,
                    "sandbox": {"runtime": "docker", "network": "none",
                                "read_only_root": True, "host_mounts": False}}
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise MCPRuntimeError(f"MCP container could not complete ({type(exc).__name__}).") from None
        finally:
            if process is not None:
                process_status = process.poll()
                if process_status is None:
                    try:
                        process.kill()
                        process.wait(timeout=5)
                    except (OSError, subprocess.TimeoutExpired):
                        pass
                    force_cleanup = True
                elif process_status != 0:
                    # A failed Docker client can lose its attachment while the daemon
                    # still owns the named container; always attempt daemon-side removal.
                    force_cleanup = True
            if force_cleanup and not self._remove_container(command[0], container_name):
                raise MCPRuntimeError(
                    "MCP Docker client stopped, but daemon-side container cleanup could not be confirmed.")
