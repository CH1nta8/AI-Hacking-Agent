"""Optional, fail-closed bridge to a separately installed Hermes runtime.

The configured executable must be a user-reviewed bridge shim implementing the
JSON-over-stdin/stdout contract documented in docs/OPERATIONS.md. This module
does not assume a particular Hermes CLI syntax and never invokes a shell.
"""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

from ai_hacking_agent.agents.base import BaseAgent


class HermesBridgeAgent(BaseAgent):
    name = "hermes-agent"
    description = "Optional external Hermes runtime bridge; disabled unless explicitly configured."
    MAX_TASK_BYTES = 128_000
    MAX_OUTPUT_BYTES = 1_000_000
    DEFAULT_TIMEOUT = 45

    def __init__(self, command: list[str] | None = None, enabled: bool | None = None,
                 timeout: int | None = None) -> None:
        raw = os.getenv("AHA_HERMES_BRIDGE_COMMAND", "")
        if command is None and raw:
            try:
                parsed = json.loads(raw)
                command = parsed if isinstance(parsed, list) else None
            except json.JSONDecodeError:
                command = None
        if enabled is not None and type(enabled) is not bool:
            raise ValueError("Hermes enabled flag must be a boolean.")
        self.command = list(command) if command else []
        self.enabled = (os.getenv("AHA_ENABLE_HERMES", "").strip() == "1"
                        if enabled is None else enabled)
        self.timeout = timeout if timeout is not None else self.DEFAULT_TIMEOUT
        if (not isinstance(self.timeout, int) or isinstance(self.timeout, bool)
                or not 1 <= self.timeout <= 120):
            raise ValueError("Hermes bridge timeout must be an integer between 1 and 120 seconds.")

    def readiness(self) -> dict[str, Any]:
        valid = bool(self.command and isinstance(self.command[0], str)
                     and Path(self.command[0]).is_absolute()
                     and Path(self.command[0]).is_file())
        return {"enabled": self.enabled, "configured": valid,
                "timeout_seconds": self.timeout,
                "protocol": "json-stdin-stdout-v1",
                "note": "Requires a reviewed bridge shim; native Hermes CLI compatibility is not assumed."}

    def run(self, task: dict[str, Any]) -> dict[str, Any]:
        if not self.enabled:
            return {"status": "rejected", "reason": "Hermes integration is disabled; set AHA_ENABLE_HERMES=1 after reviewing the bridge."}
        if not isinstance(task, dict):
            return {"status": "rejected", "reason": "Task must be a JSON object."}
        if not self.command or not Path(self.command[0]).is_absolute() or not Path(self.command[0]).is_file():
            return {"status": "rejected", "reason": "A valid absolute bridge executable is not configured."}
        if (len(self.command) > 16 or any(not isinstance(x, str) or len(x) > 512
                or chr(0) in x for x in self.command)):
            return {"status": "rejected", "reason": "Bridge command arguments exceed the configured bounds."}
        try:
            payload = json.dumps({"protocol": "json-stdin-stdout-v1", "task": task},
                                 ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        except (TypeError, ValueError, RecursionError):
            return {"status": "rejected", "reason": "Task must contain JSON-safe values."}
        if len(payload) > self.MAX_TASK_BYTES:
            return {"status": "rejected", "reason": "Task exceeds the 128 KB bridge input limit."}
        env = {"PATH": os.defpath, "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
               "AHA_HERMES_BRIDGE": "1"}
        try:
            completed = subprocess.run(self.command, input=payload, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, timeout=self.timeout, check=False, shell=False, env=env)
        except subprocess.TimeoutExpired:
            return {"status": "error", "reason": "Hermes bridge timed out."}
        except OSError as exc:
            return {"status": "error", "reason": f"Hermes bridge could not start ({type(exc).__name__})."}
        if len(completed.stdout) > self.MAX_OUTPUT_BYTES:
            return {"status": "error", "reason": "Hermes bridge output exceeded the 1 MB limit."}
        if completed.returncode != 0:
            return {"status": "error", "reason": "Hermes bridge returned a non-zero exit code.",
                    "exit_code": completed.returncode}
        try:
            result = json.loads(completed.stdout.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return {"status": "error", "reason": "Hermes bridge returned invalid JSON."}
        if not isinstance(result, dict) or result.get("status") not in {"completed", "rejected", "blocked", "error"}:
            return {"status": "error", "reason": "Hermes bridge response violated the result contract."}
        network_activity = result.get("network_activity", False)
        if type(network_activity) is not bool:
            return {"status": "error", "reason": "Hermes bridge network_activity must be a boolean."}
        result["external_runtime"] = "hermes"
        result["network_activity"] = network_activity
        return result
