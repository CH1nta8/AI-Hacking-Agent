"""Authorization-gated, bounded HEAD metadata checks for static OpenAPI routes."""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import unquote, urlsplit

from ai_hacking_agent.agents.api_review import APIReviewAgent
from ai_hacking_agent.agents.base import BaseAgent
from ai_hacking_agent.agents.live_web import LiveWebAssessmentAgent


class LiveAPIAssessmentAgent(BaseAgent):
    name = "live-api"
    description = "Checks up to ten static GET/HEAD OpenAPI routes with HEAD requests only."
    MAX_ENDPOINTS = 10

    @staticmethod
    def _safe_path(path: str, *, allow_template: bool = False) -> bool:
        if (not isinstance(path, str) or not path.startswith("/") or path.startswith("//")
                or len(path) > 1024 or "?" in path or "#" in path or "\\" in path
                or any(ord(char) < 32 or ord(char) == 127 for char in path)):
            return False
        if not allow_template and ("{" in path or "}" in path):
            return False
        if re.search(r"%(?![0-9a-fA-F]{2})", path):
            return False
        # Reject encoded delimiters, separators, controls and nested encoding.
        if re.search(r"%(?:2f|5c|0[0-9a-f]|1[0-9a-f]|7f|3f|23|25)", path, flags=re.IGNORECASE):
            return False
        decoded = unquote(path)
        if ("%" in decoded or "\\" in decoded
                or any(ord(char) < 32 or ord(char) == 127 for char in decoded)
                or "?" in decoded or "#" in decoded):
            return False
        if any(segment in {".", ".."} for segment in decoded.split("/")):
            return False
        return True

    def run(self, task: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(task, dict):
            return {"status": "rejected", "reason": "Task must be an object."}
        base_url, target, spec = task.get("base_url"), task.get("target"), task.get("spec")
        if not isinstance(base_url, str) or len(base_url) > 2048 or not isinstance(target, str):
            return {"status": "rejected", "reason": "Provide base_url and the scope-checked target."}
        try:
            parsed = urlsplit(base_url)
        except ValueError:
            return {"status": "rejected", "reason": "Malformed base_url."}
        if (parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username
                or parsed.password or parsed.query or parsed.fragment):
            return {"status": "rejected", "reason": "base_url must be HTTP(S), without credentials, query or fragment."}
        if parsed.hostname.rstrip(".").lower() != target.rstrip(".").lower():
            return {"status": "rejected", "reason": "base_url host must exactly match the authorized target."}
        try:
            explicit_port = parsed.port
            port = explicit_port if explicit_port is not None else (443 if parsed.scheme == "https" else 80)
        except ValueError:
            return {"status": "rejected", "reason": "Invalid base_url port."}
        if port not in {80, 443} or (parsed.scheme == "https" and port != 443) or (parsed.scheme == "http" and port != 80):
            return {"status": "rejected", "reason": "Only standard HTTP/HTTPS ports are allowed."}
        prefix = parsed.path.rstrip("/")
        if prefix and not self._safe_path(prefix):
            return {"status": "rejected", "reason": "base_url path contains unsafe path syntax."}

        reviewed = APIReviewAgent().run({"spec": spec})
        if reviewed.get("status") != "completed":
            return {"status": "rejected", "reason": "OpenAPI document failed offline validation."}
        raw_paths = spec.get("paths", {})
        paths: list[str] = []
        skipped_parameterized = 0
        skipped_unsafe = 0
        eligible_count = 0
        for route, item in raw_paths.items():
            if not isinstance(route, str) or not isinstance(item, dict):
                continue
            if not any(isinstance(item.get(method), dict) for method in ("get", "head")):
                continue
            if "{" in route or "}" in route:
                skipped_parameterized += 1
                continue
            if not self._safe_path(route):
                skipped_unsafe += 1
                continue
            candidate = prefix + route
            if not self._safe_path(candidate):
                skipped_unsafe += 1
                continue
            if candidate not in paths:
                eligible_count += 1
                if len(paths) < self.MAX_ENDPOINTS:
                    paths.append(candidate)

        if not paths:
            return {
                "status": "completed", "network_activity": False, "request_count": 0,
                "endpoints": [], "planned_endpoint_count": 0,
                "skipped_parameterized_routes": skipped_parameterized,
                "skipped_unsafe_routes": skipped_unsafe,
                "route_plan_truncated": eligible_count > self.MAX_ENDPOINTS,
                "reason": "No static GET/HEAD routes were eligible for safe metadata checks.",
                "limitations": [
                    "This is a bounded metadata check, not a full API security test.",
                    "Parameterized and unsafe routes are skipped; no parameter values are generated.",
                ],
            }

        result = LiveWebAssessmentAgent().run({
            "url": f"{parsed.scheme}://{parsed.netloc}/", "target": target, "paths": paths
        })
        result["agent"] = self.name
        result["planned_endpoint_count"] = len(paths)
        result["skipped_parameterized_routes"] = skipped_parameterized
        result["skipped_unsafe_routes"] = skipped_unsafe
        result["route_plan_truncated"] = eligible_count > self.MAX_ENDPOINTS
        result["limitations"] = list(result.get("limitations", [])) + [
            "Only static GET/HEAD routes from the supplied OpenAPI document are eligible.",
            "Parameterized routes are skipped; no parameter values, credentials or request bodies are sent.",
            "Only the first ten unique eligible routes are checked; route_plan_truncated reports omitted routes.",
            "HEAD metadata does not validate authentication, object-level authorization, input validation or business logic.",
        ]
        return result
