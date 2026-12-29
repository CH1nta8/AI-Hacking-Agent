"""Authorization-gated, bounded HEAD metadata checks for static OpenAPI routes."""
from __future__ import annotations
from typing import Any
from urllib.parse import urlsplit
from ai_hacking_agent.agents.api_review import APIReviewAgent
from ai_hacking_agent.agents.base import BaseAgent
from ai_hacking_agent.agents.live_web import LiveWebAssessmentAgent

class LiveAPIAssessmentAgent(BaseAgent):
    name = "live-api"
    description = "Checks up to ten static GET/HEAD OpenAPI routes with HEAD requests only."
    MAX_ENDPOINTS = 10

    def run(self, task: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(task, dict):
            return {"status": "rejected", "reason": "Task must be an object."}
        base_url, target, spec = task.get("base_url"), task.get("target"), task.get("spec")
        if not isinstance(base_url, str) or len(base_url) > 2048 or not isinstance(target, str):
            return {"status": "rejected", "reason": "Provide base_url and the scope-checked target."}
        try: parsed = urlsplit(base_url)
        except ValueError: return {"status": "rejected", "reason": "Malformed base_url."}
        if (parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username
                or parsed.password or parsed.query or parsed.fragment):
            return {"status": "rejected", "reason": "base_url must be HTTP(S), without credentials, query or fragment."}
        if parsed.hostname.rstrip(".").lower() != target.rstrip(".").lower():
            return {"status": "rejected", "reason": "base_url host must exactly match the authorized target."}
        try: port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except ValueError: return {"status": "rejected", "reason": "Invalid base_url port."}
        if port not in {80, 443} or (parsed.scheme == "https" and port != 443) or (parsed.scheme == "http" and port != 80):
            return {"status": "rejected", "reason": "Only standard HTTP/HTTPS ports are allowed."}
        reviewed = APIReviewAgent().run({"spec": spec})
        if reviewed.get("status") != "completed":
            return {"status": "rejected", "reason": "OpenAPI document failed offline validation."}
        raw_paths = spec.get("paths", {})
        prefix, paths, skipped_dynamic = parsed.path.rstrip("/"), [], 0
        for route, item in raw_paths.items():
            if not isinstance(route, str) or not isinstance(item, dict): continue
            if not any(isinstance(item.get(method), dict) for method in ("get", "head")): continue
            if (not route.startswith("/") or route.startswith("//") or "{" in route or "}" in route
                    or "?" in route or "#" in route or "\\" in route
                    or any(ord(c) < 32 or ord(c) == 127 for c in route)):
                skipped_dynamic += 1
                continue
            candidate = prefix + route
            if candidate not in paths: paths.append(candidate)
            if len(paths) >= self.MAX_ENDPOINTS: break
        if not paths:
            return {"status":"completed","network_activity":False,"request_count":0,"endpoints":[],
                    "skipped_parameterized_routes":skipped_dynamic,
                    "reason":"No static GET/HEAD routes were eligible for safe metadata checks."}
        result = LiveWebAssessmentAgent().run({
            "url":f"{parsed.scheme}://{parsed.netloc}/","target":target,"paths":paths})
        result["agent"] = self.name
        result["planned_endpoint_count"] = len(paths)
        result["skipped_parameterized_routes"] = skipped_dynamic
        result["limitations"] = list(result.get("limitations", [])) + [
            "Only static GET/HEAD routes from the supplied OpenAPI document are eligible.",
            "Parameterized routes are skipped; no parameter values, credentials or request bodies are sent.",
            "HEAD metadata does not validate authentication, object-level authorization or business logic."]
        return result
