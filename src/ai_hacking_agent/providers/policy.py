"""Deterministic task-aware provider routing policy.

This layer selects only configured providers (Ollama is the local-first default).
It never enables a cloud provider,
calls a model, estimates monetary prices, or silently moves sensitive data to cloud.
"""
from __future__ import annotations
import os
import re
from typing import Iterable
from ai_hacking_agent.providers.router import ProviderConfig, ProviderRouter

TASK_PREFERENCES = {
    "code_review": ("ollama",), "source_analysis": ("ollama",),
    "repo_analysis": ("ollama",), "private_data": ("ollama",),
    "security_research": ("anthropic", "openai", "gemini", "deepseek", "ollama"),
    "reasoning": ("anthropic", "openai", "gemini", "deepseek", "ollama"),
    "summarization": ("gemini", "openai", "deepseek", "anthropic", "ollama"),
    "general": ("openai", "gemini", "anthropic", "deepseek", "ollama"),
}

class ProviderPolicy:
    """Build an explainable provider route; caller decides whether to execute it."""
    def __init__(self, router: ProviderRouter | None = None) -> None:
        self.router = router or ProviderRouter()

    def route(self, task_type: str, *, sensitive: bool = False,
              prefer_local: bool = False, allowed_providers: Iterable[str] | None = None,
              max_attempts: int = 3, allow_cloud_disclosure: bool = False) -> dict:
        if not isinstance(task_type, str) or not task_type.strip() or len(task_type) > 80:
            raise ValueError("task_type must be non-empty text of at most 80 characters.")
        if type(allow_cloud_disclosure) is not bool:
            raise ValueError("allow_cloud_disclosure must be a boolean.")
        if type(sensitive) is not bool or type(prefer_local) is not bool:
            raise ValueError("sensitive and prefer_local must be booleans.")
        if not isinstance(max_attempts, int) or isinstance(max_attempts, bool) or not 1 <= max_attempts <= 5:
            raise ValueError("max_attempts must be between 1 and 5.")
        allowed = None
        if allowed_providers is not None:
            if isinstance(allowed_providers, (str, bytes)):
                raise ValueError("allowed_providers must be a collection of provider names.")
            names = list(allowed_providers)
            if (not names or any(not isinstance(name, str)
                    or not re.fullmatch(r"[a-z][a-z0-9_-]{1,30}", name.strip().lower())
                    for name in names)):
                raise ValueError("allowed_providers must contain valid provider identifiers.")
            allowed = {name.strip().lower() for name in names}
        task = task_type.strip().lower()
        local_required = sensitive or prefer_local or task in ProviderRouter.LOCAL_TASKS or not allow_cloud_disclosure
        preference = TASK_PREFERENCES.get(task, TASK_PREFERENCES["general"])
        candidates = []
        for name in preference:
            provider = self.router.providers.get(name)
            if provider is None or not provider.enabled or (allowed is not None and name not in allowed):
                continue
            if local_required and not provider.local:
                continue
            if not provider.local and (not provider.api_key_env or not os.getenv(provider.api_key_env, "").strip()):
                continue
            candidates.append(provider)
        for name, provider in self.router.providers.items():
            if name in preference or not provider.enabled or (allowed is not None and name not in allowed):
                continue
            if local_required and not provider.local:
                continue
            if not provider.local and (
                    not provider.api_key_env
                    or not os.getenv(provider.api_key_env, "").strip()):
                continue
            candidates.append(provider)
        if not candidates:
            message = ("No eligible explicitly enabled local provider satisfies this task's privacy and credential policy."
                       if local_required else "No eligible explicitly enabled provider satisfies this task's privacy and credential policy.")
            raise RuntimeError(message)
        candidates = candidates[:max_attempts]
        route_privacy = "cloud_metadata_consent" if any(not p.local for p in candidates) else "local_only"
        return {"task_type": task, "privacy": route_privacy,
                "candidates": [{"provider": p.name, "model": p.model, "local": p.local} for p in candidates],
                "fallback_policy": "ordered_candidates_only; execution requires an explicit caller action",
                "max_attempts": max_attempts, "automatic_execution": False, "paid_usage_automatic": False}
