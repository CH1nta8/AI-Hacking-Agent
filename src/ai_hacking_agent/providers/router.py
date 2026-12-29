"""Optional provider selection; SDK-specific calls are not implemented."""
from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class ProviderConfig:
    name: str
    enabled: bool
    model: str
    base_url: str | None = None
    api_key_env: str | None = None
    local: bool = False


DEFAULT_PROVIDERS = {
    "openai": ProviderConfig("openai", False, "gpt-4.1-mini", "https://api.openai.com/v1", "OPENAI_API_KEY"),
    "anthropic": ProviderConfig("anthropic", False, "claude-sonnet", "https://api.anthropic.com", "ANTHROPIC_API_KEY"),
    "gemini": ProviderConfig("gemini", False, "gemini-2.5-flash", "https://generativelanguage.googleapis.com", "GEMINI_API_KEY"),
    "deepseek": ProviderConfig("deepseek", False, "deepseek-chat", "https://api.deepseek.com/v1", "DEEPSEEK_API_KEY"),
    "ollama": ProviderConfig("ollama", False, "llama3.2", "http://localhost:11434", None, True),
}


class ProviderRouter:
    """Selects an enabled provider; it never makes a model API call."""

    LOCAL_TASKS = {"code_review", "source_analysis", "repo_analysis", "private_data"}

    def __init__(self, providers: dict[str, ProviderConfig] | None = None) -> None:
        self.providers = providers or DEFAULT_PROVIDERS.copy()

    def available(self) -> list[dict[str, object]]:
        return [
            {
                "name": provider.name,
                "enabled": provider.enabled,
                "model": provider.model,
                "local": provider.local,
                "credential_present": (
                    bool(os.getenv(provider.api_key_env)) if provider.api_key_env else provider.local
                ),
            }
            for provider in self.providers.values()
        ]

    def choose(
        self, task_type: str, prefer_local: bool = False, sensitive: bool = False
    ) -> ProviderConfig:
        candidates = [provider for provider in self.providers.values() if provider.enabled]
        local_required = prefer_local or sensitive or task_type.strip().lower() in self.LOCAL_TASKS
        if local_required:
            candidates = [provider for provider in candidates if provider.local]
        if not candidates:
            requirement = " enabled local provider" if local_required else " enabled provider"
            raise RuntimeError(
                f"No{requirement} is available. Configure one explicitly; none are called automatically."
            )
        return candidates[0]

    @staticmethod
    def require_credential(provider: ProviderConfig) -> str | None:
        if provider.local:
            return None
        if not provider.api_key_env:
            raise RuntimeError(f"No credential variable configured for {provider.name}")
        value = os.getenv(provider.api_key_env)
        if not value:
            raise RuntimeError(f"Set {provider.api_key_env} in your local environment.")
        return value
