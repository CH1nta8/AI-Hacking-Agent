"""Optional provider routing with lazy imports and no implicit network calls."""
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
    "gemini": ProviderConfig("gemini", False, "gemini-2.5-flash", None, "GEMINI_API_KEY"),
    "deepseek": ProviderConfig("deepseek", False, "deepseek-chat", "https://api.deepseek.com/v1", "DEEPSEEK_API_KEY"),
    "ollama": ProviderConfig("ollama", False, "llama3.2", "http://localhost:11434", None, True),
}

class ProviderRouter:
    """Selects a configured provider; SDK-specific calls are deliberately not implicit."""
    def __init__(self, providers: dict[str, ProviderConfig] | None = None) -> None:
        self.providers = providers or DEFAULT_PROVIDERS.copy()

    def available(self) -> list[dict[str, object]]:
        return [{"name": p.name, "enabled": p.enabled, "model": p.model,
                 "local": p.local,
                 "credential_present": bool(os.getenv(p.api_key_env)) if p.api_key_env else p.local}
                for p in self.providers.values()]

    def choose(self, task_type: str, prefer_local: bool = False) -> ProviderConfig:
        candidates = [p for p in self.providers.values() if p.enabled]
        if prefer_local:
            candidates.sort(key=lambda p: not p.local)
        if not candidates:
            raise RuntimeError("No model provider is enabled. Configure one explicitly; none are called automatically.")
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
