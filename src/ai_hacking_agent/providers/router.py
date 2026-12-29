"""Optional provider configuration and privacy-aware selection."""
from __future__ import annotations
import os
from dataclasses import dataclass, replace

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
    "anthropic": ProviderConfig("anthropic", False, "claude-sonnet-4-20250514", "https://api.anthropic.com", "ANTHROPIC_API_KEY"),
    "gemini": ProviderConfig("gemini", False, "gemini-2.5-flash", "https://generativelanguage.googleapis.com", "GEMINI_API_KEY"),
    "deepseek": ProviderConfig("deepseek", False, "deepseek-chat", "https://api.deepseek.com/v1", "DEEPSEEK_API_KEY"),
    "ollama": ProviderConfig("ollama", False, "llama3.2", "http://localhost:11434", None, True),
}

class ProviderRouter:
    """Ollama is the local-first default; cloud providers require explicit enablement."""
    LOCAL_TASKS = {"code_review", "source_analysis", "repo_analysis", "private_data"}

    def __init__(self, providers: dict[str, ProviderConfig] | None = None) -> None:
        if providers is not None:
            self.providers = providers
            return
        configured_enabled = os.getenv("AHA_ENABLED_PROVIDERS")
        enabled = ({"ollama"} if configured_enabled is None else
                   {x.strip().lower() for x in configured_enabled.split(",") if x.strip()})
        unknown = enabled - set(DEFAULT_PROVIDERS)
        if unknown:
            raise ValueError("Unknown enabled provider names: " + ", ".join(sorted(unknown)))
        configured = {}
        for name, provider in DEFAULT_PROVIDERS.items():
            model = os.getenv(f"AHA_{name.upper()}_MODEL", provider.model)
            configured[name] = replace(provider, enabled=name in enabled, model=model)
        self.providers = configured

    def available(self) -> list[dict[str, object]]:
        return [{"name": p.name, "enabled": p.enabled, "model": p.model, "local": p.local,
                 "credential_present": bool(os.getenv(p.api_key_env, "").strip()) if p.api_key_env else p.local}
                for p in self.providers.values()]

    def choose(self, task_type: str, prefer_local: bool = False, sensitive: bool = False,
               allow_cloud_disclosure: bool = False) -> ProviderConfig:
        if not isinstance(task_type, str) or not task_type.strip() or len(task_type) > 80:
            raise ValueError("task_type must be non-empty text of at most 80 characters.")
        if type(allow_cloud_disclosure) is not bool:
            raise ValueError("allow_cloud_disclosure must be a boolean.")
        candidates = [p for p in self.providers.values() if p.enabled]
        local_required = (prefer_local or sensitive or task_type.strip().lower() in self.LOCAL_TASKS
                          or not allow_cloud_disclosure)
        if local_required:
            candidates = [p for p in candidates if p.local]
        else:
            candidates = [p for p in candidates if p.local or
                          (p.api_key_env is not None and bool(os.getenv(p.api_key_env, "").strip()))]
        if not candidates:
            requirement = "enabled local provider" if local_required else "enabled provider with credentials"
            raise RuntimeError(f"No {requirement} is available. Configure one explicitly; providers are disabled by default.")
        return candidates[0]

    @staticmethod
    def require_credential(provider: ProviderConfig) -> str | None:
        if provider.local:
            return None
        if not provider.api_key_env:
            raise RuntimeError(f"No credential variable configured for {provider.name}")
        value = os.getenv(provider.api_key_env)
        if not isinstance(value, str) or not value.strip():
            raise RuntimeError(f"Set {provider.api_key_env} in your local environment.")
        return value.strip()
