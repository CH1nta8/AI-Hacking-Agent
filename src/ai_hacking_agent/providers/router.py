"""Optional provider configuration and privacy-aware selection."""
from __future__ import annotations
import os
import re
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
            if not isinstance(providers, dict):
                raise ValueError("providers must be a mapping of names to ProviderConfig values.")
            validated: dict[str, ProviderConfig] = {}
            for name, provider in providers.items():
                if (not isinstance(name, str) or not isinstance(provider, ProviderConfig)
                        or provider.name != name
                        or not re.fullmatch(r"[a-z][a-z0-9_-]{1,30}", name)):
                    raise ValueError("Provider mapping keys must match valid ProviderConfig names.")
                if type(provider.enabled) is not bool or type(provider.local) is not bool:
                    raise ValueError("Provider enabled/local flags must be booleans.")
                if ((name == "ollama" and not provider.local)
                        or (name in {"openai", "anthropic", "gemini", "deepseek"} and provider.local)):
                    raise ValueError("Built-in provider locality cannot be overridden.")
                if (not isinstance(provider.model, str)
                        or not re.fullmatch(r"[A-Za-z0-9._:-]{1,120}", provider.model)):
                    raise ValueError("Provider model name must be a bounded safe identifier.")
                if provider.base_url is not None and (
                        not isinstance(provider.base_url, str) or not provider.base_url
                        or len(provider.base_url) > 2048):
                    raise ValueError("Provider base_url must be bounded non-empty text.")
                if provider.local:
                    if provider.api_key_env is not None:
                        raise ValueError("Local providers must not configure an API credential variable.")
                elif (not isinstance(provider.api_key_env, str)
                      or not re.fullmatch(r"[A-Z_][A-Z0-9_]{0,63}", provider.api_key_env)):
                    raise ValueError("Cloud providers require a valid credential environment variable.")
                validated[name] = provider
            self.providers = validated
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
        if type(prefer_local) is not bool or type(sensitive) is not bool:
            raise ValueError("prefer_local and sensitive must be booleans.")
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
        value = value.strip()
        if len(value) > 4096 or any(ord(char) < 32 or ord(char) == 127 for char in value):
            raise RuntimeError("Provider credential contains unsupported control characters or exceeds its size limit.")
        return value
