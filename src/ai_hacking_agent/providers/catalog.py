"""Provider catalog metadata and effective configuration."""
from ai_hacking_agent.providers.router import ProviderRouter

PROVIDERS = {
    "openai": {"kind": "cloud", "endpoint": "https://api.openai.com/v1", "credential_env": "OPENAI_API_KEY"},
    "anthropic": {"kind": "cloud", "endpoint": "https://api.anthropic.com", "credential_env": "ANTHROPIC_API_KEY"},
    "gemini": {"kind": "cloud", "endpoint": "https://generativelanguage.googleapis.com", "credential_env": "GEMINI_API_KEY"},
    "deepseek": {"kind": "cloud", "endpoint": "https://api.deepseek.com/v1", "credential_env": "DEEPSEEK_API_KEY"},
    "ollama": {"kind": "local", "endpoint": "http://127.0.0.1:11434", "credential_env": None},
}

def list_providers(router: ProviderRouter | None = None) -> dict[str, dict[str, object]]:
    """Return static catalog metadata plus current opt-in/model/credential state."""
    configured = (router or ProviderRouter()).available()
    result = {}
    for item in configured:
        name = item["name"]
        result[name] = {**PROVIDERS[name], **item}
    return result
