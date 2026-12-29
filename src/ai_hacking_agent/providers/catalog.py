"""Provider catalog; no external model API calls are made here."""
PROVIDERS = {
    "openai": {"enabled": False, "kind": "cloud"},
    "anthropic": {"enabled": False, "kind": "cloud"},
    "gemini": {"enabled": False, "kind": "cloud"},
    "deepseek": {"enabled": False, "kind": "cloud"},
    "ollama": {"enabled": False, "kind": "local"},
}

def list_providers() -> dict[str, dict[str, object]]:
    return {name: details.copy() for name, details in PROVIDERS.items()}
