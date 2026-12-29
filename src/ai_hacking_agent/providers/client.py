"""Explicit, opt-in model API clients with bounded requests and no implicit network calls."""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from ai_hacking_agent.providers.router import ProviderRouter, ProviderConfig
from ai_hacking_agent.providers.policy import ProviderPolicy


class ProviderError(RuntimeError):
    """Safe provider failure with an explicit transient-retry classification."""
    def __init__(self, message: str, *, retryable: bool = False,
                 attempts: list[dict[str, Any]] | None = None):
        super().__init__(message)
        self.retryable = retryable
        self.attempts = list(attempts or [])


class _RejectRedirects(HTTPRedirectHandler):
    """Never forward provider credentials or assessment content to a redirect target."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _open_provider_request(request: Request, timeout: int):
    return build_opener(ProxyHandler({}), _RejectRedirects()).open(request, timeout=timeout)


class ModelClient:
    def __init__(self, router: ProviderRouter | None = None, timeout: int = 30,
                 audit_callback=None) -> None:
        if isinstance(timeout, bool) or not isinstance(timeout, int) or not 1 <= timeout <= 120:
            raise ValueError("Timeout must be an integer between 1 and 120 seconds.")
        if audit_callback is not None and not callable(audit_callback):
            raise ValueError("audit_callback must be callable.")
        self.router = router or ProviderRouter()
        self.timeout = timeout
        self.audit_callback = audit_callback

    def _record_provider_event(self, provider: ProviderConfig, task_type: str,
                               disclosure: str, outcome: str, error_type: str | None = None) -> bool:
        if self.audit_callback is None:
            return True
        safe_task = re.sub(r"[^A-Za-z0-9_.-]", "_", task_type.strip().lower())[:80]
        fields = [
            f"provider={provider.name}", f"model={provider.model}",
            f"task_type={safe_task}", f"disclosure={disclosure}",
            f"outcome={outcome}",
        ]
        if error_type:
            fields.append(f"error_type={re.sub(r'[^A-Za-z0-9_.-]', '_', error_type)[:64]}")
        event = {
            "event_type": "provider.request",
            "message": "; ".join(fields),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        try:
            self.audit_callback(event)
            return True
        except Exception:
            return False

    @staticmethod
    def _validate_endpoint(provider: ProviderConfig) -> str:
        if not isinstance(provider.base_url, str) or not provider.base_url.strip():
            raise ProviderError(f"No API endpoint is configured for {provider.name}.")
        try:
            parsed = urlparse(provider.base_url)
        except ValueError:
            raise ProviderError("Provider endpoint is not a valid URL.") from None
        try:
            port = parsed.port
        except ValueError:
            raise ProviderError("Provider endpoint has an invalid port.") from None
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ProviderError("Provider endpoint contains unsupported URL components.")
        if provider.local:
            if parsed.path not in {"", "/"}:
                raise ProviderError("Local provider endpoints must not contain paths.")
            if (parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}
                    or port not in {None, 11434}):
                raise ProviderError("Local providers must use the Ollama loopback endpoint.")
        else:
            if parsed.scheme != "https":
                raise ProviderError("Cloud provider endpoints must use HTTPS.")
            allowed_hosts = {
                "openai": {"api.openai.com"}, "anthropic": {"api.anthropic.com"},
                "gemini": {"generativelanguage.googleapis.com"}, "deepseek": {"api.deepseek.com"},
            }
            if parsed.hostname not in allowed_hosts.get(provider.name, set()):
                raise ProviderError("Cloud provider endpoint host is not on the provider allowlist.")
            if port not in {None, 443}:
                raise ProviderError("Cloud provider endpoint must use the standard HTTPS port.")
            allowed_paths = {"/v1"} if provider.name in {"openai", "deepseek"} else {"", "/"}
            if parsed.path not in allowed_paths:
                raise ProviderError("Provider endpoint paths are not supported.")
        return provider.base_url.rstrip("/")

    @staticmethod
    def _messages(messages: list[dict[str, str]]) -> list[dict[str, str]]:
        if not isinstance(messages, list) or not messages or len(messages) > 40:
            raise ValueError("Provide between 1 and 40 chat messages.")
        clean, total = [], 0
        for item in messages:
            if not isinstance(item, dict) or item.get("role") not in {"system", "user", "assistant"}:
                raise ValueError("Each message must have a supported role and text content.")
            content = item.get("content")
            if not isinstance(content, str) or not content.strip() or len(content) > 50000:
                raise ValueError("Message content must be non-empty and at most 50000 characters.")
            total += len(content)
            if total > 100000:
                raise ValueError("Combined message content exceeds the 100000 character limit.")
            clean.append({"role": item["role"], "content": content})
        return clean

    def complete(
        self, task_type: str, messages: list[dict[str, str]], *,
        prefer_local: bool = False, sensitive: bool = False, max_tokens: int = 1200,
        allow_cloud_disclosure: bool = False, provider: str | None = None,
    ) -> dict[str, Any]:
        """Make one explicit model request. This method is never called automatically."""
        if type(allow_cloud_disclosure) is not bool:
            raise ValueError("allow_cloud_disclosure must be a boolean.")
        if not isinstance(max_tokens, int) or isinstance(max_tokens, bool) or not 1 <= max_tokens <= 8192:
            raise ValueError("max_tokens must be an integer between 1 and 8192.")
        if not isinstance(task_type, str) or not task_type.strip() or len(task_type) > 80:
            raise ValueError("task_type must be non-empty text of at most 80 characters.")
        allowed = None
        if provider is not None:
            if not isinstance(provider, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{1,30}", provider):
                raise ValueError("provider must be a valid provider identifier.")
            allowed = [provider]
        route = ProviderPolicy(self.router).route(task_type, prefer_local=prefer_local,
            sensitive=sensitive, allow_cloud_disclosure=allow_cloud_disclosure,
            allowed_providers=allowed, max_attempts=1)
        provider = self.router.providers[route["candidates"][0]["provider"]]
        if not isinstance(provider.model, str) or not re.fullmatch(r"[A-Za-z0-9._:-]{1,120}", provider.model):
            raise ProviderError("Configured model name contains unsupported characters.")
        key = self.router.require_credential(provider)
        base = self._validate_endpoint(provider)
        messages = self._messages(messages)

        if provider.name in {"openai", "deepseek"}:
            url = base + "/chat/completions"
            payload = {"model": provider.model, "messages": messages, "max_tokens": max_tokens}
            headers = {"Content-Type": "application/json"}
            if not key:
                raise ProviderError("Cloud provider credential is missing.")
            headers["Authorization"] = f"Bearer {key}"
        elif provider.name == "anthropic":
            url = base + "/v1/messages"
            system = "\n".join(m["content"] for m in messages if m["role"] == "system")
            chat = [m for m in messages if m["role"] != "system"]
            if not chat:
                raise ValueError("Anthropic requests require at least one user or assistant message.")
            payload = {"model": provider.model, "max_tokens": max_tokens, "messages": chat}
            if system:
                payload["system"] = system
            headers = {"Content-Type": "application/json", "x-api-key": key or "",
                       "anthropic-version": "2023-06-01"}
        elif provider.name == "gemini":
            url = base + f"/v1beta/models/{provider.model}:generateContent"
            contents = []
            system_parts = []
            for message in messages:
                if message["role"] == "system":
                    system_parts.append(message["content"])
                else:
                    contents.append({"role": "model" if message["role"] == "assistant" else "user",
                                     "parts": [{"text": message["content"]}]})
            if not contents:
                raise ValueError("Gemini requests require at least one user or assistant message.")
            payload = {"contents": contents, "generationConfig": {"maxOutputTokens": max_tokens}}
            if system_parts:
                payload["systemInstruction"] = {"parts": [{"text": "\n".join(system_parts)}]}
            headers = {"Content-Type": "application/json", "x-goog-api-key": key or ""}
        elif provider.name == "ollama":
            url = base + "/api/chat"
            payload = {"model": provider.model, "messages": messages, "stream": False,
                       "options": {"num_predict": max_tokens}}
            headers = {"Content-Type": "application/json"}
        else:
            raise ProviderError(f"Provider adapter is not implemented: {provider.name}")

        request = Request(url, data=json.dumps(payload).encode("utf-8"), headers=headers, method="POST")
        disclosure = "local_only" if provider.local else "cloud_metadata_consent"
        if not self._record_provider_event(provider, task_type, disclosure, "started"):
            raise ProviderError("Provider request blocked because its audit event could not be persisted.")
        try:
            with _open_provider_request(request, timeout=self.timeout) as response:
                if response.status < 200 or response.status >= 300:
                    raise ProviderError(f"{provider.name} returned HTTP {response.status}.")
                raw = response.read(2_000_001)
            if len(raw) > 2_000_000:
                raise ProviderError("Provider response exceeded the 2 MB limit.")
            data = json.loads(raw.decode("utf-8"), parse_constant=lambda value: (_ for _ in ()).throw(
                ValueError("non-finite JSON number")))
            if not isinstance(data, dict):
                raise ProviderError(f"{provider.name} returned an unexpected response format.")
        except HTTPError as exc:
            retryable = exc.code == 429 or 500 <= exc.code < 600
            if not self._record_provider_event(provider, task_type, disclosure, "failed", "HTTPError"):
                raise ProviderError("Provider request failed and its audit outcome could not be persisted.") from None
            raise ProviderError(f"{provider.name} request failed with HTTP {exc.code}.",
                                retryable=retryable) from None
        except (URLError, TimeoutError, OSError) as exc:
            if not self._record_provider_event(provider, task_type, disclosure, "failed", type(exc).__name__):
                raise ProviderError("Provider request failed and its audit outcome could not be persisted.") from None
            raise ProviderError(f"{provider.name} could not be reached; check connectivity and endpoint.",
                                retryable=True) from None
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
            if not self._record_provider_event(provider, task_type, disclosure, "failed", type(exc).__name__):
                raise ProviderError("Provider response failed validation and its audit outcome could not be persisted.") from None
            raise ProviderError(f"{provider.name} returned an invalid JSON response.") from None
        except ProviderError as exc:
            if not self._record_provider_event(provider, task_type, disclosure, "failed", type(exc).__name__):
                raise ProviderError("Provider request failed and its audit outcome could not be persisted.") from None
            raise
        text = self._extract(provider.name, data)
        if not text:
            if not self._record_provider_event(provider, task_type, disclosure, "failed", "EmptyResponse"):
                raise ProviderError("Provider returned no text and its audit outcome could not be persisted.")
            raise ProviderError(f"{provider.name} response did not contain generated text.")
        if not self._record_provider_event(provider, task_type, disclosure, "success"):
            raise ProviderError(
                "Provider responded, but its final audit event could not be persisted; outcome is unconfirmed.")
        return {"provider": provider.name, "model": provider.model, "content": text,
                "data_disclosure": disclosure}

    def complete_with_fallback(
        self, task_type: str, messages: list[dict[str, str]], *,
        prefer_local: bool = False, sensitive: bool = False, max_tokens: int = 1200,
        allow_cloud_disclosure: bool = False, provider: str | None = None,
        max_attempts: int = 1,
    ) -> dict[str, Any]:
        """Try an explicitly bounded ordered route; transient fallback is never implicit."""
        if not isinstance(max_attempts, int) or isinstance(max_attempts, bool) or not 1 <= max_attempts <= 5:
            raise ValueError("max_attempts must be an integer between 1 and 5.")
        if provider is not None and (not isinstance(provider, str)
                or not re.fullmatch(r"[a-z][a-z0-9_-]{1,30}", provider)):
            raise ValueError("provider must be a valid provider identifier.")
        route = ProviderPolicy(self.router).route(
            task_type, prefer_local=prefer_local, sensitive=sensitive,
            allow_cloud_disclosure=allow_cloud_disclosure,
            allowed_providers=[provider] if provider is not None else None,
            max_attempts=max_attempts,
        )
        attempts = []
        last_error = None
        for candidate in route["candidates"]:
            name = candidate["provider"]
            try:
                result = self.complete(
                    task_type, messages, prefer_local=prefer_local, sensitive=sensitive,
                    max_tokens=max_tokens, allow_cloud_disclosure=allow_cloud_disclosure,
                    provider=name,
                )
                attempts.append({"provider": name, "outcome": "success"})
                result["attempts"] = attempts
                result["fallback_used"] = len(attempts) > 1
                result["routing_privacy"] = route["privacy"]
                return result
            except ProviderError as exc:
                attempts.append({"provider": name, "outcome": "failed",
                                 "error_type": type(exc).__name__,
                                 "retryable": exc.retryable})
                last_error = exc
                exc.attempts = list(attempts)
                if not exc.retryable:
                    raise
        if last_error is not None:
            providers = ", ".join(item["provider"] for item in attempts)
            raise ProviderError(
                f"No permitted provider succeeded after the explicitly requested attempts ({providers}).",
                attempts=attempts,
            ) from None
        raise ProviderError("No permitted provider was available for this task.")

    @staticmethod
    def _extract(provider: str, data: dict[str, Any]) -> str:
        try:
            if provider in {"openai", "deepseek"}:
                content = data["choices"][0]["message"]["content"]
                return content.strip() if isinstance(content, str) else ""
            if provider == "anthropic":
                return "".join(block["text"] for block in data["content"]
                               if isinstance(block, dict) and block.get("type") == "text"
                               and isinstance(block.get("text"), str)).strip()
            if provider == "gemini":
                return "".join(str(part.get("text", "")) for part in data["candidates"][0]["content"]["parts"]
                               if isinstance(part, dict) and isinstance(part.get("text"), str)).strip()
            if provider == "ollama":
                content = data["message"]["content"]
                return content.strip() if isinstance(content, str) else ""
        except (KeyError, IndexError, TypeError, AttributeError):
            return ""
        return ""
