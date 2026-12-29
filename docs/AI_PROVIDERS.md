# AI Provider and Collaboration Module

## Supported providers

The provider catalog supports five backends:

| Provider | Type | Default model | Credential |
|---|---|---|---|
| OpenAI | Cloud | `gpt-4.1-mini` | `OPENAI_API_KEY` |
| Anthropic Claude | Cloud | `claude-sonnet-4-20250514` | `ANTHROPIC_API_KEY` |
| Google Gemini | Cloud | `gemini-2.5-flash` | `GEMINI_API_KEY` |
| DeepSeek | Cloud | `deepseek-chat` | `DEEPSEEK_API_KEY` |
| Ollama | Local | `llama3.2` | None |

When `AHA_ENABLED_PROVIDERS` is unset, Ollama is enabled as the local-first
provider and all cloud providers remain disabled. Set the variable explicitly
to override that default; an empty value disables every provider:

```bash
export AHA_ENABLED_PROVIDERS=ollama
export AHA_OLLAMA_MODEL=qwen2.5:7b
```

Cloud providers require their own API key environment variable and explicit
enablement. The application never creates, stores or prints API keys. No
provider is enabled or called merely because its SDK/configuration exists.

## Privacy and cloud disclosure

Every model request is local-only by default. This is enforced in both the
provider policy and the HTTP client—not just in the CLI.

A cloud request requires all of the following:

1. The provider is explicitly enabled in `AHA_ENABLED_PROVIDERS`.
2. Its provider-specific API key is present.
3. The caller explicitly opts in for that request using
   `allow_cloud_disclosure=True` or CLI `--allow-cloud-disclosure`.
4. The request is not marked sensitive and does not use a local-only task class.

Cloud consent does not override `sensitive=True`, `prefer_local=True`, or
local-only task types such as source/code review and private-data analysis.
Those routes remain local-only. If no eligible local provider is enabled,
the request fails closed; it does not silently fall back to cloud.

For team AI review, the only data sent to the model is a bounded summary of
finding title, severity and status. Target URLs, descriptions, raw evidence,
credentials, tokens and request/response bodies are excluded. The model is
advisory only and cannot accept findings, change their state, or invoke tools.

## CLI

```bash
# Show providers and their effective enabled/credential-presence state
ai-hacking-agent providers list

# Default route preview is local-only
ai-hacking-agent providers route --task-type general

# A cloud route is previewed only with explicit disclosure consent
ai-hacking-agent providers route --task-type general --allow-cloud-disclosure

# Select a provider explicitly; local Ollama needs to be enabled and running
ai-hacking-agent ask --task-type general --provider ollama --message 'Summarize this local note'

# Cloud request (requires provider enabled, API key and per-request consent)
ai-hacking-agent ask --task-type general \
  --provider openai --message 'Summarize this public advisory' --allow-cloud-disclosure

# Team review uses sanitized finding metadata; cloud requires both flags
ai-hacking-agent team --target example.com --authorization auth.json \
  --assignments team.json --ai-review --ai-provider anthropic --allow-cloud-disclosure
```

The `ask --provider` and `team --ai-provider` options restrict execution to the selected provider; they do not enable it or bypass local-only task rules. If the selected provider is disabled, lacks credentials, or violates the privacy policy, the request fails closed rather than switching to another provider. The CLI route command is a preview, not a network request. It reports the
eligible provider order and does not automatically execute fallback attempts.

## Provider request protections

- Provider-specific request/response adapters for OpenAI-compatible APIs,
  Anthropic Messages, Gemini generateContent and Ollama chat.
- HTTPS and provider-host allowlists for cloud; Ollama loopback-only endpoint.
- Redirects rejected to prevent forwarding credentials or request bodies.
- Provider requests bypass ambient `HTTP_PROXY`/`HTTPS_PROXY` settings; endpoint policy is enforced against the direct destination rather than silently routing credentials through an environment-configured proxy.
- Bounded connect/read timeout, message count/size, token budget and response size.
- Model names are validated before use in endpoint paths.
- Provider errors are sanitized; credentials and prompt bodies are not included.
- No automatic retry, cross-provider fallback, or automatic paid usage.

## Collaboration workflow

The specialist controller validates a bounded dependency-aware plan, executes
specialists through the authorization/scope-gated orchestrator, stops remaining
work after a scope block, deduplicates finding IDs, and runs a deterministic
final review. Optional AI synthesis is a separate advisory stage. It cannot
alter findings or substitute for human verification.

## Verification

The automated suite covers all provider response formats, endpoint allowlists,
redirect rejection, message/token/response bounds, local-only routing,
cloud-consent enforcement, sensitive-task isolation, sanitized collaboration
payloads, CLI consent flags, provider catalog state and wheel/CLI smoke tests.
Live provider calls are intentionally not part of CI; they require operator
credentials, an enabled provider, an explicit request and any applicable
cloud-disclosure consent.


## Provider request audit

CLI `ask` and team AI review wire provider requests to the persistent audit
database. Each attempt writes a metadata-only `provider.request` event before
network I/O and a final success/failure event afterward. Events contain the
provider, model, task class, disclosure class, outcome and sanitized error
type; they never contain prompts, generated text, API credentials or request
bodies. If the start event cannot be persisted, the request is not sent. If
the final event cannot be persisted after a response, the result is reported
as unconfirmed and is not returned as a successful completion.

Provider HTTP requests bypass environment-configured HTTP/SOCKS proxies and
reject redirects. This prevents an inherited proxy setting from silently
routing a local Ollama request away from loopback.
