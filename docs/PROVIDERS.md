# AI Providers and Privacy Routing

AI model calls are optional and never happen as a side effect of ordinary
specialist execution. The supported provider catalog contains OpenAI,
Anthropic (Claude), Gemini, DeepSeek and local Ollama. Provider adapters are
selected through the deterministic privacy policy; model names and endpoints
can be overridden only through the documented configuration surface.

## Enable providers

When `AHA_ENABLED_PROVIDERS` is unset, Ollama is enabled as the local-first
provider and every cloud provider remains disabled. Setting the variable
overrides that default; an explicitly empty value disables all providers.
To choose Ollama's local model:

~~~bash
export AHA_OLLAMA_MODEL=qwen2.5:7b
~~~

Ollama must be listening on a loopback endpoint (default
`http://127.0.0.1:11434`). The application does not start Ollama or download
models automatically.

Cloud providers require both explicit enablement and their own credential
environment variable:

~~~bash
export AHA_ENABLED_PROVIDERS=ollama,openai,anthropic,gemini,deepseek
export OPENAI_API_KEY='...'
export ANTHROPIC_API_KEY='...'
export GEMINI_API_KEY='...'
export DEEPSEEK_API_KEY='...'
~~~

Use a secret manager or protected environment configuration; never commit API
keys into the repository or authorization/evidence files. Credentials are
read only when a provider is selected. The catalog and routing preview do not
make network requests.

## Explicit requests and fallback

A normal request is a single provider attempt. Cloud disclosure requires a
separate consent flag:

~~~bash
# Local-only; requires Ollama to be enabled and running.
ai-hacking-agent ask --task-type security_research --message 'Review the supplied metadata'

# Cloud metadata disclosure; still only one provider attempt by default.
ai-hacking-agent ask --task-type security_research --message 'Review the supplied metadata' \
  --allow-cloud-disclosure

# Explicitly allow up to three ordered provider attempts after transient failures.
ai-hacking-agent ask --task-type security_research --message 'Review the supplied metadata' \
  --allow-cloud-disclosure --max-attempts 3
~~~

Fallback is disabled by default (`--max-attempts 1`). A value above one is an
explicit request that may cause more than one cloud provider call and therefore
additional usage. Fallback only proceeds after transient network failures,
HTTP 429 responses, or HTTP 5xx responses. Authentication/configuration errors,
other HTTP 4xx responses, invalid JSON and malformed model responses do not
trigger fallback. A pinned `--provider` restricts the route to that provider.
No provider is enabled or paid usage initiated automatically.

The policy keeps sensitive tasks local even when cloud disclosure is requested.
Local-only tasks include code review, source analysis, repository analysis and
private data. Cloud routes are available only when the operator separately
enables the provider, configures its credential, and passes
`--allow-cloud-disclosure`.

## Optional AI review in teamwork

AI synthesis is opt-in and disabled unless `--ai-review` is supplied:

~~~bash
ai-hacking-agent team --authorization authorization.json --target example.com \
  --assignments assignments.json --ai-review
~~~

The default route is local-only. To disclose sanitized finding metadata to a
cloud provider, pass `--allow-cloud-disclosure` explicitly. An optional
`--ai-provider` pins a single provider. `--max-ai-attempts` defaults to one;
higher values explicitly permit ordered fallback and possible additional cloud
usage.

The AI reviewer receives only a bounded finding title, severity and lifecycle
status. Titles are scrubbed for URLs, hostnames, IP addresses, file paths and
common secret/token patterns. Targets, descriptions, evidence, credentials,
authorization records and raw request/response bodies are excluded. Severity
and status must be recognized enum values. AI output is advisory: it cannot
confirm findings, modify lifecycle state, bypass authorization or invoke tools.
The selected provider, model, disclosure mode and fallback metadata are audited;
prompt and response contents are not written to the audit log.

## Operational boundaries

- OpenAI, Anthropic, Gemini and DeepSeek endpoints are HTTPS host allowlisted.
- Ollama is restricted to loopback HTTP.
- Redirects are rejected so credentials and prompts are not forwarded to a
  redirect destination.
- Requests, messages, response bytes, timeouts and output tokens are bounded.
- Provider failures are surfaced without logging credentials or request bodies.
- Provider configuration and route previews do not contact model APIs.
- A model response is untrusted text and is never treated as tool authorization.

The deterministic specialists, scope gate, tool approvals and human finding
review remain authoritative regardless of model output.
