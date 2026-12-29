# Offline OpenAPI Security Review

The `api-review` agent analyzes a parsed OpenAPI 3.0.x or 3.1.x JSON document locally. It does not resolve external references or contact any API endpoint.

## Run

```bash
ai-hacking-agent review-api openapi.json
```

The file must contain a JSON object representing the OpenAPI document and must not exceed 2 MB when serialized. The reviewer retains at most 2,000 findings. YAML must be converted to JSON before using this CLI command. Each operation's parameter plan is capped at 200 declarations.

## Security checks

The current offline review includes:

- Missing security scheme declarations and operations without an applicable security requirement.
- Operations that explicitly disable inherited security with an empty `security` array.
- Security requirements that reference undefined schemes, malformed scope lists, undeclared OAuth scopes, or scopes attached to non-OAuth schemes. Empty security requirement objects are flagged as anonymous alternatives for human review (not confirmed runtime bypasses).
- HTTP bearer scheme token syntax and optional bearer-format documentation (missing format is informational only; it does not validate JWTs or token implementation).
- API-key schemes transported in query strings.
- Query parameter names suggesting passwords, tokens, secrets, or API keys.
- HTTP Basic authentication declarations, malformed HTTP/API-key scheme definitions and missing required OAuth flow endpoints.
- Deprecated OAuth implicit and resource-owner password grants.
- OAuth authorization/token/refresh endpoint HTTPS and URL-credential checks, plus OAuth scope-shape validation.
- Bounded intermediate finding accumulation (maximum 2,000 findings).
- Invalid or non-HTTPS OpenID Connect discovery URLs.
- API server URLs that use non-HTTPS schemes, embed credentials, contain invalid ports, or use ambiguous protocol-relative syntax.
- Server URL template variables, required defaults, enum membership, malformed placeholders and unused/undefined variables.
- Incomplete API metadata, duplicate operation IDs, missing response documentation, deprecated operations, optional path parameters, and excessive parameter declarations.

Findings are static specification indicators. A declared security scheme does not prove that the runtime enforces it; an absent scheme does not by itself prove that the deployed API is unauthenticated. Review each result against implementation and deployment behavior.

## Live API metadata checks

The separate `live-api` agent is authorization-gated and performs at most ten HEAD requests to static GET/HEAD routes from the supplied specification. It skips parameterized routes, malformed percent encodings, encoded delimiters/separators, nested encoding and traversal, uses strict host/port checks (including explicit port zero rejection), does not send credentials or request bodies, does not follow redirects, and does not read response bodies.

Example task shape for the orchestrator:

```json
{
  "base_url": "https://example.com",
  "target": "example.com",
  "spec": {
    "openapi": "3.0.3",
    "info": {"title": "Example API", "version": "1"},
    "paths": {
      "/health": {
        "get": {"responses": {"200": {"description": "ok"}}}
      }
    }
  }
}
```

The live agent is not a complete API penetration test. It does not test BOLA/IDOR, BFLA, authentication bypass, authorization enforcement, input validation, business logic, rate-limit bypass, or parameterized routes. Those require separately authorized, purpose-built test plans and safe verification.

All live checks must remain within an explicit authorization record and exact in-scope target.
