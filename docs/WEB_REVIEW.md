# Web Response Security Review

The `web-review` agent analyzes a supplied HTTP response snapshot offline. It does not contact the URL.

## CLI

```bash
ai-hacking-agent review-web response.json
```

Example input:

```json
{
  "url": "https://example.com/account?session=redacted",
  "status_code": 200,
  "headers": {
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "content-security-policy": "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
    "x-content-type-options": "nosniff",
    "referrer-policy": "strict-origin-when-cross-origin"
  },
  "set_cookie": [
    "__Host-session=VALUE; Secure; HttpOnly; SameSite=Lax; Path=/"
  ]
}
```

## Checks

- HSTS presence and positive `max-age` on HTTPS responses.
- CSP script-source wildcard, inline/eval permissions, `script-src-elem` and `script-src-attr`, plus explicit object/base restrictions.
- Clickjacking headers and recognized X-Frame-Options values.
- `nosniff`, Referrer-Policy and Permissions-Policy presence.
- Cookie Secure/HttpOnly/SameSite flags, `__Host-` and `__Secure-` prefix requirements, and SameSite=None requiring Secure.

Inputs are bounded to a 2 KB URL, HTTP status codes 100–599, 100 headers, 64 KB combined header text, and 50 cookie lines of at most 4 KB each. Header names must use valid token characters and values cannot contain control characters other than horizontal tab. Returned URLs omit query strings; cookie values are not returned. Cookie names and response metadata may still be visible and should not contain secrets.

## Live Web Metadata Assessment

The separate `live-web` specialist requires an authorization-scoped orchestration call and performs at most ten HEAD requests to explicitly supplied paths. It rejects URL query strings, credentials, fragments, malformed percent encodings, encoded separators/control characters, double-encoding markers and dot-segment traversal before DNS. It pins the connection to a globally routable resolved address, does not follow redirects and never reads response bodies.

This is a low-impact metadata check, not a crawler or full web penetration test. It does not test authentication, authorization, business logic, input handling or exploitability. Header warnings are leads requiring manual review.
