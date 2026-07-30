# Cross-Origin Resource Sharing (CORS)

<!-- nav:start -->
[Home](README.md) › Platform and operations › **CORS** · [Examples →](examples/cors.md)

<details>
<summary>All documents</summary>

<br>

**Foundations** — [Standard](SECURITY-STANDARD.md) · [Checklist](SECURITY-CHECKLIST.md) · [Lifecycle](SDLC.md) · [Code review](CODE-REVIEW.md) · [Release gate](PRODUCTION-READINESS.md) · [Compliance](COMPLIANCE.md) · [Glossary](GLOSSARY.md)

**Identity and access** — [Authentication](AUTHENTICATION.md) · [Authorization](AUTHORIZATION.md) · [Sessions](SESSION-MANAGEMENT.md) · [Passwords](PASSWORD-POLICY.md)

**Application security** — [Input validation](INPUT-VALIDATION.md) · [Injection](INJECTION.md) · [XSS](XSS.md) · [CSRF](CSRF.md) · [SSRF](SSRF.md) · [File uploads](FILE-UPLOADS.md) · [API security](API-SECURITY.md) · [Error handling](ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](ENCRYPTION.md) · [Secrets](SECRETS-MANAGEMENT.md) · [Database](DATABASE.md) · [Privacy](PRIVACY.md)

**Platform and operations** — [Security headers](SECURITY-HEADERS.md) · **CORS** · [Deployment](DEPLOYMENT.md) · [Logging](LOGGING.md) · [Monitoring](MONITORING.md) · [Incident response](INCIDENT-RESPONSE.md) · [Dependencies](DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](OWASP-TOP10.md) · [CWE mapping](CWE-MAPPING.md)

**Project** — [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

**Examples** — [Authentication](examples/authentication.md) · [Authorization](examples/authorization.md) · [Sessions](examples/session-management.md) · [Passwords](examples/password-policy.md) · [Input validation](examples/input-validation.md) · [Injection](examples/injection.md) · [XSS](examples/xss.md) · [CSRF](examples/csrf.md) · [SSRF](examples/ssrf.md) · [File uploads](examples/file-uploads.md) · [API security](examples/api-security.md) · [Error handling](examples/error-handling.md) · [Cryptography](examples/encryption.md) · [Secrets](examples/secrets-management.md) · [Database](examples/database.md) · [Security headers](examples/security-headers.md) · [CORS](examples/cors.md) · [Deployment](examples/deployment.md) · [Logging](examples/logging.md) · [Dependencies](examples/dependency-management.md)

</details>
<!-- nav:end -->

CORS is a relaxation of the same-origin policy, not a security control. Every CORS rule you add removes protection the browser was giving you for free — so the only safe default is none, and every exception should name an exact origin.

## Purpose

- Establish "no cross-origin access" as the default.
- Define the narrow, explicit configuration that safe cross-origin access requires.
- Call out the misconfigurations that turn CORS into an account takeover.

## Scope

Every HTTP endpoint that a browser can reach: web applications, APIs, static asset hosts, and file download endpoints.

- **Related:** [API-SECURITY.md](API-SECURITY.md) · [CSRF.md](CSRF.md) · [SECURITY-HEADERS.md](SECURITY-HEADERS.md)
- **Maps to:** OWASP A01:2021, A05:2021 · CWE-942, CWE-346, CWE-1385

---

## Core requirements

**MUST**

- `CORS-001` Disable CORS by default; enable it only where a documented cross-origin client exists.
- `CORS-002` Allow only exact origins from a server-side allow list — full scheme, host, and port.
- `CORS-003` Validate the request `Origin` against the allow list and reflect only a matched value.
- `CORS-004` Restrict `Access-Control-Allow-Methods` to the methods the endpoint actually supports.
- `CORS-005` Restrict `Access-Control-Allow-Headers` to the headers the client actually sends.
- `CORS-006` Handle preflight (`OPTIONS`) explicitly and return only the headers the request needs.
- `CORS-007` Keep `Access-Control-Max-Age` short enough that policy changes take effect promptly (≤ 600 seconds).
- `CORS-008` Send `Vary: Origin` on every CORS response so caches do not serve one origin's response to another.
- `CORS-009` Continue to enforce authentication, authorization, and CSRF protection independently of CORS.
- `CORS-010` Review the allow list whenever a client is added or removed.

**MUST NOT**

- `CORS-011` Use `Access-Control-Allow-Origin: *` on any endpoint requiring or returning authenticated data.
- `CORS-012` Combine `Access-Control-Allow-Origin: *` with `Access-Control-Allow-Credentials: true` — browsers reject it, and attempts to work around it are worse.
- `CORS-013` Reflect the `Origin` header without validating it against an allow list.
- `CORS-014` Match origins by prefix, suffix, substring, or a regular expression built from user input.
- `CORS-015` Allow `null` as an origin — sandboxed iframes and local files present it.
- `CORS-016` Allow `http://` origins in production.
- `CORS-017` Treat CORS as a substitute for authorization or CSRF protection.

---

## Configuration

### Public, unauthenticated resources

```
Access-Control-Allow-Origin: *
Access-Control-Allow-Methods: GET, HEAD, OPTIONS
Vary: Origin
```

Acceptable only when the endpoint requires no credentials and returns no user-specific data.

### Authenticated cross-origin clients

```
Access-Control-Allow-Origin: https://app.example.com
Access-Control-Allow-Credentials: true
Access-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, OPTIONS
Access-Control-Allow-Headers: Authorization, Content-Type, X-CSRF-Token
Access-Control-Expose-Headers: RateLimit-Limit, RateLimit-Remaining
Access-Control-Max-Age: 600
Vary: Origin
```

**MUST**

- `CORS-030` Set `Access-Control-Allow-Credentials: true` only for exactly matched origins.
- `CORS-031` Send `Access-Control-Allow-Origin` with a single origin value, never a list.
- `CORS-032` Omit CORS headers entirely when the origin does not match — do not send an error body with permissive headers.

---

## Common misconfigurations

| Pattern | Why it fails |
|---|---|
| `Allow-Origin: *` with credentials | Rejected by browsers; workarounds expose authenticated data to every site |
| Reflecting `Origin` unconditionally | Any site becomes an allowed origin — full read access as the victim |
| `origin.endsWith('example.com')` | `evil-example.com` and `example.com.attacker.tld` match |
| `origin.startsWith('https://example.com')` | `https://example.com.attacker.tld` matches |
| Regex without anchors | `https://evil.com/#https://example.com` can match |
| Allowing `null` | Any sandboxed iframe or `file://` page qualifies |
| Allowing all subdomains | One vulnerable or user-controlled subdomain compromises the API |
| Trusting a preflight to authorise | Preflight is advisory; the actual request still needs authorization |

```php
// PROHIBITED — reflects any origin, so every site becomes trusted
$response->headers->set('Access-Control-Allow-Origin', $request->headers->get('Origin'));
$response->headers->set('Access-Control-Allow-Credentials', 'true');

// REQUIRED — exact match against a configured allow list
$allowed = config('cors.allowed_origins');            // ['https://app.example.com']
$origin  = $request->headers->get('Origin');

$response->headers->set('Vary', 'Origin');            // CORS-008

if ($origin !== null && in_array($origin, $allowed, true)) {
    $response->headers->set('Access-Control-Allow-Origin', $origin);       // CORS-031
    $response->headers->set('Access-Control-Allow-Credentials', 'true');
    $response->headers->set('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE');
    $response->headers->set('Access-Control-Allow-Headers', 'Authorization, Content-Type, X-CSRF-Token');
    $response->headers->set('Access-Control-Max-Age', '600');
}
// No match: emit no CORS headers at all — CORS-032
```

---

## Preflight

A preflight is triggered by any request that is not "simple" — a method other than `GET`/`HEAD`/`POST`, a non-simple `Content-Type`, or custom headers.

**MUST**

- `CORS-050` Respond to `OPTIONS` without requiring authentication, but without disclosing anything beyond the CORS headers.
- `CORS-051` Return `204` with no body.
- `CORS-052` Reject the preflight when the origin, method, or requested headers are not allowed — by omitting the headers.
- `CORS-053` Require `Content-Type: application/json` on state-changing API endpoints, so a preflight is always triggered and simple-request form submission cannot reach them. See [CSRF.md](CSRF.md#apis-and-single-page-applications).

**MUST NOT**

- `CORS-054` Blanket-allow `OPTIONS` at the proxy in a way that bypasses application authorization for other methods.

---

## Related surfaces

CORS is not the only cross-origin mechanism, and locking it down while leaving these open achieves little.

**MUST**

- `CORS-070` Validate the origin of every `postMessage` receiver, and set an explicit `targetOrigin` when sending.
- `CORS-071` Authenticate WebSocket connections in-band and validate the `Origin` header at the handshake — WebSockets are not covered by CORS.
- `CORS-072` Serve `crossdomain.xml` and `clientaccesspolicy.xml` only if genuinely needed, and never with wildcards.
- `CORS-073` Restrict `frame-ancestors` regardless of CORS configuration. See [SECURITY-HEADERS.md](SECURITY-HEADERS.md#framing).
- `CORS-074` Set `Cross-Origin-Resource-Policy: same-origin` on responses containing user data.

---

## Verification

| Requirement | Method | Evidence |
|---|---|---|
| `CORS-002`, `CORS-013`, `CORS-014` | Test | Requests with `Origin: https://evil.com`, `https://app.example.com.evil.com`, and `https://evilapp.example.com` receive no CORS headers |
| `CORS-011`, `CORS-012` | Automated | Response scan asserts `*` never appears with credentials |
| `CORS-015` | Test | `Origin: null` is rejected |
| `CORS-008` | Test | `Vary: Origin` present on every CORS response |
| `CORS-009` | Test | An allowed origin still receives `401`/`403` without valid credentials |
| `CORS-050`–`CORS-053` | Test | Preflight behaviour asserted for allowed and disallowed origins |

---

## Implementation notes

Worked examples for every requirement in this document — configuration, code, and the tests that prove them: **[examples/cors.md](examples/cors.md)**
