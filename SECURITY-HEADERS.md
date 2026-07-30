# HTTP Security Headers

<!-- nav:start -->
[Home](README.md) › Platform and operations › **Security headers** · [Examples →](examples/security-headers.md)

<details>
<summary>All documents</summary>

<br>

**Foundations** — [Standard](SECURITY-STANDARD.md) · [Checklist](SECURITY-CHECKLIST.md) · [Lifecycle](SDLC.md) · [Code review](CODE-REVIEW.md) · [Release gate](PRODUCTION-READINESS.md) · [Compliance](COMPLIANCE.md) · [Glossary](GLOSSARY.md)

**Identity and access** — [Authentication](AUTHENTICATION.md) · [Authorization](AUTHORIZATION.md) · [Sessions](SESSION-MANAGEMENT.md) · [Passwords](PASSWORD-POLICY.md)

**Application security** — [Input validation](INPUT-VALIDATION.md) · [Injection](INJECTION.md) · [XSS](XSS.md) · [CSRF](CSRF.md) · [SSRF](SSRF.md) · [File uploads](FILE-UPLOADS.md) · [API security](API-SECURITY.md) · [Error handling](ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](ENCRYPTION.md) · [Secrets](SECRETS-MANAGEMENT.md) · [Database](DATABASE.md) · [Privacy](PRIVACY.md)

**Platform and operations** — **Security headers** · [CORS](CORS.md) · [Deployment](DEPLOYMENT.md) · [Logging](LOGGING.md) · [Monitoring](MONITORING.md) · [Incident response](INCIDENT-RESPONSE.md) · [Dependencies](DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](OWASP-TOP10.md) · [CWE mapping](CWE-MAPPING.md)

**Project** — [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

**Examples** — [Authentication](examples/authentication.md) · [Authorization](examples/authorization.md) · [Sessions](examples/session-management.md) · [Passwords](examples/password-policy.md) · [Input validation](examples/input-validation.md) · [Injection](examples/injection.md) · [XSS](examples/xss.md) · [CSRF](examples/csrf.md) · [SSRF](examples/ssrf.md) · [File uploads](examples/file-uploads.md) · [API security](examples/api-security.md) · [Error handling](examples/error-handling.md) · [Cryptography](examples/encryption.md) · [Secrets](examples/secrets-management.md) · [Database](examples/database.md) · [Security headers](examples/security-headers.md) · [CORS](examples/cors.md) · [Deployment](examples/deployment.md) · [Logging](examples/logging.md) · [Dependencies](examples/dependency-management.md)

</details>
<!-- nav:end -->

Response headers are the cheapest security controls you will ever deploy: a handful of lines of configuration that neutralise whole categories of attack in the browser. They are also easy to get subtly wrong — a CSP with `unsafe-inline` is decoration, not defence.

## Purpose

- Define the exact header set every HTTP response must carry.
- Give a workable path to a strict Content Security Policy.
- Remove headers that disclose the stack.

## Scope

Every HTTP response from application servers, reverse proxies, CDNs, and static hosting — including error responses, redirects, and API responses.

- **Related:** [XSS.md](XSS.md) · [CORS.md](CORS.md) · [ENCRYPTION.md](ENCRYPTION.md) · [SESSION-MANAGEMENT.md](SESSION-MANAGEMENT.md)
- **Maps to:** OWASP A05:2021 Security Misconfiguration · CWE-693, CWE-1021, CWE-319, CWE-524

---

## Required header set

Apply to every HTML response:

```
Strict-Transport-Security: max-age=63072000; includeSubDomains; preload
Content-Security-Policy: default-src 'none'; script-src 'self' 'nonce-{RANDOM}'; style-src 'self' 'nonce-{RANDOM}'; img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; upgrade-insecure-requests
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: strict-origin-when-cross-origin
Permissions-Policy: accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=(), interest-cohort=()
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Embedder-Policy: require-corp
Cross-Origin-Resource-Policy: same-origin
Cache-Control: no-store
```

Apply to API responses:

```
Strict-Transport-Security: max-age=63072000; includeSubDomains; preload
X-Content-Type-Options: nosniff
Content-Security-Policy: default-src 'none'; frame-ancestors 'none'
Cache-Control: no-store
Referrer-Policy: no-referrer
```

**MUST**

- `HDR-001` Set the required headers on every response, including errors and redirects.
- `HDR-002` Set them at a single layer (application middleware or reverse proxy) so no route can be missed.
- `HDR-003` Verify headers in automated tests and in the pipeline.
- `HDR-004` Remove headers that disclose software and versions.

**MUST NOT**

- `HDR-005` Rely on a CDN or proxy to add headers without verifying they survive to the client.
- `HDR-006` Set contradictory headers at different layers — duplicated CSP headers intersect and often break silently.

---

## Transport

**MUST**

- `HDR-020` Serve all traffic over HTTPS.
- `HDR-021` Redirect HTTP to HTTPS with `301` for browser endpoints.
- `HDR-022` Reject rather than redirect plaintext requests to API hosts — a redirect happens after the credential was already sent.
- `HDR-023` Use TLS 1.2 or higher with approved cipher suites. See [ENCRYPTION.md](ENCRYPTION.md#encryption-in-transit).

**MUST NOT**

- `HDR-024` Mix HTTP and HTTPS resources on the same page.
- `HDR-025` Serve any authenticated content over plaintext HTTP.

---

## Strict-Transport-Security

```
Strict-Transport-Security: max-age=63072000; includeSubDomains; preload
```

**MUST**

- `HDR-040` Send HSTS on every HTTPS response.
- `HDR-041` Set `max-age` to at least 31536000 (one year); two years is recommended.
- `HDR-042` Include `includeSubDomains` unless a subdomain genuinely cannot support HTTPS — and fix that instead.
- `HDR-043` Confirm every subdomain supports HTTPS before adding `preload`.

**MUST NOT**

- `HDR-044` Send HSTS over plaintext HTTP; it is ignored there.
- `HDR-045` Add `preload` without commitment — removal from the preload list takes months.

---

## Content Security Policy

The single most effective header, and the one most often deployed in a form that does nothing.

**MUST**

- `HDR-060` Deploy CSP on every HTML response.
- `HDR-061` Use nonces or hashes for scripts; `'unsafe-inline'` in `script-src` is prohibited.
- `HDR-062` Generate a fresh CSPRNG nonce per response and never cache a nonce-bearing response.
- `HDR-063` Set `object-src 'none'`, `base-uri 'none'`, and `frame-ancestors` explicitly — none of them inherit from `default-src` in a way you can rely on.
- `HDR-064` Set `form-action` to restrict where forms can post.
- `HDR-065` Start with `default-src 'none'` and add only what the application needs.
- `HDR-066` Collect and triage violation reports.

**SHOULD**

- `HDR-067` Add `'strict-dynamic'` where a bundler loads scripts dynamically, so host allow lists are not needed.
- `HDR-068` Add `require-trusted-types-for 'script'` on applications with significant client-side rendering.

**MUST NOT**

- `HDR-069` Use `'unsafe-inline'` or `'unsafe-eval'` in `script-src`.
- `HDR-070` Use a wildcard host, `data:`, or `*` in `script-src`.
- `HDR-071` Treat `Content-Security-Policy-Report-Only` as protection — it enforces nothing.

### Directive reference

| Directive | Required value | Why |
|---|---|---|
| `default-src` | `'none'` | Deny by default; opt in per type |
| `script-src` | `'self' 'nonce-{RANDOM}'` | Blocks injected inline script |
| `style-src` | `'self' 'nonce-{RANDOM}'` | Blocks style-based exfiltration |
| `img-src` | `'self' data:` | Narrow as far as the product allows |
| `font-src` | `'self'` | |
| `connect-src` | `'self'` + explicit API origins | Constrains XHR/fetch/WebSocket exfiltration |
| `frame-ancestors` | `'none'` or explicit origins | Clickjacking protection |
| `form-action` | `'self'` | Prevents form hijacking |
| `base-uri` | `'none'` | Prevents `<base>` injection redirecting relative URLs |
| `object-src` | `'none'` | Legacy plugin execution |
| `upgrade-insecure-requests` | present | Rewrites stray HTTP subresources |
| `report-uri` / `report-to` | collector endpoint | Visibility |

### Rollout

1. Deploy `Content-Security-Policy-Report-Only` with the target policy.
2. Collect violations for at least one full release cycle covering real traffic.
3. Fix the application — move inline scripts to files, add nonces — rather than loosening the policy.
4. Switch to enforcing mode.
5. Keep `Report-Only` for the *next*, stricter policy while enforcing the current one.

```php
// Laravel middleware — per-response nonce
$nonce = base64_encode(random_bytes(16));
view()->share('cspNonce', $nonce);

$response->headers->set('Content-Security-Policy', implode('; ', [
    "default-src 'none'",
    "script-src 'self' 'nonce-{$nonce}' 'strict-dynamic'",
    "style-src 'self' 'nonce-{$nonce}'",
    "img-src 'self' data:",
    "connect-src 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    "base-uri 'none'",
    "object-src 'none'",
    'upgrade-insecure-requests',
]));
```

---

## Framing

**MUST**

- `HDR-090` Set `frame-ancestors 'none'` (or an explicit allow list) via CSP.
- `HDR-091` Also set `X-Frame-Options: DENY` or `SAMEORIGIN` for older clients.
- `HDR-092` Where framing is a genuine requirement, list exact origins in `frame-ancestors` — `X-Frame-Options` cannot express a list reliably.

**MUST NOT**

- `HDR-093` Rely on JavaScript frame-busting.
- `HDR-094` Use `X-Frame-Options: ALLOW-FROM`; it is unsupported by modern browsers.

---

## Content type

**MUST**

- `HDR-110` Send `X-Content-Type-Options: nosniff` on every response.
- `HDR-111` Send an accurate `Content-Type` with an explicit charset on every response.
- `HDR-112` Send `Content-Disposition: attachment` for user-uploaded content that is not explicitly safe to render inline. See [FILE-UPLOADS.md](FILE-UPLOADS.md#serving-files).

---

## Referrer-Policy

```
Referrer-Policy: strict-origin-when-cross-origin
```

**MUST**

- `HDR-130` Set `strict-origin-when-cross-origin` or stricter.
- `HDR-131` Use `no-referrer` for pages whose URLs carry identifiers, tokens, or search terms.
- `HDR-132` Add `rel="noopener noreferrer"` to outbound links opened in a new context.

**MUST NOT**

- `HDR-133` Use `unsafe-url` or `no-referrer-when-downgrade`.
- `HDR-134` Place tokens or personal data in URLs at all — the referrer header is only one of the ways they leak.

---

## Permissions-Policy

```
Permissions-Policy: accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=(), interest-cohort=()
```

**MUST**

- `HDR-150` Deny every browser feature the application does not use.
- `HDR-151` Restrict features the application does use to `self` or named origins.
- `HDR-152` Review the policy when embedding third-party frames.

---

## Cross-origin isolation

| Header | Value | Effect |
|---|---|---|
| `Cross-Origin-Opener-Policy` | `same-origin` | Severs the opener relationship with cross-origin windows |
| `Cross-Origin-Embedder-Policy` | `require-corp` | Requires embedded resources to opt in |
| `Cross-Origin-Resource-Policy` | `same-origin` | Prevents other origins embedding your resources |

**MUST**

- `HDR-170` Set `Cross-Origin-Opener-Policy: same-origin` on authenticated pages.
- `HDR-171` Set `Cross-Origin-Resource-Policy: same-origin` on responses containing user data.

**SHOULD**

- `HDR-172` Set `Cross-Origin-Embedder-Policy: require-corp` where cross-origin isolation is achievable; verify third-party embeds first.

---

## Caching

**MUST**

- `HDR-190` Send `Cache-Control: no-store` on all authenticated and personalised responses.
- `HDR-191` Send `Cache-Control: private` where a browser cache is acceptable but a shared cache is not.
- `HDR-192` Set `Vary: Cookie, Authorization` where a response varies by principal.
- `HDR-193` Prevent CDN and proxy caching of any response containing personal data.

**MUST NOT**

- `HDR-194` Cache responses containing personal data, tokens, or CSP nonces in a shared cache.
- `HDR-195` Rely on `no-cache` alone — it permits storage and revalidation, which is not what you want here.

### Cache-Control by response type

| Response | Header |
|---|---|
| Authenticated HTML | `no-store` |
| API response with user data | `no-store` |
| Login, reset, or account page | `no-store` |
| Public static asset (fingerprinted) | `public, max-age=31536000, immutable` |
| Public HTML | `public, max-age=300` |
| File download (private) | `private, no-store` |

---

## Headers to remove

**MUST NOT** be present in any response:

| Header | Why |
|---|---|
| `Server` (with version) | Fingerprinting |
| `X-Powered-By` | Fingerprinting |
| `X-AspNet-Version`, `X-AspNetMvc-Version` | Fingerprinting |
| `X-Generator`, `X-Drupal-Cache`, `X-Runtime` | Fingerprinting, timing detail |
| `X-XSS-Protection` with a non-zero value | The legacy auditor introduces vulnerabilities; omit or set `0` |
| Internal tracing headers | Leaks infrastructure topology |

---

## Verification

| Requirement | Method | Evidence |
|---|---|---|
| `HDR-001`–`HDR-004` | Test | Integration test asserting the full header set on HTML, API, and error responses |
| `HDR-040`–`HDR-043` | Automated | TLS/header scan in pipeline |
| `HDR-060`–`HDR-071` | Automated | CSP evaluator; build fails on `unsafe-inline` in `script-src` |
| `HDR-190`–`HDR-195` | Test | Authenticated response asserts `no-store` |
| Headers to remove | Automated | Response scan asserts absence |

Recommended external checks: [securityheaders.com](https://securityheaders.com), [Mozilla Observatory](https://observatory.mozilla.org), [CSP Evaluator](https://csp-evaluator.withgoogle.com).

---

## Implementation notes

Worked examples for every requirement in this document — configuration, code, and the tests that prove them: **[examples/security-headers.md](examples/security-headers.md)**
