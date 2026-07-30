# Cross-Site Request Forgery (CSRF)

<!-- nav:start -->
[Home](README.md) › Application security › **CSRF** · [Examples →](examples/csrf.md)

<details>
<summary>All documents</summary>

<br>

**Foundations** — [Standard](SECURITY-STANDARD.md) · [Checklist](SECURITY-CHECKLIST.md) · [Lifecycle](SDLC.md) · [Code review](CODE-REVIEW.md) · [Release gate](PRODUCTION-READINESS.md) · [Compliance](COMPLIANCE.md) · [Glossary](GLOSSARY.md)

**Identity and access** — [Authentication](AUTHENTICATION.md) · [Authorization](AUTHORIZATION.md) · [Sessions](SESSION-MANAGEMENT.md) · [Passwords](PASSWORD-POLICY.md)

**Application security** — [Input validation](INPUT-VALIDATION.md) · [Injection](INJECTION.md) · [XSS](XSS.md) · **CSRF** · [SSRF](SSRF.md) · [File uploads](FILE-UPLOADS.md) · [API security](API-SECURITY.md) · [Error handling](ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](ENCRYPTION.md) · [Secrets](SECRETS-MANAGEMENT.md) · [Database](DATABASE.md) · [Privacy](PRIVACY.md)

**Platform and operations** — [Security headers](SECURITY-HEADERS.md) · [CORS](CORS.md) · [Deployment](DEPLOYMENT.md) · [Logging](LOGGING.md) · [Monitoring](MONITORING.md) · [Incident response](INCIDENT-RESPONSE.md) · [Dependencies](DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](OWASP-TOP10.md) · [CWE mapping](CWE-MAPPING.md)

**Project** — [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

**Examples** — [Authentication](examples/authentication.md) · [Authorization](examples/authorization.md) · [Sessions](examples/session-management.md) · [Passwords](examples/password-policy.md) · [Input validation](examples/input-validation.md) · [Injection](examples/injection.md) · [XSS](examples/xss.md) · [CSRF](examples/csrf.md) · [SSRF](examples/ssrf.md) · [File uploads](examples/file-uploads.md) · [API security](examples/api-security.md) · [Error handling](examples/error-handling.md) · [Cryptography](examples/encryption.md) · [Secrets](examples/secrets-management.md) · [Database](examples/database.md) · [Security headers](examples/security-headers.md) · [CORS](examples/cors.md) · [Deployment](examples/deployment.md) · [Logging](examples/logging.md) · [Dependencies](examples/dependency-management.md)

</details>
<!-- nav:end -->

CSRF lets an attacker's page make authenticated requests as your user, because the browser attaches credentials automatically. It applies wherever credentials travel ambiently — cookies, HTTP Basic, or client certificates. APIs authenticated purely by a bearer token that client code sets explicitly are not exposed, but "purely" is doing a lot of work in that sentence.

## Purpose

- Make every state-changing request prove it was intended by the user.
- Clarify which patterns are sufficient on their own and which are only defence in depth.
- Define the narrow, documented conditions under which a route may skip token validation.

## Scope

Every state-changing endpoint reachable by a browser, including SPA and mobile back-ends that authenticate with cookies, plus webhook receivers that are commonly excluded.

- **Related:** [SESSION-MANAGEMENT.md](SESSION-MANAGEMENT.md) · [CORS.md](CORS.md) · [API-SECURITY.md](API-SECURITY.md)
- **Maps to:** OWASP A01:2021 Broken Access Control · CWE-352, CWE-1275, CWE-346

---

## Core requirements

**MUST**

- `CSRF-001` Protect every state-changing request with a synchronizer token, or with an equivalent control from [Alternative and supplementary controls](#alternative-and-supplementary-controls).
- `CSRF-002` Set `SameSite=Lax` at minimum on session cookies; `Strict` for administrative and financial applications. This is defence in depth, not a replacement for tokens.
- `CSRF-003` Use safe HTTP methods safely: `GET`, `HEAD`, `OPTIONS`, and `TRACE` MUST NOT change state.
- `CSRF-004` Validate the token server-side on every `POST`, `PUT`, `PATCH`, and `DELETE`.
- `CSRF-005` Compare tokens in constant time.
- `CSRF-006` Reject the request with `403` when the token is missing, malformed, expired, or mismatched — without disclosing which.
- `CSRF-007` Regenerate the CSRF token on authentication and on privilege change.
- `CSRF-008` Verify `Origin` (falling back to `Referer`) against an allow list of expected origins as a secondary check.
- `CSRF-009` Protect logout, "remember me" removal, and consent actions.
- `CSRF-010` Apply protection to requests authenticated by cookie **and** to those authenticated by HTTP Basic or client certificate.

**MUST NOT**

- `CSRF-011` Disable framework CSRF middleware globally, or exclude routes without a documented and reviewed justification.
- `CSRF-012` Accept the token from a cookie alone (the cookie is sent automatically and therefore proves nothing on its own).
- `CSRF-013` Use a token that is predictable, static per user, or derived from user data.
- `CSRF-014` Place the token in a URL, query string, or any location logged or exposed via `Referer`.
- `CSRF-015` Rely solely on a custom header, `SameSite`, `Origin` checking, or CAPTCHA.
- `CSRF-016` Implement state-changing operations behind `GET`.

---

## Synchronizer token pattern

The default and REQUIRED mechanism for cookie-authenticated applications.

**MUST**

- `CSRF-030` Generate the token from a CSPRNG with at least 128 bits of entropy.
- `CSRF-031` Bind the token to the user's session server-side.
- `CSRF-032` Deliver the token in the response body (hidden form field) or in a non-`HttpOnly` cookie for JavaScript clients to echo in a header.
- `CSRF-033` Require the token in a request body field or a custom request header.
- `CSRF-034` Invalidate the token when the session ends.
- `CSRF-035` Mask or re-randomise the token per response where BREACH-class compression side channels are a concern on Tier 1 systems.

**SHOULD**

- `CSRF-036` Scope tokens per-form or per-action for high-value operations (payment, permission change, account deletion).
- `CSRF-037` Expire tokens independently of the session (default 2 hours) and refresh them transparently.

**MUST NOT**

- `CSRF-038` Reuse a token across users or sessions.
- `CSRF-039` Accept a token that is not bound to the current session.

---

## Double-submit cookie pattern

Permitted only where server-side session state is unavailable.

**MUST**

- `CSRF-050` Sign the token with a server-held key (HMAC), binding it to the session or user identifier — an unsigned double-submit is bypassable via subdomain cookie injection.
- `CSRF-051` Set the cookie with the `__Host-` prefix, `Secure`, and `SameSite=Lax` or stricter.
- `CSRF-052` Require the matching value in a custom request header.
- `CSRF-053` Verify the HMAC and the binding server-side, in constant time.

**MUST NOT**

- `CSRF-054` Use a plain, unsigned double-submit cookie.
- `CSRF-055` Set the CSRF cookie on a parent domain shared with untrusted subdomains.

---

## Alternative and supplementary controls

| Control | Status | Notes |
|---|---|---|
| Synchronizer token | **REQUIRED** default | Server-side session binding |
| Signed double-submit cookie | Permitted alternative | Only where session state is unavailable |
| `SameSite=Strict`/`Lax` cookies | **REQUIRED** supplementary | Browser-dependent; does not cover same-site subdomain attacks |
| `Origin`/`Referer` verification | **REQUIRED** supplementary | `Origin` is absent on some legacy requests; `Referer` may be stripped |
| Custom request header (e.g. `X-Requested-With`) | Supplementary only | Relies on CORS preflight; insufficient alone |
| Re-authentication / step-up | **REQUIRED** for high-value actions | Password or MFA re-assertion |
| CAPTCHA | Supplementary only | Not a CSRF control |

**MUST**

- `CSRF-070` Require re-authentication or MFA re-assertion for: password change, email change, MFA changes, payment instrument changes, fund transfers, permission grants, and account deletion.

---

## Origin verification

**MUST**

- `CSRF-090` Verify `Origin` when present; fall back to `Referer` when `Origin` is absent.
- `CSRF-091` Compare against an exact, server-configured allow list of scheme + host + port.
- `CSRF-092` Reject the request when both `Origin` and `Referer` are absent on a state-changing request from a browser client.
- `CSRF-093` Derive the expected host from configuration, never from the `Host` or `X-Forwarded-Host` header.

**MUST NOT**

- `CSRF-094` Use substring, prefix, or suffix matching for origin comparison.
- `CSRF-095` Accept `null` as an origin.

---

## APIs and single-page applications

**MUST**

- `CSRF-110` Apply full CSRF protection to any API authenticated by cookie, including "stateful" SPA modes such as Laravel Sanctum's cookie session.
- `CSRF-111` For token-authenticated APIs, ensure the token is supplied explicitly by client code in an `Authorization` header and is never stored in a cookie sent ambiently.
- `CSRF-112` Reject requests whose `Content-Type` is not the expected type. Simple content types (`application/x-www-form-urlencoded`, `multipart/form-data`, `text/plain`) do not trigger a CORS preflight and are the vector for cross-origin form submission; requiring `application/json` forces a preflight.
- `CSRF-113` Configure CORS restrictively and never reflect arbitrary origins with credentials. See [CORS.md](CORS.md).

**MUST NOT**

- `CSRF-114` Assume that being "an API" removes CSRF exposure. The authentication transport determines exposure, not the endpoint style.
- `CSRF-115` Accept credentials from both a cookie and an `Authorization` header on the same endpoint without applying CSRF protection to the cookie path.

---

## Cross-origin and framing hardening

**MUST**

- `CSRF-130` Set `frame-ancestors` and `X-Frame-Options` to prevent the application being framed for clickjacking-driven CSRF. See [XSS.md](XSS.md#framing-and-ui-redressing).
- `CSRF-131` Set `Cross-Origin-Opener-Policy: same-origin` and `Cross-Origin-Resource-Policy: same-origin` on Tier 1 applications.
- `CSRF-132` Set `Referrer-Policy: strict-origin-when-cross-origin` or stricter so that `Referer` remains usable for same-origin verification without leaking paths.

---

## Exclusions

A route MAY be excluded from CSRF token validation only where **all** of the following hold, and the exclusion is recorded in the repository with a justification:

1. The endpoint does not rely on ambient browser credentials, **and**
2. It authenticates by a mechanism the browser will not attach automatically (signed webhook, bearer token, mutual TLS), **and**
3. The authentication is verified before any state change.

**MUST**

- `CSRF-150` Verify webhook authenticity with an HMAC signature over the raw body, compared in constant time, with a timestamp and replay window.
- `CSRF-151` Maintain the exclusion list in code with an inline justification comment, and review it at every security review.

**MUST NOT**

- `CSRF-152` Exclude a route because a token is "inconvenient" for a client.

---

## Verification

| Requirement | Method | Evidence |
|---|---|---|
| `CSRF-001`, `CSRF-004` | Test | Every state-changing route rejects a request with no/invalid token (`403`) |
| `CSRF-003`, `CSRF-016` | Manual review | Route inventory confirms no state change under `GET` |
| `CSRF-007` | Test | Token differs before and after authentication |
| `CSRF-011`, `CSRF-151` | Manual review | Exclusion list reviewed; each entry justified |
| `CSRF-030`, `CSRF-039` | Test | Token from session A rejected in session B |
| `CSRF-090`–`CSRF-095` | Test | Request with foreign `Origin` rejected |
| `CSRF-150` | Test | Webhook with invalid signature rejected; replayed request rejected |

---

## Implementation notes

Worked examples for every requirement in this document — configuration, code, and the tests that prove them: **[examples/csrf.md](examples/csrf.md)**
