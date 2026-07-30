# Session Management

<!-- nav:start -->
[Home](README.md) › Identity and access › **Sessions** · [Examples →](examples/session-management.md)

<details>
<summary>All documents</summary>

<br>

**Foundations** — [Standard](SECURITY-STANDARD.md) · [Checklist](SECURITY-CHECKLIST.md) · [Lifecycle](SDLC.md) · [Code review](CODE-REVIEW.md) · [Release gate](PRODUCTION-READINESS.md) · [Compliance](COMPLIANCE.md) · [Glossary](GLOSSARY.md)

**Identity and access** — [Authentication](AUTHENTICATION.md) · [Authorization](AUTHORIZATION.md) · **Sessions** · [Passwords](PASSWORD-POLICY.md)

**Application security** — [Input validation](INPUT-VALIDATION.md) · [Injection](INJECTION.md) · [XSS](XSS.md) · [CSRF](CSRF.md) · [SSRF](SSRF.md) · [File uploads](FILE-UPLOADS.md) · [API security](API-SECURITY.md) · [Error handling](ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](ENCRYPTION.md) · [Secrets](SECRETS-MANAGEMENT.md) · [Database](DATABASE.md) · [Privacy](PRIVACY.md)

**Platform and operations** — [Security headers](SECURITY-HEADERS.md) · [CORS](CORS.md) · [Deployment](DEPLOYMENT.md) · [Logging](LOGGING.md) · [Monitoring](MONITORING.md) · [Incident response](INCIDENT-RESPONSE.md) · [Dependencies](DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](OWASP-TOP10.md) · [CWE mapping](CWE-MAPPING.md)

**Project** — [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

**Examples** — [Authentication](examples/authentication.md) · [Authorization](examples/authorization.md) · [Sessions](examples/session-management.md) · [Passwords](examples/password-policy.md) · [Input validation](examples/input-validation.md) · [Injection](examples/injection.md) · [XSS](examples/xss.md) · [CSRF](examples/csrf.md) · [SSRF](examples/ssrf.md) · [File uploads](examples/file-uploads.md) · [API security](examples/api-security.md) · [Error handling](examples/error-handling.md) · [Cryptography](examples/encryption.md) · [Secrets](examples/secrets-management.md) · [Database](examples/database.md) · [Security headers](examples/security-headers.md) · [CORS](examples/cors.md) · [Deployment](examples/deployment.md) · [Logging](examples/logging.md) · [Dependencies](examples/dependency-management.md)

</details>
<!-- nav:end -->

A session is a bearer credential that lives in a browser you do not control. Strong authentication is worthless if the resulting session can be fixated, stolen from JavaScript, replayed indefinitely, or survives a password change.

## Purpose

- Make session identifiers unguessable, opaque, and short-lived.
- Eliminate fixation and hijacking by rotating at every trust boundary.
- Ensure sessions can always be enumerated and revoked server-side.

## Scope

Cookie-based sessions, token-based sessions for SPAs and mobile clients, and any other mechanism that carries authenticated state between requests.

- **Related:** [AUTHENTICATION.md](AUTHENTICATION.md) · [CSRF.md](CSRF.md) · [API-SECURITY.md](API-SECURITY.md) · [SECURITY-HEADERS.md](SECURITY-HEADERS.md)
- **Maps to:** OWASP A07:2021, A01:2021 · CWE-384, CWE-613, CWE-614, CWE-1004, CWE-565, CWE-539

---

## Session identifier requirements

**MUST**

- `SESS-001` Generate session identifiers with a cryptographically secure pseudo-random number generator.
- `SESS-002` Use at least 128 bits of entropy in the session identifier.
- `SESS-003` Treat the session identifier as opaque: it MUST NOT encode user identity, role, tenant, or any other data.
- `SESS-004` Store session state server-side, or in a signed and encrypted cookie whose integrity is verified before use.
- `SESS-005` Use the framework's maintained session implementation.
- `SESS-006` Look up sessions using a constant-time or index-based mechanism that does not leak validity by timing.

**MUST NOT**

- `SESS-007` Generate session identifiers from time, sequence, user identifier, hash of user data, or any predictable source.
- `SESS-008` Accept a session identifier supplied in a URL, query string, path, form field, or custom header when cookies are the transport.
- `SESS-009` Implement a custom session mechanism where the platform provides a reviewed one.
- `SESS-010` Reuse a session identifier across users, environments, or applications.

---

## Cookie attributes

**MUST**

- `SESS-020` Set `Secure` on every session, authentication, and CSRF cookie.
- `SESS-021` Set `HttpOnly` on every session and authentication cookie.
- `SESS-022` Set `SameSite=Lax` at minimum; `SameSite=Strict` for administrative and financial applications.
- `SESS-023` Set the narrowest viable `Path`, and set `Domain` only when a subdomain genuinely requires the cookie.
- `SESS-024` Use the `__Host-` prefix for session cookies where no cross-subdomain sharing is required.
- `SESS-025` Set an explicit expiry consistent with the session timeout policy in [Timeouts](#timeouts).

**MUST NOT**

- `SESS-026` Set `SameSite=None` without `Secure`, and only where cross-site delivery is a documented functional requirement.
- `SESS-027` Set `Domain` to a registrable parent domain shared with untrusted or third-party subdomains.
- `SESS-028` Store any user data, role, permission, or preference that affects an authorization decision in a client-readable cookie.

### Reference cookie

```
Set-Cookie: __Host-session=<128-bit-random>;
            Path=/;
            Secure;
            HttpOnly;
            SameSite=Lax;
            Max-Age=1800
```

`__Host-` requires: `Secure`, `Path=/`, and **no** `Domain` attribute. It prevents subdomain cookie injection.

### Cookie prefix selection

| Prefix | Guarantee | Use when |
|---|---|---|
| `__Host-` | Set over HTTPS, host-only, `Path=/` | Default for session cookies |
| `__Secure-` | Set over HTTPS | Cookie must be shared with subdomains |
| none | No guarantee | Only for non-security cookies |

---

## Session fixation

**MUST**

- `SESS-040` Regenerate the session identifier immediately after successful authentication.
- `SESS-041` Regenerate the session identifier on any privilege change: role assignment, MFA completion, impersonation start and end, tenant switch.
- `SESS-042` Destroy the pre-authentication session's server-side state on regeneration, retaining only explicitly allow-listed values (e.g. post-login redirect target, itself validated).
- `SESS-043` Reject session identifiers that the server did not issue.

**MUST NOT**

- `SESS-044` Accept a session identifier supplied by the client to establish a new session.
- `SESS-045` Carry an unauthenticated session's contents wholesale into the authenticated session.

---

## Session rotation

**MUST**

- `SESS-060` Rotate the session identifier at the boundaries defined in `SESS-040` and `SESS-041`.
- `SESS-061` Invalidate the previous identifier immediately on rotation, allowing at most a short grace window (≤ 30 seconds) to absorb concurrent in-flight requests.
- `SESS-062` Treat use of a rotated-out identifier beyond the grace window as a theft signal: terminate the session family and alert.

**SHOULD**

- `SESS-063` Rotate periodically during long-lived sessions (default: every 30 minutes of activity).

---

## Timeouts

**MUST**

- `SESS-080` Enforce both an idle timeout and an absolute timeout server-side.
- `SESS-081` Expire sessions server-side. Client-side expiry is presentational only.
- `SESS-082` Require full re-authentication after absolute timeout.
- `SESS-083` Apply shorter timeouts to administrative and privileged sessions.

### Timeout baseline

| Context | Idle timeout | Absolute timeout |
|---|---|---|
| Administrative / privileged | 15 minutes | 4 hours |
| Financial, payments, healthcare | 15 minutes | 8 hours |
| Standard authenticated application | 30 minutes | 12 hours |
| Low-risk consumer application | 60 minutes | 7 days |
| Persistent login ("remember me") | n/a | 30 days, unelevated only |

Deviations MUST be recorded in the system's security configuration record.

**SHOULD**

- `SESS-084` Warn the user before idle expiry and allow explicit extension through a state-changing request.

**MUST NOT**

- `SESS-085` Extend a session through background polling, keep-alive requests, or automatic client refresh that does not represent user activity.

---

## Session storage and lifecycle

**MUST**

- `SESS-100` Store server-side session data in a shared, durable store when running more than one application node.
- `SESS-101` Protect the session store with authentication, network restriction, and encryption in transit.
- `SESS-102` Encrypt session payloads at rest where they contain Confidential or Restricted data.
- `SESS-103` Delete expired sessions from the store; expiry MUST be enforced by the store's TTL as well as by application logic.
- `SESS-104` Enumerate and terminate all sessions for a principal on demand. See [AUTHENTICATION.md](AUTHENTICATION.md#device-and-session-management).
- `SESS-105` Invalidate all sessions on password change, MFA change, account recovery, account suspension, and permission revocation.

**MUST NOT**

- `SESS-106` Store sessions in a store shared with untrusted tenants or applications without namespace isolation.
- `SESS-107` Persist session data in a client-side store readable by JavaScript (`localStorage`, `sessionStorage`, IndexedDB).

---

## Session hijacking detection

**MUST**

- `SESS-120` Transmit sessions only over TLS with HSTS enabled. See [SECURITY-HEADERS.md](SECURITY-HEADERS.md#strict-transport-security).
- `SESS-121` Log session creation, rotation, and destruction with a session correlation identifier.
- `SESS-122` Alert on concurrent use of one session identifier from materially different network locations within an implausible interval.

**SHOULD**

- `SESS-123` Bind the session to coarse client characteristics (user agent family, TLS fingerprint, ASN) and treat a change as a risk signal requiring step-up, not automatic termination.
- `SESS-124` Limit concurrent sessions per principal where the product model permits, and surface them for revocation.

**MUST NOT**

- `SESS-125` Bind sessions to the raw client IP address as a hard requirement — mobile and carrier-grade NAT make this unreliable and produce mass logouts.

---

## Token-based sessions (SPA, mobile, API)

**MUST**

- `SESS-140` Prefer cookie-based sessions with `HttpOnly` for browser clients, including single-page applications served from the same site.
- `SESS-141` Where bearer tokens are used in a browser, keep them in memory only; they MUST NOT be written to `localStorage` or `sessionStorage`.
- `SESS-142` Keep access tokens short-lived (≤ 15 minutes) and refresh tokens revocable and rotating. See [API-SECURITY.md](API-SECURITY.md#token-lifecycle).
- `SESS-143` Maintain a server-side revocation capability for tokens; stateless tokens alone do not satisfy `SESS-104` and `SESS-105`.
- `SESS-144` Store tokens on mobile clients in the platform secure store (Keychain, Keystore), never in plaintext preferences or files.

**MUST NOT**

- `SESS-145` Place tokens in URLs, query strings, or referrer-exposed locations.
- `SESS-146` Use long-lived, non-revocable JWTs as the sole session mechanism.

---

## Logout

See [AUTHENTICATION.md](AUTHENTICATION.md#logout). Additionally:

**MUST**

- `SESS-160` Delete server-side session state on logout, before clearing the cookie.
- `SESS-161` Clear cookies with attributes matching those used to set them; a mismatched `Path` or `Domain` leaves the cookie in place.
- `SESS-162` Send `Cache-Control: no-store` on all authenticated responses.
- `SESS-163` Propagate logout to the identity provider (RP-initiated logout / front-channel logout) where SSO is used.

---

## Verification

| Requirement | Method | Evidence |
|---|---|---|
| `SESS-001`–`SESS-002` | Manual review | Confirm framework session driver and entropy configuration |
| `SESS-020`–`SESS-025` | Automated | Response header assertion in integration tests and a DAST rule |
| `SESS-040`–`SESS-042` | Test | Assert identifier before login ≠ identifier after login; assert pre-login identifier rejected |
| `SESS-080`–`SESS-082` | Test | Assert request with idle-expired and absolute-expired session returns `401` |
| `SESS-105` | Test | Assert all sessions invalid after password change |
| `SESS-107`, `SESS-141` | Manual review | Client bundle inspection for token persistence |
| `SESS-160`–`SESS-161` | Test | Assert session unusable after logout |

---

## Implementation notes

Worked examples for every requirement in this document — configuration, code, and the tests that prove them: **[examples/session-management.md](examples/session-management.md)**
