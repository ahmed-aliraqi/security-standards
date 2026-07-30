# Authentication

<!-- nav:start -->
[Home](README.md) › Identity and access › **Authentication** · [Examples →](examples/authentication.md)

<details>
<summary>All documents</summary>

<br>

**Foundations** — [Standard](SECURITY-STANDARD.md) · [Checklist](SECURITY-CHECKLIST.md) · [Lifecycle](SDLC.md) · [Code review](CODE-REVIEW.md) · [Release gate](PRODUCTION-READINESS.md) · [Compliance](COMPLIANCE.md) · [Glossary](GLOSSARY.md)

**Identity and access** — **Authentication** · [Authorization](AUTHORIZATION.md) · [Sessions](SESSION-MANAGEMENT.md) · [Passwords](PASSWORD-POLICY.md)

**Application security** — [Input validation](INPUT-VALIDATION.md) · [Injection](INJECTION.md) · [XSS](XSS.md) · [CSRF](CSRF.md) · [SSRF](SSRF.md) · [File uploads](FILE-UPLOADS.md) · [API security](API-SECURITY.md) · [Error handling](ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](ENCRYPTION.md) · [Secrets](SECRETS-MANAGEMENT.md) · [Database](DATABASE.md) · [Privacy](PRIVACY.md)

**Platform and operations** — [Security headers](SECURITY-HEADERS.md) · [CORS](CORS.md) · [Deployment](DEPLOYMENT.md) · [Logging](LOGGING.md) · [Monitoring](MONITORING.md) · [Incident response](INCIDENT-RESPONSE.md) · [Dependencies](DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](OWASP-TOP10.md) · [CWE mapping](CWE-MAPPING.md)

**Project** — [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

**Examples** — [Authentication](examples/authentication.md) · [Authorization](examples/authorization.md) · [Sessions](examples/session-management.md) · [Passwords](examples/password-policy.md) · [Input validation](examples/input-validation.md) · [Injection](examples/injection.md) · [XSS](examples/xss.md) · [CSRF](examples/csrf.md) · [SSRF](examples/ssrf.md) · [File uploads](examples/file-uploads.md) · [API security](examples/api-security.md) · [Error handling](examples/error-handling.md) · [Cryptography](examples/encryption.md) · [Secrets](examples/secrets-management.md) · [Database](examples/database.md) · [Security headers](examples/security-headers.md) · [CORS](examples/cors.md) · [Deployment](examples/deployment.md) · [Logging](examples/logging.md) · [Dependencies](examples/dependency-management.md)

</details>
<!-- nav:end -->

Authentication establishes *who* a principal is. Authorization — covered separately — establishes *what* that principal may do. Real-world account takeover is rarely exotic: it comes from enumerable login endpoints, weak reset flows, missing MFA, and sessions that outlive the credentials that created them.

## Purpose

- Make credential verification uniform, rate limited, and non-enumerable.
- Prevent account recovery from becoming the easiest way in.
- Guarantee that every credential or factor change invalidates everything it should.

## Scope

Every interactive login, registration, identifier verification, recovery, and machine-to-machine authentication path.

- **Related:** [PASSWORD-POLICY.md](PASSWORD-POLICY.md) · [SESSION-MANAGEMENT.md](SESSION-MANAGEMENT.md) · [AUTHORIZATION.md](AUTHORIZATION.md) · [API-SECURITY.md](API-SECURITY.md)
- **Maps to:** OWASP A07:2021 Identification and Authentication Failures · CWE-287, CWE-307, CWE-521, CWE-613, CWE-640, CWE-798

---

## General requirements

**MUST**

- `AUTH-001` Perform all authentication decisions server-side.
- `AUTH-002` Transmit credentials only over TLS, in a request body or `Authorization` header.
- `AUTH-003` Return generic, identical failure responses for all authentication failures.
- `AUTH-004` Enforce constant-time comparison for secrets, tokens, and verification codes.
- `AUTH-005` Regenerate the session identifier on every successful authentication and on every privilege change.
- `AUTH-006` Rate limit every authentication endpoint by both identifier and source address.
- `AUTH-007` Log every authentication outcome — success and failure — per [LOGGING.md](LOGGING.md).
- `AUTH-008` Fail closed: an error in the identity provider, token verifier, or credential store MUST result in denial.
- `AUTH-009` Invalidate all active sessions and refresh tokens on password change, MFA change, or account recovery.

**MUST NOT**

- `AUTH-010` Reveal whether an account, email address, or phone number exists.
- `AUTH-011` Transmit credentials in URLs, query strings, path segments, or `GET` parameters.
- `AUTH-012` Log credentials, tokens, one-time codes, recovery codes, or their hashes.
- `AUTH-013` Cache authenticated responses in shared or browser caches.
- `AUTH-014` Ship default, shared, or hard-coded accounts or credentials.
- `AUTH-015` Accept authentication state from a client-controlled field (cookie flag, header, hidden input, JWT claim without signature verification).
- `AUTH-016` Implement custom authentication protocols where a reviewed standard protocol (OIDC, SAML 2.0, WebAuthn) is available.

**SHOULD**

- `AUTH-017` Delegate authentication to a centralised identity provider rather than implementing a local credential store.
- `AUTH-018` Support WebAuthn / passkeys as a primary or step-up factor.

---

## Login

**MUST**

- `AUTH-020` Accept credentials only via `POST` (or an equivalent non-idempotent method).
- `AUTH-021` Normalise the identifier (trim, Unicode NFKC, lowercase for email) before lookup, and store it normalised.
- `AUTH-022` Execute the password verification path even when the account does not exist, using a dummy hash of equivalent cost, to prevent user enumeration by timing.
- `AUTH-023` Enforce a uniform response time envelope for valid and invalid identifiers.
- `AUTH-024` Return HTTP `401` with a generic message: *"Invalid credentials."*
- `AUTH-025` Verify account state (disabled, locked, unverified, deleted) **after** credential verification, and return the same generic error unless the state is safely disclosable to an already-authenticated principal.
- `AUTH-026` Require re-authentication before sensitive operations: password change, MFA enrolment or removal, email change, payment instrument change, API key issuance, account deletion.
- `AUTH-027` Bind the authenticated session to the authentication method used (password, MFA, SSO) and record the authentication time for step-up decisions.

**MUST NOT**

- `AUTH-028` Distinguish "user not found" from "wrong password" in status code, body, headers, or timing.
- `AUTH-029` Auto-submit credentials from a redirect, referrer, or link.
- `AUTH-030` Support HTTP Basic authentication for interactive user login.

**SHOULD**

- `AUTH-031` Present a device/session notification ("new sign-in from …") for logins from unrecognised devices.
- `AUTH-032` Support a passwordless option (email magic link with strict expiry, or passkey).

### Login response contract

| Condition | Status | Body |
|---|---|---|
| Success | `200` / `302` | Session established; no credential echo |
| Invalid identifier or password | `401` | `{"error":"invalid_credentials"}` |
| Locked or throttled | `429` | `{"error":"too_many_attempts","retry_after":<seconds>}` |
| MFA required | `200` | `{"mfa_required":true,"challenge_id":"<opaque>"}` |
| Server error | `500` | `{"error":"server_error","correlation_id":"<uuid>"}` |

---

## Registration

**MUST**

- `AUTH-040` Validate all registration input server-side per [INPUT-VALIDATION.md](INPUT-VALIDATION.md).
- `AUTH-041` Enforce the password policy in [PASSWORD-POLICY.md](PASSWORD-POLICY.md) at registration.
- `AUTH-042` Return an identical response whether or not the identifier is already registered.
- `AUTH-043` For an already-registered identifier, send an email to the existing address informing the owner of the attempt, and take no other action.
- `AUTH-044` Require email (or phone) verification before granting any privilege beyond account setup.
- `AUTH-045` Apply CAPTCHA or an equivalent bot control to public registration on Tier 1 and Tier 2 systems.
- `AUTH-046` Rate limit registration by source address and by identifier domain.
- `AUTH-047` Assign the least-privileged role on creation. Privileges MUST be granted explicitly afterwards.

**MUST NOT**

- `AUTH-048` Reveal, through response body, status code, or timing, that an account already exists.
- `AUTH-049` Allow the client to specify roles, permissions, entitlements, tenant, or account status at registration.
- `AUTH-050` Auto-authenticate a newly registered account before verification on Tier 1 systems.

---

## Email and identifier verification

**MUST**

- `AUTH-060` Generate verification tokens from a CSPRNG with at least 128 bits of entropy.
- `AUTH-061` Store only a hash of the verification token (SHA-256 is sufficient for high-entropy tokens).
- `AUTH-062` Expire verification tokens within 24 hours.
- `AUTH-063` Invalidate the token on first successful use.
- `AUTH-064` Invalidate all outstanding verification tokens when a new one is issued.
- `AUTH-065` Bind the token to the exact identifier being verified.
- `AUTH-066` Require the current password or a re-authentication when changing an email address, and verify the new address before it becomes usable for login or recovery.
- `AUTH-067` Notify the previous address when an email change completes.

**MUST NOT**

- `AUTH-068` Use sequential, predictable, or user-derived values as verification tokens.
- `AUTH-069` Include the token in the `Referer`-exposed portion of a page that loads third-party resources.

---

## Multi-factor authentication

**MUST**

- `AUTH-080` Support at least one phishing-resistant factor (WebAuthn/FIDO2) on Tier 1 systems.
- `AUTH-081` Enforce MFA for all administrative, privileged, and support-impersonation accounts on all tiers.
- `AUTH-082` Verify the MFA challenge server-side and bind it to the pre-authentication session, single-use and short-lived (≤ 5 minutes).
- `AUTH-083` Rate limit MFA verification to at most 5 attempts per challenge, then invalidate the challenge and require restart.
- `AUTH-084` Use TOTP per RFC 6238 with a minimum 160-bit shared secret, 30-second step, and a validation window of at most ±1 step.
- `AUTH-085` Reject replay of a previously used TOTP code within its validity window.
- `AUTH-086` Encrypt TOTP shared secrets at rest with a key held outside the database. See [ENCRYPTION.md](ENCRYPTION.md).
- `AUTH-087` Issue exactly one set of recovery codes at enrolment: at least 8 codes, ≥ 100 bits entropy each, hashed at rest, single-use, displayed once.
- `AUTH-088` Require re-authentication and notify the user on every MFA enrolment, replacement, or removal.
- `AUTH-089` Invalidate all other sessions when MFA configuration changes.
- `AUTH-090` Require MFA re-assertion for step-up operations when the last MFA assertion is older than the sensitivity threshold (default 15 minutes for financial and administrative actions).

**MUST NOT**

- `AUTH-091` Use SMS or voice as the sole factor on Tier 1 systems. Where offered, SMS MUST be a fallback and MUST be marked as lower assurance.
- `AUTH-092` Allow MFA to be bypassed by "remember this device" without a signed, expiring, revocable device token bound to the user.
- `AUTH-093` Accept the MFA challenge identifier as proof of the first factor.
- `AUTH-094` Disclose whether MFA is enabled for an account prior to successful primary authentication.

**SHOULD**

- `AUTH-095` Cap "remember this device" at 30 days and list remembered devices in account settings for revocation.
- `AUTH-096` Require MFA re-assertion when the client's network or device fingerprint changes materially.

---

## Password reset and account recovery

**MUST**

- `AUTH-100` Return an identical, generic response for all reset requests: *"If an account exists for this address, a reset link has been sent."*
- `AUTH-101` Generate reset tokens from a CSPRNG with at least 128 bits of entropy.
- `AUTH-102` Store only a hash of the reset token.
- `AUTH-103` Expire reset tokens within 60 minutes.
- `AUTH-104` Invalidate the token immediately on use, on password change by any other means, and when a new token is issued.
- `AUTH-105` Bind the token to a single user identifier server-side; never derive the target user from a request parameter.
- `AUTH-106` Require the new password to meet the full password policy and to differ from the previous passwords retained in history.
- `AUTH-107` Invalidate all sessions, refresh tokens, API tokens, and "remember me" tokens on successful reset.
- `AUTH-108` Notify the account owner by email on both reset request and reset completion.
- `AUTH-109` Rate limit reset requests per identifier and per source address.
- `AUTH-110` Require MFA (where enrolled) to complete a reset, or route to the documented account recovery process.

**MUST NOT**

- `AUTH-111` Send a password, temporary password, or password hint by email, SMS, or any other channel.
- `AUTH-112` Use security questions as a recovery factor.
- `AUTH-113` Accept a user-supplied host, `Host` header, or `X-Forwarded-Host` when constructing the reset URL. The base URL MUST come from server configuration.
- `AUTH-114` Allow a reset token to be reused, or to remain valid after the account's email changes.
- `AUTH-115` Log the reset token or the reset URL.

### Account recovery (MFA lost)

**MUST**

- `AUTH-120` Define and document a recovery path that does not weaken the account's assurance level.
- `AUTH-121` Require identity proofing proportionate to the account's privileges for manual recovery.
- `AUTH-122` Perform manual recovery through a role-separated support workflow with dual approval for privileged accounts.
- `AUTH-123` Log every recovery action with the operator identity, justification, and approval record.
- `AUTH-124` Apply a delay and out-of-band notification (default 24 hours) before manual recovery takes effect for Tier 1 accounts.

**MUST NOT**

- `AUTH-125` Allow support staff to read, set, or reset a password to a known value.
- `AUTH-126` Allow recovery to be completed solely with knowledge of information that appears in the product UI or in a data breach.

---

## Account lockout and abuse controls

**MUST**

- `AUTH-140` Implement progressive throttling on failed authentication, keyed on the identifier.
- `AUTH-141` Implement independent throttling keyed on source address and on device, to constrain distributed attempts against many accounts.
- `AUTH-142` Lock an account after a defined threshold of consecutive failures and require an out-of-band unlock or a timed release.
- `AUTH-143` Return HTTP `429` with `Retry-After` when throttled.
- `AUTH-144` Notify the account owner when a lockout is triggered.
- `AUTH-145` Reset the failure counter only on successful authentication or on expiry of the counter window.
- `AUTH-146` Apply throttling to *all* credential-accepting endpoints: login, MFA, reset, verification, token exchange, and any "check password" endpoint.

**MUST NOT**

- `AUTH-147` Rely solely on client IP for throttling. Shared NAT and proxies make IP alone both over- and under-inclusive.
- `AUTH-148` Allow lockout to be triggerable by an unauthenticated third party in a way that constitutes a denial-of-service against a known user — use throttling with exponential backoff rather than permanent lockout for public login.

### Recommended thresholds

| Control | Default |
|---|---|
| Failed logins before throttle (per account) | 5 within 15 minutes |
| Throttle backoff | Exponential from 1s, capped at 15 minutes |
| Failed logins before lockout (Tier 1) | 10 within 60 minutes |
| Lockout release | 30 minutes, or owner-initiated unlock |
| Failed MFA attempts per challenge | 5 |
| Reset requests per identifier | 3 per hour |
| Registration attempts per source address | 10 per hour |

Thresholds MAY be tuned per system; changes MUST be recorded in the system's security configuration record.

---

## Credential stuffing protection

**MUST**

- `AUTH-160` Check new and changed passwords against a breached-credential corpus and reject matches. See [PASSWORD-POLICY.md](PASSWORD-POLICY.md#breached-credential-screening).
- `AUTH-161` Detect and alert on distributed authentication failure patterns: high failure rate across many distinct identifiers from a narrow source set, or a single identifier from many sources.
- `AUTH-162` Apply bot mitigation (CAPTCHA, proof-of-work, device attestation) when abuse signals cross the defined threshold.
- `AUTH-163` Force a password reset for accounts confirmed to be using credentials present in a breach corpus.

**SHOULD**

- `AUTH-164` Deploy an edge control (WAF or bot management) in front of authentication endpoints on Tier 1 systems.
- `AUTH-165` Score authentication risk using device, network, velocity, and geography signals, and require step-up on elevated risk.

---

## CAPTCHA and bot controls

**MUST**

- `AUTH-180` Verify CAPTCHA tokens server-side against the provider, single-use, and bound to the originating action.
- `AUTH-181` Fail closed if CAPTCHA verification is unavailable on Tier 1 registration and reset endpoints.

**MUST NOT**

- `AUTH-182` Treat the presence of a CAPTCHA widget as a control. Only server-side verification counts.
- `AUTH-183` Use CAPTCHA as a substitute for rate limiting.

**SHOULD**

- `AUTH-184` Apply CAPTCHA adaptively, on risk signal, rather than unconditionally.

---

## Logout

**MUST**

- `AUTH-200` Provide an explicit logout that destroys server-side session state.
- `AUTH-201` Accept logout only via a state-changing method protected against CSRF. See [CSRF.md](CSRF.md).
- `AUTH-202` Clear all session, "remember me", and CSRF cookies with matching attributes (`Path`, `Domain`, `Secure`, `HttpOnly`).
- `AUTH-203` Revoke the associated refresh token on logout for token-based clients.
- `AUTH-204` Offer "sign out of all devices", terminating every session and refresh token for the principal.
- `AUTH-205` Send `Cache-Control: no-store` on authenticated responses so that back-navigation does not expose content after logout.

**MUST NOT**

- `AUTH-206` Rely on cookie deletion alone. Server-side state MUST be invalidated.
- `AUTH-207` Accept logout via `GET` from a cross-origin context.

---

## Remember me / persistent login

**MUST**

- `AUTH-220` Implement persistent login with a selector–verifier token pair: a public selector for lookup and a high-entropy verifier stored only as a hash.
- `AUTH-221` Generate the verifier from a CSPRNG with at least 128 bits of entropy.
- `AUTH-222` Rotate the token on every use, invalidating the previous value.
- `AUTH-223` Detect reuse of a rotated token as theft: invalidate the entire token family, terminate all sessions for the principal, and alert.
- `AUTH-224` Set the cookie `Secure`, `HttpOnly`, `SameSite=Lax` or stricter, with an absolute maximum lifetime (default 30 days).
- `AUTH-225` Treat a persistent-login session as unelevated: it MUST NOT satisfy re-authentication for sensitive operations.
- `AUTH-226` Revoke all persistent tokens on password change, MFA change, logout-all, or account recovery.

**MUST NOT**

- `AUTH-227` Store user identifiers, passwords, hashes, or role data in the persistent cookie.
- `AUTH-228` Derive the token deterministically from user attributes.

---

## Device and session management

**MUST**

- `AUTH-240` Present users with a list of active sessions and remembered devices, including first-seen time, last-seen time, approximate location, and client description.
- `AUTH-241` Allow the user to revoke any individual session or device, and all of them at once.
- `AUTH-242` Apply revocation within 60 seconds across all nodes, including token-based clients.
- `AUTH-243` Notify the user on first authentication from a new device.

**SHOULD**

- `AUTH-244` Bind sessions to a stable device identifier and treat a mismatch as a risk signal. See [SESSION-MANAGEMENT.md](SESSION-MANAGEMENT.md#session-hijacking-detection).

---

## Machine and service authentication

**MUST**

- `AUTH-260` Authenticate service-to-service calls with mutual TLS, signed short-lived tokens, or workload identity — not with static shared secrets where a managed alternative exists.
- `AUTH-261` Scope every service credential to a single service, environment, and permission set.
- `AUTH-262` Rotate service credentials per [SECRETS-MANAGEMENT.md](SECRETS-MANAGEMENT.md#rotation).
- `AUTH-263` Verify token audience, issuer, expiry, and signature on every request. See [API-SECURITY.md](API-SECURITY.md#json-web-tokens).

**MUST NOT**

- `AUTH-264` Reuse a human user's credentials for automation.
- `AUTH-265` Grant a service account interactive login capability.

---

## Verification

| Requirement | Method | Evidence |
|---|---|---|
| `AUTH-003`, `AUTH-010`, `AUTH-028` | Test | Automated test asserting identical status, body, and bounded timing variance for existing vs. non-existing identifiers |
| `AUTH-005` | Test | Assert session identifier changes across the authentication boundary |
| `AUTH-006`, `AUTH-140`–`AUTH-146` | Test | Assert `429` with `Retry-After` after threshold |
| `AUTH-082`–`AUTH-085` | Test | Assert challenge expiry, single use, replay rejection |
| `AUTH-100`–`AUTH-107` | Test | Assert token single-use, expiry, session invalidation |
| `AUTH-009`, `AUTH-107`, `AUTH-226` | Test | Assert prior session rejected after credential change |
| `AUTH-012` | Automated | Log redaction test; secret scanning in pipeline |
| `AUTH-081` | Documented | Identity provider policy captured in the project runbook |

---

## Implementation notes

Worked examples for every requirement in this document — configuration, code, and the tests that prove them: **[examples/authentication.md](examples/authentication.md)**
