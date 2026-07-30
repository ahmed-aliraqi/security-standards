# Password Policy

<!-- nav:start -->
[Home](README.md) › Identity and access › **Passwords** · [Examples →](examples/password-policy.md)

<details>
<summary>All documents</summary>

<br>

**Foundations** — [Standard](SECURITY-STANDARD.md) · [Checklist](SECURITY-CHECKLIST.md) · [Lifecycle](SDLC.md) · [Code review](CODE-REVIEW.md) · [Release gate](PRODUCTION-READINESS.md) · [Compliance](COMPLIANCE.md) · [Glossary](GLOSSARY.md)

**Identity and access** — [Authentication](AUTHENTICATION.md) · [Authorization](AUTHORIZATION.md) · [Sessions](SESSION-MANAGEMENT.md) · **Passwords**

**Application security** — [Input validation](INPUT-VALIDATION.md) · [Injection](INJECTION.md) · [XSS](XSS.md) · [CSRF](CSRF.md) · [SSRF](SSRF.md) · [File uploads](FILE-UPLOADS.md) · [API security](API-SECURITY.md) · [Error handling](ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](ENCRYPTION.md) · [Secrets](SECRETS-MANAGEMENT.md) · [Database](DATABASE.md) · [Privacy](PRIVACY.md)

**Platform and operations** — [Security headers](SECURITY-HEADERS.md) · [CORS](CORS.md) · [Deployment](DEPLOYMENT.md) · [Logging](LOGGING.md) · [Monitoring](MONITORING.md) · [Incident response](INCIDENT-RESPONSE.md) · [Dependencies](DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](OWASP-TOP10.md) · [CWE mapping](CWE-MAPPING.md)

**Project** — [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

**Examples** — [Authentication](examples/authentication.md) · [Authorization](examples/authorization.md) · [Sessions](examples/session-management.md) · [Passwords](examples/password-policy.md) · [Input validation](examples/input-validation.md) · [Injection](examples/injection.md) · [XSS](examples/xss.md) · [CSRF](examples/csrf.md) · [SSRF](examples/ssrf.md) · [File uploads](examples/file-uploads.md) · [API security](examples/api-security.md) · [Error handling](examples/error-handling.md) · [Cryptography](examples/encryption.md) · [Secrets](examples/secrets-management.md) · [Database](examples/database.md) · [Security headers](examples/security-headers.md) · [CORS](examples/cors.md) · [Deployment](examples/deployment.md) · [Logging](examples/logging.md) · [Dependencies](examples/dependency-management.md)

</details>
<!-- nav:end -->

Most password rules in the wild are actively harmful: they force `P@ssw0rd1`, forbid password managers, and expire credentials on a schedule that guarantees weak variations. This document follows NIST SP 800-63B — favour length and breach screening over composition rules and forced rotation.

## Purpose

- Set credential requirements that increase real entropy instead of user frustration.
- Standardise storage on modern memory-hard hashing.
- Define what happens on change, reuse, and confirmed compromise.

## Scope

Human passwords, machine credentials, and API keys — anywhere the project verifies a secret it stores.

- **Related:** [AUTHENTICATION.md](AUTHENTICATION.md) · [ENCRYPTION.md](ENCRYPTION.md) · [SECRETS-MANAGEMENT.md](SECRETS-MANAGEMENT.md)
- **Maps to:** OWASP A07:2021, A02:2021 · CWE-521, CWE-256, CWE-257, CWE-916, CWE-759, CWE-760 · NIST SP 800-63B

---

## Composition

**MUST**

- `PWD-001` Accept passwords of at least 12 characters for user accounts and at least 16 characters for administrative and service accounts.
- `PWD-002` Accept passwords up to at least 128 characters.
- `PWD-003` Accept all printable Unicode characters, including spaces and emoji.
- `PWD-004` Normalise Unicode with NFKC before hashing, and apply the same normalisation at verification.
- `PWD-005` Reject passwords appearing in the breached-credential corpus (see [Breached credential screening](#breached-credential-screening)).
- `PWD-006` Reject passwords containing the user's identifier, email local-part, or the application/organisation name.
- `PWD-007` Reject trivially repetitive or sequential passwords (`aaaaaaaaaaaa`, `123456789012`).
- `PWD-008` Provide a strength indicator based on estimated entropy, not on composition rules.

**MUST NOT**

- `PWD-009` Impose composition rules requiring specific character classes.
- `PWD-010` Truncate, trim, or silently alter a password before hashing, other than the normalisation in `PWD-004`.
- `PWD-011` Prohibit paste into password fields.
- `PWD-012` Impose a maximum length below 128 characters.
- `PWD-013` Use password hints.
- `PWD-014` Use knowledge-based questions as an authentication or recovery factor.

**SHOULD**

- `PWD-015` Encourage passphrases and password manager use in UI copy.
- `PWD-016` Offer a "show password" toggle.

---

## Rotation and expiration

**MUST**

- `PWD-020` Force a password change on evidence of compromise: breach corpus match, confirmed credential stuffing hit, or incident finding.
- `PWD-021` Force a change of any credential that was ever transmitted or stored insecurely.

**MUST NOT**

- `PWD-022` Require periodic password rotation in the absence of a compromise indicator. Forced rotation demonstrably reduces password quality.

**MAY**

- `PWD-023` Apply time-based expiration where an external regulatory obligation mandates it. Where applied, the obligation MUST be cited in the system's compliance record.

---

## History and reuse

**MUST**

- `PWD-030` Retain at least the last 5 password hashes per account and reject reuse.
- `PWD-031` Compare a candidate password against retained history using the same hashing algorithm and that entry's stored parameters.
- `PWD-032` Delete password history when the account is deleted, subject to legal hold.

**MUST NOT**

- `PWD-033` Store historical passwords in any reversible form.
- `PWD-034` Allow the immediately previous password to be reused, including via reset.

---

## Storage

**MUST**

- `PWD-040` Hash passwords with **Argon2id** (preferred) or **bcrypt**.
- `PWD-041` Use a unique, CSPRNG-generated salt of at least 16 bytes per password. Framework implementations that embed the salt in the hash string satisfy this.
- `PWD-042` Store the algorithm and its parameters alongside the hash, in the standard encoded form.
- `PWD-043` Verify passwords using a constant-time comparison provided by the hashing library.
- `PWD-044` Transparently rehash on successful login when the stored parameters are below the current baseline.
- `PWD-045` Tune parameters so that a single verification takes 250–500 ms on production hardware, and re-benchmark annually.
- `PWD-046` Perform hashing server-side only.

**MUST NOT**

- `PWD-047` Store passwords in plaintext, encrypted-and-reversible, or encoded form.
- `PWD-048` Use MD5, SHA-1, SHA-256, SHA-512, or any fast general-purpose hash for password storage, with or without a salt.
- `PWD-049` Use a global, shared, or hard-coded salt.
- `PWD-050` Implement a custom hashing or key-stretching scheme.
- `PWD-051` Log, cache, or place a password or its hash in an error message, exception payload, request log, or telemetry event.
- `PWD-052` Transmit a password to any third party other than an approved authentication provider over TLS.

### Parameter baseline

| Algorithm | Parameter | Minimum | Recommended |
|---|---|---|---|
| **Argon2id** | Memory | 19 MiB | 64 MiB |
| | Iterations | 2 | 3 |
| | Parallelism | 1 | 2–4 |
| | Salt | 16 bytes | 16 bytes |
| | Output | 32 bytes | 32 bytes |
| **bcrypt** | Cost | 12 | 13 |
| | Max input | — | Pre-hash with SHA-384 and Base64-encode if input may exceed 72 bytes |
| **scrypt** (legacy only) | N / r / p | 2^17 / 8 / 1 | — |
| **PBKDF2** (only where FIPS-mandated) | Iterations (SHA-256) | 600,000 | — |

**MUST**

- `PWD-053` Where bcrypt is used and passwords may exceed 72 bytes, pre-hash with SHA-384 and Base64-encode before bcrypt, applying the identical transform at verification. Failure to do so silently truncates the password.

### Optional pepper

**SHOULD**

- `PWD-054` Apply a server-side pepper (HMAC of the password with a key held in a secret store or HSM) before hashing on Tier 1 systems.

**MUST** — where a pepper is used:

- `PWD-055` Store the pepper outside the database, in a managed secret store or HSM.
- `PWD-056` Version the pepper and support rotation without invalidating existing credentials (rehash on next successful login).

---

## Breached credential screening

**MUST**

- `PWD-060` Screen every new and changed password against a breached-credential corpus.
- `PWD-061` Reject any match with a clear, actionable message: *"This password has appeared in a public data breach. Choose a different password."*
- `PWD-062` Use a k-anonymity range query or a locally hosted corpus. The full password or its full hash MUST NOT be transmitted to a third party.
- `PWD-063` Fail closed on Tier 1 systems if the screening service is unavailable during password *creation*; fail open for *login* to avoid a self-inflicted outage, and alert.
- `PWD-064` Re-screen stored credentials against corpus updates at least quarterly, and force reset for matches.

---

## Password change

**MUST**

- `PWD-070` Require the current password, or a recent re-authentication, to change a password.
- `PWD-071` Require MFA re-assertion where MFA is enrolled.
- `PWD-072` Apply the full policy to the new password.
- `PWD-073` Invalidate all other sessions, refresh tokens, API tokens, and persistent login tokens on change.
- `PWD-074` Notify the account owner by email on every change.
- `PWD-075` Rate limit password change attempts.

**MUST NOT**

- `PWD-076` Confirm or deny the correctness of the current password through timing or distinct error text beyond a single generic failure.

---

## Machine and service credentials

**MUST**

- `PWD-080` Generate machine credentials from a CSPRNG with at least 128 bits of entropy.
- `PWD-081` Store machine credentials in a managed secret store. See [SECRETS-MANAGEMENT.md](SECRETS-MANAGEMENT.md).
- `PWD-082` Rotate machine credentials on the schedule in [SECRETS-MANAGEMENT.md](SECRETS-MANAGEMENT.md#rotation).
- `PWD-083` Store API keys and tokens as SHA-256 hashes when the system is the verifier — these are high-entropy and do not require a slow hash.
- `PWD-084` Display a generated API key exactly once, at creation.

**MUST NOT**

- `PWD-085` Use human-memorable passwords for machine identities.
- `PWD-086` Reuse a machine credential across environments.

---

## Verification

| Requirement | Method | Evidence |
|---|---|---|
| `PWD-001`–`PWD-007` | Test | Boundary tests: 11 chars rejected, 12 accepted, 128 accepted, breached password rejected |
| `PWD-040`–`PWD-045` | Test + Manual review | Assert stored hash prefix (`$argon2id$` / `$2y$`); confirm configured parameters meet the [baseline](#parameter-baseline) |
| `PWD-044` | Test | Assert hash is upgraded on login when stored cost is below baseline |
| `PWD-047`–`PWD-051` | Automated | Repository scan for prohibited hashing calls; log redaction test |
| `PWD-060`–`PWD-062` | Test | Assert known breached password rejected; assert only the hash prefix leaves the process |
| `PWD-073` | Test | Assert prior session rejected after password change |

---

## Implementation notes

Worked examples for every requirement in this document — configuration, code, and the tests that prove them: **[examples/password-policy.md](examples/password-policy.md)**
