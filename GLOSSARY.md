# Glossary

<!-- nav:start -->
[Home](README.md) › Foundations › **Glossary**

<details>
<summary>All documents</summary>

<br>

**Foundations** — [Standard](SECURITY-STANDARD.md) · [Checklist](SECURITY-CHECKLIST.md) · [Lifecycle](SDLC.md) · [Code review](CODE-REVIEW.md) · [Release gate](PRODUCTION-READINESS.md) · [Compliance](COMPLIANCE.md) · **Glossary**

**Identity and access** — [Authentication](AUTHENTICATION.md) · [Authorization](AUTHORIZATION.md) · [Sessions](SESSION-MANAGEMENT.md) · [Passwords](PASSWORD-POLICY.md)

**Application security** — [Input validation](INPUT-VALIDATION.md) · [Injection](INJECTION.md) · [XSS](XSS.md) · [CSRF](CSRF.md) · [SSRF](SSRF.md) · [File uploads](FILE-UPLOADS.md) · [API security](API-SECURITY.md) · [Error handling](ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](ENCRYPTION.md) · [Secrets](SECRETS-MANAGEMENT.md) · [Database](DATABASE.md) · [Privacy](PRIVACY.md)

**Platform and operations** — [Security headers](SECURITY-HEADERS.md) · [CORS](CORS.md) · [Deployment](DEPLOYMENT.md) · [Logging](LOGGING.md) · [Monitoring](MONITORING.md) · [Incident response](INCIDENT-RESPONSE.md) · [Dependencies](DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](OWASP-TOP10.md) · [CWE mapping](CWE-MAPPING.md)

**Project** — [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

**Examples** — [Authentication](examples/authentication.md) · [Authorization](examples/authorization.md) · [Sessions](examples/session-management.md) · [Passwords](examples/password-policy.md) · [Input validation](examples/input-validation.md) · [Injection](examples/injection.md) · [XSS](examples/xss.md) · [CSRF](examples/csrf.md) · [SSRF](examples/ssrf.md) · [File uploads](examples/file-uploads.md) · [API security](examples/api-security.md) · [Error handling](examples/error-handling.md) · [Cryptography](examples/encryption.md) · [Secrets](examples/secrets-management.md) · [Database](examples/database.md) · [Security headers](examples/security-headers.md) · [CORS](examples/cors.md) · [Deployment](examples/deployment.md) · [Logging](examples/logging.md) · [Dependencies](examples/dependency-management.md)

</details>
<!-- nav:end -->

Terms used throughout this repository, defined once so they mean the same thing everywhere. Where a term has a loose everyday meaning and a precise technical one, the precise one is what applies here.

## Purpose

- Remove ambiguity from requirement wording.
- Give newcomers a single place to look things up.

## Scope

Terminology appearing in this standard. Not an exhaustive security dictionary.

---

## A

**AEAD (Authenticated Encryption with Associated Data)** — Encryption that provides confidentiality and integrity together, and can bind ciphertext to unencrypted context. AES-GCM and ChaCha20-Poly1305 are AEAD modes. Required by `CRY-003`.

**Allow list** — An explicit list of permitted values; everything else is rejected. Preferred over deny lists everywhere in this standard.

**Argon2id** — Memory-hard password hashing function; the preferred choice for password storage. See [PASSWORD-POLICY.md](PASSWORD-POLICY.md).

**Attack surface** — Everything an attacker can interact with: endpoints, ports, parameters, dependencies, accounts.

**Audit log** — An append-only record of security-relevant actions, sufficient to reconstruct who did what, when.

**Authentication** — Establishing *who* a principal is. See [AUTHENTICATION.md](AUTHENTICATION.md).

**Authorization** — Establishing *what* a principal may do. See [AUTHORIZATION.md](AUTHORIZATION.md).

## B

**bcrypt** — Adaptive password hashing function. Acceptable alternative to Argon2id. Note the 72-byte input limit (`PWD-053`).

**Bearer token** — A credential where possession alone grants access. Must be protected in transit and at rest, and be revocable.

**Blast radius** — How much is affected when one component is compromised. Least privilege and segmentation reduce it.

**Blind index** — A keyed hash stored alongside encrypted data to allow equality lookup without decryption (`DB-134`).

**Breached credential screening** — Checking a password against known-compromised corpora before accepting it (`PWD-060`).

## C

**Canonicalisation** — Converting input to a single normalised representation before validating it. Skipping it enables encoding-based bypasses (`VAL-050`).

**CAPTCHA** — A challenge intended to distinguish humans from automation. Supplementary only; never a substitute for rate limiting.

**Circuit breaker** — A pattern that stops calling a failing dependency for a period, preventing cascading failure.

**Confused deputy** — When a privileged component is tricked into acting on an attacker's behalf. SSRF and CSRF are both instances.

**Correlation ID** — An identifier propagated across services and log records so one request can be followed end to end.

**CSPRNG** — Cryptographically secure pseudo-random number generator. Required for all security-relevant randomness (`CRY-150`).

**CSP (Content Security Policy)** — A response header restricting which resources a page may load and execute. See [SECURITY-HEADERS.md](SECURITY-HEADERS.md#content-security-policy).

**CSRF** — Cross-Site Request Forgery. See [CSRF.md](CSRF.md).

**CWE** — Common Weakness Enumeration; a catalogue of software weakness types. See [CWE-MAPPING.md](CWE-MAPPING.md).

**CVE / CVSS** — A specific published vulnerability, and the scoring system commonly used to rate it.

## D

**DAST** — Dynamic Application Security Testing: scanning a running application from outside.

**Defence in depth** — Independent controls at multiple layers, so one failure is not total failure (`STD-003`).

**Deny list** — A list of forbidden values. Fragile; prohibited as a primary control (`VAL-012`).

**DPoP** — Demonstration of Proof-of-Possession: binds a token to a client key so a stolen token is unusable alone.

**Data subject** — The identified or identifiable person a piece of personal data relates to.

## E

**Envelope encryption** — Encrypting data with a data key, then encrypting that key with a key-encryption key held in a KMS (`CRY-042`).

**Ephemeral credential** — A short-lived credential issued on demand, preferred over long-lived static secrets.

**Exception** — A recorded, time-bound, approved deviation from a MUST requirement. See [COMPLIANCE.md](COMPLIANCE.md#exceptions).

## F

**Fail closed** — On error or ambiguity, deny (`STD-004`). The opposite, fail open, turns an outage into a bypass.

**Forward secrecy** — Key exchange where compromise of a long-term key does not expose past sessions. Required in TLS configuration.

## H

**HMAC** — Keyed message authentication code. Use it instead of ad-hoc `hash(secret + message)` constructions (`CRY-136`).

**HSTS** — `Strict-Transport-Security`; instructs browsers to use HTTPS only for a domain.

**HttpOnly** — Cookie attribute preventing JavaScript access, limiting the impact of XSS.

## I

**IDOR** — Insecure Direct Object Reference: reaching another principal's object by changing an identifier. Prevented by query-level scoping (`AUTHZ-040`).

**IMDS** — Instance Metadata Service in cloud environments; a prime SSRF target. Require IMDSv2 (`DEP-150`).

**Idempotency key** — A client-supplied key ensuring a repeated request performs the operation once.

**Injection** — Untrusted data interpreted as instructions by an interpreter. See [INJECTION.md](INJECTION.md).

## J

**JWT** — JSON Web Token. Signed, self-contained claims. See [API-SECURITY.md](API-SECURITY.md#json-web-tokens).

**JWKS** — JSON Web Key Set: the published keys used to verify JWT signatures.

## K

**KMS / HSM** — Key Management Service / Hardware Security Module: systems that hold key material and perform operations without releasing it.

**k-anonymity** — A privacy property where a record is indistinguishable from at least k−1 others. Used in breach-check range queries (`PWD-062`).

## L

**Least privilege** — Minimum permissions, for the minimum time (`STD-002`).

**Lockout** — Temporarily disabling authentication for an account after repeated failures. Balance against denial-of-service (`AUTH-148`).

## M

**Mass assignment** — Binding request fields directly to a model, letting a client set fields it should not. See `VAL-090`.

**mTLS** — Mutual TLS: both client and server present certificates.

**MFA** — Multi-factor authentication: something you know, have, or are.

**mXSS** — Mutation XSS: markup that becomes dangerous after the browser re-parses it, defeating naive sanitisation (`XSS-099`).

## N

**Nonce** — A number used once. In cryptography, reuse with the same key is catastrophic (`CRY-014`). In CSP, a per-response random value authorising specific inline scripts.

**Normalisation** — Reducing equivalent representations to one canonical form, e.g. Unicode NFKC (`VAL-051`).

## O

**Object-level authorization** — Checking that this principal may act on this specific object, not merely call the endpoint.

**OIDC** — OpenID Connect: an identity layer over OAuth 2.0.

**Open redirect** — An endpoint that redirects to a client-supplied destination without validation (`INJ-180`).

**OWASP** — Open Worldwide Application Security Project. See [OWASP-TOP10.md](OWASP-TOP10.md).

## P

**Parameterised query** — A query where data is bound separately from the statement, so it can never be parsed as code (`INJ-020`).

**Passkey / WebAuthn** — Phishing-resistant public-key authentication bound to an origin.

**Pepper** — A server-side secret mixed into password hashing, stored outside the database (`PWD-054`).

**Personal data** — Information relating to an identified or identifiable person. See [PRIVACY.md](PRIVACY.md).

**PKCE** — Proof Key for Code Exchange: binds an OAuth authorization code to the client that requested it (`API-170`).

**Principal** — Any entity that can be authenticated: a user, service, job, or device.

**Pseudonymisation** — Replacing identifiers with opaque values while retaining a re-identification key. Still personal data.

## R

**Rate limiting** — Bounding the number of operations per principal or source per unit time.

**RBAC** — Role-Based Access Control: permissions grouped into roles assigned to principals.

**ReDoS** — Regular expression denial of service via catastrophic backtracking (`VAL-035`).

**Refresh token** — A longer-lived credential used to obtain new access tokens. Must rotate and be revocable (`API-141`).

**RFC 2119** — The specification defining MUST, SHOULD, MAY as used throughout this repository.

**Row-level security** — Database-enforced filtering so a session can only see its own rows (`DB-110`).

**RPO / RTO** — Recovery Point Objective (acceptable data loss) and Recovery Time Objective (acceptable downtime).

## S

**Salt** — Unique per-password random value preventing precomputed-hash attacks (`PWD-041`).

**SameSite** — Cookie attribute controlling whether a cookie is sent on cross-site requests.

**SAST** — Static Application Security Testing: analysing source code without running it.

**SBOM** — Software Bill of Materials: an inventory of components in an artefact (`DEPS-140`).

**SCA** — Software Composition Analysis: identifying dependencies and their known vulnerabilities.

**Secret** — Any value whose disclosure compromises security: passwords, keys, tokens, certificates.

**Session fixation** — Forcing a victim to use a session identifier the attacker knows (`SESS-040`).

**SLSA** — A framework for supply chain integrity levels and build provenance.

**SSRF** — Server-Side Request Forgery. See [SSRF.md](SSRF.md).

**STRIDE** — Threat modelling mnemonic: Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege.

**Step-up authentication** — Requiring an additional or fresher factor before a sensitive operation (`AUTH-090`).

**Synchronizer token** — The standard CSRF defence: a session-bound random token echoed by the client (`CSRF-030`).

## T

**Tenant** — An isolated customer or organisation within a multi-tenant system.

**Tier** — This standard's project classification (1, 2, 3) determining which optional controls become mandatory. See [SECURITY-STANDARD.md](SECURITY-STANDARD.md#project-tiers).

**Threat model** — A structured analysis of what can go wrong and what is done about it. See [templates/threat-model.md](templates/threat-model.md).

**Timing attack** — Inferring secret data from response-time differences. Countered by constant-time comparison (`CRY-007`).

**TOTP** — Time-based One-Time Password (RFC 6238), a common second factor.

**Trust boundary** — A point where data moves between components with different trust levels. Validate on the trusted side (`STD-010`).

**Trusted Types** — A browser mechanism forcing dangerous DOM sinks to accept only vetted values (`XSS-074`).

## X

**XSS** — Cross-Site Scripting. See [XSS.md](XSS.md).

**XXE** — XML External Entity: an XML parser fetching external resources, enabling file read and SSRF (`SSRF-090`).

## Z

**Zero trust** — Not granting trust based on network position; every request is authenticated and authorised (`DEP-084`).
