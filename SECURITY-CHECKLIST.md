# Security Checklist

<!-- nav:start -->
[Home](README.md) › Foundations › **Checklist**

<details>
<summary>All documents</summary>

<br>

**Foundations** — [Standard](SECURITY-STANDARD.md) · **Checklist** · [Lifecycle](SDLC.md) · [Code review](CODE-REVIEW.md) · [Release gate](PRODUCTION-READINESS.md) · [Compliance](COMPLIANCE.md) · [Glossary](GLOSSARY.md)

**Identity and access** — [Authentication](AUTHENTICATION.md) · [Authorization](AUTHORIZATION.md) · [Sessions](SESSION-MANAGEMENT.md) · [Passwords](PASSWORD-POLICY.md)

**Application security** — [Input validation](INPUT-VALIDATION.md) · [Injection](INJECTION.md) · [XSS](XSS.md) · [CSRF](CSRF.md) · [SSRF](SSRF.md) · [File uploads](FILE-UPLOADS.md) · [API security](API-SECURITY.md) · [Error handling](ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](ENCRYPTION.md) · [Secrets](SECRETS-MANAGEMENT.md) · [Database](DATABASE.md) · [Privacy](PRIVACY.md)

**Platform and operations** — [Security headers](SECURITY-HEADERS.md) · [CORS](CORS.md) · [Deployment](DEPLOYMENT.md) · [Logging](LOGGING.md) · [Monitoring](MONITORING.md) · [Incident response](INCIDENT-RESPONSE.md) · [Dependencies](DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](OWASP-TOP10.md) · [CWE mapping](CWE-MAPPING.md)

**Project** — [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

**Examples** — [Authentication](examples/authentication.md) · [Authorization](examples/authorization.md) · [Sessions](examples/session-management.md) · [Passwords](examples/password-policy.md) · [Input validation](examples/input-validation.md) · [Injection](examples/injection.md) · [XSS](examples/xss.md) · [CSRF](examples/csrf.md) · [SSRF](examples/ssrf.md) · [File uploads](examples/file-uploads.md) · [API security](examples/api-security.md) · [Error handling](examples/error-handling.md) · [Cryptography](examples/encryption.md) · [Secrets](examples/secrets-management.md) · [Database](examples/database.md) · [Security headers](examples/security-headers.md) · [CORS](examples/cors.md) · [Deployment](examples/deployment.md) · [Logging](examples/logging.md) · [Dependencies](examples/dependency-management.md)

</details>
<!-- nav:end -->

The whole standard condensed to one page. Use it to scope work at the start of a project, to sanity-check a system you inherited, or to find the document you actually need. Each line links to the requirements behind it.

## Purpose

- Give a fast overview of everything the standard covers.
- Serve as a working checklist during implementation.
- Point to the detailed document for each area.

## Scope

All projects. Depth varies by [tier](SECURITY-STANDARD.md#project-tiers) — Tier 3 projects can reasonably skip items marked *(Tier 1)*.

- **Deeper checklists:** [CODE-REVIEW.md](CODE-REVIEW.md) for pull requests · [PRODUCTION-READINESS.md](PRODUCTION-READINESS.md) for releases

---

## Authentication — [AUTHENTICATION.md](AUTHENTICATION.md)

```
[ ] Generic, identical errors for all authentication failures
[ ] Verification path runs for non-existent accounts (no timing enumeration)
[ ] Session identifier regenerated after login and privilege change
[ ] Rate limiting by identifier and by source on every credential endpoint
[ ] Progressive throttling and lockout with owner notification
[ ] MFA available; enforced for administrators (Tier 1: phishing-resistant option)
[ ] MFA challenges single-use, short-lived, attempt-limited
[ ] Recovery codes: hashed, single-use, shown once
[ ] Email/identifier verification before privileges granted
[ ] Reset tokens: CSPRNG, hashed at rest, single-use, ≤ 60 minutes
[ ] Reset base URL from configuration, never from the Host header
[ ] All sessions and tokens invalidated on credential change
[ ] Re-authentication required for sensitive operations
[ ] Remember-me uses rotating selector/verifier tokens with theft detection
[ ] Users can list and revoke sessions and devices
[ ] CAPTCHA verified server-side where used
```

## Passwords — [PASSWORD-POLICY.md](PASSWORD-POLICY.md)

```
[ ] Minimum 12 characters (16 for admin/service), maximum ≥ 128
[ ] All printable Unicode accepted; paste allowed; no composition rules
[ ] Breached-credential screening on create and change
[ ] Argon2id or bcrypt at approved parameters
[ ] Transparent rehash on login when parameters are below baseline
[ ] Password history retained (≥ 5) and reuse rejected
[ ] No forced periodic rotation
[ ] No password hints or knowledge-based questions
```

## Authorization — [AUTHORIZATION.md](AUTHORIZATION.md)

```
[ ] Deny by default
[ ] Enforced server-side at the point of resource access
[ ] Queries scoped to the principal (no fetch-then-check)
[ ] Every identifier in the request authorised, including nested and batch
[ ] Tenant derived from the session, never the request
[ ] Tenant isolation enforced at the data layer (Tier 1: row-level security)
[ ] Permissions checked, not roles
[ ] Response fields filtered by allow list
[ ] Mass assignment blocked by explicit field allow lists
[ ] Admin functionality separated, MFA-gated, network-restricted
[ ] Impersonation gated, time-limited, logged, and visible
[ ] Service accounts scoped, owned, and reviewed
[ ] Cross-tenant and cross-owner tests exist for every resource
```

## Sessions — [SESSION-MANAGEMENT.md](SESSION-MANAGEMENT.md)

```
[ ] 128+ bits of entropy, opaque, CSPRNG-generated
[ ] Secure, HttpOnly, SameSite=Lax or stricter, __Host- prefix
[ ] Regenerated on authentication and privilege change
[ ] Idle and absolute timeouts enforced server-side
[ ] Server-side state destroyed on logout
[ ] Enumerable and revocable across all nodes
[ ] Tokens never in localStorage or sessionStorage
```

## Input validation — [INPUT-VALIDATION.md](INPUT-VALIDATION.md)

```
[ ] Server-side, allow-list based, on every input source
[ ] Strict types; unknown fields rejected
[ ] Length, size, count, and depth limits everywhere
[ ] Canonicalisation before validation; single decode
[ ] Anchored, non-backtracking regular expressions
[ ] Server-authoritative values never taken from the client
[ ] No native deserialisation of untrusted data
[ ] XML parsers: DTD and external entities disabled
```

## Injection — [INJECTION.md](INJECTION.md)

```
[ ] Parameterised queries everywhere; no string building
[ ] Identifiers (table, column, sort) mapped through allow lists
[ ] LIKE wildcards escaped
[ ] NoSQL values type-checked; operator injection impossible
[ ] Shell commands use argument arrays, no shell interpolation
[ ] LDAP and XPath input escaped or bound
[ ] Templates never built from user input
[ ] CRLF stripped from header and log values
[ ] Redirect targets allow-listed
```

## XSS — [XSS.md](XSS.md)

```
[ ] Contextual output encoding; auto-escaping never disabled
[ ] No dangerous DOM sinks with untrusted data
[ ] User HTML sanitised server-side with a maintained sanitiser
[ ] CSP enforcing, nonce-based, no unsafe-inline or unsafe-eval
[ ] frame-ancestors and X-Frame-Options set
[ ] nosniff and explicit Content-Type on every response
[ ] User-uploaded content served from a separate origin or as attachment
[ ] CSV exports neutralise formula characters
```

## CSRF — [CSRF.md](CSRF.md)

```
[ ] Synchronizer token on every state-changing request
[ ] Token bound to the session, compared in constant time
[ ] SameSite cookies as defence in depth
[ ] Origin/Referer verified against an allow list
[ ] No state changes behind GET
[ ] Exclusions documented and justified in code
[ ] Webhooks verified by signature with a timestamp window
```

## SSRF — [SSRF.md](SSRF.md)

```
[ ] Destination allow list where the set is bounded
[ ] Scheme restricted to https
[ ] All resolved addresses validated against blocked ranges (v4 and v6)
[ ] Validated address pinned for the connection (rebinding protection)
[ ] Redirects not followed automatically, or re-validated per hop
[ ] Timeouts and response size limits enforced
[ ] Egress restricted at the network layer
[ ] Metadata service protected (IMDSv2, hop limit 1) and blocked from containers
```

## File uploads — [FILE-UPLOADS.md](FILE-UPLOADS.md)

```
[ ] Size limits at proxy, server, and application
[ ] Type validated by content inspection against an allow list
[ ] Filename generated server-side; original kept only as metadata
[ ] Stored outside the web root or in private object storage
[ ] Execution disabled in upload paths
[ ] Malware scanned before becoming accessible; fail closed
[ ] Image metadata stripped
[ ] Downloads authorised per object; signed URLs short-lived
[ ] Content-Disposition, nosniff, and restrictive CSP on file responses
```

## APIs — [API-SECURITY.md](API-SECURITY.md)

```
[ ] Every endpoint authenticated and authorised
[ ] Tokens in the Authorization header only
[ ] JWT: algorithm pinned, iss/aud/exp verified, jku/x5u/jwk ignored
[ ] Short-lived access tokens; rotating refresh tokens with reuse detection
[ ] Server-side revocation possible
[ ] OAuth: authorization code + PKCE, exact redirect_uri match
[ ] Rate limits on every endpoint, shared across nodes
[ ] Pagination bounded; cursors opaque and integrity-protected
[ ] Responses via allow-list serialisers; no internal fields
[ ] Versioning and deprecation with Sunset headers
[ ] GraphQL: depth/complexity limits, introspection off in production
[ ] Webhooks signed on send, verified on receive, replay-protected
```

## Cryptography — [ENCRYPTION.md](ENCRYPTION.md)

```
[ ] Approved algorithms only; AEAD for encryption
[ ] No custom cryptography
[ ] CSPRNG for all security-relevant randomness
[ ] Constant-time comparison for secrets and MACs
[ ] Keys in a KMS/HSM or secret store, never in code or images
[ ] Ciphertext versioned with algorithm and key identifiers
[ ] Rotation schedule defined and exercised
[ ] TLS 1.2+ with forward secrecy; certificate verification never disabled
```

## Secrets — [SECRETS-MANAGEMENT.md](SECRETS-MANAGEMENT.md)

```
[ ] Secret store as the source of truth; injected at runtime
[ ] No secrets in version control, images, or client bundles
[ ] .env and key files git-ignored; .env.example committed
[ ] Secret scanning on every push and pull request
[ ] Secrets redacted from logs, errors, and telemetry
[ ] Rotation schedule per secret type, with overlap support
[ ] Startup fails when a required secret is missing
[ ] Leak response runbook exists and has been exercised
```

## Database — [DATABASE.md](DATABASE.md)

```
[ ] Private network only; TLS with verification
[ ] Dedicated least-privilege application user; no DDL, no wildcards
[ ] Separate migration and read-only users
[ ] Parameterised queries; statement timeouts
[ ] Constraints enforced in the schema
[ ] Row-level security for multi-tenant Tier 1 systems
[ ] Encryption at rest; Restricted fields encrypted at the application layer
[ ] Backups encrypted, off-account, immutable copy, restore tested
[ ] Privileged and schema operations audited
[ ] Caches and NoSQL stores authenticated and namespaced
```

## HTTP and browser — [SECURITY-HEADERS.md](SECURITY-HEADERS.md) · [CORS.md](CORS.md)

```
[ ] HTTPS everywhere; HTTP redirected (APIs reject)
[ ] HSTS with max-age ≥ 1 year and includeSubDomains
[ ] CSP enforcing, nonce-based, object-src/base-uri locked down
[ ] X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy set
[ ] Cross-origin isolation headers on authenticated pages
[ ] Cache-Control: no-store on authenticated responses
[ ] Fingerprinting headers removed
[ ] CORS off by default; exact-origin allow list; never * with credentials
[ ] Vary: Origin on CORS responses
```

## Errors and logging — [ERROR-HANDLING.md](ERROR-HANDLING.md) · [LOGGING.md](LOGGING.md)

```
[ ] Generic errors with correlation IDs; no traces in responses
[ ] Debug mode off in production, enforced by a startup guard
[ ] Security checks fail closed
[ ] Structured JSON logs with a stable event taxonomy
[ ] All required security events logged
[ ] Prohibited fields never logged; redaction tested
[ ] Logs shipped centrally to append-only storage
[ ] Untrusted values logged as fields, not concatenated
[ ] Retention: security logs ≥ 1 year
```

## Monitoring — [MONITORING.md](MONITORING.md)

```
[ ] Brute force, credential stuffing, and spraying detections
[ ] Authorization denial and cross-tenant attempt alerts
[ ] Privilege grant and admin action alerts
[ ] Bulk export and mass delete alerts
[ ] SSRF block, malware detection, and egress anomaly alerts
[ ] Certificate expiry and backup failure alerts
[ ] Alerts routed to an owner with a runbook
[ ] Log pipeline health monitored
[ ] Detections test-fired
```

## Deployment — [DEPLOYMENT.md](DEPLOYMENT.md)

```
[ ] Infrastructure as code; no manual production changes
[ ] Non-root processes; containers hardened (read-only, capabilities dropped)
[ ] Images pinned by digest, scanned, signed, SBOM retained
[ ] Only required ports exposed; management interfaces private
[ ] SSH: keys only, no root, behind a bastion
[ ] Environments separated by account, network, and credentials
[ ] Egress restricted; metadata service protected
[ ] Patching within severity SLAs
[ ] Backups tested; rollback tested
```

## Dependencies — [DEPENDENCY-MANAGEMENT.md](DEPENDENCY-MANAGEMENT.md)

```
[ ] Lockfile committed; CI installs from it
[ ] Dependency audit, SAST, secret scanning, image scanning — all blocking
[ ] DAST against staging (Tier 1)
[ ] SBOM per release
[ ] Automated update proposals enabled
[ ] CI actions pinned by SHA
[ ] Findings triaged within SLA; suppressions justified and expiring
```

## Privacy — [PRIVACY.md](PRIVACY.md)

```
[ ] Data inventory maintained
[ ] Only necessary data collected
[ ] Retention defined and automated
[ ] Deletion reaches every store, index, cache, and processor
[ ] Export produces machine-readable output
[ ] Consent recorded; withdrawal honoured
[ ] Non-production data anonymised irreversibly
[ ] Third-party processors registered with agreements
```

## Process — [SDLC.md](SDLC.md) · [INCIDENT-RESPONSE.md](INCIDENT-RESPONSE.md)

```
[ ] Threat model written and kept current
[ ] Security review on every pull request
[ ] Two reviewers for auth, crypto, and payment changes
[ ] Production readiness checklist completed per release
[ ] Incident response plan and contact list current
[ ] Runbooks for common incident scenarios
[ ] Postmortems for High and Critical incidents, with tracked actions
[ ] Response exercised at least annually
[ ] Vulnerability reporting path published
```
