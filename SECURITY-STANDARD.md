# Security Standard

<!-- nav:start -->
[Home](README.md) › Foundations › **Standard**

<details>
<summary>All documents</summary>

<br>

**Foundations** — **Standard** · [Checklist](SECURITY-CHECKLIST.md) · [Lifecycle](SDLC.md) · [Code review](CODE-REVIEW.md) · [Release gate](PRODUCTION-READINESS.md) · [Compliance](COMPLIANCE.md) · [Glossary](GLOSSARY.md)

**Identity and access** — [Authentication](AUTHENTICATION.md) · [Authorization](AUTHORIZATION.md) · [Sessions](SESSION-MANAGEMENT.md) · [Passwords](PASSWORD-POLICY.md)

**Application security** — [Input validation](INPUT-VALIDATION.md) · [Injection](INJECTION.md) · [XSS](XSS.md) · [CSRF](CSRF.md) · [SSRF](SSRF.md) · [File uploads](FILE-UPLOADS.md) · [API security](API-SECURITY.md) · [Error handling](ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](ENCRYPTION.md) · [Secrets](SECRETS-MANAGEMENT.md) · [Database](DATABASE.md) · [Privacy](PRIVACY.md)

**Platform and operations** — [Security headers](SECURITY-HEADERS.md) · [CORS](CORS.md) · [Deployment](DEPLOYMENT.md) · [Logging](LOGGING.md) · [Monitoring](MONITORING.md) · [Incident response](INCIDENT-RESPONSE.md) · [Dependencies](DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](OWASP-TOP10.md) · [CWE mapping](CWE-MAPPING.md)

**Project** — [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

**Examples** — [Authentication](examples/authentication.md) · [Authorization](examples/authorization.md) · [Sessions](examples/session-management.md) · [Passwords](examples/password-policy.md) · [Input validation](examples/input-validation.md) · [Injection](examples/injection.md) · [XSS](examples/xss.md) · [CSRF](examples/csrf.md) · [SSRF](examples/ssrf.md) · [File uploads](examples/file-uploads.md) · [API security](examples/api-security.md) · [Error handling](examples/error-handling.md) · [Cryptography](examples/encryption.md) · [Secrets](examples/secrets-management.md) · [Database](examples/database.md) · [Security headers](examples/security-headers.md) · [CORS](examples/cors.md) · [Deployment](examples/deployment.md) · [Logging](examples/logging.md) · [Dependencies](examples/dependency-management.md)

</details>
<!-- nav:end -->

This is the core of the standard. Everything else in the repository refines it for a specific domain — authentication, injection, deployment, and so on. If a domain document and this one disagree, follow the stricter requirement and open an issue so we can fix the inconsistency.

## Purpose

- Establish the security principles that every project here is built on.
- Define how requirements are written, identified, prioritised, and verified.
- Set the baseline that applies to every system, regardless of stack or size.

## Scope

All application code, infrastructure-as-code, configuration, and pipelines in projects adopting this standard. Individual documents narrow the scope to their own domain.

- **Related:** [SECURITY-CHECKLIST.md](SECURITY-CHECKLIST.md) · [SDLC.md](SDLC.md) · [CODE-REVIEW.md](CODE-REVIEW.md) · [PRODUCTION-READINESS.md](PRODUCTION-READINESS.md)

---

## How to read the requirements

### RFC 2119 keywords

| Keyword | Meaning |
|---|---|
| **MUST**, **REQUIRED** | Absolute requirement. A violation blocks release. |
| **MUST NOT** | Absolute prohibition. A violation blocks release. |
| **SHOULD** | Strong recommendation. Deviating requires a written rationale in the project. |
| **SHOULD NOT** | Strong discouragement. Deviating requires a written rationale. |
| **MAY**, **OPTIONAL** | Permitted. No justification needed. |

Interpretation follows [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) and [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174).

### Requirement identifiers

Every requirement has a stable identifier in the form `<DOMAIN>-<NNN>`, for example `AUTH-014`. Use them in code comments, issues, pull requests, and test names:

```php
// AUTH-022: run the verification path even when the account does not exist
```

Identifiers are never reused after retirement, so a reference in an old commit always means the same thing.

### Severity

| Severity | What it looks like | Fix within |
|---|---|---|
| **Critical** | Unauthenticated remote compromise, mass data exposure, full authentication bypass | 24 hours |
| **High** | Authenticated privilege escalation, targeted data exposure, loss of a primary control | 7 days |
| **Medium** | Exploitation needs unusual preconditions, or impact is limited | 30 days |
| **Low** | Hardening gap with no direct exploitation path | 90 days |

Clocks start when the finding is confirmed. See [COMPLIANCE.md](COMPLIANCE.md#exceptions) if a deadline cannot be met.

### Verification methods

| Method | Meaning |
|---|---|
| `Automated` | A pipeline check fails the build. Always preferred. |
| `Test` | An automated test in the repository proves the behaviour. |
| `Manual review` | A reviewer confirms it against [CODE-REVIEW.md](CODE-REVIEW.md). |
| `Documented` | Recorded in the repository (runbook, infrastructure code, decision record). |

If a requirement can be checked by a machine, it should be. Every domain document ends with a verification table.

---

## Security principles

These are design constraints, not slogans.

| ID | Principle | What it means in practice |
|---|---|---|
| `STD-001` | **Secure by default** | The default configuration MUST be the most secure supported one. Weakening it MUST take explicit, visible action. |
| `STD-002` | **Least privilege** | Every identity — human, service, process, container, database user — MUST hold the minimum privileges for the minimum time. |
| `STD-003` | **Defence in depth** | No single control may be the only barrier to a Critical or High outcome. |
| `STD-004` | **Fail closed** | On error, timeout, or ambiguity, a security decision MUST resolve to denial. |
| `STD-005` | **Complete mediation** | Every access to a protected resource MUST be authorised at the point of access, not once at the door. |
| `STD-006` | **No security through obscurity** | Security MUST NOT depend on secret designs, private source, or unguessable URLs. Only keys and credentials are secret. |
| `STD-007` | **Minimal attack surface** | Unused endpoints, ports, features, accounts, and dependencies MUST be removed, not disabled. |
| `STD-008` | **Data minimisation** | Collect, transmit, and retain only what the feature actually needs. |
| `STD-009` | **Auditability** | Every security-relevant decision MUST leave a record good enough to reconstruct it. |
| `STD-010` | **Explicit trust boundaries** | Input crossing a boundary MUST be validated on the trusted side of it. |

---

## Data sensitivity levels

Classify the data a system handles — it decides which controls apply.

| Level | Definition | Examples | Minimum controls |
|---|---|---|---|
| **Restricted** | Compromise causes severe legal, financial, or safety harm | Payment data, government identifiers, health records, credentials, private keys | Encrypted at rest with dedicated keys; encrypted in transit; field-level access control; access logged and alerted; never in logs, analytics, or non-production data |
| **Confidential** | Compromise causes material harm to a person or the project | Personal data, contracts, internal financials, security findings | Encrypted at rest and in transit; role-restricted; access logged; masked in logs |
| **Internal** | Not intended for publication, limited harm if exposed | Architecture notes, runbooks, non-sensitive telemetry | Authentication required; encrypted in transit |
| **Public** | Approved for publication | Marketing content, public API docs | Integrity protected; served over TLS |

**MUST**

- Classify every data store, message topic, and export while designing it.
- Apply the highest level present in a data set to the whole data set.
- Record the level in the project's threat model.

**MUST NOT**

- Copy Restricted or Confidential data into development, test, or staging environments without irreversible anonymisation. See [PRIVACY.md](PRIVACY.md#non-production-data).

---

## Project tiers

Not every project needs the same controls. Pick a tier; it decides which optional controls become mandatory.

| Tier | Definition |
|---|---|
| **Tier 1** | Internet-facing **and** handles Restricted data, authenticates users, or moves money |
| **Tier 2** | Internet-facing without Restricted data, **or** internal and handling Confidential data |
| **Tier 3** | Internal only, Internal/Public data, no external principals authenticated |

### Tier control matrix

| Control | Tier 1 | Tier 2 | Tier 3 |
|---|---|---|---|
| Threat model before implementation | MUST | MUST | SHOULD |
| MFA for users | MUST | SHOULD | MAY |
| MFA for administrators | MUST | MUST | MUST |
| Independent penetration test (annual) | MUST | SHOULD | MAY |
| SAST in pipeline | MUST | MUST | MUST |
| Dependency audit in pipeline | MUST | MUST | MUST |
| Secret scanning in pipeline | MUST | MUST | MUST |
| DAST against staging | MUST | SHOULD | MAY |
| Container image scanning | MUST | MUST | SHOULD |
| Centralised, append-only audit log | MUST | MUST | SHOULD |
| Real-time security alerting | MUST | MUST | MAY |
| Managed secret store (no file-based secrets) | MUST | MUST | SHOULD |
| Encryption at rest with managed keys | MUST | SHOULD | MAY |
| Documented and tested restore procedure | MUST | MUST | SHOULD |
| Web application firewall | SHOULD | MAY | MAY |
| Signed build artefacts and SBOM | MUST | SHOULD | MAY |
| Defined on-call and escalation path | MUST | MUST | SHOULD |

**MUST**

- Record the tier in the project README before the first production deployment.
- Re-evaluate it when data sensitivity, exposure, or the authentication model changes.
- Treat an unclassified project as Tier 1 until someone decides otherwise.

---

## Baseline requirements

These apply to every project at every tier. Each links to the document that expands on it.

### Transport and network

**MUST**

- Serve all traffic over TLS 1.2 or higher; prefer TLS 1.3. — [ENCRYPTION.md](ENCRYPTION.md#encryption-in-transit)
- Redirect plaintext HTTP to HTTPS and send `Strict-Transport-Security`. — [SECURITY-HEADERS.md](SECURITY-HEADERS.md)
- Encrypt service-to-service traffic that crosses a host or network boundary.
- Restrict inbound access to the minimum required ports and sources. — [DEPLOYMENT.md](DEPLOYMENT.md#network-controls)

**MUST NOT**

- Terminate TLS at a component that then forwards credentials or Restricted data in plaintext over an untrusted network.
- Support SSLv3, TLS 1.0, TLS 1.1, or export/anonymous/NULL cipher suites.

### Identity

**MUST**

- Authenticate every request to a non-public resource. — [AUTHENTICATION.md](AUTHENTICATION.md)
- Authorise every request at the point of resource access, including object ownership. — [AUTHORIZATION.md](AUTHORIZATION.md)
- Require MFA for administrative and privileged access. — [AUTHENTICATION.md](AUTHENTICATION.md#multi-factor-authentication)
- Regenerate session identifiers on authentication and privilege change. — [SESSION-MANAGEMENT.md](SESSION-MANAGEMENT.md)

**MUST NOT**

- Trust client-supplied identity claims that are not cryptographically verified server-side.
- Ship default, shared, or hard-coded accounts or credentials.

### Input and output

**MUST**

- Validate all input server-side against an allow list of type, length, format, and range. — [INPUT-VALIDATION.md](INPUT-VALIDATION.md)
- Use parameterised queries, or equivalent structural separation, for every interpreter. — [INJECTION.md](INJECTION.md)
- Encode output contextually at the point of rendering. — [XSS.md](XSS.md)
- Protect state-changing requests against CSRF. — [CSRF.md](CSRF.md)
- Control every server-initiated outbound request derived from user input. — [SSRF.md](SSRF.md)

**MUST NOT**

- Treat client-side validation as a security control.
- Build queries, commands, paths, or markup by concatenating untrusted input.

### Data protection

**MUST**

- Hash passwords with Argon2id or bcrypt at approved parameters. — [PASSWORD-POLICY.md](PASSWORD-POLICY.md#storage)
- Encrypt Restricted data at rest with an authenticated cipher. — [ENCRYPTION.md](ENCRYPTION.md)
- Keep secrets in a secret store, injected at runtime. — [SECRETS-MANAGEMENT.md](SECRETS-MANAGEMENT.md)
- Generate security-relevant randomness from a CSPRNG. — [ENCRYPTION.md](ENCRYPTION.md#random-number-generation)

**MUST NOT**

- Commit secrets, keys, certificates, or production credentials to version control.
- Use encoding (Base64, hex) as a confidentiality control.

### Observability

**MUST**

- Log authentication, authorization, administrative, and configuration events. — [LOGGING.md](LOGGING.md#events-that-must-be-logged)
- Ship logs to a store the application's own service account cannot rewrite.
- Alert on the signals in [MONITORING.md](MONITORING.md#required-detections).

**MUST NOT**

- Log credentials, tokens, session identifiers, keys, full card numbers, or Restricted data. — [LOGGING.md](LOGGING.md#data-that-must-never-be-logged)

### Operations

**MUST**

- Run applications as an unprivileged, non-root identity. — [DEPLOYMENT.md](DEPLOYMENT.md)
- Patch Critical and High severity vulnerabilities within the severity SLAs above.
- Keep backups tested, restorable, and access-controlled. — [DEPLOYMENT.md](DEPLOYMENT.md#backup-and-recovery)
- Disable debug modes, verbose errors, and development tooling in production. — [ERROR-HANDLING.md](ERROR-HANDLING.md)

**MUST NOT**

- Grant standing production write access to individuals; make it just-in-time and audited.
- Deploy an artefact that has not passed the pipeline's security gates.

---

## Secure defaults for a new project

Start here, then justify anything you change.

| Area | Default |
|---|---|
| Transport | HTTPS only, HSTS on, HTTP redirected |
| Authentication | Central identity provider; MFA available; no local password store unless justified |
| Session | Cookie-based, `Secure`, `HttpOnly`, `SameSite=Lax` or stricter |
| Authorization | Deny by default; explicit grants only |
| Headers | Full set from [SECURITY-HEADERS.md](SECURITY-HEADERS.md); CSP without `unsafe-inline` |
| CORS | Off; enabled per-origin only when needed |
| Errors | Generic message, correlation ID, no stack traces |
| Logging | Structured JSON, centralised, redaction filters on |
| Secrets | Secret store; no `.env` files in deployed environments |
| Dependencies | Lockfile committed, automated updates on, audit gate blocking |
| Runtime | Container, non-root, read-only root filesystem, no shell in the final image |
| Database | Dedicated least-privilege user, TLS, no `SUPER`/`DBA` grants |

---

## Prohibited practices

These are release blockers everywhere, at every tier.

**MUST NOT**

- Disable TLS certificate verification in any environment handling real data.
- Use `eval`, dynamic code construction, or deserialisation of untrusted data.
- Write custom cryptographic primitives or custom password hashing.
- Use MD5 or SHA-1 for signatures, integrity, or password storage.
- Use ECB mode, static IVs, or unauthenticated encryption.
- Store passwords reversibly, or send them to users in any form.
- Embed credentials in URLs, source code, container images, or client bundles.
- Expose admin interfaces, debug endpoints, profilers, or database consoles to untrusted networks.
- Disable or bypass a security pipeline gate to unblock a release.
- Use production data in development or demo environments without irreversible anonymisation.
- Grant wildcard privileges (`*`, `ALL PRIVILEGES`, `cluster-admin`) to application identities.
- Accept unsigned or unverified artefacts into a production deployment path.

---

## Threat modelling

**MUST**

- Write a threat model before implementation for Tier 1 and Tier 2 projects, using [templates/threat-model.md](templates/threat-model.md).
- Revisit it when a trust boundary, authentication model, data sensitivity level, or external integration changes.
- Turn identified threats into tracked issues with owners.

**SHOULD**

- Use STRIDE to decompose and a simple risk rating to prioritise.
- Re-review the model at least once a year.

---

## Who does what

| Role | Responsibility |
|---|---|
| **Contributor** | Implements to the standard, writes the tests that prove it, and raises an exception rather than deviating silently. |
| **Reviewer** | Blocks merges that violate a MUST, and reviews the security-relevant paths rather than only the diff. |
| **Project maintainer** | Owns the tier, threat model, exception list, and remediation deadlines for the project. |
| **Security reviewers** | Maintain this standard, review exception requests, and set the tooling baseline. |
| **Incident commander** | Runs a declared incident. See [INCIDENT-RESPONSE.md](INCIDENT-RESPONSE.md). |

Roles are hats, not job titles — on a small project one person may wear several. What matters is that each one is claimed by someone.

---

## Where the standard is enforced

1. **Pull request** — [CODE-REVIEW.md](CODE-REVIEW.md)
2. **Pipeline** — [DEPENDENCY-MANAGEMENT.md](DEPENDENCY-MANAGEMENT.md) and [examples/dependency-management.md](examples/dependency-management.md)
3. **Release** — [PRODUCTION-READINESS.md](PRODUCTION-READINESS.md)

If a requirement genuinely cannot be met, don't ignore it — file an exception under [COMPLIANCE.md](COMPLIANCE.md#exceptions) so it is visible, time-bound, and owned.
