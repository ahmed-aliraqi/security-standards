# Security Standards

<!-- nav:start -->
**Home** · [Standard](SECURITY-STANDARD.md) · [Checklist](SECURITY-CHECKLIST.md) · [Contributing](CONTRIBUTING.md)

<details>
<summary>All documents</summary>

<br>

**Foundations** — [Standard](SECURITY-STANDARD.md) · [Checklist](SECURITY-CHECKLIST.md) · [Lifecycle](SDLC.md) · [Code review](CODE-REVIEW.md) · [Release gate](PRODUCTION-READINESS.md) · [Compliance](COMPLIANCE.md) · [Glossary](GLOSSARY.md)

**Identity and access** — [Authentication](AUTHENTICATION.md) · [Authorization](AUTHORIZATION.md) · [Sessions](SESSION-MANAGEMENT.md) · [Passwords](PASSWORD-POLICY.md)

**Application security** — [Input validation](INPUT-VALIDATION.md) · [Injection](INJECTION.md) · [XSS](XSS.md) · [CSRF](CSRF.md) · [SSRF](SSRF.md) · [File uploads](FILE-UPLOADS.md) · [API security](API-SECURITY.md) · [Error handling](ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](ENCRYPTION.md) · [Secrets](SECRETS-MANAGEMENT.md) · [Database](DATABASE.md) · [Privacy](PRIVACY.md)

**Platform and operations** — [Security headers](SECURITY-HEADERS.md) · [CORS](CORS.md) · [Deployment](DEPLOYMENT.md) · [Logging](LOGGING.md) · [Monitoring](MONITORING.md) · [Incident response](INCIDENT-RESPONSE.md) · [Dependencies](DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](OWASP-TOP10.md) · [CWE mapping](CWE-MAPPING.md)

**Project** — [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

**Examples** — [Authentication](examples/authentication.md) · [Authorization](examples/authorization.md) · [Sessions](examples/session-management.md) · [Passwords](examples/password-policy.md) · [Input validation](examples/input-validation.md) · [Injection](examples/injection.md) · [XSS](examples/xss.md) · [CSRF](examples/csrf.md) · [SSRF](examples/ssrf.md) · [File uploads](examples/file-uploads.md) · [API security](examples/api-security.md) · [Error handling](examples/error-handling.md) · [Cryptography](examples/encryption.md) · [Secrets](examples/secrets-management.md) · [Database](examples/database.md) · [Security headers](examples/security-headers.md) · [CORS](examples/cors.md) · [Deployment](examples/deployment.md) · [Logging](examples/logging.md) · [Dependencies](examples/dependency-management.md)

</details>
<!-- nav:end -->

A practical, technology-agnostic security standard for building and running software — written as requirements you can review a pull request against, not as advice.

Every document states what MUST, SHOULD, and MUST NOT happen, gives each requirement a stable identifier, maps it to OWASP and CWE, and ends with a table describing how to verify it. Implementation examples cover Laravel, Nginx, Docker, and GitHub Actions.

[![Docs](https://github.com/ahmed-aliraqi/security-standards/actions/workflows/docs.yml/badge.svg)](https://github.com/ahmed-aliraqi/security-standards/actions/workflows/docs.yml)
[![Standard: OWASP-aligned](https://img.shields.io/badge/aligned-OWASP%20Top%2010%20%7C%20ASVS-blue)](OWASP-TOP10.md)
[![RFC 2119](https://img.shields.io/badge/language-RFC%202119-informational)](SECURITY-STANDARD.md#rfc-2119-keywords)
[![License: CC BY 4.0](https://img.shields.io/badge/license-CC%20BY%204.0-green)](LICENSE)

```bash
git clone https://github.com/ahmed-aliraqi/security-standards.git
```

---

## Start here

| If you are… | Read |
|---|---|
| Starting a new project | [SECURITY-STANDARD.md](SECURITY-STANDARD.md), then [SECURITY-CHECKLIST.md](SECURITY-CHECKLIST.md) |
| Building a feature | The document for that domain — [AUTHENTICATION.md](AUTHENTICATION.md), [FILE-UPLOADS.md](FILE-UPLOADS.md), … |
| Reviewing a pull request | [CODE-REVIEW.md](CODE-REVIEW.md) |
| Shipping to production | [PRODUCTION-READINESS.md](PRODUCTION-READINESS.md) |
| On call during an incident | [INCIDENT-RESPONSE.md](INCIDENT-RESPONSE.md) |
| Wiring up CI | [examples/dependency-management.md](examples/dependency-management.md) |
| Checking coverage against OWASP | [OWASP-TOP10.md](OWASP-TOP10.md), [CWE-MAPPING.md](CWE-MAPPING.md) |

New to the repository? [SECURITY-CHECKLIST.md](SECURITY-CHECKLIST.md) is the fastest way to see the whole surface in one page.

---

## Documents

### Foundations

| Document | What it covers |
|---|---|
| [SECURITY-STANDARD.md](SECURITY-STANDARD.md) | Principles, requirement model, tiers, baseline requirements |
| [SECURITY-CHECKLIST.md](SECURITY-CHECKLIST.md) | The whole standard condensed into a working checklist |
| [SDLC.md](SDLC.md) | Security work at each phase: design, build, review, test, release, run |
| [CODE-REVIEW.md](CODE-REVIEW.md) | What a reviewer checks before approving |
| [PRODUCTION-READINESS.md](PRODUCTION-READINESS.md) | The gate before a first or major release |
| [COMPLIANCE.md](COMPLIANCE.md) | Mapping to external frameworks, evidence, and exceptions |
| [GLOSSARY.md](GLOSSARY.md) | Terms used throughout, defined once |

### Identity and access

| Document | What it covers |
|---|---|
| [AUTHENTICATION.md](AUTHENTICATION.md) | Login, registration, MFA, reset, recovery, lockout, bot control |
| [AUTHORIZATION.md](AUTHORIZATION.md) | RBAC, policies, ownership, tenancy, least privilege, admin separation |
| [SESSION-MANAGEMENT.md](SESSION-MANAGEMENT.md) | Cookies, fixation, rotation, timeouts, revocation |
| [PASSWORD-POLICY.md](PASSWORD-POLICY.md) | Length, screening, hashing parameters, history, machine credentials |

### Application security

| Document | What it covers |
|---|---|
| [INPUT-VALIDATION.md](INPUT-VALIDATION.md) | Allow lists, canonicalisation, mass assignment, deserialisation, limits |
| [INJECTION.md](INJECTION.md) | SQL, NoSQL, OS command, LDAP, XPath, template, header, log injection |
| [XSS.md](XSS.md) | Stored, reflected, DOM, sanitisation, CSP, framing |
| [CSRF.md](CSRF.md) | Synchronizer tokens, double submit, origin checks, exclusions |
| [SSRF.md](SSRF.md) | URL validation, blocked ranges, DNS rebinding, XXE, egress control |
| [FILE-UPLOADS.md](FILE-UPLOADS.md) | Type validation, storage, scanning, metadata, safe serving |
| [API-SECURITY.md](API-SECURITY.md) | Tokens, JWT, OAuth, rate limits, pagination, GraphQL, webhooks |
| [ERROR-HANDLING.md](ERROR-HANDLING.md) | Production behaviour, generic messages, correlation IDs |

### Data and cryptography

| Document | What it covers |
|---|---|
| [ENCRYPTION.md](ENCRYPTION.md) | Approved algorithms, key lifecycle, TLS, randomness |
| [SECRETS-MANAGEMENT.md](SECRETS-MANAGEMENT.md) | Storage, injection, rotation, leak response |
| [DATABASE.md](DATABASE.md) | Privileges, query safety, row-level security, backups, auditing |
| [PRIVACY.md](PRIVACY.md) | Personal data, retention, deletion, export, subject requests |

### Platform and operations

| Document | What it covers |
|---|---|
| [SECURITY-HEADERS.md](SECURITY-HEADERS.md) | HTTPS, HSTS, CSP, framing, referrer, permissions, caching |
| [CORS.md](CORS.md) | Safe cross-origin configuration and the patterns to avoid |
| [DEPLOYMENT.md](DEPLOYMENT.md) | Hosts, SSH, containers, network, patching, backups |
| [LOGGING.md](LOGGING.md) | What to log, what never to log, retention, integrity |
| [MONITORING.md](MONITORING.md) | Detections, metrics, alerts, and what to do with them |
| [INCIDENT-RESPONSE.md](INCIDENT-RESPONSE.md) | Detect, contain, eradicate, recover, learn |
| [DEPENDENCY-MANAGEMENT.md](DEPENDENCY-MANAGEMENT.md) | SCA, SAST, DAST, secret scanning, SBOM, supply chain |

### Reference mappings

| Document | What it covers |
|---|---|
| [OWASP-TOP10.md](OWASP-TOP10.md) | Each OWASP Top 10 category mapped to the requirements that address it |
| [CWE-MAPPING.md](CWE-MAPPING.md) | CWE identifiers mapped to requirements and tests |

### Implementation examples

Each document has a matching example page — configuration, code, and the tests that prove each requirement. Examples are PHP/Laravel with the accompanying Nginx, Docker, and CI configuration; the patterns translate to any stack.

| Example | Covers |
|---|---|
| [examples/authentication.md](examples/authentication.md) | Login, registration, MFA, reset, lockout, device management |
| [examples/authorization.md](examples/authorization.md) | Policies, tenant scoping, admin separation, impersonation |
| [examples/session-management.md](examples/session-management.md) | Cookies, timeouts, rotation, revocation |
| [examples/password-policy.md](examples/password-policy.md) | Hashing parameters, breach screening, history |
| [examples/input-validation.md](examples/input-validation.md) | Form requests, mass assignment, limits, deserialisation |
| [examples/injection.md](examples/injection.md) | Parameterised queries, commands, LDAP, templates |
| [examples/xss.md](examples/xss.md) | Output encoding, sanitisation, CSP, Trusted Types |
| [examples/csrf.md](examples/csrf.md) | Tokens, origin checks, webhook verification |
| [examples/ssrf.md](examples/ssrf.md) | Safe fetcher, XXE, egress restriction |
| [examples/file-uploads.md](examples/file-uploads.md) | Type validation, storage, scanning, safe serving |
| [examples/api-security.md](examples/api-security.md) | Tokens, JWT, rate limits, pagination, webhooks |
| [examples/encryption.md](examples/encryption.md) | Field encryption, key management, blind indexes |
| [examples/secrets-management.md](examples/secrets-management.md) | Secret store, redaction, rotation, leak response |
| [examples/database.md](examples/database.md) | Grants, TLS, row-level security, backups |
| [examples/logging.md](examples/logging.md) | Event taxonomy, redaction, correlation |
| [examples/error-handling.md](examples/error-handling.md) | Handlers, fail-closed patterns, circuit breakers |
| [examples/security-headers.md](examples/security-headers.md) | Header middleware, CSP rollout, caching |
| [examples/cors.md](examples/cors.md) | Origin allow lists, preflight, WebSockets |
| [examples/deployment.md](examples/deployment.md) | Dockerfile, Compose, Nginx, TLS, SSH, backups |
| [examples/dependency-management.md](examples/dependency-management.md) | CI pipeline, scanning gates, signing, Dependabot |

### Templates

| Template | Use it for |
|---|---|
| [templates/threat-model.md](templates/threat-model.md) | Threat modelling a feature or service |
| [templates/security-exception.md](templates/security-exception.md) | Requesting a time-bound deviation |
| [templates/incident-report.md](templates/incident-report.md) | Recording an incident as it unfolds |
| [templates/postmortem.md](templates/postmortem.md) | Blameless review afterwards |
| [.github/PULL_REQUEST_TEMPLATE.md](.github/PULL_REQUEST_TEMPLATE.md) | The security section of a pull request |

---

## Repository layout

```
.
├── SECURITY-STANDARD.md        Core: principles, tiers, baseline requirements
├── SECURITY-CHECKLIST.md       The whole standard on one page
├── <DOMAIN>.md                 One document per security domain
├── OWASP-TOP10.md              Coverage mapping
├── CWE-MAPPING.md              Weakness mapping
├── examples/                   One worked example per document
├── templates/                  Threat model, exception, incident, postmortem
├── assets/                     Diagrams (Mermaid preferred — see assets/README.md)
└── .github/                    PR template, issue templates, CI, CODEOWNERS
```

Every domain document follows the same shape: a short introduction, **Purpose**, **Scope**, the requirements grouped by topic, a **Verification** table, and a link to its example page.

---

## How requirements are written

Requirements use [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) keywords and carry a stable identifier:

```md
**MUST**

- `AUTH-005` Regenerate the session identifier on every successful authentication.
- `AUTH-006` Rate limit every authentication endpoint by both identifier and source address.

**MUST NOT**

- `AUTH-010` Reveal whether an account, email address, or phone number exists.
```

- **MUST / MUST NOT** — required; a violation blocks release.
- **SHOULD / SHOULD NOT** — strong recommendation; deviating needs a written reason.
- **MAY** — optional.

Identifiers such as `AUTH-005` are stable and never reused, so you can cite them in code comments, issues, and test names. Full details in [SECURITY-STANDARD.md](SECURITY-STANDARD.md#how-to-read-the-requirements).

---

## Adopting the standard

1. Link this standard from your project README and record your [tier](SECURITY-STANDARD.md#project-tiers):

   ```md
   Security: this project follows [ahmed-aliraqi/security-standards](https://github.com/ahmed-aliraqi/security-standards) — Tier 2.
   ```

2. Threat model the system with [templates/threat-model.md](templates/threat-model.md) before you build.
3. Copy the pipeline from [examples/dependency-management.md](examples/dependency-management.md) — SAST, dependency audit, secret scanning, container scanning.
4. Adopt [.github/PULL_REQUEST_TEMPLATE.md](.github/PULL_REQUEST_TEMPLATE.md) and [CODE-REVIEW.md](CODE-REVIEW.md) for reviews.
5. Work through [PRODUCTION-READINESS.md](PRODUCTION-READINESS.md) before the first production deployment.

Adopting everything at once is unrealistic for an existing codebase. A workable order: secrets and dependencies first (cheap, high value), then authentication and access control, then headers and transport, then logging and monitoring.

Can't meet a requirement? Don't quietly skip it — record it with [templates/security-exception.md](templates/security-exception.md) so it stays visible and time-bound.

---

## Contributing

Improvements are welcome — clarifications, new examples, corrections, and requirements we have missed. Open an [issue](https://github.com/ahmed-aliraqi/security-standards/issues) or a [pull request](https://github.com/ahmed-aliraqi/security-standards/pulls), and read [CONTRIBUTING.md](CONTRIBUTING.md) first; it covers the document format, how requirement identifiers are allocated, and what a change to a normative requirement needs.

Good first contributions:

- Add an implementation example for a stack that is not covered yet.
- Improve a verification table with a concrete test.
- Fix an outdated parameter, algorithm, or default.

## Reporting a vulnerability

If you find a vulnerability in a project that uses this standard, follow that project's own policy. For a problem in this repository — a requirement that is wrong or unsafe, or an insecure code sample — use [private vulnerability reporting](https://github.com/ahmed-aliraqi/security-standards/security/advisories/new) and see [SECURITY.md](SECURITY.md). Please do not use public issues for vulnerability reports.

## License

Documentation is licensed under [CC BY 4.0](LICENSE). Code samples are released under the MIT license — see [LICENSE-CODE](LICENSE-CODE). Use them, adapt them, ship them.
