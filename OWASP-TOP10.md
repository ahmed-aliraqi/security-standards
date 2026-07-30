# OWASP Top 10 Mapping

<!-- nav:start -->
[Home](README.md) › Reference › **OWASP Top 10**

<details>
<summary>All documents</summary>

<br>

**Foundations** — [Standard](SECURITY-STANDARD.md) · [Checklist](SECURITY-CHECKLIST.md) · [Lifecycle](SDLC.md) · [Code review](CODE-REVIEW.md) · [Release gate](PRODUCTION-READINESS.md) · [Compliance](COMPLIANCE.md) · [Glossary](GLOSSARY.md)

**Identity and access** — [Authentication](AUTHENTICATION.md) · [Authorization](AUTHORIZATION.md) · [Sessions](SESSION-MANAGEMENT.md) · [Passwords](PASSWORD-POLICY.md)

**Application security** — [Input validation](INPUT-VALIDATION.md) · [Injection](INJECTION.md) · [XSS](XSS.md) · [CSRF](CSRF.md) · [SSRF](SSRF.md) · [File uploads](FILE-UPLOADS.md) · [API security](API-SECURITY.md) · [Error handling](ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](ENCRYPTION.md) · [Secrets](SECRETS-MANAGEMENT.md) · [Database](DATABASE.md) · [Privacy](PRIVACY.md)

**Platform and operations** — [Security headers](SECURITY-HEADERS.md) · [CORS](CORS.md) · [Deployment](DEPLOYMENT.md) · [Logging](LOGGING.md) · [Monitoring](MONITORING.md) · [Incident response](INCIDENT-RESPONSE.md) · [Dependencies](DEPENDENCY-MANAGEMENT.md)

**Reference** — **OWASP Top 10** · [CWE mapping](CWE-MAPPING.md)

**Project** — [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

**Examples** — [Authentication](examples/authentication.md) · [Authorization](examples/authorization.md) · [Sessions](examples/session-management.md) · [Passwords](examples/password-policy.md) · [Input validation](examples/input-validation.md) · [Injection](examples/injection.md) · [XSS](examples/xss.md) · [CSRF](examples/csrf.md) · [SSRF](examples/ssrf.md) · [File uploads](examples/file-uploads.md) · [API security](examples/api-security.md) · [Error handling](examples/error-handling.md) · [Cryptography](examples/encryption.md) · [Secrets](examples/secrets-management.md) · [Database](examples/database.md) · [Security headers](examples/security-headers.md) · [CORS](examples/cors.md) · [Deployment](examples/deployment.md) · [Logging](examples/logging.md) · [Dependencies](examples/dependency-management.md)

</details>
<!-- nav:end -->

The OWASP Top 10 is the common vocabulary for application risk. This document maps each 2021 category to the requirements in this repository that address it, plus the API Security Top 10 for service-oriented systems.

## Purpose

- Show where each OWASP category is covered, and by which requirements.
- Give reviewers and auditors a single page to check coverage from.
- Make gaps visible rather than assumed.

## Scope

OWASP Top 10 (2021) and OWASP API Security Top 10 (2023).

- **Related:** [CWE-MAPPING.md](CWE-MAPPING.md) · [COMPLIANCE.md](COMPLIANCE.md) · [SECURITY-CHECKLIST.md](SECURITY-CHECKLIST.md)

---

## Coverage summary

| Category | Primary documents | Key requirements |
|---|---|---|
| A01 Broken Access Control | [AUTHORIZATION.md](AUTHORIZATION.md), [CSRF.md](CSRF.md), [FILE-UPLOADS.md](FILE-UPLOADS.md) | `AUTHZ-001`–`AUTHZ-184`, `CSRF-001`–`CSRF-152` |
| A02 Cryptographic Failures | [ENCRYPTION.md](ENCRYPTION.md), [PASSWORD-POLICY.md](PASSWORD-POLICY.md), [SECURITY-HEADERS.md](SECURITY-HEADERS.md) | `CRY-001`–`CRY-193`, `PWD-040`–`PWD-056` |
| A03 Injection | [INJECTION.md](INJECTION.md), [XSS.md](XSS.md), [INPUT-VALIDATION.md](INPUT-VALIDATION.md) | `INJ-001`–`INJ-184`, `XSS-001`–`XSS-133` |
| A04 Insecure Design | [SECURITY-STANDARD.md](SECURITY-STANDARD.md), [SDLC.md](SDLC.md) | `STD-001`–`STD-010`, `SDLC-020`–`SDLC-027` |
| A05 Security Misconfiguration | [SECURITY-HEADERS.md](SECURITY-HEADERS.md), [DEPLOYMENT.md](DEPLOYMENT.md), [ERROR-HANDLING.md](ERROR-HANDLING.md), [CORS.md](CORS.md) | `HDR-001`–`HDR-195`, `DEP-030`–`DEP-135` |
| A06 Vulnerable and Outdated Components | [DEPENDENCY-MANAGEMENT.md](DEPENDENCY-MANAGEMENT.md) | `DEPS-001`–`DEPS-162` |
| A07 Identification and Authentication Failures | [AUTHENTICATION.md](AUTHENTICATION.md), [SESSION-MANAGEMENT.md](SESSION-MANAGEMENT.md), [PASSWORD-POLICY.md](PASSWORD-POLICY.md) | `AUTH-001`–`AUTH-265`, `SESS-001`–`SESS-163` |
| A08 Software and Data Integrity Failures | [DEPENDENCY-MANAGEMENT.md](DEPENDENCY-MANAGEMENT.md), [INPUT-VALIDATION.md](INPUT-VALIDATION.md), [DEPLOYMENT.md](DEPLOYMENT.md) | `DEPS-110`–`DEPS-143`, `VAL-130`–`VAL-137` |
| A09 Security Logging and Monitoring Failures | [LOGGING.md](LOGGING.md), [MONITORING.md](MONITORING.md), [INCIDENT-RESPONSE.md](INCIDENT-RESPONSE.md) | `LOG-001`–`LOG-132`, `MON-001`–`MON-114` |
| A10 Server-Side Request Forgery | [SSRF.md](SSRF.md) | `SSRF-001`–`SSRF-114` |

---

## A01:2021 — Broken Access Control

**What goes wrong:** URL or identifier tampering reaching another user's data, missing checks on APIs and background jobs, privilege escalation through mass assignment, CORS misconfiguration, and force-browsing to admin pages.

| Control | Requirements |
|---|---|
| Deny by default | `AUTHZ-001` |
| Server-side enforcement at the access point | `AUTHZ-002`, `AUTHZ-003` |
| Query-level scoping (prevents IDOR) | `AUTHZ-040`, `AUTHZ-044` |
| Every identifier authorised, including batch and nested | `AUTHZ-041`, `AUTHZ-042` |
| Tenant isolation at the data layer | `AUTHZ-060`–`AUTHZ-065`, `DB-110`–`DB-113` |
| Field-level authorization / mass assignment | `AUTHZ-162`, `AUTHZ-163`, `VAL-090`–`VAL-095` |
| CSRF protection | `CSRF-001`–`CSRF-010` |
| CORS restriction | `CORS-001`–`CORS-017` |
| File access authorization | `UPL-180`, `UPL-186` |
| Denial logging and alerting | `AUTHZ-008`, `MON-001` |

**Verify:** cross-owner and cross-tenant tests for every resource ([AUTHORIZATION.md](AUTHORIZATION.md#mandatory-test-matrix)).

---

## A02:2021 — Cryptographic Failures

**What goes wrong:** data in transit without TLS, weak or homemade cryptography, fast hashes for passwords, hard-coded keys, unauthenticated encryption modes.

| Control | Requirements |
|---|---|
| Approved algorithms only | `CRY-001`, `CRY-013` |
| Authenticated encryption | `CRY-003`, `CRY-015` |
| TLS 1.2+ with forward secrecy | `CRY-060`–`CRY-067`, `HDR-020`–`HDR-045` |
| Password hashing | `PWD-040`–`PWD-056` |
| Key management and rotation | `CRY-090`–`CRY-112`, `SECR-070`–`SECR-075` |
| Encryption at rest, including field level | `CRY-040`–`CRY-047`, `DB-130`–`DB-135` |
| CSPRNG for all security values | `CRY-150`–`CRY-154` |
| Data sensitivity classification | [SECURITY-STANDARD.md](SECURITY-STANDARD.md#data-sensitivity-levels) |

---

## A03:2021 — Injection

**What goes wrong:** SQL and NoSQL injection, command injection, XSS in all three variants, template injection, and log or header injection.

| Control | Requirements |
|---|---|
| Parameterisation everywhere | `INJ-001`, `INJ-020`–`INJ-031` |
| NoSQL type enforcement | `INJ-040`–`INJ-045` |
| Argument arrays for commands | `INJ-060`–`INJ-068` |
| LDAP and XPath escaping/binding | `INJ-080`–`INJ-104` |
| Templates never built from input | `INJ-120`–`INJ-126` |
| Header, log, and redirect handling | `INJ-160`–`INJ-184` |
| Contextual output encoding | `XSS-001`, `XSS-020`+ |
| HTML sanitisation | `XSS-090`–`XSS-099` |
| Content Security Policy | `XSS-110`–`XSS-118`, `HDR-060`–`HDR-071` |
| Input validation as defence in depth | `VAL-001`–`VAL-010` |

---

## A04:2021 — Insecure Design

**What goes wrong:** missing threat modelling, no rate limiting on expensive operations, business logic that trusts the client, and features whose abuse cases were never considered.

| Control | Requirements |
|---|---|
| Security principles as design constraints | `STD-001`–`STD-010` |
| Threat modelling before implementation | `SDLC-020`–`SDLC-027`, [templates/threat-model.md](templates/threat-model.md) |
| Server-authoritative business values | `VAL-072`, `VAL-075` |
| State machine validation | `VAL-071` |
| Rate limiting and quotas | `API-200`–`API-208` |
| Resource limits | `VAL-110`–`VAL-114` |
| Secure defaults for new projects | [SECURITY-STANDARD.md](SECURITY-STANDARD.md#secure-defaults-for-a-new-project) |
| Reuse of reviewed components | `SDLC-024`, `SDLC-026` |

---

## A05:2021 — Security Misconfiguration

**What goes wrong:** debug mode in production, default credentials, missing headers, verbose errors, over-permissive cloud policies, and unnecessary features left enabled.

| Control | Requirements |
|---|---|
| Full security header set | `HDR-001`–`HDR-195` |
| CORS configuration | `CORS-001`–`CORS-074` |
| Debug off, generic errors | `ERR-011`, `ERR-030`–`ERR-032` |
| Information disclosure removal | `ERR-070`–`ERR-077` |
| Host and container hardening | `DEP-030`–`DEP-041`, `DEP-120`–`DEP-135` |
| Network exposure control | `DEP-080`–`DEP-088` |
| No default accounts | `AUTH-014`, `DEP-040` |
| Infrastructure as code and drift detection | `DEP-001`, `DEP-013` |
| Database and cache configuration | `DB-001`–`DB-011`, `DB-230`–`DB-238` |

---

## A06:2021 — Vulnerable and Outdated Components

**What goes wrong:** unpatched dependencies, unmaintained packages, unknown transitive trees, unpinned build tooling.

| Control | Requirements |
|---|---|
| Lockfiles and reproducible installs | `DEPS-001`, `DEPS-012` |
| Blocking audit gates | `DEPS-002`, `DEPS-030` |
| Patching within SLA | `DEPS-007`, `DEPS-090`–`DEPS-095` |
| Automated updates | `DEPS-070`–`DEPS-075` |
| SBOM | `DEPS-140`–`DEPS-143` |
| Dependency review before adoption | `DEPS-050`–`DEPS-055` |
| Base image and OS patching | `DEP-220`–`DEP-225` |

---

## A07:2021 — Identification and Authentication Failures

**What goes wrong:** credential stuffing, weak password rules, user enumeration, broken reset flows, sessions that never expire or never rotate.

| Control | Requirements |
|---|---|
| Generic errors, no enumeration | `AUTH-003`, `AUTH-010`, `AUTH-022`, `AUTH-042` |
| Rate limiting, throttling, lockout | `AUTH-006`, `AUTH-140`–`AUTH-148` |
| MFA | `AUTH-080`–`AUTH-096` |
| Breached credential screening | `PWD-060`–`PWD-064`, `AUTH-160`–`AUTH-165` |
| Password storage | `PWD-040`–`PWD-056` |
| Reset and recovery | `AUTH-100`–`AUTH-126` |
| Session identifiers, rotation, timeouts | `SESS-001`–`SESS-085` |
| Session revocation | `SESS-104`, `SESS-105`, `API-145` |

---

## A08:2021 — Software and Data Integrity Failures

**What goes wrong:** unsigned artefacts, compromised CI, insecure deserialisation, auto-update without verification, dependency confusion.

| Control | Requirements |
|---|---|
| No native deserialisation of untrusted data | `VAL-130`–`VAL-137` |
| Artefact signing and verification | `DEPS-113`, `DEP-128` |
| Build provenance | `DEPS-114` |
| Pinned actions and tooling | `DEPS-010`, `DEPS-111` |
| Pipeline access control | `DEP-170`–`DEP-180` |
| Dependency confusion prevention | `DEPS-117` |
| Integrity verification before use | `CRY-132`, `CRY-134` |

---

## A09:2021 — Security Logging and Monitoring Failures

**What goes wrong:** events not logged, logs not centralised, alerts nobody receives, retention too short to investigate, secrets leaked into logs.

| Control | Requirements |
|---|---|
| Required event coverage | [LOGGING.md](LOGGING.md#events-that-must-be-logged) |
| Structured logs with correlation | `LOG-001`–`LOG-003` |
| Centralised, tamper-resistant storage | `LOG-004`, `LOG-090`–`LOG-094` |
| Prohibited fields and redaction | `LOG-011`, `LOG-050`–`LOG-055` |
| Detections | `MON-001`, [MONITORING.md](MONITORING.md#required-detections) |
| Alert routing and response | `MON-002`–`MON-004`, `MON-030`–`MON-032` |
| Retention | `LOG-130`–`LOG-132` |
| Incident response | `IR-001`–`IR-214` |

---

## A10:2021 — Server-Side Request Forgery

**What goes wrong:** user-supplied URLs fetched by the server, reaching metadata endpoints, internal services, and localhost.

| Control | Requirements |
|---|---|
| Ordered validation procedure | [SSRF.md](SSRF.md#validation-procedure) |
| Scheme and host allow lists | `SSRF-002`, `SSRF-003` |
| Address range blocking (v4 and v6) | `SSRF-004`, [Blocked ranges](SSRF.md#blocked-address-ranges) |
| DNS rebinding protection | `SSRF-005`, `SSRF-040`–`SSRF-043` |
| Redirect handling | `SSRF-006` |
| Egress restriction | `SSRF-009`–`SSRF-010`, `SSRF-110`–`SSRF-114` |
| Metadata service protection | `DEP-150`–`DEP-154` |
| XXE prevention | `SSRF-090`–`SSRF-092` |

---

## OWASP API Security Top 10 (2023)

| Category | Requirements |
|---|---|
| API1 Broken Object Level Authorization | `AUTHZ-040`–`AUTHZ-047`, `API-090` |
| API2 Broken Authentication | `AUTH-001`–`AUTH-032`, `API-030`–`API-055` |
| API3 Broken Object Property Level Authorization | `AUTHZ-162`, `AUTHZ-163`, `API-091`, `API-240`–`API-246` |
| API4 Unrestricted Resource Consumption | `API-200`–`API-208`, `VAL-110`–`VAL-114` |
| API5 Broken Function Level Authorization | `AUTHZ-002`, `API-094`, `AUTHZ-100`–`AUTHZ-108` |
| API6 Unrestricted Access to Sensitive Business Flows | `VAL-070`–`VAL-075`, `API-205`, `AUTH-162` |
| API7 Server Side Request Forgery | `SSRF-001`–`SSRF-114` |
| API8 Security Misconfiguration | `HDR-001`+, `CORS-001`+, `DEP-030`+ |
| API9 Improper Inventory Management | `API-008`, `API-009`, `API-260`–`API-265` |
| API10 Unsafe Consumption of APIs | `SSRF-001`, `VAL-003`, `API-300`–`API-325` |

---

## OWASP ASVS

This standard is broadly aligned with OWASP ASVS. As a rough guide:

| ASVS level | Comparable tier here |
|---|---|
| Level 1 (opportunistic) | Tier 3 baseline |
| Level 2 (standard) | Tier 2 |
| Level 3 (advanced) | Tier 1 |

Where ASVS is more specific — cryptographic verification requirements, for example — treat ASVS as the more detailed reference and this repository as the operational standard.

---

## Using this mapping

- **Reviewing a change:** find the categories it touches and check the linked requirements.
- **Assessing an existing system:** work down the summary table and record where coverage is missing.
- **Reporting:** cite the category *and* the requirement identifier, so remediation has a precise target.
