# CWE Mapping

<!-- nav:start -->
[Home](README.md) › Reference › **CWE mapping**

<details>
<summary>All documents</summary>

<br>

**Foundations** — [Standard](SECURITY-STANDARD.md) · [Checklist](SECURITY-CHECKLIST.md) · [Lifecycle](SDLC.md) · [Code review](CODE-REVIEW.md) · [Release gate](PRODUCTION-READINESS.md) · [Compliance](COMPLIANCE.md) · [Glossary](GLOSSARY.md)

**Identity and access** — [Authentication](AUTHENTICATION.md) · [Authorization](AUTHORIZATION.md) · [Sessions](SESSION-MANAGEMENT.md) · [Passwords](PASSWORD-POLICY.md)

**Application security** — [Input validation](INPUT-VALIDATION.md) · [Injection](INJECTION.md) · [XSS](XSS.md) · [CSRF](CSRF.md) · [SSRF](SSRF.md) · [File uploads](FILE-UPLOADS.md) · [API security](API-SECURITY.md) · [Error handling](ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](ENCRYPTION.md) · [Secrets](SECRETS-MANAGEMENT.md) · [Database](DATABASE.md) · [Privacy](PRIVACY.md)

**Platform and operations** — [Security headers](SECURITY-HEADERS.md) · [CORS](CORS.md) · [Deployment](DEPLOYMENT.md) · [Logging](LOGGING.md) · [Monitoring](MONITORING.md) · [Incident response](INCIDENT-RESPONSE.md) · [Dependencies](DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](OWASP-TOP10.md) · **CWE mapping**

**Project** — [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

**Examples** — [Authentication](examples/authentication.md) · [Authorization](examples/authorization.md) · [Sessions](examples/session-management.md) · [Passwords](examples/password-policy.md) · [Input validation](examples/input-validation.md) · [Injection](examples/injection.md) · [XSS](examples/xss.md) · [CSRF](examples/csrf.md) · [SSRF](examples/ssrf.md) · [File uploads](examples/file-uploads.md) · [API security](examples/api-security.md) · [Error handling](examples/error-handling.md) · [Cryptography](examples/encryption.md) · [Secrets](examples/secrets-management.md) · [Database](examples/database.md) · [Security headers](examples/security-headers.md) · [CORS](examples/cors.md) · [Deployment](examples/deployment.md) · [Logging](examples/logging.md) · [Dependencies](examples/dependency-management.md)

</details>
<!-- nav:end -->

CWE identifiers name weaknesses precisely — more precisely than "broken access control" or "injection". Use them when filing findings, writing tests, and comparing scanner output, so everyone is talking about the same defect.

## Purpose

- Map each relevant CWE to the requirements that prevent it.
- Give scanner findings a route to the right requirement and fix.
- Support consistent vulnerability classification across projects.

## Scope

The CWEs most commonly seen in web applications, APIs, and their infrastructure, including the CWE Top 25.

- **Related:** [OWASP-TOP10.md](OWASP-TOP10.md) · [COMPLIANCE.md](COMPLIANCE.md)

---

## Access control

| CWE | Weakness | Requirements |
|---|---|---|
| CWE-284 | Improper Access Control | `AUTHZ-001`–`AUTHZ-014` |
| CWE-285 | Improper Authorization | `AUTHZ-002`, `AUTHZ-003` |
| CWE-639 | Authorization Bypass Through User-Controlled Key (IDOR) | `AUTHZ-040`–`AUTHZ-047` |
| CWE-862 | Missing Authorization | `AUTHZ-002`, `API-001`, `API-002` |
| CWE-863 | Incorrect Authorization | `AUTHZ-021`, `AUTHZ-161` |
| CWE-269 | Improper Privilege Management | `AUTHZ-080`–`AUTHZ-087` |
| CWE-732 | Incorrect Permission Assignment for Critical Resource | `UPL-146`, `DEP-003`, `DB-050` |
| CWE-1220 | Insufficient Granularity of Access Control | `AUTHZ-020`, `AUTHZ-162` |
| CWE-566 | Authorization Bypass Through User-Controlled SQL Primary Key | `AUTHZ-040`, `INJ-020` |
| CWE-425 | Direct Request (Forced Browsing) | `AUTHZ-002`, `AUTHZ-011` |

## Authentication and session

| CWE | Weakness | Requirements |
|---|---|---|
| CWE-287 | Improper Authentication | `AUTH-001`–`AUTH-016` |
| CWE-306 | Missing Authentication for Critical Function | `AUTH-001`, `API-001`, `DB-003` |
| CWE-307 | Improper Restriction of Excessive Authentication Attempts | `AUTH-006`, `AUTH-140`–`AUTH-148` |
| CWE-521 | Weak Password Requirements | `PWD-001`–`PWD-007` |
| CWE-522 | Insufficiently Protected Credentials | `PWD-040`, `SECR-001` |
| CWE-620 | Unverified Password Change | `PWD-070`, `PWD-071` |
| CWE-640 | Weak Password Recovery Mechanism | `AUTH-100`–`AUTH-126` |
| CWE-798 | Use of Hard-coded Credentials | `AUTH-014`, `SECR-011`, `CRY-016` |
| CWE-384 | Session Fixation | `SESS-040`–`SESS-045` |
| CWE-613 | Insufficient Session Expiration | `SESS-080`–`SESS-085` |
| CWE-614 | Sensitive Cookie Without `Secure` | `SESS-020` |
| CWE-1004 | Sensitive Cookie Without `HttpOnly` | `SESS-021` |
| CWE-1275 | Sensitive Cookie with Improper `SameSite` | `SESS-022`, `CSRF-002` |
| CWE-539 | Use of Persistent Cookies Containing Sensitive Information | `SESS-028`, `AUTH-227` |
| CWE-565 | Reliance on Cookies Without Validation | `AUTH-015`, `SESS-004` |
| CWE-303 | Incorrect Implementation of Authentication Algorithm | `AUTH-016`, `API-110` |
| CWE-294 | Authentication Bypass by Capture-Replay | `AUTH-085`, `API-301` |

## Injection

| CWE | Weakness | Requirements |
|---|---|---|
| CWE-89 | SQL Injection | `INJ-020`–`INJ-031` |
| CWE-943 | Improper Neutralization in Data Query Logic (NoSQL) | `INJ-040`–`INJ-045` |
| CWE-78 | OS Command Injection | `INJ-060`–`INJ-068` |
| CWE-77 | Command Injection | `INJ-060`–`INJ-068` |
| CWE-90 | LDAP Injection | `INJ-080`–`INJ-086` |
| CWE-643 | XPath Injection | `INJ-100`–`INJ-104` |
| CWE-652 | XQuery Injection | `INJ-100`–`INJ-104` |
| CWE-1336 | Server-Side Template Injection | `INJ-120`–`INJ-126` |
| CWE-917 | Expression Language Injection | `INJ-140`–`INJ-143` |
| CWE-93 | CRLF Injection | `INJ-160`–`INJ-165` |
| CWE-117 | Improper Output Neutralization for Logs | `LOG-110`–`LOG-114` |
| CWE-95 | Eval Injection | `INJ-010`, `XSS-076` |
| CWE-1236 | Formula Injection in CSV | `XSS-036`, `XSS-037` |

## Cross-site scripting and client side

| CWE | Weakness | Requirements |
|---|---|---|
| CWE-79 | Cross-site Scripting | `XSS-001`–`XSS-013` |
| CWE-80 | Improper Neutralization of Script-Related HTML Tags | `XSS-090`–`XSS-099` |
| CWE-83 | Improper Neutralization of Script in Attributes | `XSS-020`+ (context table) |
| CWE-116 | Improper Encoding or Escaping of Output | `XSS-001`, `XSS-002` |
| CWE-1021 | Improper Restriction of Rendered UI Layers (clickjacking) | `XSS-130`–`XSS-133`, `HDR-090`–`HDR-094` |
| CWE-346 | Origin Validation Error | `CSRF-090`–`CSRF-095`, `XSS-072`, `CORS-013` |
| CWE-942 | Permissive Cross-domain Policy | `CORS-011`–`CORS-017` |
| CWE-1385 | Missing Origin Validation in WebSockets | `CORS-071` |

## Request forgery

| CWE | Weakness | Requirements |
|---|---|---|
| CWE-352 | Cross-Site Request Forgery | `CSRF-001`–`CSRF-152` |
| CWE-918 | Server-Side Request Forgery | `SSRF-001`–`SSRF-114` |
| CWE-601 | Open Redirect | `INJ-180`–`INJ-184` |
| CWE-441 | Unintended Proxy or Intermediary | `SSRF-001`, `DEP-102` |

## Input validation and data handling

| CWE | Weakness | Requirements |
|---|---|---|
| CWE-20 | Improper Input Validation | `VAL-001`–`VAL-015` |
| CWE-1286 | Improper Validation of Syntactic Correctness | `VAL-030`–`VAL-037` |
| CWE-172 | Encoding Error | `VAL-050`–`VAL-059` |
| CWE-176 | Improper Handling of Unicode Encoding | `VAL-051`, `VAL-055` |
| CWE-179 | Incorrect Behavior Order: Early Validation | `VAL-013`, `VAL-058` |
| CWE-502 | Deserialization of Untrusted Data | `VAL-130`–`VAL-137` |
| CWE-915 | Improperly Controlled Modification of Object Attributes (mass assignment) | `VAL-090`–`VAL-095` |
| CWE-611 | XML External Entity Reference | `SSRF-090`–`SSRF-092`, `VAL-133` |
| CWE-776 | XML Entity Expansion | `SSRF-092`, `VAL-132` |
| CWE-1333 | Inefficient Regular Expression Complexity (ReDoS) | `VAL-035`–`VAL-037` |
| CWE-409 | Improper Handling of Highly Compressed Data | `VAL-112`, `UPL-034` |

## Path and file

| CWE | Weakness | Requirements |
|---|---|---|
| CWE-22 | Path Traversal | `VAL-054`, `UPL-083`, `UPL-084` |
| CWE-23 | Relative Path Traversal | `UPL-084` |
| CWE-73 | External Control of File Name or Path | `UPL-005`, `UPL-086` |
| CWE-434 | Unrestricted Upload of File with Dangerous Type | `UPL-003`, `UPL-050`–`UPL-059` |
| CWE-646 | Reliance on File Name or Extension of Externally-Supplied File | `UPL-057`, `UPL-058` |
| CWE-616 | Incomplete Identification of Uploaded File Variables | `UPL-051`–`UPL-053` |
| CWE-538 | Insertion of Sensitive Information into an Externally-Accessible File | `UPL-006`, `UPL-140` |
| CWE-548 | Exposure of Information Through Directory Listing | `ERR-073`, `UPL-201` |

## Cryptography

| CWE | Weakness | Requirements |
|---|---|---|
| CWE-327 | Use of a Broken or Risky Cryptographic Algorithm | `CRY-001`, `CRY-013` |
| CWE-326 | Inadequate Encryption Strength | `CRY-001`, [algorithms](ENCRYPTION.md#approved-algorithms) |
| CWE-328 | Use of Weak Hash | `PWD-048`, `CRY-013` |
| CWE-916 | Use of Password Hash With Insufficient Computational Effort | `PWD-040`–`PWD-045` |
| CWE-759 | Use of a One-Way Hash without a Salt | `PWD-041` |
| CWE-760 | Use of a One-Way Hash with a Predictable Salt | `PWD-041`, `PWD-049` |
| CWE-330 | Use of Insufficiently Random Values | `CRY-150`–`CRY-154` |
| CWE-338 | Use of Cryptographically Weak PRNG | `CRY-154` |
| CWE-311 | Missing Encryption of Sensitive Data | `CRY-008`, `CRY-040` |
| CWE-319 | Cleartext Transmission of Sensitive Information | `CRY-060`, `HDR-020` |
| CWE-312 | Cleartext Storage of Sensitive Information | `CRY-040`, `SECR-016` |
| CWE-321 | Use of Hard-coded Cryptographic Key | `CRY-016` |
| CWE-323 | Reusing a Nonce with a Key | `CRY-014` |
| CWE-347 | Improper Verification of Cryptographic Signature | `API-110`–`API-122`, `CRY-132` |
| CWE-295 | Improper Certificate Validation | `CRY-061`, `CRY-068`, `DB-212` |
| CWE-296 | Improper Following of Certificate Chain of Trust | `CRY-061` |
| CWE-757 | Selection of Less-Secure Algorithm During Negotiation | `CRY-062`, `HDR-023` |

## Information disclosure

| CWE | Weakness | Requirements |
|---|---|---|
| CWE-200 | Exposure of Sensitive Information | `ERR-070`–`ERR-077`, `API-240`–`API-246` |
| CWE-209 | Generation of Error Message Containing Sensitive Information | `ERR-001`, `ERR-010` |
| CWE-532 | Insertion of Sensitive Information into Log File | `LOG-011`, `LOG-050`–`LOG-055` |
| CWE-540 | Inclusion of Sensitive Information in Source Code | `SECR-011`, `SECR-013` |
| CWE-598 | Use of GET Request Method With Sensitive Query Strings | `AUTH-011`, `SESS-145` |
| CWE-524 | Use of Cache Containing Sensitive Information | `HDR-190`–`HDR-195` |
| CWE-359 | Exposure of Private Personal Information | `PRIV-001`–`PRIV-016` |
| CWE-212 | Improper Removal of Sensitive Information Before Storage or Transfer | `UPL-100`–`UPL-103`, `PRIV-131` |
| CWE-203 | Observable Discrepancy (enumeration) | `AUTH-023`, `AUTH-028`, `ERR-071` |
| CWE-208 | Observable Timing Discrepancy | `AUTH-004`, `CRY-007` |

## Configuration and operations

| CWE | Weakness | Requirements |
|---|---|---|
| CWE-16 | Configuration | `DEP-030`–`DEP-041`, `HDR-001` |
| CWE-1188 | Insecure Default Initialization of Resource | `STD-001`, `DB-011`, `DB-230` |
| CWE-276 | Incorrect Default Permissions | `UPL-146`, `DEP-003` |
| CWE-250 | Execution with Unnecessary Privileges | `DEP-003`, `DEP-015`, `DEP-122` |
| CWE-693 | Protection Mechanism Failure | `HDR-001`–`HDR-006` |
| CWE-1104 | Use of Unmaintained Third Party Components | `DEPS-014`, `DEPS-054` |
| CWE-1035 | Using Components with Known Vulnerabilities | `DEPS-002`, `DEPS-007` |
| CWE-494 | Download of Code Without Integrity Check | `DEPS-110`–`DEPS-119` |
| CWE-829 | Inclusion of Functionality from Untrusted Control Sphere | `DEPS-112`, `CRY-134` |
| CWE-778 | Insufficient Logging | `LOG-006`, [required events](LOGGING.md#events-that-must-be-logged) |
| CWE-223 | Omission of Security-relevant Information | `LOG-030`–`LOG-032` |
| CWE-779 | Logging of Excessive Data | `LOG-011`, `LOG-053` |
| CWE-1295 | Debug Messages Revealing Unnecessary Information | `ERR-011`, `ERR-030`–`ERR-032` |

## Availability and resource management

| CWE | Weakness | Requirements |
|---|---|---|
| CWE-770 | Allocation of Resources Without Limits | `VAL-110`–`VAL-114`, `API-200` |
| CWE-799 | Improper Control of Interaction Frequency | `API-200`–`API-208`, `AUTH-006` |
| CWE-400 | Uncontrolled Resource Consumption | `VAL-113`, `DEP-126` |
| CWE-703 | Improper Check or Handling of Exceptional Conditions | `ERR-004`, `ERR-005` |
| CWE-248 | Uncaught Exception | `ERR-004` |
| CWE-390 | Detection of Error Condition Without Action | `ERR-013` |
| CWE-756 | Missing Custom Error Page | `ERR-007` |
| CWE-772 | Missing Release of Resource | `ERR-008` |

---

## CWE Top 25 coverage

| Rank | CWE | Covered by |
|---|---|---|
| 1 | CWE-787 Out-of-bounds Write | Not applicable to managed runtimes; for native code use memory-safe languages or bounds-checked APIs |
| 2 | CWE-79 XSS | [XSS.md](XSS.md) |
| 3 | CWE-89 SQL Injection | [INJECTION.md](INJECTION.md#sql-injection) |
| 4 | CWE-416 Use After Free | Native code only; memory-safe languages preferred |
| 5 | CWE-78 OS Command Injection | [INJECTION.md](INJECTION.md#os-command-injection) |
| 6 | CWE-20 Improper Input Validation | [INPUT-VALIDATION.md](INPUT-VALIDATION.md) |
| 7 | CWE-125 Out-of-bounds Read | Native code only |
| 8 | CWE-22 Path Traversal | [FILE-UPLOADS.md](FILE-UPLOADS.md#filename-and-path-handling) |
| 9 | CWE-352 CSRF | [CSRF.md](CSRF.md) |
| 10 | CWE-434 Unrestricted Upload | [FILE-UPLOADS.md](FILE-UPLOADS.md) |
| 11 | CWE-862 Missing Authorization | [AUTHORIZATION.md](AUTHORIZATION.md) |
| 12 | CWE-476 NULL Pointer Dereference | Native code only |
| 13 | CWE-287 Improper Authentication | [AUTHENTICATION.md](AUTHENTICATION.md) |
| 14 | CWE-190 Integer Overflow | `VAL-032` |
| 15 | CWE-502 Deserialization | `VAL-130`–`VAL-137` |
| 16 | CWE-77 Command Injection | [INJECTION.md](INJECTION.md#os-command-injection) |
| 17 | CWE-119 Buffer Errors | Native code only |
| 18 | CWE-798 Hard-coded Credentials | [SECRETS-MANAGEMENT.md](SECRETS-MANAGEMENT.md) |
| 19 | CWE-918 SSRF | [SSRF.md](SSRF.md) |
| 20 | CWE-306 Missing Authentication | `AUTH-001`, `API-001` |
| 21 | CWE-362 Race Condition | `DB-074`, `DB-075` |
| 22 | CWE-269 Improper Privilege Management | `AUTHZ-080`–`AUTHZ-087` |
| 23 | CWE-94 Code Injection | `INJ-010`, `INJ-120`–`INJ-126` |
| 24 | CWE-863 Incorrect Authorization | `AUTHZ-021`, `AUTHZ-161` |
| 25 | CWE-276 Incorrect Default Permissions | `DEP-003`, `UPL-146` |

---

## Using CWE identifiers

- **In findings:** state the CWE, the requirement identifier, and the affected location — `CWE-89 / INJ-026 / app/Reports/Query.php:142`.
- **In tests:** name the test after the weakness it prevents (`test_rejects_operator_injection_cwe943`).
- **In triage:** the CWE tells you which document to open; the requirement tells you what "fixed" means.
