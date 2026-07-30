# Security Code Review

<!-- nav:start -->
[Home](README.md) › Foundations › **Code review**

<details>
<summary>All documents</summary>

<br>

**Foundations** — [Standard](SECURITY-STANDARD.md) · [Checklist](SECURITY-CHECKLIST.md) · [Lifecycle](SDLC.md) · **Code review** · [Release gate](PRODUCTION-READINESS.md) · [Compliance](COMPLIANCE.md) · [Glossary](GLOSSARY.md)

**Identity and access** — [Authentication](AUTHENTICATION.md) · [Authorization](AUTHORIZATION.md) · [Sessions](SESSION-MANAGEMENT.md) · [Passwords](PASSWORD-POLICY.md)

**Application security** — [Input validation](INPUT-VALIDATION.md) · [Injection](INJECTION.md) · [XSS](XSS.md) · [CSRF](CSRF.md) · [SSRF](SSRF.md) · [File uploads](FILE-UPLOADS.md) · [API security](API-SECURITY.md) · [Error handling](ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](ENCRYPTION.md) · [Secrets](SECRETS-MANAGEMENT.md) · [Database](DATABASE.md) · [Privacy](PRIVACY.md)

**Platform and operations** — [Security headers](SECURITY-HEADERS.md) · [CORS](CORS.md) · [Deployment](DEPLOYMENT.md) · [Logging](LOGGING.md) · [Monitoring](MONITORING.md) · [Incident response](INCIDENT-RESPONSE.md) · [Dependencies](DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](OWASP-TOP10.md) · [CWE mapping](CWE-MAPPING.md)

**Project** — [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

**Examples** — [Authentication](examples/authentication.md) · [Authorization](examples/authorization.md) · [Sessions](examples/session-management.md) · [Passwords](examples/password-policy.md) · [Input validation](examples/input-validation.md) · [Injection](examples/injection.md) · [XSS](examples/xss.md) · [CSRF](examples/csrf.md) · [SSRF](examples/ssrf.md) · [File uploads](examples/file-uploads.md) · [API security](examples/api-security.md) · [Error handling](examples/error-handling.md) · [Cryptography](examples/encryption.md) · [Secrets](examples/secrets-management.md) · [Database](examples/database.md) · [Security headers](examples/security-headers.md) · [CORS](examples/cors.md) · [Deployment](examples/deployment.md) · [Logging](examples/logging.md) · [Dependencies](examples/dependency-management.md)

</details>
<!-- nav:end -->

Review is where most security defects are cheapest to catch — after the author has thought it through, before anyone depends on it. This checklist is meant to be used, not admired: skim the sections that apply to the diff, and block on anything that violates a MUST.

## Purpose

- Give reviewers a concrete list of what to check, per kind of change.
- Set the bar for what blocks a merge and what is a suggestion.
- Make security review a normal part of review, not a separate ceremony.

## Scope

Every pull request. The depth scales with what the change touches.

- **Related:** [SDLC.md](SDLC.md) · [SECURITY-STANDARD.md](SECURITY-STANDARD.md) · [.github/PULL_REQUEST_TEMPLATE.md](.github/PULL_REQUEST_TEMPLATE.md)

---

## How to review

**MUST**

- `REV-001` Review every change before merge; nobody merges their own work.
- `REV-002` Require a second reviewer for changes to authentication, authorization, cryptography, session handling, payments, or file uploads.
- `REV-003` Block the merge on any unresolved MUST violation.
- `REV-004` Review the security-relevant paths the change affects, not only the added lines.
- `REV-005` Verify that tests exist for the security behaviour the change introduces or modifies.
- `REV-006` Ask when the implications are unclear, rather than approving on trust.

**MUST NOT**

- `REV-007` Approve a change you have not read.
- `REV-008` Wave through a "small" change to a security-critical path.
- `REV-009` Defer a security concern to a follow-up issue without agreement from a maintainer.

### Severity of review findings

| Label | Meaning | Effect |
|---|---|---|
| **Blocking** | Violates a MUST, or introduces an exploitable defect | Merge blocked |
| **Should fix** | Violates a SHOULD, or weakens defence in depth | Fix now or record why not |
| **Consider** | Improvement, style, or future hardening | Author's discretion |

Label your comments. An unlabelled comment reads as blocking to some authors and optional to others.

---

## Start here — any change

```
[ ] Does this change how data is accessed, or who can access it?
[ ] Does it introduce a new input, output, or trust boundary?
[ ] Does it touch authentication, authorization, secrets, or crypto?
[ ] Does it add a dependency?
[ ] Does it change infrastructure, pipeline, or configuration?
```

Any "yes" means the corresponding section below applies.

---

## Authentication

- [ ] Failures return a generic, identical error — no user enumeration through body, status, or timing (`AUTH-003`, `AUTH-010`)
- [ ] The verification path runs even for non-existent accounts (`AUTH-022`)
- [ ] Session identifier is regenerated after login and on privilege change (`AUTH-005`)
- [ ] Rate limiting is applied by identifier and by source (`AUTH-006`)
- [ ] Passwords hashed with Argon2id or bcrypt at approved parameters (`PWD-040`)
- [ ] Tokens generated from a CSPRNG, stored hashed, single use, expiring (`AUTH-060`, `AUTH-101`)
- [ ] Credential change invalidates sessions, refresh tokens, and remember-me tokens (`AUTH-009`)
- [ ] MFA changes require re-authentication and notify the user (`AUTH-088`)
- [ ] No credentials, tokens, or codes in logs (`AUTH-012`)

## Authorization

- [ ] Authorization enforced server-side at the point of resource access (`AUTHZ-002`, `AUTHZ-003`)
- [ ] Queries are scoped to the principal; no fetch-then-check (`AUTHZ-040`, `AUTHZ-045`)
- [ ] Every identifier in the request is authorised, including nested and batch items (`AUTHZ-041`, `AUTHZ-042`)
- [ ] Tenant derived from the session, never from the request (`AUTHZ-060`)
- [ ] Permissions checked, not roles (`AUTHZ-021`)
- [ ] Response fields filtered by an allow list (`AUTHZ-162`)
- [ ] Privileged fields cannot be set through mass assignment (`AUTHZ-163`, `VAL-090`)
- [ ] Background jobs and webhooks carry and check an explicit principal (`AUTHZ-180`)
- [ ] Denials are logged (`AUTHZ-008`)

## Input handling

- [ ] Validation is server-side, allow-list based, with explicit types and bounds (`VAL-001`, `VAL-002`)
- [ ] Unknown fields are rejected (`VAL-031`)
- [ ] Lengths, sizes, array counts, and nesting depth are bounded (`VAL-005`, `VAL-111`)
- [ ] Regular expressions are anchored and cannot backtrack catastrophically (`VAL-035`)
- [ ] Canonicalisation happens before validation (`VAL-050`)
- [ ] Server-authoritative values (price, entitlement, quota) are not taken from the client (`VAL-072`)
- [ ] No native deserialisation of untrusted data (`VAL-135`)

## Injection

- [ ] All queries parameterised; no string building (`INJ-020`, `INJ-026`)
- [ ] Table, column, and sort identifiers mapped through an allow list (`INJ-022`)
- [ ] NoSQL query values type-checked; operator objects impossible (`INJ-040`, `INJ-044`)
- [ ] No shell invocation with interpolated strings; argument arrays only (`INJ-061`, `INJ-066`)
- [ ] Templates are never built from user input (`INJ-124`)
- [ ] CR/LF stripped from values reaching headers and logs (`INJ-160`)
- [ ] Redirect targets validated against an allow list (`INJ-180`)

## Output and XSS

- [ ] Output encoded for its context; auto-escaping not bypassed (`XSS-001`, `XSS-010`)
- [ ] No dangerous DOM sinks with untrusted data (`XSS-075`, `XSS-076`)
- [ ] User HTML sanitised server-side with a maintained allow-list sanitiser (`XSS-090`)
- [ ] CSP unchanged, or changed in a way that does not weaken it (`XSS-110`)
- [ ] CSV/spreadsheet exports neutralise formula characters (`XSS-036`)

## Sessions and CSRF

- [ ] Cookies set `Secure`, `HttpOnly`, `SameSite`, with sensible `Path`/`Domain` (`SESS-020`–`SESS-023`)
- [ ] Idle and absolute timeouts enforced server-side (`SESS-080`)
- [ ] No tokens in `localStorage`/`sessionStorage` (`SESS-107`, `SESS-141`)
- [ ] CSRF protection present on every state-changing route (`CSRF-001`, `CSRF-004`)
- [ ] No new CSRF exclusions without a justification in the code (`CSRF-011`)
- [ ] No state change behind `GET` (`CSRF-003`)

## Cryptography and secrets

- [ ] Approved algorithms only; AEAD for encryption (`CRY-001`, `CRY-003`)
- [ ] Randomness from a CSPRNG (`CRY-004`, `CRY-154`)
- [ ] Constant-time comparison for secrets and MACs (`CRY-007`)
- [ ] No hard-coded secrets, keys, or credentials (`CRY-016`, `SECR-011`)
- [ ] Secrets come from the secret store at runtime (`SECR-002`)
- [ ] No secrets in logs, errors, or telemetry (`SECR-009`)
- [ ] TLS verification not disabled anywhere (`CRY-068`)

## Files and outbound requests

- [ ] Upload type validated by content, not extension (`UPL-003`)
- [ ] Stored filename generated server-side; no client input in paths (`UPL-005`, `UPL-086`)
- [ ] Files stored outside the web root or in private storage (`UPL-006`)
- [ ] Downloads authorised per object; signed URLs short-lived (`UPL-180`, `UPL-186`)
- [ ] Outbound requests validate destination and block private ranges (`SSRF-002`, `SSRF-004`)
- [ ] Redirects not followed blindly (`SSRF-006`)
- [ ] XML parsers have DTD and external entities disabled (`SSRF-090`)

## APIs

- [ ] New endpoints are authenticated and authorised (`API-001`, `API-002`)
- [ ] Rate limits applied (`API-005`)
- [ ] Responses serialised through an allow list; no internal fields (`API-240`)
- [ ] Pagination bounded (`API-221`)
- [ ] JWT validation covers algorithm, issuer, audience, and expiry (`API-110`, `API-112`)
- [ ] Webhook signatures verified over the raw body, with a timestamp window (`API-300`)
- [ ] The API specification is updated with the change (`API-008`)

## Errors and logging

- [ ] Generic errors with a correlation ID; no traces or internals (`ERR-001`, `ERR-010`)
- [ ] Security checks fail closed (`ERR-005`, `ERR-096`)
- [ ] Required security events are logged (`LOG-006`)
- [ ] No prohibited fields logged (`LOG-011`)
- [ ] Untrusted values logged as structured fields, not concatenated (`LOG-110`)

## Dependencies

- [ ] New dependencies justified, maintained, and reviewed (`DEPS-009`, `DEPS-050`)
- [ ] Lockfile updated and committed (`DEPS-001`)
- [ ] Audit passes; no new Critical or High findings (`DEPS-002`)
- [ ] CI actions pinned by SHA (`DEPS-111`)

## Infrastructure and configuration

- [ ] No new ports or network exposure without justification (`DEP-004`, `DEP-014`)
- [ ] Containers non-root, read-only root filesystem, capabilities dropped (`DEP-122`–`DEP-124`)
- [ ] No secrets in images, build args, or manifests (`DEP-133`)
- [ ] Least-privilege IAM; no wildcards (`AUTHZ-086`)
- [ ] Security headers unchanged, or strengthened (`HDR-001`)
- [ ] CORS not loosened (`CORS-002`, `CORS-013`)
- [ ] Debug and development tooling stays disabled in production (`ERR-011`)

---

## Red flags

Stop and look closely when you see any of these in a diff:

| Pattern | Why |
|---|---|
| `// TODO: security` / `// FIXME: auth` | It is going to ship as-is |
| Commented-out authorization check | Nearly always ships |
| `catch { }` around a security call | Fail-open |
| `verify: false`, `rejectUnauthorized: false`, `InsecureSkipVerify` | TLS verification disabled |
| `eval`, `exec`, `new Function`, dynamic `require` | Code execution |
| String concatenation next to `query`, `exec`, `render` | Injection |
| `innerHTML`, `dangerouslySetInnerHTML`, `v-html`, `{@html}` | XSS |
| `md5`, `sha1`, `Math.random()`, `mt_rand()` | Weak primitives |
| A new `csrf` exclusion or middleware skip | Control removed |
| `Allow-Origin: *` with credentials | Cross-origin data exposure |
| `chmod 777`, `privileged: true`, `runAsUser: 0` | Excess privilege |
| A long-lived token or key added to configuration | Secret handling |
| `.env`, `.pem`, `.key` in the diff | Committed secret |

---

## Reviewing by change type

| Change | Focus on |
|---|---|
| New endpoint | Authentication, authorization, validation, rate limiting, logging, spec update |
| New database query | Parameterisation, scoping, index, `LIMIT` |
| New dependency | Maintenance, provenance, license, install scripts, transitive tree |
| Authentication change | The whole [AUTHENTICATION.md](AUTHENTICATION.md) checklist; require two reviewers |
| Permission model change | Effective permissions before and after; migration for existing principals |
| File handling | [FILE-UPLOADS.md](FILE-UPLOADS.md) end to end |
| Configuration change | Diff against secure defaults; what does this weaken? |
| Infrastructure change | Exposure, privilege, secrets, drift from code |
| Dependency upgrade | Changelog for behavioural change, not just version bump |
| Refactor | Whether a control moved, or quietly disappeared |

---

## Verification

| Requirement | Method | Evidence |
|---|---|---|
| `REV-001`, `REV-002` | Automated | Branch protection requiring reviews; CODEOWNERS for sensitive paths |
| `REV-003` | Automated | Required status checks |
| `REV-005` | Manual review | Tests present in the diff for the security behaviour |

---

## For authors

You will get a faster review if you make the security story easy to see:

- Say in the description what this change lets someone do, and who "someone" is.
- Point at the authorization check, don't make the reviewer find it.
- Include the negative tests in the same pull request.
- Call out anything you were unsure about — that is the most useful sentence in the description.
- Keep security-relevant changes in their own commits.
