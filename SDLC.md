# Secure Development Lifecycle

<!-- nav:start -->
[Home](README.md) › Foundations › **Lifecycle**

<details>
<summary>All documents</summary>

<br>

**Foundations** — [Standard](SECURITY-STANDARD.md) · [Checklist](SECURITY-CHECKLIST.md) · **Lifecycle** · [Code review](CODE-REVIEW.md) · [Release gate](PRODUCTION-READINESS.md) · [Compliance](COMPLIANCE.md) · [Glossary](GLOSSARY.md)

**Identity and access** — [Authentication](AUTHENTICATION.md) · [Authorization](AUTHORIZATION.md) · [Sessions](SESSION-MANAGEMENT.md) · [Passwords](PASSWORD-POLICY.md)

**Application security** — [Input validation](INPUT-VALIDATION.md) · [Injection](INJECTION.md) · [XSS](XSS.md) · [CSRF](CSRF.md) · [SSRF](SSRF.md) · [File uploads](FILE-UPLOADS.md) · [API security](API-SECURITY.md) · [Error handling](ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](ENCRYPTION.md) · [Secrets](SECRETS-MANAGEMENT.md) · [Database](DATABASE.md) · [Privacy](PRIVACY.md)

**Platform and operations** — [Security headers](SECURITY-HEADERS.md) · [CORS](CORS.md) · [Deployment](DEPLOYMENT.md) · [Logging](LOGGING.md) · [Monitoring](MONITORING.md) · [Incident response](INCIDENT-RESPONSE.md) · [Dependencies](DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](OWASP-TOP10.md) · [CWE mapping](CWE-MAPPING.md)

**Project** — [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

**Examples** — [Authentication](examples/authentication.md) · [Authorization](examples/authorization.md) · [Sessions](examples/session-management.md) · [Passwords](examples/password-policy.md) · [Input validation](examples/input-validation.md) · [Injection](examples/injection.md) · [XSS](examples/xss.md) · [CSRF](examples/csrf.md) · [SSRF](examples/ssrf.md) · [File uploads](examples/file-uploads.md) · [API security](examples/api-security.md) · [Error handling](examples/error-handling.md) · [Cryptography](examples/encryption.md) · [Secrets](examples/secrets-management.md) · [Database](examples/database.md) · [Security headers](examples/security-headers.md) · [CORS](examples/cors.md) · [Deployment](examples/deployment.md) · [Logging](examples/logging.md) · [Dependencies](examples/dependency-management.md)

</details>
<!-- nav:end -->

Security work spread across the lifecycle costs a fraction of the same work done at the end. This document says what happens at each phase, who does it, and what makes it "done" — so security is a set of small, ordinary steps rather than a pre-release scramble.

## Purpose

- Place security activities where they are cheapest and most effective.
- Define the entry and exit criteria for each phase.
- Keep the process light enough that teams actually follow it.

## Scope

All development work, from an idea in a planning discussion to a decommissioned service.

- **Related:** [CODE-REVIEW.md](CODE-REVIEW.md) · [PRODUCTION-READINESS.md](PRODUCTION-READINESS.md) · [DEPENDENCY-MANAGEMENT.md](DEPENDENCY-MANAGEMENT.md) · [SECURITY-STANDARD.md](SECURITY-STANDARD.md)

---

## At a glance

| Phase | Activities | Exit criteria |
|---|---|---|
| **Plan** | Classify data, set tier, capture security requirements | Requirements written down |
| **Design** | Threat model, review the architecture, pick the controls | Threat model reviewed; threats tracked |
| **Build** | Secure coding, tests for controls, local scanning | Controls implemented with tests |
| **Review** | Security review of the pull request | Review checklist satisfied |
| **Test** | Automated gates, DAST, targeted security tests | Gates green; no open Critical/High |
| **Release** | Production readiness checklist, deployment gate | Checklist complete |
| **Operate** | Monitor, patch, review access, respond | Alerts live; SLAs met |
| **Retire** | Revoke, delete, remove | Nothing left dangling |

---

## Plan

**MUST**

- `SDLC-001` Determine what data the feature touches and classify it. See [SECURITY-STANDARD.md](SECURITY-STANDARD.md#data-sensitivity-levels).
- `SDLC-002` Confirm or update the project tier.
- `SDLC-003` Write security requirements alongside functional requirements — they are acceptance criteria, not a separate backlog.
- `SDLC-004` Identify regulatory obligations that apply.
- `SDLC-005` Flag features that will need a privacy assessment. See [PRIVACY.md](PRIVACY.md#privacy-by-design).

### Questions to answer

- What data does this create, read, or move?
- Who is allowed to do what, and how is that enforced?
- What is the worst outcome if this is abused?
- Which existing controls cover it; which are new?
- Does this add a new trust boundary or external integration?

---

## Design

**MUST**

- `SDLC-020` Produce a threat model for Tier 1 and Tier 2 work, using [templates/threat-model.md](templates/threat-model.md).
- `SDLC-021` Identify trust boundaries and what crosses them.
- `SDLC-022` Choose controls for each identified threat, and record accepted risks.
- `SDLC-023` Review the design with someone who did not write it.
- `SDLC-024` Reuse existing, reviewed components — authentication, authorization, validation — rather than building new ones.
- `SDLC-025` Track each identified threat as an issue with an owner.

**MUST NOT**

- `SDLC-026` Design a new authentication, session, or cryptographic mechanism when a reviewed one exists.
- `SDLC-027` Defer security design decisions to implementation.

### Threat modelling in four questions

1. **What are we building?** Components, data flows, trust boundaries.
2. **What can go wrong?** STRIDE: spoofing, tampering, repudiation, information disclosure, denial of service, elevation of privilege.
3. **What are we doing about it?** A control per threat, or an explicit acceptance.
4. **Did we do a good job?** Review, and revisit when the design changes.

---

## Build

**MUST**

- `SDLC-040` Implement to the relevant domain documents in this repository.
- `SDLC-041` Write tests for security controls, not only for happy paths — negative tests are the ones that catch regressions.
- `SDLC-042` Run linters, SAST, and secret scanning locally before pushing.
- `SDLC-043` Reference requirement identifiers in code comments where a decision is non-obvious.
- `SDLC-044` Keep commits scoped so security-relevant changes are reviewable.
- `SDLC-045` Review new dependencies before adding them. See [DEPENDENCY-MANAGEMENT.md](DEPENDENCY-MANAGEMENT.md#adding-a-dependency).

### Minimum tests for a security-relevant change

- Unauthenticated access is rejected.
- Under-privileged access is rejected.
- Another owner's or tenant's object is unreachable.
- Invalid, oversized, and malformed input is rejected.
- The control fails closed when its dependency fails.
- Sensitive values do not appear in logs or responses.

---

## Review

Full checklist: [CODE-REVIEW.md](CODE-REVIEW.md).

**MUST**

- `SDLC-060` Have every change reviewed by someone other than the author.
- `SDLC-061` Have security-relevant changes reviewed against the checklist, with the reviewer explicitly considering the security paths.
- `SDLC-062` Block merge on any unresolved MUST violation.
- `SDLC-063` Require an additional reviewer for changes to authentication, authorization, cryptography, or payment paths.

**MUST NOT**

- `SDLC-064` Approve a change whose security implications the reviewer does not understand — ask, or bring in someone who does.

---

## Test

**MUST**

- `SDLC-080` Run the full pipeline gate set on every pull request. See [DEPENDENCY-MANAGEMENT.md](DEPENDENCY-MANAGEMENT.md#pipeline-gates).
- `SDLC-081` Run DAST against staging for Tier 1 systems.
- `SDLC-082` Resolve or formally accept every Critical and High finding before release.
- `SDLC-083` Test the negative cases from the domain verification tables.
- `SDLC-084` Test with production-like configuration — debug off, real headers, real TLS.

**SHOULD**

- `SDLC-085` Commission an independent penetration test annually for Tier 1 systems, and after major architectural change.
- `SDLC-086` Include security scenarios in QA: enumeration, privilege escalation, injection, and rate limit behaviour.

---

## Release

**MUST**

- `SDLC-100` Complete [PRODUCTION-READINESS.md](PRODUCTION-READINESS.md) before a first production release and before each major release.
- `SDLC-101` Deploy only artefacts that passed every gate.
- `SDLC-102` Have a tested rollback path.
- `SDLC-103` Verify monitoring and alerting are active for new functionality.
- `SDLC-104` Record what shipped, and when.

**MUST NOT**

- `SDLC-105` Bypass a gate to meet a date.
- `SDLC-106` Ship a feature flag defaulting to the less safe behaviour.

---

## Operate

**MUST**

- `SDLC-120` Monitor the detections in [MONITORING.md](MONITORING.md#required-detections).
- `SDLC-121` Patch within severity SLAs.
- `SDLC-122` Review access grants quarterly.
- `SDLC-123` Rotate secrets on schedule. See [SECRETS-MANAGEMENT.md](SECRETS-MANAGEMENT.md#rotation).
- `SDLC-124` Test backup restoration quarterly.
- `SDLC-125` Revisit the threat model annually or on material change.
- `SDLC-126` Respond to incidents per [INCIDENT-RESPONSE.md](INCIDENT-RESPONSE.md), and complete the resulting actions.

---

## Retire

**MUST**

- `SDLC-140` Revoke credentials, keys, and certificates.
- `SDLC-141` Delete data per the retention schedule, including backups.
- `SDLC-142` Remove DNS records and check for dangling entries.
- `SDLC-143` Remove firewall rules, IAM roles, and integrations.
- `SDLC-144` Archive logs for their remaining retention period.
- `SDLC-145` Update documentation and inventories.

---

## Roles in the flow

| Phase | Contributor | Reviewer | Maintainer |
|---|---|---|---|
| Plan | Writes requirements | — | Confirms tier and scope |
| Design | Threat models | Reviews the model | Accepts residual risk |
| Build | Implements and tests | — | — |
| Review | Responds to findings | Applies the checklist | Arbitrates disputes |
| Test | Fixes findings | Verifies fixes | Approves exceptions |
| Release | Prepares the checklist | Verifies it | Approves release |
| Operate | Responds to alerts | — | Owns SLAs |

---

## Verification

| Requirement | Method | Evidence |
|---|---|---|
| `SDLC-020`–`SDLC-025` | Documented | Threat model in the repository, referenced by the design |
| `SDLC-041`, `SDLC-083` | Automated | Security test coverage present for each control |
| `SDLC-060`–`SDLC-063` | Automated | Branch protection requiring review and passing checks |
| `SDLC-080`–`SDLC-082` | Automated | Pipeline configuration and findings report |
| `SDLC-100` | Documented | Completed readiness checklist per release |
| `SDLC-120`–`SDLC-126` | Documented | Operational review notes |
