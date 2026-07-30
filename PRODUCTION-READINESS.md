# Production Readiness Checklist

<!-- nav:start -->
[Home](README.md) › Foundations › **Release gate**

<details>
<summary>All documents</summary>

<br>

**Foundations** — [Standard](SECURITY-STANDARD.md) · [Checklist](SECURITY-CHECKLIST.md) · [Lifecycle](SDLC.md) · [Code review](CODE-REVIEW.md) · **Release gate** · [Compliance](COMPLIANCE.md) · [Glossary](GLOSSARY.md)

**Identity and access** — [Authentication](AUTHENTICATION.md) · [Authorization](AUTHORIZATION.md) · [Sessions](SESSION-MANAGEMENT.md) · [Passwords](PASSWORD-POLICY.md)

**Application security** — [Input validation](INPUT-VALIDATION.md) · [Injection](INJECTION.md) · [XSS](XSS.md) · [CSRF](CSRF.md) · [SSRF](SSRF.md) · [File uploads](FILE-UPLOADS.md) · [API security](API-SECURITY.md) · [Error handling](ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](ENCRYPTION.md) · [Secrets](SECRETS-MANAGEMENT.md) · [Database](DATABASE.md) · [Privacy](PRIVACY.md)

**Platform and operations** — [Security headers](SECURITY-HEADERS.md) · [CORS](CORS.md) · [Deployment](DEPLOYMENT.md) · [Logging](LOGGING.md) · [Monitoring](MONITORING.md) · [Incident response](INCIDENT-RESPONSE.md) · [Dependencies](DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](OWASP-TOP10.md) · [CWE mapping](CWE-MAPPING.md)

**Project** — [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

**Examples** — [Authentication](examples/authentication.md) · [Authorization](examples/authorization.md) · [Sessions](examples/session-management.md) · [Passwords](examples/password-policy.md) · [Input validation](examples/input-validation.md) · [Injection](examples/injection.md) · [XSS](examples/xss.md) · [CSRF](examples/csrf.md) · [SSRF](examples/ssrf.md) · [File uploads](examples/file-uploads.md) · [API security](examples/api-security.md) · [Error handling](examples/error-handling.md) · [Cryptography](examples/encryption.md) · [Secrets](examples/secrets-management.md) · [Database](examples/database.md) · [Security headers](examples/security-headers.md) · [CORS](examples/cors.md) · [Deployment](examples/deployment.md) · [Logging](examples/logging.md) · [Dependencies](examples/dependency-management.md)

</details>
<!-- nav:end -->

The last gate before real users and real data. Work through it before a first production deployment, and again before each major release. Anything unchecked is either fixed or covered by a recorded exception — not "we'll do it next sprint".

## Purpose

- Confirm the security controls that only exist once a system is deployed.
- Catch the configuration mistakes that never appear in a code review.
- Make readiness a shared, visible decision.

## Scope

Any deployment of a new service, or a release that changes authentication, data handling, exposure, or infrastructure.

- **Related:** [SDLC.md](SDLC.md) · [CODE-REVIEW.md](CODE-REVIEW.md) · [DEPLOYMENT.md](DEPLOYMENT.md) · [MONITORING.md](MONITORING.md)

---

## How to use it

- Copy the checklist into the release issue or pull request.
- Check items only when verified — not when believed.
- Note the evidence next to anything non-obvious (a link to a test, a scan result, a dashboard).
- Record unmet items as exceptions with an owner and a date. See [templates/security-exception.md](templates/security-exception.md).

**MUST**

- `PROD-001` Complete this checklist before first production deployment and before each major release.
- `PROD-002` Resolve or formally except every unchecked item before release.
- `PROD-003` Keep the completed checklist with the release record.

---

## 1. Governance

```
[ ] Project tier recorded (Tier 1 / 2 / 3)
[ ] Threat model completed and reviewed
[ ] Data sensitivity levels documented for every store
[ ] Owner and on-call path named
[ ] Open exceptions reviewed, owned, and dated
[ ] Runbooks exist for the top failure modes
```

## 2. Authentication and access

```
[ ] MFA enforced for all administrative access
[ ] No default, shared, or hard-coded accounts
[ ] Password hashing verified at approved parameters
[ ] Account lockout / progressive throttling active
[ ] Session timeouts (idle and absolute) enforced server-side
[ ] Session invalidation on credential change verified
[ ] Password reset flow tested end to end, tokens single-use and expiring
[ ] Authorization tests pass for all resources (owner, other owner, other tenant)
[ ] Least privilege verified for all service accounts
[ ] Access review completed
```

## 3. Application security

```
[ ] Input validation on every endpoint
[ ] All queries parameterised
[ ] Output encoding verified; CSP enforcing without unsafe-inline
[ ] CSRF protection on all state-changing routes; exclusions justified
[ ] SSRF controls on all outbound user-influenced requests
[ ] File upload controls verified end to end (type, storage, scan, serving)
[ ] Rate limiting active on all endpoints, enforced across nodes
[ ] Mass assignment protection verified
[ ] API responses serialised through allow lists
[ ] No debug endpoints, profilers, or dev tooling reachable
```

## 4. Data protection

```
[ ] TLS 1.2+ everywhere; SSL Labs grade A or better
[ ] HSTS enabled with a long max-age
[ ] Encryption at rest enabled for all data stores and backups
[ ] Restricted fields encrypted at the application layer
[ ] All secrets in the secret store; no .env files deployed
[ ] Secret scanning clean, including repository history
[ ] Key rotation schedule defined and owned
[ ] Certificate auto-renewal working; expiry alerting configured
[ ] Retention and deletion implemented and tested
[ ] Data export path tested
```

## 5. Infrastructure

```
[ ] Infrastructure defined as code and applied from it
[ ] Application processes run as non-root
[ ] Containers: read-only root filesystem, capabilities dropped, no privileged mode
[ ] Images scanned; no Critical or High findings
[ ] Images signed; signatures verified at deploy
[ ] Only required ports exposed; management interfaces private
[ ] Egress restricted; metadata service protected (IMDSv2, hop limit 1)
[ ] Databases and caches on private networks with authentication and TLS
[ ] SSH hardened: keys only, no root login, not internet-facing
[ ] Environments separated by account, network, and credentials
```

## 6. Configuration

```
[ ] Debug mode off; verified by a startup guard
[ ] Error pages generic; no stack traces or version banners
[ ] Directory listing disabled
[ ] Fingerprinting headers removed
[ ] Full security header set verified on HTML, API, and error responses
[ ] CORS configured restrictively; no wildcard with credentials
[ ] Cookies: Secure, HttpOnly, SameSite verified in responses
[ ] Cache-Control: no-store on authenticated responses
[ ] Production configuration differs from development only where intended
```

## 7. Logging and monitoring

```
[ ] Structured logging with correlation IDs
[ ] All required security events logged
[ ] Redaction verified — no secrets or personal data in logs
[ ] Logs shipped centrally; application cannot rewrite history
[ ] Retention configured
[ ] All required detections implemented and test-fired
[ ] Alerts routed to an owner with a runbook link
[ ] On-call rotation and escalation confirmed
[ ] Log pipeline health monitored
```

## 8. Dependencies and pipeline

```
[ ] Dependency audit clean of Critical and High findings
[ ] SAST clean of new Critical and High findings
[ ] Container and IaC scans clean
[ ] SBOM generated and stored
[ ] CI actions and plugins pinned by SHA
[ ] Deployment credentials short-lived and scoped
[ ] Branch protection and required checks enabled
[ ] Production deployment requires approval
```

## 9. Resilience

```
[ ] Backups running, encrypted, and stored separately
[ ] At least one immutable backup copy
[ ] Full restore tested; RTO measured and recorded
[ ] Rollback procedure tested
[ ] Timeouts, retries, and circuit breakers configured
[ ] Health checks reflect real availability
[ ] Graceful shutdown drains work in flight
[ ] Load tested at expected peak
```

## 10. Privacy

```
[ ] Data inventory current
[ ] Retention schedule implemented in code
[ ] Deletion reaches every store, including caches, indexes, and third parties
[ ] Export produces machine-readable output
[ ] Consent recorded and withdrawal honoured
[ ] Third-party processors documented with agreements in place
[ ] Non-production environments hold no real personal data
```

## 11. Testing

```
[ ] Security test suite passing
[ ] Negative tests present for each control
[ ] DAST run against staging (Tier 1)
[ ] Penetration test findings resolved or accepted (Tier 1)
[ ] Tests run against production-like configuration
```

## 12. Documentation

```
[ ] Architecture and data flows documented
[ ] Security controls documented
[ ] Runbooks for incident scenarios
[ ] Recovery procedure written for someone unfamiliar with the system
[ ] Vulnerability reporting path published
[ ] Dependencies and integrations listed
```

---

## Sign-off

```
Release:          <version / tag>
Date:             <YYYY-MM-DD>
Tier:             <1 / 2 / 3>

Engineering:      <name>  — checklist complete, evidence attached
Review:           <name>  — verified independently
Open exceptions:  <IDs, owners, expiry dates>

Decision:         [ ] Release   [ ] Release with exceptions   [ ] Blocked
```

---

## Post-release

Within 24 hours:

```
[ ] Error rates and latency normal
[ ] No unexpected security alerts
[ ] Logs flowing from all sources
[ ] Certificates and headers correct in production
[ ] Backups ran successfully after release
```

Within one week:

```
[ ] Alert tuning reviewed against real traffic
[ ] Any release-related findings triaged
[ ] Exceptions still open reviewed
```

---

## Verification

| Requirement | Method | Evidence |
|---|---|---|
| `PROD-001`–`PROD-003` | Documented | Completed checklist attached to the release |
| Sections 3–8 | Automated | Pipeline gates and post-deploy configuration scan |
| Section 9 | Documented | Restore and rollback test notes |
