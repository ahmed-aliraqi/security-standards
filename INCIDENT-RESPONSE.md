# Incident Response

<!-- nav:start -->
[Home](README.md) › Platform and operations › **Incident response**

<details>
<summary>All documents</summary>

<br>

**Foundations** — [Standard](SECURITY-STANDARD.md) · [Checklist](SECURITY-CHECKLIST.md) · [Lifecycle](SDLC.md) · [Code review](CODE-REVIEW.md) · [Release gate](PRODUCTION-READINESS.md) · [Compliance](COMPLIANCE.md) · [Glossary](GLOSSARY.md)

**Identity and access** — [Authentication](AUTHENTICATION.md) · [Authorization](AUTHORIZATION.md) · [Sessions](SESSION-MANAGEMENT.md) · [Passwords](PASSWORD-POLICY.md)

**Application security** — [Input validation](INPUT-VALIDATION.md) · [Injection](INJECTION.md) · [XSS](XSS.md) · [CSRF](CSRF.md) · [SSRF](SSRF.md) · [File uploads](FILE-UPLOADS.md) · [API security](API-SECURITY.md) · [Error handling](ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](ENCRYPTION.md) · [Secrets](SECRETS-MANAGEMENT.md) · [Database](DATABASE.md) · [Privacy](PRIVACY.md)

**Platform and operations** — [Security headers](SECURITY-HEADERS.md) · [CORS](CORS.md) · [Deployment](DEPLOYMENT.md) · [Logging](LOGGING.md) · [Monitoring](MONITORING.md) · **Incident response** · [Dependencies](DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](OWASP-TOP10.md) · [CWE mapping](CWE-MAPPING.md)

**Project** — [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

**Examples** — [Authentication](examples/authentication.md) · [Authorization](examples/authorization.md) · [Sessions](examples/session-management.md) · [Passwords](examples/password-policy.md) · [Input validation](examples/input-validation.md) · [Injection](examples/injection.md) · [XSS](examples/xss.md) · [CSRF](examples/csrf.md) · [SSRF](examples/ssrf.md) · [File uploads](examples/file-uploads.md) · [API security](examples/api-security.md) · [Error handling](examples/error-handling.md) · [Cryptography](examples/encryption.md) · [Secrets](examples/secrets-management.md) · [Database](examples/database.md) · [Security headers](examples/security-headers.md) · [CORS](examples/cors.md) · [Deployment](examples/deployment.md) · [Logging](examples/logging.md) · [Dependencies](examples/dependency-management.md)

</details>
<!-- nav:end -->

Incidents are not rare events to be prevented indefinitely; they are operational situations to be handled well. The difference between a contained incident and a breach is usually preparation: someone knew who was in charge, where the logs were, and how to revoke a credential without waiting for approval.

## Purpose

- Define what counts as an incident and who does what when one is declared.
- Give responders a concrete sequence: detect, contain, eradicate, recover, learn.
- Make the response reviewable afterwards through evidence and a blameless postmortem.

## Scope

Any confirmed or suspected compromise of confidentiality, integrity, or availability affecting the system, its data, or its users — including third-party and supply chain events.

- **Related:** [MONITORING.md](MONITORING.md) · [LOGGING.md](LOGGING.md) · [SECRETS-MANAGEMENT.md](SECRETS-MANAGEMENT.md) · [PRIVACY.md](PRIVACY.md)
- **Templates:** [templates/incident-report.md](templates/incident-report.md) · [templates/postmortem.md](templates/postmortem.md)
- **Maps to:** OWASP A09:2021 · NIST SP 800-61

---

## Core requirements

**MUST**

- `IR-001` Maintain a current incident response plan and contact list.
- `IR-002` Define severity levels and the response each triggers.
- `IR-003` Name an incident commander at declaration.
- `IR-004` Preserve evidence before remediation destroys it.
- `IR-005` Keep a timestamped timeline throughout.
- `IR-006` Communicate on a channel not dependent on the compromised system.
- `IR-007` Meet legal and contractual notification deadlines.
- `IR-008` Run a blameless postmortem for every High and Critical incident.
- `IR-009` Track remediation actions to completion with owners and dates.
- `IR-010` Exercise the plan at least annually.

**MUST NOT**

- `IR-011` Delay containment while waiting for complete understanding.
- `IR-012` Destroy or alter evidence — including by rebuilding a compromised host — before capture.
- `IR-013` Communicate details on a channel the attacker may control.
- `IR-014` Attribute an incident to an individual's mistake in a postmortem.
- `IR-015` Close an incident with open remediation items and no owner.

---

## Severity

| Severity | Definition | Examples | Response |
|---|---|---|---|
| **SEV1 — Critical** | Active compromise, mass data exposure, or full outage | Database exfiltration, ransomware, authentication bypass in production | Page immediately, all hands, executive and legal notified |
| **SEV2 — High** | Probable compromise or significant exposure | Confirmed credential compromise, targeted data exposure, exploited High vulnerability | Page during hours, dedicated responders |
| **SEV3 — Medium** | Limited or contained exposure | Successful phishing without confirmed data access, unauthorised internal access | Same business day |
| **SEV4 — Low** | Suspicious activity, no confirmed impact | Scanning, blocked exploitation, minor policy violation | Next business day |

**MUST**

- `IR-030` Start at the highest plausible severity and downgrade as facts arrive — the reverse rarely happens fast enough.
- `IR-031` Re-evaluate severity as understanding changes.

---

## Roles

| Role | Responsibility |
|---|---|
| **Incident commander** | Owns the response, makes decisions, keeps the timeline. Does not perform hands-on remediation. |
| **Technical lead** | Directs investigation and remediation. |
| **Communications lead** | Handles internal and external updates. |
| **Scribe** | Records the timeline, decisions, and evidence. |
| **Subject matter experts** | Pulled in as the affected systems require. |

For a small team one person may hold several roles — but the incident commander role MUST be explicitly claimed and MUST NOT be combined with hands-on remediation on a SEV1.

---

## Phase 1 — Detection and triage

**MUST**

- `IR-050` Treat every Critical alert, credible external report, and unexplained anomaly as a candidate incident.
- `IR-051` Triage within the timeframe defined by alert severity. See [MONITORING.md](MONITORING.md#severity-and-response).
- `IR-052` Declare an incident on confirmation, or when confirmation is not possible quickly.
- `IR-053` Record initial facts: what was observed, when, by whom, affected systems, initial severity.
- `IR-054` Open a dedicated communication channel and an incident record.
- `IR-055` Provide an intake path for external vulnerability reports. See [SECURITY.md](SECURITY.md).

### Declaration checklist

```
[ ] Incident commander named
[ ] Severity assigned
[ ] Incident channel opened
[ ] Incident record created from templates/incident-report.md
[ ] Timeline started
[ ] Affected systems listed
[ ] Evidence preservation started
```

---

## Phase 2 — Containment

Stop the bleeding first. A partially understood incident that is contained beats a fully understood one that is ongoing.

**MUST**

- `IR-070` Contain before eradicating.
- `IR-071` Preserve evidence before changing the affected system.
- `IR-072` Revoke compromised credentials, tokens, keys, and sessions immediately.
- `IR-073` Isolate affected hosts and containers from the network rather than powering them off — memory is evidence.
- `IR-074` Block attacker infrastructure at the edge.
- `IR-075` Disable the vulnerable feature or endpoint if it cannot be fixed quickly.
- `IR-076` Record every containment action with its timestamp.

**MUST NOT**

- `IR-077` Rebuild or reimage a compromised system before evidence capture.
- `IR-078` Notify the attacker of detection through visible changes when quiet observation is materially more valuable — and only when that decision is made explicitly by the incident commander.

### Common containment actions

| Situation | Action |
|---|---|
| Compromised credential | Revoke, rotate, terminate sessions, review use since exposure |
| Compromised host | Network isolate, snapshot memory and disk, preserve logs |
| Exploited application vulnerability | Disable the endpoint, deploy a fix or WAF rule, review exploitation logs |
| Data exfiltration underway | Block egress destination, revoke storage credentials, quantify what left |
| Malicious dependency | Pin to a known-good version, rebuild, audit what the build could reach |
| Compromised CI/CD | Revoke deployment credentials, freeze deploys, audit recent artefacts |
| Account takeover | Terminate sessions, reset credentials, review actions taken by the account |

---

## Phase 3 — Investigation

**MUST**

- `IR-090` Determine the initial access vector.
- `IR-091` Determine scope: systems, accounts, and data affected.
- `IR-092` Determine the timeline — first access, dwell time, actions taken.
- `IR-093` Determine what data was accessed, modified, or exfiltrated.
- `IR-094` Look for persistence: new accounts, keys, scheduled tasks, webhooks, forwarding rules, OAuth grants.
- `IR-095` Preserve evidence with integrity protection and chain of custody.
- `IR-096` Update severity and containment as findings emerge.

### Evidence to capture

- Application, web server, and database logs covering the window
- Authentication and identity provider logs
- Network flow logs and firewall denials
- Memory and disk images of affected hosts
- Container images and running configuration
- Deployment history and change records
- Relevant database records with timestamps

**MUST**

- `IR-097` Copy evidence to write-once storage with restricted access.
- `IR-098` Record hashes of captured artefacts.

---

## Phase 4 — Eradication and recovery

**MUST**

- `IR-110` Remove attacker access completely — accounts, keys, backdoors, persistence — before restoring service.
- `IR-111` Fix the underlying vulnerability, not only the symptom.
- `IR-112` Rebuild compromised systems from known-good images rather than cleaning them.
- `IR-113` Rotate every credential the attacker could have reached.
- `IR-114` Restore from a backup taken before the compromise, validating its integrity first.
- `IR-115` Verify integrity of restored data and configuration.
- `IR-116` Monitor closely after recovery for renewed activity.
- `IR-117` Confirm recovery explicitly before closing the incident.

**MUST NOT**

- `IR-118` Restore from a backup that may contain the attacker's persistence.
- `IR-119` Declare recovery before verifying that access is gone.

### Recovery checklist

```
[ ] Vulnerability fixed and verified
[ ] All attacker access removed
[ ] Affected systems rebuilt from known-good images
[ ] All potentially exposed credentials rotated
[ ] Data integrity verified
[ ] Enhanced monitoring in place
[ ] Service confirmed healthy
[ ] Users notified where required
```

---

## Communication

**MUST**

- `IR-140` Keep stakeholders updated at a defined cadence — hourly for SEV1, daily for SEV2.
- `IR-141` Distinguish clearly between confirmed facts and working hypotheses.
- `IR-142` Route all external communication through the communications lead.
- `IR-143` Notify affected users when their data or account is affected, with what happened, what data, and what to do.
- `IR-144` Meet regulatory deadlines — under GDPR, notification to the supervisory authority within 72 hours of becoming aware of a qualifying personal data breach.
- `IR-145` Meet contractual notification obligations to customers and partners.
- `IR-146` Involve legal counsel before any external statement on a SEV1.

**MUST NOT**

- `IR-147` Speculate publicly about cause, scope, or attribution.
- `IR-148` Minimise or delay disclosure to avoid embarrassment.

### Update template

```
INCIDENT UPDATE — <ID> — <timestamp UTC>
Severity: SEV<n>            Status: Investigating | Contained | Recovering | Resolved
Impact:   <who and what is affected>
Confirmed: <facts>
Unknown:   <open questions>
Actions:   <in progress, with owners>
Next update: <time>
```

---

## Phase 5 — Postmortem

**MUST**

- `IR-170` Hold a postmortem within 5 business days for SEV1 and SEV2.
- `IR-171` Keep it blameless — focus on systems and conditions, not individuals.
- `IR-172` Document timeline, root cause, contributing factors, impact, and what worked.
- `IR-173` Produce specific, owned, dated action items.
- `IR-174` Track action items to completion, and review overdue ones.
- `IR-175` Share findings so other teams benefit.

Use [templates/postmortem.md](templates/postmortem.md).

### Questions worth asking

- How was it detected? Could it have been detected sooner?
- What made containment slow or fast?
- Which control was missing, misconfigured, or bypassed?
- What made the investigation harder than it needed to be — missing logs, unclear ownership, absent runbook?
- What would have limited the blast radius?
- Which action item, if we only do one, most reduces recurrence?

---

## Preparation

**MUST**

- `IR-190` Keep an up-to-date contact list, including out-of-hours and escalation paths.
- `IR-191` Maintain runbooks for common scenarios: credential compromise, host compromise, data exposure, ransomware, supply chain compromise, DDoS.
- `IR-192` Maintain an asset and data inventory so scope can be assessed quickly.
- `IR-193` Ensure responders have the access they need in advance, including break-glass credentials stored securely.
- `IR-194` Run a tabletop exercise at least annually and record what it exposed.
- `IR-195` Verify that backups restore, before an incident requires it.
- `IR-196` Keep third-party and vendor security contacts on file.

---

## Third-party incidents

**MUST**

- `IR-210` Treat a vendor or dependency compromise as an incident affecting the project.
- `IR-211` Rotate every credential shared with the affected vendor.
- `IR-212` Review logs for activity originating from the integration.
- `IR-213` Assess what data the vendor held or could reach.
- `IR-214` Track vendor remediation and confirm it before restoring the integration.

---

## Verification

| Requirement | Method | Evidence |
|---|---|---|
| `IR-001`, `IR-190`–`IR-193` | Documented | Plan, contact list, and runbooks in the repository, reviewed within 12 months |
| `IR-010`, `IR-194` | Documented | Exercise notes with findings and actions |
| `IR-008`, `IR-170`–`IR-174` | Documented | Postmortems with tracked action items |
| `IR-004`, `IR-095`–`IR-098` | Documented | Evidence procedure covering capture, integrity, and custody |
| `IR-195` | Documented | Restore test notes. See [DEPLOYMENT.md](DEPLOYMENT.md#backup-and-recovery) |
