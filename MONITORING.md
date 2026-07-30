# Monitoring and Detection

<!-- nav:start -->
[Home](README.md) › Platform and operations › **Monitoring**

<details>
<summary>All documents</summary>

<br>

**Foundations** — [Standard](SECURITY-STANDARD.md) · [Checklist](SECURITY-CHECKLIST.md) · [Lifecycle](SDLC.md) · [Code review](CODE-REVIEW.md) · [Release gate](PRODUCTION-READINESS.md) · [Compliance](COMPLIANCE.md) · [Glossary](GLOSSARY.md)

**Identity and access** — [Authentication](AUTHENTICATION.md) · [Authorization](AUTHORIZATION.md) · [Sessions](SESSION-MANAGEMENT.md) · [Passwords](PASSWORD-POLICY.md)

**Application security** — [Input validation](INPUT-VALIDATION.md) · [Injection](INJECTION.md) · [XSS](XSS.md) · [CSRF](CSRF.md) · [SSRF](SSRF.md) · [File uploads](FILE-UPLOADS.md) · [API security](API-SECURITY.md) · [Error handling](ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](ENCRYPTION.md) · [Secrets](SECRETS-MANAGEMENT.md) · [Database](DATABASE.md) · [Privacy](PRIVACY.md)

**Platform and operations** — [Security headers](SECURITY-HEADERS.md) · [CORS](CORS.md) · [Deployment](DEPLOYMENT.md) · [Logging](LOGGING.md) · **Monitoring** · [Incident response](INCIDENT-RESPONSE.md) · [Dependencies](DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](OWASP-TOP10.md) · [CWE mapping](CWE-MAPPING.md)

**Project** — [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

**Examples** — [Authentication](examples/authentication.md) · [Authorization](examples/authorization.md) · [Sessions](examples/session-management.md) · [Passwords](examples/password-policy.md) · [Input validation](examples/input-validation.md) · [Injection](examples/injection.md) · [XSS](examples/xss.md) · [CSRF](examples/csrf.md) · [SSRF](examples/ssrf.md) · [File uploads](examples/file-uploads.md) · [API security](examples/api-security.md) · [Error handling](examples/error-handling.md) · [Cryptography](examples/encryption.md) · [Secrets](examples/secrets-management.md) · [Database](examples/database.md) · [Security headers](examples/security-headers.md) · [CORS](examples/cors.md) · [Deployment](examples/deployment.md) · [Logging](examples/logging.md) · [Dependencies](examples/dependency-management.md)

</details>
<!-- nav:end -->

Logging without detection is archaeology. The point of recording security events is that something reacts to them — quickly, automatically, and with enough context that the responder knows what to do at 03:00.

## Purpose

- Define the detections every system must have.
- Set expectations for alert quality: actionable, routed, and owned.
- Ensure the monitoring stack itself is monitored.

## Scope

Application security telemetry, infrastructure monitoring, alerting, and the on-call path that consumes them.

- **Related:** [LOGGING.md](LOGGING.md) · [INCIDENT-RESPONSE.md](INCIDENT-RESPONSE.md) · [AUTHENTICATION.md](AUTHENTICATION.md) · [DEPLOYMENT.md](DEPLOYMENT.md)
- **Maps to:** OWASP A09:2021 Security Logging and Monitoring Failures · CWE-778, CWE-223, CWE-1295

---

## Core requirements

**MUST**

- `MON-001` Implement every detection in [Required detections](#required-detections).
- `MON-002` Route every alert to an owner who can act on it.
- `MON-003` Include in each alert: what fired, why, affected principal or resource, severity, and a runbook link.
- `MON-004` Define a response time expectation per severity.
- `MON-005` Monitor the monitoring — alert when a log source stops reporting or an alerting rule fails to evaluate.
- `MON-006` Retain detection data long enough to investigate. See [LOGGING.md](LOGGING.md#retention).
- `MON-007` Review and tune alerts regularly; a noisy alert is a broken alert.
- `MON-008` Test detections — alerts MUST be verified to fire, at least by a periodic synthetic event.

**MUST NOT**

- `MON-009` Send alerts to an unmonitored channel or mailbox.
- `MON-010` Silence an alert without recording why and when it will be revisited.
- `MON-011` Rely on someone reading a dashboard as a detection mechanism.

---

## Required detections

### Authentication

| Detection | Trigger | Severity |
|---|---|---|
| Brute force against one account | ≥ 10 failures for one identifier in 5 minutes | Medium |
| Credential stuffing | ≥ 100 failures across ≥ 50 identifiers from a narrow source set in 10 minutes | High |
| Password spraying | One password attempted against many identifiers | High |
| Impossible travel | Successful logins from geographically implausible locations | Medium |
| Login from a new country for a privileged account | First occurrence | Medium |
| MFA failure burst | ≥ 5 failures for one principal in 10 minutes | Medium |
| MFA disabled or replaced | Any occurrence | High |
| Successful login after ≥ 20 recent failures | Any occurrence | High |
| Dormant account reactivated | Login after 90+ days inactive | Medium |
| Bulk account lockouts | ≥ 20 accounts locked in 15 minutes | High |

### Authorization

| Detection | Trigger | Severity |
|---|---|---|
| Authorization denial burst | ≥ 20 denials for one principal in 5 minutes | Medium |
| Cross-tenant access attempt | Any occurrence | High |
| Privilege granted | Any role or permission grant | High |
| Administrative role assigned | Any occurrence | Critical |
| Impersonation started | Any occurrence | High |
| Access to Restricted data outside normal pattern | Volume or time anomaly | High |

### Application attack signals

| Detection | Trigger | Severity |
|---|---|---|
| Injection payloads in input | Pattern match on validation failures | Medium |
| Path traversal attempts | Any occurrence | Medium |
| SSRF destination blocked | Any occurrence | High |
| Malware detected in upload | Any occurrence | High |
| CSP violation burst | Sustained increase over baseline | Medium |
| CSRF token failure burst | ≥ 20 in 5 minutes | Medium |
| Rate limit exceeded persistently | Same principal or source over 30 minutes | Medium |
| Unusual `4xx`/`5xx` ratio | Deviation from baseline | Medium |
| Enumeration pattern | Sequential identifier access producing `403`/`404` | Medium |

### Data and infrastructure

| Detection | Trigger | Severity |
|---|---|---|
| Bulk export or download | Volume above the principal's baseline | High |
| Mass delete | Above threshold in a short window | High |
| Database administrative login | Outside a change window | High |
| Schema change in production | Outside a deployment | Critical |
| Secret store access anomaly | Unusual identity, volume, or source | High |
| Configuration or firewall change | Any occurrence | High |
| New deployment | Every deployment (informational, for correlation) | Info |
| Container escape indicators | Privileged operation from a workload | Critical |
| Egress to a blocked or unexpected destination | Any occurrence | High |
| Certificate expiring | 30 days remaining | Medium |
| Certificate expired | Any occurrence | Critical |
| Backup failed | Any occurrence | High |
| Log pipeline stalled | No events from a source for 15 minutes | High |

---

## Severity and response

| Severity | Definition | Notify | Respond within |
|---|---|---|---|
| **Critical** | Active compromise or imminent severe impact | Page on-call immediately | 15 minutes |
| **High** | Probable attack or loss of a control | Page during hours, alert channel out of hours | 1 hour |
| **Medium** | Suspicious activity needing review | Alert channel | 1 business day |
| **Low** | Informational, trend-relevant | Dashboard or digest | Best effort |

**MUST**

- `MON-030` Define an escalation path when the first responder does not acknowledge.
- `MON-031` Declare an incident when a Critical alert is confirmed. See [INCIDENT-RESPONSE.md](INCIDENT-RESPONSE.md).
- `MON-032` Record the disposition of every High and Critical alert — true positive, false positive, or benign — and feed it back into tuning.

---

## Metrics

Track these continuously; they answer "is this getting better or worse?".

| Metric | Why it matters |
|---|---|
| Authentication success and failure rate | Baseline for attack detection |
| MFA coverage (% of eligible accounts) | Real exposure to credential attacks |
| Authorization denial rate | Sudden change signals probing or a broken deployment |
| Rate limit trigger rate | Abuse and capacity pressure |
| `4xx` / `5xx` rates by endpoint | Availability and attack surface |
| Time to detect (MTTD) | Detection effectiveness |
| Time to respond (MTTR) | Response effectiveness |
| Open vulnerabilities by severity and age | Remediation health |
| Dependency patch lag | Supply chain exposure |
| Secret age distribution | Rotation discipline |
| Backup success rate and last restore test | Recoverability |
| Certificate expiry horizon | Avoidable outages |
| Alert precision (true positives / total) | Alert quality |

---

## Dashboards

**SHOULD**

- `MON-050` Maintain a security overview showing authentication trends, denial rates, active alerts, and open vulnerabilities.
- `MON-051` Maintain a per-service view linking deployments to error and latency changes.
- `MON-052` Make dashboards available to everyone building the system — visibility drives ownership.

Dashboards support investigation. They are not a detection mechanism (`MON-011`).

---

## Anomaly detection

**SHOULD**

- `MON-070` Baseline normal behaviour per principal and per endpoint, and alert on material deviation: volume, time of day, geography, and data access patterns.
- `MON-071` Score authentication risk from device, network, velocity, and geography signals, feeding step-up authentication. See [AUTHENTICATION.md](AUTHENTICATION.md#credential-stuffing-protection).

**MUST**

- `MON-072` Keep deterministic rule-based detections for the events in [Required detections](#required-detections). Statistical methods supplement them; they do not replace them.

---

## Correlation

**MUST**

- `MON-090` Propagate a correlation identifier across services, jobs, and log sources.
- `MON-091` Aggregate application, infrastructure, and identity provider logs into one searchable store.
- `MON-092` Normalise event fields across sources so a single query can follow an actor end to end.

**SHOULD**

- `MON-093` Enrich events with context — account tier, geolocation, ASN, device reputation.

---

## Health of the monitoring stack

**MUST**

- `MON-110` Alert when a log source stops sending events.
- `MON-111` Alert when the alerting pipeline itself fails, using an independent path.
- `MON-112` Monitor ingestion lag; detection that arrives an hour late is not detection.
- `MON-113` Alert on changes to detection rules, log configuration, or retention settings.
- `MON-114` Run a synthetic security event periodically and confirm the alert fires end to end.

---

## Verification

| Requirement | Method | Evidence |
|---|---|---|
| `MON-001` | Test | Each required detection triggered in a test environment and observed to fire |
| `MON-002`–`MON-004` | Documented | Alert routing table with owners and response expectations |
| `MON-005`, `MON-110`–`MON-114` | Test | Log source stopped in staging produces an alert |
| `MON-032` | Documented | Alert disposition records reviewed periodically |
| `MON-008`, `MON-114` | Automated | Scheduled synthetic event with an assertion on the alert |

---

## Implementation notes

- Event taxonomy and required fields — [LOGGING.md](LOGGING.md#events-that-must-be-logged)
- Escalation and incident handling — [INCIDENT-RESPONSE.md](INCIDENT-RESPONSE.md)
