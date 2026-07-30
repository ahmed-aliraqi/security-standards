# Privacy and Data Protection

<!-- nav:start -->
[Home](README.md) › Data and cryptography › **Privacy**

<details>
<summary>All documents</summary>

<br>

**Foundations** — [Standard](SECURITY-STANDARD.md) · [Checklist](SECURITY-CHECKLIST.md) · [Lifecycle](SDLC.md) · [Code review](CODE-REVIEW.md) · [Release gate](PRODUCTION-READINESS.md) · [Compliance](COMPLIANCE.md) · [Glossary](GLOSSARY.md)

**Identity and access** — [Authentication](AUTHENTICATION.md) · [Authorization](AUTHORIZATION.md) · [Sessions](SESSION-MANAGEMENT.md) · [Passwords](PASSWORD-POLICY.md)

**Application security** — [Input validation](INPUT-VALIDATION.md) · [Injection](INJECTION.md) · [XSS](XSS.md) · [CSRF](CSRF.md) · [SSRF](SSRF.md) · [File uploads](FILE-UPLOADS.md) · [API security](API-SECURITY.md) · [Error handling](ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](ENCRYPTION.md) · [Secrets](SECRETS-MANAGEMENT.md) · [Database](DATABASE.md) · **Privacy**

**Platform and operations** — [Security headers](SECURITY-HEADERS.md) · [CORS](CORS.md) · [Deployment](DEPLOYMENT.md) · [Logging](LOGGING.md) · [Monitoring](MONITORING.md) · [Incident response](INCIDENT-RESPONSE.md) · [Dependencies](DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](OWASP-TOP10.md) · [CWE mapping](CWE-MAPPING.md)

**Project** — [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

**Examples** — [Authentication](examples/authentication.md) · [Authorization](examples/authorization.md) · [Sessions](examples/session-management.md) · [Passwords](examples/password-policy.md) · [Input validation](examples/input-validation.md) · [Injection](examples/injection.md) · [XSS](examples/xss.md) · [CSRF](examples/csrf.md) · [SSRF](examples/ssrf.md) · [File uploads](examples/file-uploads.md) · [API security](examples/api-security.md) · [Error handling](examples/error-handling.md) · [Cryptography](examples/encryption.md) · [Secrets](examples/secrets-management.md) · [Database](examples/database.md) · [Security headers](examples/security-headers.md) · [CORS](examples/cors.md) · [Deployment](examples/deployment.md) · [Logging](examples/logging.md) · [Dependencies](examples/dependency-management.md)

</details>
<!-- nav:end -->

Privacy engineering is mostly unglamorous: knowing what personal data you hold, why you hold it, how long you keep it, and being able to delete or export it on request. Systems that never answered those questions at design time end up answering them under deadline, badly.

## Purpose

- Define how personal data is identified, minimised, and protected.
- Make retention and deletion automatic rather than aspirational.
- Support data subject rights without an engineering fire drill each time.

## Scope

Any personal data the project collects, processes, stores, or transmits — in databases, logs, caches, analytics, backups, exports, and third-party services.

- **Related:** [LOGGING.md](LOGGING.md) · [DATABASE.md](DATABASE.md) · [ENCRYPTION.md](ENCRYPTION.md) · [COMPLIANCE.md](COMPLIANCE.md)
- **Maps to:** GDPR, CCPA/CPRA, and comparable regimes · OWASP A02:2021, A04:2021 · CWE-359, CWE-200, CWE-212

> This document is engineering guidance, not legal advice. Where the two conflict, get a lawyer involved.

---

## Core requirements

**MUST**

- `PRIV-001` Maintain an inventory of the personal data the system holds: what, where, why, how long, and who can reach it.
- `PRIV-002` Collect only the data the feature actually needs.
- `PRIV-003` Use personal data only for the purpose it was collected for.
- `PRIV-004` Define and enforce a retention period for every category of personal data.
- `PRIV-005` Support deletion and export of a person's data.
- `PRIV-006` Encrypt personal data at rest and in transit. See [ENCRYPTION.md](ENCRYPTION.md).
- `PRIV-007` Restrict access to personal data by role and log every access to Restricted data.
- `PRIV-008` Anonymise or pseudonymise data used outside production.
- `PRIV-009` Consider privacy at design time, not after implementation.
- `PRIV-010` Maintain records of third parties that receive personal data.

**MUST NOT**

- `PRIV-011` Collect data "in case it is useful later".
- `PRIV-012` Retain personal data past its defined retention period.
- `PRIV-013` Use production personal data in development, test, or demo environments without irreversible anonymisation.
- `PRIV-014` Send personal data to a third party without a lawful basis and a contract.
- `PRIV-015` Log the prohibited fields in [LOGGING.md](LOGGING.md#data-that-must-never-be-logged).
- `PRIV-016` Make privacy-affecting defaults opt-out.

---

## Classifying personal data

| Category | Examples | Handling |
|---|---|---|
| **Direct identifiers** | Name, email, phone, address, account ID | Confidential; encrypted; access-controlled |
| **Government identifiers** | National ID, passport, driver's licence, tax ID | Restricted; field-level encryption; access logged and alerted |
| **Financial** | Card data, bank details, transaction history | Restricted; tokenise where possible; never log |
| **Special category** | Health, biometric, genetic, race, religion, political opinion, sexual orientation, trade union membership | Restricted; explicit legal basis; strictest controls |
| **Behavioural** | Activity logs, location, device identifiers, cookies | Confidential; minimise; short retention |
| **Derived** | Profiles, scores, inferences | Treat as the highest category it was derived from |
| **Pseudonymised** | Data keyed by an opaque identifier | Still personal data while the key exists |
| **Anonymised** | Irreversibly aggregated, no re-identification path | Outside personal data rules — verify irreversibility before claiming it |

**MUST**

- `PRIV-030` Classify each field at design time and record it in the data inventory.
- `PRIV-031` Verify that "anonymised" data cannot be re-identified by combination with other data you hold.

---

## Data minimisation

**MUST**

- `PRIV-050` Justify every personal data field against a specific feature.
- `PRIV-051` Prefer non-identifying alternatives — an age band over a birth date, a region over an address, a hash over an identifier.
- `PRIV-052` Truncate or aggregate where full precision is not required.
- `PRIV-053` Separate identity from behaviour where analytics does not need identity.
- `PRIV-054` Delete intermediate data once it has served its purpose.
- `PRIV-055` Review collected fields periodically and remove those no longer used.

---

## Retention and deletion

**MUST**

- `PRIV-070` Define a retention period for every category, based on purpose and legal obligation.
- `PRIV-071` Automate deletion at end of retention.
- `PRIV-072` Delete from every location: primary store, replicas, caches, search indexes, message queues, object storage, analytics, exports, logs, and backups.
- `PRIV-073` Document the backup deletion lag — data removed from primaries but still in backups until those expire.
- `PRIV-074` Distinguish soft deletion from erasure; soft deletion does not satisfy an erasure request.
- `PRIV-075` Delete or anonymise data at third-party processors as well.
- `PRIV-076` Log deletion actions with timestamp and scope.
- `PRIV-077` Suspend deletion under legal hold, and record why.

### Reference retention schedule

| Data | Retention |
|---|---|
| Active account data | Life of account |
| Deleted account data | 30 days (recovery window), then erased |
| Transaction and invoice records | 7 years (statutory) |
| Authentication and audit logs | 1 year |
| Application logs | 90 days |
| Analytics events | 14 months |
| Marketing contact data | Until consent withdrawn, reviewed annually |
| Support conversations | 2 years |
| Backups | 30–90 days rolling |
| CV / applicant data | 6 months after decision, unless consent given |

Adjust per project and jurisdiction — but write it down and enforce it in code.

---

## Data subject rights

**MUST**

- `PRIV-090` Provide a documented path for access, export, correction, deletion, restriction, objection, and portability requests.
- `PRIV-091` Verify the requester's identity before acting — without collecting more personal data than needed.
- `PRIV-092` Respond within the statutory deadline (one month under GDPR, extendable to three with notice).
- `PRIV-093` Export in a structured, machine-readable format (JSON or CSV).
- `PRIV-094` Include data held by processors and third parties in access and deletion.
- `PRIV-095` Log every request and its resolution.
- `PRIV-096` Deliver exports over an authenticated channel with a short-lived link, never by plain email attachment.

**MUST NOT**

- `PRIV-097` Charge for a first request, or make the process harder than account creation.
- `PRIV-098` Include other people's personal data in an export.

### Export shape

```json
{
  "generated_at": "2026-07-30T14:22:03Z",
  "subject_id": "usr_01J8Z5K3Q7X4M2N9P0R1S2T3U4",
  "profile":   { "email": "…", "name": "…", "created_at": "…" },
  "activity":  [ { "type": "login", "at": "…", "ip": "…" } ],
  "content":   [ { "type": "document", "id": "…", "created_at": "…" } ],
  "consents":  [ { "purpose": "marketing", "granted_at": "…", "withdrawn_at": null } ],
  "third_parties": [ { "name": "…", "purpose": "…", "categories": ["email"] } ]
}
```

### Deletion checklist

```
[ ] Identity verified
[ ] Primary records deleted or anonymised
[ ] Replicas and read models updated
[ ] Caches invalidated
[ ] Search indexes purged
[ ] Object storage (uploads, exports) deleted
[ ] Analytics identifiers removed or unlinked
[ ] Third-party processors instructed
[ ] Log retention documented (and personal identifiers minimised)
[ ] Backup expiry window documented and communicated
[ ] Deletion recorded in the audit log
```

---

## Consent

**MUST**

- `PRIV-110` Obtain consent where consent is the lawful basis — freely given, specific, informed, unambiguous.
- `PRIV-111` Record what was consented to, when, and how.
- `PRIV-112` Make withdrawal as easy as granting.
- `PRIV-113` Default optional processing to off; pre-ticked boxes are not consent.
- `PRIV-114` Separate consent per purpose; bundling is not valid.
- `PRIV-115` Stop the processing promptly when consent is withdrawn.

**MUST NOT**

- `PRIV-116` Make access to a service conditional on consent to unrelated processing.
- `PRIV-117` Use dark patterns that nudge toward acceptance.

---

## Non-production data

**MUST**

- `PRIV-130` Generate synthetic data for development and testing wherever practical.
- `PRIV-131` Where production data must be used, anonymise irreversibly before it leaves production — not after it arrives.
- `PRIV-132` Preserve referential integrity in anonymised data so tests remain meaningful.
- `PRIV-133` Restrict and log access to any environment containing real personal data, and apply production-grade controls to it.
- `PRIV-134` Delete non-production copies on a short schedule.

**MUST NOT**

- `PRIV-135` Copy production data into a local machine, a shared drive, a spreadsheet, or a support ticket.
- `PRIV-136` Rely on masking that is reversible, or that leaves quasi-identifiers intact (rare combinations of date of birth, postcode, and gender re-identify most people).

---

## Third parties

**MUST**

- `PRIV-150` Keep a register of every processor receiving personal data: what, why, where, and under which agreement.
- `PRIV-151` Have a data processing agreement in place before sending data.
- `PRIV-152` Assess the transfer mechanism where data crosses jurisdictions.
- `PRIV-153` Send the minimum data the integration needs.
- `PRIV-154` Review third-party access at least annually and revoke what is unused.
- `PRIV-155` Ensure deletion propagates to processors.

---

## Privacy by design

**MUST**

- `PRIV-170` Complete a privacy assessment during design for features involving personal data.
- `PRIV-171` Design deletion and export paths at the same time as creation paths.
- `PRIV-172` Default to the most privacy-protective setting.
- `PRIV-173` Show users what data is held about them and let them correct it.
- `PRIV-174` Conduct a full impact assessment for high-risk processing — large-scale special category data, systematic monitoring, or automated decisions with legal effect.

### Design questions

- What personal data does this feature create, and why?
- Can the feature work with less, or with pseudonymous data?
- Where will it end up — logs, analytics, third parties, exports?
- How is it deleted when the account is deleted?
- How does it appear in a data export?
- Who can see it, and is that access logged?

---

## Breach handling

**MUST**

- `PRIV-190` Treat any unauthorised access to personal data as an incident. See [INCIDENT-RESPONSE.md](INCIDENT-RESPONSE.md).
- `PRIV-191` Assess whether the breach is notifiable, and record the reasoning either way.
- `PRIV-192` Notify the supervisory authority within 72 hours of becoming aware, where required.
- `PRIV-193` Notify affected individuals where the risk to them is high.
- `PRIV-194` Keep a record of all breaches, including those judged not notifiable.

---

## Verification

| Requirement | Method | Evidence |
|---|---|---|
| `PRIV-001`, `PRIV-030` | Documented | Data inventory kept with the code, reviewed each release |
| `PRIV-070`–`PRIV-077` | Test | Automated deletion job removes records past retention across all stores |
| `PRIV-090`–`PRIV-096` | Test | End-to-end export and deletion tests with a seeded subject |
| `PRIV-013`, `PRIV-130`–`PRIV-136` | Documented | Anonymisation pipeline; scan for real identifiers in non-production |
| `PRIV-015` | Test | Personal data redaction asserted in log output |
| `PRIV-110`–`PRIV-115` | Test | Consent record created, withdrawal stops processing |
| `PRIV-150`–`PRIV-155` | Documented | Processor register reviewed annually |
