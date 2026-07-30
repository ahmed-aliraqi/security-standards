# Logging and Audit

<!-- nav:start -->
[Home](README.md) › Platform and operations › **Logging** · [Examples →](examples/logging.md)

<details>
<summary>All documents</summary>

<br>

**Foundations** — [Standard](SECURITY-STANDARD.md) · [Checklist](SECURITY-CHECKLIST.md) · [Lifecycle](SDLC.md) · [Code review](CODE-REVIEW.md) · [Release gate](PRODUCTION-READINESS.md) · [Compliance](COMPLIANCE.md) · [Glossary](GLOSSARY.md)

**Identity and access** — [Authentication](AUTHENTICATION.md) · [Authorization](AUTHORIZATION.md) · [Sessions](SESSION-MANAGEMENT.md) · [Passwords](PASSWORD-POLICY.md)

**Application security** — [Input validation](INPUT-VALIDATION.md) · [Injection](INJECTION.md) · [XSS](XSS.md) · [CSRF](CSRF.md) · [SSRF](SSRF.md) · [File uploads](FILE-UPLOADS.md) · [API security](API-SECURITY.md) · [Error handling](ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](ENCRYPTION.md) · [Secrets](SECRETS-MANAGEMENT.md) · [Database](DATABASE.md) · [Privacy](PRIVACY.md)

**Platform and operations** — [Security headers](SECURITY-HEADERS.md) · [CORS](CORS.md) · [Deployment](DEPLOYMENT.md) · **Logging** · [Monitoring](MONITORING.md) · [Incident response](INCIDENT-RESPONSE.md) · [Dependencies](DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](OWASP-TOP10.md) · [CWE mapping](CWE-MAPPING.md)

**Project** — [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

**Examples** — [Authentication](examples/authentication.md) · [Authorization](examples/authorization.md) · [Sessions](examples/session-management.md) · [Passwords](examples/password-policy.md) · [Input validation](examples/input-validation.md) · [Injection](examples/injection.md) · [XSS](examples/xss.md) · [CSRF](examples/csrf.md) · [SSRF](examples/ssrf.md) · [File uploads](examples/file-uploads.md) · [API security](examples/api-security.md) · [Error handling](examples/error-handling.md) · [Cryptography](examples/encryption.md) · [Secrets](examples/secrets-management.md) · [Database](examples/database.md) · [Security headers](examples/security-headers.md) · [CORS](examples/cors.md) · [Deployment](examples/deployment.md) · [Logging](examples/logging.md) · [Dependencies](examples/dependency-management.md)

</details>
<!-- nav:end -->

Logs are how you find out what happened — during an incident, during an investigation, and during a routine "did that actually work?". Two failure modes matter equally: logging too little to reconstruct an event, and logging so much that the log itself becomes the breach.

## Purpose

- Define the events every system must record.
- Define the data that must never reach a log, under any circumstances.
- Make logs trustworthy: structured, complete, tamper-evident, and retained long enough to be useful.

## Scope

Application logs, audit trails, access logs, infrastructure logs, and any telemetry pipeline carrying request or user data.

- **Related:** [MONITORING.md](MONITORING.md) · [INCIDENT-RESPONSE.md](INCIDENT-RESPONSE.md) · [PRIVACY.md](PRIVACY.md) · [ERROR-HANDLING.md](ERROR-HANDLING.md)
- **Maps to:** OWASP A09:2021 Security Logging and Monitoring Failures · CWE-778, CWE-532, CWE-117, CWE-223, CWE-779

---

## Core requirements

**MUST**

- `LOG-001` Emit structured logs (JSON) with consistent field names across services.
- `LOG-002` Include a correlation identifier on every log record, propagated across service boundaries.
- `LOG-003` Timestamp every record in UTC with millisecond precision, in ISO 8601 format.
- `LOG-004` Ship logs to a centralised store the application's own service account cannot modify or delete.
- `LOG-005` Redact sensitive fields before the record leaves the process.
- `LOG-006` Log security events with enough context to reconstruct the event without the original request.
- `LOG-007` Keep logs available for the retention period in [Retention](#retention).
- `LOG-008` Protect log access with authentication, authorization, and its own audit trail.
- `LOG-009` Monitor the logging pipeline itself and alert when it stops or falls behind.
- `LOG-010` Synchronise clocks (NTP) across all hosts so ordering is meaningful.

**MUST NOT**

- `LOG-011` Log any item from [Data that must never be logged](#data-that-must-never-be-logged).
- `LOG-012` Allow the application identity to delete or rewrite historical logs.
- `LOG-013` Let logging failures break request handling — degrade, buffer, and alert instead.
- `LOG-014` Log at debug or trace level in production.
- `LOG-015` Write logs only to local disk on ephemeral infrastructure.

---

## Events that must be logged

### Authentication

- Login success — principal, method, source, device, correlation ID
- Login failure — attempted identifier, reason category, source
- Logout, and session termination including forced revocation
- MFA challenge issued, succeeded, failed
- MFA enrolment, replacement, removal
- Password change, reset requested, reset completed
- Account lockout and unlock
- Token issued, refreshed, revoked
- Impersonation start and end

### Authorization

- Access denied — principal, resource, action, reason
- Privilege escalation attempt
- Role or permission granted, changed, revoked
- Access to Restricted data
- Cross-tenant access attempt

### Administrative and configuration

- Every administrative action — actor, target, before/after summary
- Configuration change, including feature flags that affect security
- Deployment, rollback, and migration
- Account creation, suspension, deletion
- Data export, bulk read, and report generation
- Firewall, security group, or policy change

### Application and security events

- Input validation failures that indicate probing (injection payloads, traversal attempts)
- Rate limit exceeded
- CSRF token failure
- File upload — principal, name, type, size, scan result
- Malware detection and quarantine
- Outbound request blocked by SSRF controls
- Unhandled exception — with correlation ID, without sensitive data
- Integrity check failure
- Certificate or key rotation

### Required fields

```json
{
  "timestamp": "2026-07-30T14:22:03.481Z",
  "level": "warn",
  "event": "auth.login.failed",
  "correlation_id": "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0",
  "actor": { "id": "usr_01J8Z5K3", "type": "user", "tenant": "tnt_01J8Z5" },
  "source": { "ip": "203.0.113.24", "user_agent": "Mozilla/5.0", "asn": 64496 },
  "target": { "type": "session", "id": null },
  "outcome": "failure",
  "reason": "invalid_credentials",
  "service": "api",
  "version": "2026.07.3"
}
```

**MUST**

- `LOG-030` Use a stable, namespaced event taxonomy (`auth.login.failed`, `authz.denied`, `admin.role.granted`) so detections do not depend on message text.
- `LOG-031` Record outcome explicitly (`success` / `failure`) rather than implying it.
- `LOG-032` Record the actor for every action, including automated and system actors.

---

## Data that must never be logged

**MUST NOT** appear in any log, at any level, in any environment:

| Category | Examples |
|---|---|
| Credentials | Passwords, password hashes, password hints, PINs, answers to any knowledge factor |
| Tokens | Session identifiers, access and refresh tokens, API keys, CSRF tokens, reset and verification tokens, OAuth codes |
| Keys | Private keys, symmetric keys, key material of any kind, seeds |
| MFA data | TOTP secrets, one-time codes, recovery codes |
| Payment data | Full card numbers, CVV/CVC, magnetic stripe data, bank account numbers |
| Government identifiers | National ID, passport, driver's licence, tax identifier |
| Special-category data | Health, biometric, genetic, racial or ethnic origin, political opinions, religion, sexual orientation, trade union membership |
| Request internals | Full request bodies containing any of the above, `Authorization` headers, `Cookie` headers, database connection strings |
| Encryption context | Initialisation vectors paired with ciphertext, key identifiers with key material |

**MUST**

- `LOG-050` Redact at the logging layer, not at each call site — a central formatter or processor.
- `LOG-051` Maintain a redaction field list and apply it recursively to nested structures.
- `LOG-052` Mask rather than drop where the field aids investigation: `card=************4242`, `email=a***@example.com`.
- `LOG-053` Truncate and redact request and response bodies by default; opt in per field, never opt out.
- `LOG-054` Apply the same rules to third-party log shippers, APM agents, and error trackers.
- `LOG-055` Test redaction — a test MUST assert that a known secret does not appear in output.

```php
// A single processor applied to every handler — not a call-site concern
final class RedactSensitive
{
    private const KEYS = [
        'password', 'password_confirmation', 'token', 'secret', 'authorization',
        'cookie', 'api_key', 'card_number', 'cvv', 'national_id',
    ];

    public function __invoke(array $context): array
    {
        foreach ($context as $key => $value) {
            $context[$key] = match (true) {
                in_array(strtolower((string) $key), self::KEYS, true) => '[redacted]',
                is_array($value) => $this($value),
                default => $value,
            };
        }

        return $context;
    }
}
```

---

## Personal data in logs

**MUST**

- `LOG-070` Minimise personal data in logs; prefer opaque internal identifiers over names and email addresses.
- `LOG-071` Document what personal data logs contain, and cover logs in the project's retention schedule.
- `LOG-072` Include logs in data subject access and erasure handling, or justify an exemption. See [PRIVACY.md](PRIVACY.md).
- `LOG-073` Restrict access to logs containing personal data on a need-to-know basis.
- `LOG-074` Treat IP addresses as personal data where local law requires it.

---

## Log integrity

**MUST**

- `LOG-090` Write audit logs to append-only storage, or storage with object-lock/immutability.
- `LOG-091` Ship logs off the originating host promptly — within seconds, not on a batch schedule measured in hours.
- `LOG-092` Restrict who can delete logs, and log those deletions.
- `LOG-093` Alert on gaps in the log stream, on logging service failure, and on audit configuration changes.

**SHOULD**

- `LOG-094` Chain or sign audit records (hash chain, signed batches) for tamper evidence where the audit trail carries legal weight.

---

## Log injection

An attacker who controls a log field can forge entries, break parsers, or attack whoever opens the file.

**MUST**

- `LOG-110` Log untrusted values as discrete structured fields, never concatenated into a message string.
- `LOG-111` Strip or escape CR, LF, and control characters in any untrusted value.
- `LOG-112` Bound the length of logged untrusted values.
- `LOG-113` Neutralise formula-leading characters when exporting logs to CSV. See [XSS.md](XSS.md#csv--spreadsheet-injection).
- `LOG-114` Encode log content on output in any web-based log viewer.

```php
// PROHIBITED — a CRLF in $email injects an entire fake record
Log::info("Login failed for {$email}");

// REQUIRED — the untrusted value stays a discrete field
Log::info('login failed', [
    'event'        => 'auth.login.failed',
    'email_masked' => mask($email),
]);
```

---

## Retention

| Log type | Minimum retention |
|---|---|
| Authentication and authorization | 1 year |
| Administrative and configuration changes | 1 year |
| Security events and alerts | 1 year |
| Access to Restricted data | 1 year |
| Application errors | 90 days |
| Access / request logs | 90 days |
| Debug (non-production only) | 7 days |

**MUST**

- `LOG-130` Retain security-relevant logs for at least one year, hot for 90 days and archived thereafter.
- `LOG-131` Delete logs at the end of retention, on an automated schedule.
- `LOG-132` Extend retention where a legal hold or an open incident requires it, and record why.

Longer retention may be required by regulation — see [COMPLIANCE.md](COMPLIANCE.md).

---

## Verification

| Requirement | Method | Evidence |
|---|---|---|
| `LOG-001`–`LOG-003` | Test | Log output parses as JSON with required fields present |
| `LOG-011`, `LOG-050`–`LOG-055` | Test | Planted secret in a request never appears in log output |
| Events section | Test | Each listed event asserted to emit a record with the right taxonomy |
| `LOG-110`–`LOG-112` | Test | CRLF payload in a logged field produces one record, not two |
| `LOG-090`–`LOG-093` | Documented | Storage immutability settings and alerting configuration |
| `LOG-130`–`LOG-131` | Documented | Retention policy configured in the log platform |

---

## Implementation notes

Worked examples for every requirement in this document — configuration, code, and the tests that prove them: **[examples/logging.md](examples/logging.md)**
