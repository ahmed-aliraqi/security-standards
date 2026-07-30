# Error Handling

<!-- nav:start -->
[Home](README.md) › Application security › **Error handling** · [Examples →](examples/error-handling.md)

<details>
<summary>All documents</summary>

<br>

**Foundations** — [Standard](SECURITY-STANDARD.md) · [Checklist](SECURITY-CHECKLIST.md) · [Lifecycle](SDLC.md) · [Code review](CODE-REVIEW.md) · [Release gate](PRODUCTION-READINESS.md) · [Compliance](COMPLIANCE.md) · [Glossary](GLOSSARY.md)

**Identity and access** — [Authentication](AUTHENTICATION.md) · [Authorization](AUTHORIZATION.md) · [Sessions](SESSION-MANAGEMENT.md) · [Passwords](PASSWORD-POLICY.md)

**Application security** — [Input validation](INPUT-VALIDATION.md) · [Injection](INJECTION.md) · [XSS](XSS.md) · [CSRF](CSRF.md) · [SSRF](SSRF.md) · [File uploads](FILE-UPLOADS.md) · [API security](API-SECURITY.md) · **Error handling**

**Data and cryptography** — [Cryptography](ENCRYPTION.md) · [Secrets](SECRETS-MANAGEMENT.md) · [Database](DATABASE.md) · [Privacy](PRIVACY.md)

**Platform and operations** — [Security headers](SECURITY-HEADERS.md) · [CORS](CORS.md) · [Deployment](DEPLOYMENT.md) · [Logging](LOGGING.md) · [Monitoring](MONITORING.md) · [Incident response](INCIDENT-RESPONSE.md) · [Dependencies](DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](OWASP-TOP10.md) · [CWE mapping](CWE-MAPPING.md)

**Project** — [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

**Examples** — [Authentication](examples/authentication.md) · [Authorization](examples/authorization.md) · [Sessions](examples/session-management.md) · [Passwords](examples/password-policy.md) · [Input validation](examples/input-validation.md) · [Injection](examples/injection.md) · [XSS](examples/xss.md) · [CSRF](examples/csrf.md) · [SSRF](examples/ssrf.md) · [File uploads](examples/file-uploads.md) · [API security](examples/api-security.md) · [Error handling](examples/error-handling.md) · [Cryptography](examples/encryption.md) · [Secrets](examples/secrets-management.md) · [Database](examples/database.md) · [Security headers](examples/security-headers.md) · [CORS](examples/cors.md) · [Deployment](examples/deployment.md) · [Logging](examples/logging.md) · [Dependencies](examples/dependency-management.md)

</details>
<!-- nav:end -->

Error handling is a security control twice over: verbose errors hand attackers a map of your stack, and mishandled failures skip the checks that should have blocked a request. A good error tells the user what to do, tells the operator what happened, and tells the attacker nothing.

## Purpose

- Keep internal detail out of responses while keeping it in logs.
- Ensure failures resolve to denial rather than an unguarded fallthrough.
- Give support and engineering a correlation identifier that connects a user report to a log record.

## Scope

All error paths: HTTP responses, API responses, background jobs, CLI output, and the default handlers of the framework and web server.

- **Related:** [LOGGING.md](LOGGING.md) · [API-SECURITY.md](API-SECURITY.md) · [INPUT-VALIDATION.md](INPUT-VALIDATION.md) · [SECURITY-HEADERS.md](SECURITY-HEADERS.md)
- **Maps to:** OWASP A04:2021, A05:2021, A09:2021 · CWE-209, CWE-200, CWE-248, CWE-390, CWE-703, CWE-756

---

## Core requirements

**MUST**

- `ERR-001` Return generic error messages to clients in production.
- `ERR-002` Include a correlation identifier in every error response, and log the same identifier with full detail.
- `ERR-003` Log the full error — type, message, stack trace, context — server-side only.
- `ERR-004` Handle every error path explicitly; unhandled exceptions MUST reach a default handler that returns a safe response.
- `ERR-005` Fail closed: an error inside authentication, authorization, validation, or cryptography MUST deny the request.
- `ERR-006` Return a correct, consistent HTTP status code.
- `ERR-007` Provide custom error pages for every status the server can emit, so default server pages never appear.
- `ERR-008` Release resources — connections, locks, file handles, temporary files — on every path, including error paths.
- `ERR-009` Roll back partial state changes when an operation fails midway.

**MUST NOT**

- `ERR-010` Return stack traces, file paths, line numbers, SQL, framework versions, or internal hostnames to a client.
- `ERR-011` Enable debug mode, developer toolbars, or verbose error pages in production.
- `ERR-012` Reveal, through message or status, whether a resource or account exists when that existence is confidential.
- `ERR-013` Swallow exceptions silently, or catch broadly and continue as if nothing failed.
- `ERR-014` Include user input in an error message without contextual encoding.
- `ERR-015` Return different messages or timings that let an attacker distinguish failure causes on authentication paths.

---

## Production versus development

| Behaviour | Production | Development |
|---|---|---|
| Stack traces in response | Never | Yes |
| Error detail in response | Generic message + correlation ID | Full detail |
| Debug toolbar / profiler | Disabled | Allowed |
| Framework debug flag | Off | On |
| SQL query display | Never | Allowed |
| Verbose logging | Off (info and above) | Allowed |
| Source maps served | No | Yes |
| Directory listing | Disabled | Disabled |

**MUST**

- `ERR-030` Drive this behaviour from a single environment setting, defaulting to the production posture.
- `ERR-031` Fail startup if the debug flag is enabled while the environment is production.
- `ERR-032` Verify in the release checklist that debug is off. See [PRODUCTION-READINESS.md](PRODUCTION-READINESS.md).

```php
// Laravel — refuse to boot in an unsafe configuration
if (app()->environment('production') && config('app.debug')) {
    throw new RuntimeException('APP_DEBUG must be false in production');
}
```

---

## Response format

**MUST**

- `ERR-050` Use one error shape across the whole API.
- `ERR-051` Use a stable machine-readable error code that clients can branch on.
- `ERR-052` Keep human-readable messages generic and actionable.
- `ERR-053` Return field-level detail for validation errors only — never for authentication, authorization, or internal failures.

```json
{
  "error": "server_error",
  "message": "Something went wrong. Please try again.",
  "correlation_id": "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
}
```

```json
{
  "error": "validation_failed",
  "message": "The request could not be processed.",
  "correlation_id": "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0",
  "errors": {
    "email": ["Must be a valid email address."],
    "quantity": ["Must be an integer between 1 and 100."]
  }
}
```

### Status codes

| Status | Use for | Never leak |
|---|---|---|
| `400` | Malformed syntax | Parser internals |
| `401` | Missing or invalid authentication | Whether the account exists |
| `403` | Authenticated but not permitted | Which permission was missing, when that itself is sensitive |
| `404` | Not found, or existence is confidential | Whether the resource exists elsewhere |
| `409` | State conflict | Conflicting record contents |
| `413` | Payload too large | Internal limits beyond the documented maximum |
| `422` | Validation failed | Schema internals, column names |
| `429` | Rate limited | Other principals' usage |
| `500` | Unexpected server error | Anything at all — correlation ID only |
| `503` | Dependency unavailable | Which dependency, on public endpoints |

---

## Information disclosure

**MUST**

- `ERR-070` Remove or neutralise `Server`, `X-Powered-By`, `X-AspNet-Version`, and equivalent headers.
- `ERR-071` Return identical responses for cases an attacker could otherwise distinguish — non-existent user versus wrong password, missing record versus forbidden record.
- `ERR-072` Keep response timing consistent for authentication outcomes.
- `ERR-073` Disable directory listing, source file serving, and access to `.git`, `.env`, backup, and dotfiles.
- `ERR-074` Block access to development artefacts in production: `/telescope`, `/horizon`, `/_profiler`, `/debug`, `/actuator`, `/phpinfo.php`, `/.well-known/security-configuration`, and similar.
- `ERR-075` Keep source maps out of production, or restrict them to authenticated internal access.

**MUST NOT**

- `ERR-076` Echo internal identifiers, queue names, bucket names, or internal URLs in client-visible errors.
- `ERR-077` Return upstream provider error bodies verbatim to a client.

---

## Failing closed

**MUST**

- `ERR-090` Deny the request when the authentication or authorization service is unavailable.
- `ERR-091` Reject input when a validation dependency (schema loader, sanitiser, breach-check service on password *creation*) fails.
- `ERR-092` Abort the operation when a cryptographic operation fails; never continue with unprotected data.
- `ERR-093` Block the artefact when a security scan or signature verification cannot complete.
- `ERR-094` Hold uploads in a pending state when malware scanning is unavailable. See [FILE-UPLOADS.md](FILE-UPLOADS.md#malware-scanning).
- `ERR-095` Apply the most restrictive default when a feature flag or policy lookup fails.

**MUST NOT**

- `ERR-096` Implement a fallback that grants access when a check errors.
- `ERR-097` Use a `try/catch` that turns a failed security check into a successful path.

```php
// PROHIBITED — an outage becomes an authorization bypass
try {
    $this->authorize('view', $invoice);
} catch (ConnectionException $e) {
    Log::warning('authorization service unavailable, allowing', ['exception' => $e]);
    // execution continues as if the check had passed
}

// REQUIRED — fail closed
try {
    $this->authorize('view', $invoice);
} catch (ConnectionException $e) {
    Log::error('authorization unavailable', ['exception' => $e, 'correlation_id' => $correlationId]);

    return response()->json([
        'error'          => 'service_unavailable',
        'correlation_id' => $correlationId,
    ], 503);
}
```

---

## Retries, timeouts, and degradation

**MUST**

- `ERR-110` Set explicit connect and read timeouts on every outbound call.
- `ERR-111` Retry only idempotent operations, with exponential backoff and jitter, and a bounded attempt count.
- `ERR-112` Use idempotency keys for operations that create or move money.
- `ERR-113` Apply a circuit breaker to dependencies that can fail slowly.
- `ERR-114` Define degraded behaviour explicitly per dependency, and ensure degradation never removes a security control.

**MUST NOT**

- `ERR-115` Retry authentication or authorization failures.
- `ERR-116` Retry indefinitely, or without backoff.

---

## Background jobs and async work

**MUST**

- `ERR-130` Log job failures with the same structure and correlation identifier as request errors.
- `ERR-131` Bound retries and route exhausted jobs to a dead-letter queue.
- `ERR-132` Monitor dead-letter queues and alert on growth.
- `ERR-133` Ensure a failing job cannot leave a partially authorised or partially written state.
- `ERR-134` Redact job payloads in error records — they frequently carry personal data.

---

## Client-side errors

**MUST**

- `ERR-150` Show generic messages in the UI, with the correlation identifier available for support.
- `ERR-151` Strip internal detail before displaying an API error to a user.
- `ERR-152` Redact request bodies, headers, and personal data in client-side error reporting tools.

**MUST NOT**

- `ERR-153` Render an error message as HTML without encoding. See [XSS.md](XSS.md).
- `ERR-154` Ship an error reporting DSN or token that permits reading captured events.

---

## Verification

| Requirement | Method | Evidence |
|---|---|---|
| `ERR-001`, `ERR-010`, `ERR-011` | Test | Forced exception returns a generic body with a correlation ID and no trace |
| `ERR-031` | Test | Application refuses to boot with debug enabled in production |
| `ERR-002` | Test | Correlation ID in the response matches the logged record |
| `ERR-005`, `ERR-090`–`ERR-097` | Test | Authorization dependency stubbed to fail returns `503`, not `200` |
| `ERR-070`, `ERR-073`, `ERR-074` | Automated | Header and path scan against staging |
| `ERR-071`, `ERR-072` | Test | Identical responses and bounded timing variance for enumeration attempts |
| `ERR-110`–`ERR-113` | Test | Timeout and breaker behaviour under a stubbed slow dependency |

---

## Implementation notes

Worked examples for every requirement in this document — configuration, code, and the tests that prove them: **[examples/error-handling.md](examples/error-handling.md)**
