# Input Validation

<!-- nav:start -->
[Home](README.md) › Application security › **Input validation** · [Examples →](examples/input-validation.md)

<details>
<summary>All documents</summary>

<br>

**Foundations** — [Standard](SECURITY-STANDARD.md) · [Checklist](SECURITY-CHECKLIST.md) · [Lifecycle](SDLC.md) · [Code review](CODE-REVIEW.md) · [Release gate](PRODUCTION-READINESS.md) · [Compliance](COMPLIANCE.md) · [Glossary](GLOSSARY.md)

**Identity and access** — [Authentication](AUTHENTICATION.md) · [Authorization](AUTHORIZATION.md) · [Sessions](SESSION-MANAGEMENT.md) · [Passwords](PASSWORD-POLICY.md)

**Application security** — **Input validation** · [Injection](INJECTION.md) · [XSS](XSS.md) · [CSRF](CSRF.md) · [SSRF](SSRF.md) · [File uploads](FILE-UPLOADS.md) · [API security](API-SECURITY.md) · [Error handling](ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](ENCRYPTION.md) · [Secrets](SECRETS-MANAGEMENT.md) · [Database](DATABASE.md) · [Privacy](PRIVACY.md)

**Platform and operations** — [Security headers](SECURITY-HEADERS.md) · [CORS](CORS.md) · [Deployment](DEPLOYMENT.md) · [Logging](LOGGING.md) · [Monitoring](MONITORING.md) · [Incident response](INCIDENT-RESPONSE.md) · [Dependencies](DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](OWASP-TOP10.md) · [CWE mapping](CWE-MAPPING.md)

**Project** — [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

**Examples** — [Authentication](examples/authentication.md) · [Authorization](examples/authorization.md) · [Sessions](examples/session-management.md) · [Passwords](examples/password-policy.md) · [Input validation](examples/input-validation.md) · [Injection](examples/injection.md) · [XSS](examples/xss.md) · [CSRF](examples/csrf.md) · [SSRF](examples/ssrf.md) · [File uploads](examples/file-uploads.md) · [API security](examples/api-security.md) · [Error handling](examples/error-handling.md) · [Cryptography](examples/encryption.md) · [Secrets](examples/secrets-management.md) · [Database](examples/database.md) · [Security headers](examples/security-headers.md) · [CORS](examples/cors.md) · [Deployment](examples/deployment.md) · [Logging](examples/logging.md) · [Dependencies](examples/dependency-management.md)

</details>
<!-- nav:end -->

Validation constrains input to what the system expects. It is necessary, but it is **not** a substitute for context-correct output encoding ([XSS.md](XSS.md)) or parameterisation ([INJECTION.md](INJECTION.md)) — treat all three as required, independent layers.

## Purpose

- Define one predictable validation model: allow lists, strict types, explicit bounds.
- Close the gaps attackers actually use — mass assignment, deserialisation, canonicalisation tricks, and unbounded payloads.
- Keep validation declarative and testable rather than scattered through handlers.

## Scope

Every value crossing a trust boundary: request bodies, query strings, path and header values, cookies, uploads, webhooks, queue messages, third-party responses, and configuration.

- **Related:** [INJECTION.md](INJECTION.md) · [XSS.md](XSS.md) · [FILE-UPLOADS.md](FILE-UPLOADS.md) · [API-SECURITY.md](API-SECURITY.md)
- **Maps to:** OWASP A03:2021, A04:2021, A08:2021 · CWE-20, CWE-1286, CWE-179, CWE-176, CWE-172, CWE-915, CWE-502

---

## Core requirements

**MUST**

- `VAL-001` Validate all input server-side, on the trusted side of every trust boundary.
- `VAL-002` Validate against an **allow list** of permitted values, types, formats, and ranges.
- `VAL-003` Validate every input source: request bodies, query strings, path parameters, headers, cookies, uploaded files and their metadata, webhook payloads, message queue payloads, third-party API responses, configuration, environment variables, and database contents that originated externally.
- `VAL-004` Reject invalid input outright. Silent coercion, truncation, or sanitisation-to-fit is prohibited except where explicitly specified.
- `VAL-005` Enforce a maximum length on every string field and a maximum size on every collection and payload.
- `VAL-006` Enforce type strictly: an integer field MUST reject `"1"`, `1.0`, `true`, `[1]`, and `null` unless each is explicitly permitted.
- `VAL-007` Canonicalise input to a single representation *before* validating, and validate the canonical form (see [Canonicalisation](#canonicalisation)).
- `VAL-008` Fail closed: an error in the validation path MUST result in rejection.
- `VAL-009` Define validation declaratively and centrally, adjacent to the endpoint contract, so that it is reviewable and testable.
- `VAL-010` Apply the same validation to every entry path that reaches the same handler — HTTP, CLI, queue consumer, and internal API.

**MUST NOT**

- `VAL-011` Rely on client-side validation as a security control.
- `VAL-012` Use deny lists (blocklists) as the primary validation strategy.
- `VAL-013` Validate after use — validation MUST precede any parsing, storage, forwarding, or interpretation of the value.
- `VAL-014` Trust `Content-Type`, `Content-Length`, `Host`, `X-Forwarded-*`, or any other client-supplied header without verification.
- `VAL-015` Deserialise untrusted data into arbitrary object graphs. See [Deserialisation](#deserialisation).

---

## Validation layers

| Layer | Purpose | Binding |
|---|---|---|
| **Client-side** | Usability and immediate feedback | MAY exist. MUST NOT be relied upon. MUST be mirrored server-side. |
| **Edge / gateway** | Coarse limits: body size, header count, rate, obvious malformed requests | SHOULD exist on Tier 1 and Tier 2. |
| **Application boundary** | Schema, type, length, range, format, allow list | MUST exist. Primary control. |
| **Domain / business rules** | State transitions, invariants, cross-field consistency, authorisation-dependent constraints | MUST exist. |
| **Persistence** | Column types, `NOT NULL`, length, foreign keys, check constraints, unique constraints | MUST exist as defence in depth. See [DATABASE.md](DATABASE.md). |
| **Output** | Context-correct encoding at render or interpolation | MUST exist. See [XSS.md](XSS.md), [INJECTION.md](INJECTION.md). |

---

## Syntactic validation

**MUST**

- `VAL-030` Define, for every field: type, required/optional, minimum and maximum length or value, permitted format, and permitted enumeration where finite.
- `VAL-031` Reject any field not present in the schema (strict/closed schemas). Unknown fields MUST NOT be silently accepted and persisted.
- `VAL-032` Validate numeric fields for range, and reject values outside the safe integer range of the target language and database column.
- `VAL-033` Validate dates and times for format, range, and timezone handling; reject ambiguous or out-of-range values.
- `VAL-034` Validate identifiers (UUID, ULID, numeric ID) for exact format before use in any lookup.
- `VAL-035` Anchor all validation regular expressions (`^…$`) and bound their repetition to prevent catastrophic backtracking (ReDoS).
- `VAL-036` Apply a timeout or use a linear-time engine for any regular expression evaluated against untrusted input.

**MUST NOT**

- `VAL-037` Use unbounded nested quantifiers (`(a+)+`, `(.*)*`) in expressions applied to untrusted input.

### Field baseline

| Field type | Rule |
|---|---|
| Email | RFC 5321 length limit (254); single `@`; validated by the platform validator; ownership proven by verification email, not by regex |
| URL | Scheme allow list (`https`, and `http` only where justified); host validated; used with the SSRF controls in [SSRF.md](SSRF.md) |
| Phone | E.164 normalised; country allow list where applicable |
| Free text | Max length declared; stored raw; encoded at output |
| Rich text / HTML | Sanitised with a maintained allow-list sanitiser at input **and** encoded at output. See [XSS.md](XSS.md#html-sanitisation) |
| Filename | Randomised server-side; original name stored as metadata only. See [FILE-UPLOADS.md](FILE-UPLOADS.md) |
| Path / key | Allow list of `[A-Za-z0-9._-]`; no `..`; resolved and re-checked against the base directory |
| Enum / status | Exact match against a server-side enumeration |
| Money | Integer minor units or fixed-precision decimal; never floating point |
| Boolean | Explicit `true`/`false`; string coercion prohibited |
| JSON blob | Schema-validated; depth and size bounded |
| Sort / filter field | Mapped through a server-side allow list to a column name; never interpolated |

---

## Canonicalisation

**MUST**

- `VAL-050` Decode input exactly once, to a known canonical form, before validating.
- `VAL-051` Normalise Unicode to NFKC before validation and comparison of identifiers.
- `VAL-052` Reject input containing invalid or overlong UTF-8 sequences.
- `VAL-053` Reject null bytes and unexpected control characters in string input.
- `VAL-054` Resolve filesystem paths to their absolute canonical form and verify that the result is inside the intended base directory, after resolving symbolic links.
- `VAL-055` Reject bidirectional control characters and zero-width characters in identifiers, display names, and source-controlled content.
- `VAL-056` Apply consistent case folding for comparison of identifiers, and store the folded form.

**MUST NOT**

- `VAL-057` Decode input repeatedly ("decode until it stops changing") — this enables double-encoding bypasses.
- `VAL-058` Validate before decoding.
- `VAL-059` Compare security-relevant strings without normalisation, or with locale-dependent case folding.

---

## Semantic validation

**MUST**

- `VAL-070` Validate cross-field consistency (e.g. `start_date < end_date`, `quantity ≤ stock`).
- `VAL-071` Validate state transitions against an explicit state machine; reject transitions not defined for the current state.
- `VAL-072` Re-validate server-authoritative values — price, discount, entitlement, balance, tax — from the server's own source of truth. Client-supplied values for these MUST be ignored.
- `VAL-073` Validate referenced entities for existence **and** for the requester's authorisation to reference them. See [AUTHORIZATION.md](AUTHORIZATION.md#object-level-authorization-idor).
- `VAL-074` Enforce business limits (quantity ceilings, rate of operations, monetary thresholds) server-side.

**MUST NOT**

- `VAL-075` Trust any client-supplied value that affects price, entitlement, quota, or privilege.

---

## Mass assignment

**MUST**

- `VAL-090` Bind request data to an explicit allow list of fields per operation and per role.
- `VAL-091` Exclude from binding: identifiers, timestamps, owner and tenant references, roles, permissions, status, verification flags, balances, and any field the principal may not set.
- `VAL-092` Use a dedicated request/DTO object per endpoint rather than binding directly to a persistence model.
- `VAL-093` Vary the permitted field set by principal privilege where a privileged role may set additional fields.

**MUST NOT**

- `VAL-094` Use a deny list of protected attributes as the sole protection.
- `VAL-095` Pass an unfiltered request payload into a model constructor, `update`, `fill`, or equivalent.

---

## Size and resource limits

**MUST**

- `VAL-110` Enforce a maximum request body size at the edge and in the application.
- `VAL-111` Enforce a maximum on: header count and size, query string length, URL length, array element count, object key count, and JSON/XML nesting depth.
- `VAL-112` Enforce a maximum decompressed size and compression ratio for any compressed input (protects against decompression bombs).
- `VAL-113` Enforce timeouts on parsing, regular expression evaluation, image processing, and any user-influenced computation.
- `VAL-114` Enforce a maximum page size for paginated endpoints. See [API-SECURITY.md](API-SECURITY.md#pagination).

### Baseline limits

| Limit | Default |
|---|---|
| Request body (JSON/form) | 1 MB |
| File upload | 10 MB (per [FILE-UPLOADS.md](FILE-UPLOADS.md)) |
| URL length | 2,048 bytes |
| Header count / total size | 50 / 16 KB |
| JSON nesting depth | 20 |
| Array elements per field | 1,000 |
| Page size | 100, hard maximum |
| Decompression ratio | 100:1 |
| Regex evaluation timeout | 100 ms |

---

## Deserialisation

**MUST**

- `VAL-130` Use data-only formats (JSON, Protocol Buffers) for untrusted input.
- `VAL-131` Deserialise into explicitly typed target structures with a closed schema.
- `VAL-132` Bound nesting depth, document size, and element counts during parsing.
- `VAL-133` Disable external entity resolution, DTD processing, and network access in every XML parser. See [SSRF.md](SSRF.md#xml-external-entities-xxe).
- `VAL-134` Disable arbitrary object instantiation in YAML parsers (use a "safe" loader).

**MUST NOT**

- `VAL-135` Deserialise untrusted data using native/binary serialisation (`unserialize`, Java `ObjectInputStream`, Python `pickle`, .NET `BinaryFormatter`, Ruby `Marshal`).
- `VAL-136` Accept a type identifier from untrusted input to select a deserialisation target (polymorphic type handling).
- `VAL-137` Deserialise signed data before verifying the signature.

---

## Client-side validation

**MUST**

- `VAL-150` Mirror every client-side rule with an equivalent or stricter server-side rule.
- `VAL-151` Treat client-side validation as user experience only.

**MUST NOT**

- `VAL-152` Perform a security decision, entitlement check, or price calculation in the client.
- `VAL-153` Return validation error details that disclose server internals, schema names, or stack traces. See [ERROR-HANDLING.md](ERROR-HANDLING.md).

---

## Error responses

**MUST**

- `VAL-170` Return HTTP `422` (or `400`) for validation failures with a machine-readable, field-scoped error structure.
- `VAL-171` Return all validation errors for the request where feasible, to avoid iterative probing.
- `VAL-172` Use messages that state the expectation, not the internal rule or implementation.

**MUST NOT**

- `VAL-173` Echo raw input back in an error message without contextual encoding.
- `VAL-174` Disclose the existence of other users' data through a validation message (e.g. "email already registered"). See [AUTHENTICATION.md](AUTHENTICATION.md#registration).

### Reference error shape

```json
{
  "error": "validation_failed",
  "correlation_id": "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0",
  "errors": {
    "email":    ["Must be a valid email address."],
    "quantity": ["Must be an integer between 1 and 100."]
  }
}
```

---

## Verification

| Requirement | Method | Evidence |
|---|---|---|
| `VAL-001`, `VAL-002` | Manual review | Every endpoint has a declared schema |
| `VAL-005`, `VAL-110`–`VAL-114` | Test | Over-limit payload returns `413`/`422`, not `500` |
| `VAL-031`, `VAL-090`–`VAL-095` | Test | Unknown/privileged field is rejected or ignored; privilege unchanged |
| `VAL-035`–`VAL-037` | Automated | ReDoS linter over the repository's regular expressions |
| `VAL-054` | Test | Path traversal payloads (`../`, encoded, Unicode variants) rejected |
| `VAL-130`–`VAL-137` | Automated | SAST rule prohibiting native deserialisation and unsafe parsers |
| `VAL-072`, `VAL-075` | Test | Tampered price/entitlement field has no effect on the outcome |

---

## Implementation notes

Worked examples for every requirement in this document — configuration, code, and the tests that prove them: **[examples/input-validation.md](examples/input-validation.md)**
