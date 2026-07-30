# API Security

<!-- nav:start -->
[Home](README.md) › Application security › **API security** · [Examples →](examples/api-security.md)

<details>
<summary>All documents</summary>

<br>

**Foundations** — [Standard](SECURITY-STANDARD.md) · [Checklist](SECURITY-CHECKLIST.md) · [Lifecycle](SDLC.md) · [Code review](CODE-REVIEW.md) · [Release gate](PRODUCTION-READINESS.md) · [Compliance](COMPLIANCE.md) · [Glossary](GLOSSARY.md)

**Identity and access** — [Authentication](AUTHENTICATION.md) · [Authorization](AUTHORIZATION.md) · [Sessions](SESSION-MANAGEMENT.md) · [Passwords](PASSWORD-POLICY.md)

**Application security** — [Input validation](INPUT-VALIDATION.md) · [Injection](INJECTION.md) · [XSS](XSS.md) · [CSRF](CSRF.md) · [SSRF](SSRF.md) · [File uploads](FILE-UPLOADS.md) · **API security** · [Error handling](ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](ENCRYPTION.md) · [Secrets](SECRETS-MANAGEMENT.md) · [Database](DATABASE.md) · [Privacy](PRIVACY.md)

**Platform and operations** — [Security headers](SECURITY-HEADERS.md) · [CORS](CORS.md) · [Deployment](DEPLOYMENT.md) · [Logging](LOGGING.md) · [Monitoring](MONITORING.md) · [Incident response](INCIDENT-RESPONSE.md) · [Dependencies](DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](OWASP-TOP10.md) · [CWE mapping](CWE-MAPPING.md)

**Project** — [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

**Examples** — [Authentication](examples/authentication.md) · [Authorization](examples/authorization.md) · [Sessions](examples/session-management.md) · [Passwords](examples/password-policy.md) · [Input validation](examples/input-validation.md) · [Injection](examples/injection.md) · [XSS](examples/xss.md) · [CSRF](examples/csrf.md) · [SSRF](examples/ssrf.md) · [File uploads](examples/file-uploads.md) · [API security](examples/api-security.md) · [Error handling](examples/error-handling.md) · [Cryptography](examples/encryption.md) · [Secrets](examples/secrets-management.md) · [Database](examples/database.md) · [Security headers](examples/security-headers.md) · [CORS](examples/cors.md) · [Deployment](examples/deployment.md) · [Logging](examples/logging.md) · [Dependencies](examples/dependency-management.md)

</details>
<!-- nav:end -->

APIs fail differently from web pages. There is no UI to hide an action behind, every object is addressable by identifier, and clients are automated enough to find the one endpoint that forgot a check. Most API breaches are authorization failures, not exotic protocol attacks.

## Purpose

- Standardise authentication, token handling, and rate limiting across services.
- Prevent excessive data exposure and mass assignment at the serialisation boundary.
- Define correct JWT, OAuth, pagination, versioning, and webhook behaviour so teams stop reinventing them.

## Scope

REST, GraphQL, gRPC, and webhook interfaces — first-party, partner, and public.

- **Related:** [AUTHENTICATION.md](AUTHENTICATION.md) · [AUTHORIZATION.md](AUTHORIZATION.md) · [CORS.md](CORS.md) · [INPUT-VALIDATION.md](INPUT-VALIDATION.md)
- **Maps to:** OWASP API Security Top 10 (2023); A01/A02/A03/A04/A05/A07:2021 · CWE-287, CWE-639, CWE-799, CWE-345, CWE-347, CWE-863, CWE-1059

---

## Core requirements

**MUST**

- `API-001` Authenticate every endpoint except those explicitly and deliberately public.
- `API-002` Enforce endpoint-level and object-level authorization on every request. See [AUTHORIZATION.md](AUTHORIZATION.md).
- `API-003` Serve APIs over TLS only.
- `API-004` Validate every request against a closed schema. See [INPUT-VALIDATION.md](INPUT-VALIDATION.md).
- `API-005` Rate limit every endpoint.
- `API-006` Return generic errors with a correlation identifier. See [ERROR-HANDLING.md](ERROR-HANDLING.md).
- `API-007` Version the API and manage deprecation explicitly.
- `API-008` Maintain a machine-readable specification (OpenAPI 3.1 / GraphQL SDL / protobuf) in version control as the contract of record.
- `API-009` Maintain an authoritative inventory of every deployed endpoint, its version, its authentication requirement, and its owner.
- `API-010` Set `Content-Type: application/json` and `X-Content-Type-Options: nosniff` on JSON responses.
- `API-011` Reject requests whose `Content-Type` does not match the expected type.

**MUST NOT**

- `API-012` Expose undocumented, debug, or internal endpoints in a production deployment.
- `API-013` Leave deprecated versions running past their published sunset date.
- `API-014` Return more data than the operation requires ("excessive data exposure").
- `API-015` Accept and persist arbitrary client-supplied fields ("mass assignment"). See [INPUT-VALIDATION.md](INPUT-VALIDATION.md#mass-assignment).

---

## Authentication

**MUST**

- `API-030` Use a standard mechanism: OAuth 2.1 / OIDC bearer tokens, mutual TLS, or platform workload identity.
- `API-031` Transmit tokens in the `Authorization` header.
- `API-032` Verify the token's signature, issuer, audience, expiry, and not-before on every request.
- `API-033` Reject tokens with unexpected algorithms, missing claims, or a `kid` not present in the trusted key set.
- `API-034` Apply CSRF protection where the API is authenticated by cookie. See [CSRF.md](CSRF.md#apis-and-single-page-applications).
- `API-035` Authenticate machine clients with per-client credentials, scoped and revocable. See [AUTHORIZATION.md](AUTHORIZATION.md#service-accounts-and-machine-principals).

**MUST NOT**

- `API-036` Accept tokens in query strings, path segments, or request bodies.
- `API-037` Use static API keys as the sole authentication for Tier 1 write operations.
- `API-038` Accept an unverified or `alg: none` token.

### API keys

Where API keys are used:

**MUST**

- `API-050` Generate keys from a CSPRNG with at least 128 bits of entropy.
- `API-051` Store only a SHA-256 hash of the key; display the key exactly once at creation.
- `API-052` Use a recognisable, greppable prefix (`svc_live_`, `svc_test_`) to enable secret scanning.
- `API-053` Scope each key to a client, environment, permission set, and where supported, source network.
- `API-054` Support immediate revocation and record last-used time.
- `API-055` Expire keys by default (maximum 365 days) and require rotation.

---

## Transport and headers

**MUST**

- `API-070` Enforce TLS 1.2+ with HSTS. See [SECURITY-HEADERS.md](SECURITY-HEADERS.md).
- `API-071` Reject plaintext HTTP rather than redirecting for API hosts — a redirect leaks the credential once already sent.
- `API-072` Configure CORS restrictively; the default is no cross-origin access. See [CORS.md](CORS.md).
- `API-073` Set `Cache-Control: no-store` on authenticated responses.
- `API-074` Remove server, framework, and version identification headers.

---

## Authorization

Full requirements: [AUTHORIZATION.md](AUTHORIZATION.md). API-specific:

**MUST**

- `API-090` Authorise each object referenced in the request, including nested and batch references.
- `API-091` Enforce field-level authorization on both request and response, via explicit allow lists.
- `API-092` Intersect token scopes with the principal's permissions; a scope MUST NOT grant more than the principal holds.
- `API-093` Authorise every GraphQL resolver, gRPC method, and batch element individually.
- `API-094` Enforce authorization on the operation, not on the route pattern alone.

---

## JSON Web Tokens

**MUST**

- `API-110` Specify the accepted algorithm(s) server-side and reject any token whose header declares another.
- `API-111` Use asymmetric signatures (`RS256`, `ES256`, `EdDSA`) where the verifier and issuer are different parties; `HS256` is acceptable only within a single trust domain.
- `API-112` Verify `iss`, `aud`, `exp`, `nbf`, and `iat` on every request, with clock skew tolerance no greater than 60 seconds.
- `API-113` Keep access token lifetime short — 15 minutes maximum for Tier 1.
- `API-114` Include a unique `jti` and support server-side revocation checking for high-value operations.
- `API-115` Fetch and cache JWKS from a configured, pinned URL; refresh on unknown `kid` with rate limiting.
- `API-116` Validate the `typ` header and reject tokens intended for another purpose (e.g. an ID token used as an access token).
- `API-117` Treat the JWT payload as readable by anyone. Restricted or Confidential data MUST NOT appear in claims.

**MUST NOT**

- `API-118` Accept `alg: none`.
- `API-119` Derive the verification key from the token itself (`jku`, `x5u`, `jwk` headers MUST be ignored).
- `API-120` Use a symmetric key that is also a public value, or a low-entropy shared secret.
- `API-121` Use a JWT as a long-lived, non-revocable session. See [SESSION-MANAGEMENT.md](SESSION-MANAGEMENT.md#token-based-sessions-spa-mobile-api).
- `API-122` Trust claims for authorization without re-checking the principal's current permissions where staleness matters.

### Required claim set

```json
{
  "iss": "https://auth.example.com",
  "aud": "https://api.example.com",
  "sub": "01J8Z5K3Q7X4M2N9P0R1S2T3U4",
  "iat": 1774900000,
  "nbf": 1774900000,
  "exp": 1774900900,
  "jti": "01J8Z5K4A1B2C3D4E5F6G7H8I9",
  "scope": "invoice.read invoice.write",
  "tid": "01J8Z5K5TENANTID000000000"
}
```

---

## Token lifecycle

**MUST**

- `API-140` Issue short-lived access tokens with longer-lived, revocable refresh tokens.
- `API-141` Rotate the refresh token on every use and invalidate the previous value.
- `API-142` Detect reuse of a rotated refresh token as theft: revoke the entire token family, terminate sessions, and alert.
- `API-143` Bind refresh tokens to the client and, where supported, to a proof of possession (DPoP or mTLS-bound tokens).
- `API-144` Enforce an absolute maximum refresh token lifetime (default 30 days) and an inactivity expiry (default 14 days).
- `API-145` Revoke all tokens on logout, password change, MFA change, permission revocation, and account suspension.
- `API-146` Store refresh tokens hashed at rest.
- `API-147` Propagate revocation to all nodes within 60 seconds.

**MUST NOT**

- `API-148` Issue non-expiring tokens.
- `API-149` Return a refresh token to a public client without rotation and reuse detection.

---

## OAuth 2.1 / OpenID Connect

**MUST**

- `API-170` Use the authorization code flow with PKCE (S256) for all clients, public and confidential.
- `API-171` Register and exact-match `redirect_uri`, including path. Wildcards and prefix matching are prohibited.
- `API-172` Use and verify the `state` parameter for CSRF protection, and `nonce` for ID token replay protection.
- `API-173` Validate the ID token signature, issuer, audience, expiry, and nonce.
- `API-174` Request the minimum scopes required and obtain explicit user consent for each.
- `API-175` Bind tokens to the requesting client (`azp`/`client_id`).
- `API-176` Use the `code_verifier` exactly once, and expire authorization codes within 60 seconds.
- `API-177` Store client secrets in a secret store; public clients MUST NOT hold a secret.

**MUST NOT**

- `API-178` Use the implicit flow or the resource owner password credentials grant.
- `API-179` Return tokens in URL fragments or query strings.
- `API-180` Accept an authorization code more than once.

---

## Rate limiting and quotas

**MUST**

- `API-200` Rate limit every endpoint, keyed by authenticated principal where available and by source address otherwise.
- `API-201` Apply stricter limits to authentication, password reset, token issuance, search, export, and any resource-intensive operation.
- `API-202` Return `429` with `Retry-After` on limit exceedance.
- `API-203` Enforce limits at a shared layer so they hold across all application nodes.
- `API-204` Apply concurrency limits and request timeouts in addition to rate limits.
- `API-205` Enforce per-principal quotas for expensive operations (exports, report generation, bulk writes).
- `API-206` Alert on sustained limit exceedance as a potential abuse signal. See [MONITORING.md](MONITORING.md).

**MUST NOT**

- `API-207` Implement rate limiting solely in per-process memory in a multi-node deployment.
- `API-208` Allow an unauthenticated client to consume the same budget as an authenticated one.

### Baseline limits

| Endpoint class | Default limit |
|---|---|
| Authentication | 5 / minute / identifier, 20 / minute / source |
| Password reset | 3 / hour / identifier |
| Token issuance / refresh | 30 / minute / client |
| Standard read | 300 / minute / principal |
| Standard write | 60 / minute / principal |
| Search | 30 / minute / principal |
| Export / report | 5 / hour / principal |
| Unauthenticated public | 60 / minute / source |

### Response headers

```
RateLimit-Limit: 60
RateLimit-Remaining: 0
RateLimit-Reset: 42
Retry-After: 42
```

---

## Pagination

**MUST**

- `API-220` Paginate every collection endpoint.
- `API-221` Enforce a maximum page size (default 100) and reject or clamp larger requests explicitly.
- `API-222` Use cursor-based pagination for large or mutable collections; the cursor MUST be opaque and integrity-protected.
- `API-223` Apply authorization scoping before pagination, so counts and cursors cannot disclose inaccessible records.
- `API-224` Map `sort` and `filter` parameters through a server-side allow list. See [INJECTION.md](INJECTION.md#sql-injection).

**MUST NOT**

- `API-225` Accept an unbounded `limit`, `per_page`, or `size`.
- `API-226` Encode a raw database offset, primary key, or query fragment in a client-visible cursor without integrity protection.

---

## Responses and data exposure

**MUST**

- `API-240` Serialise responses through explicit allow-list serialisers per resource and per role.
- `API-241` Exclude internal fields: primary keys of unrelated entities, soft-delete flags, internal status, audit columns, provider identifiers, and debug data.
- `API-242` Mask Restricted data by default (e.g. last four digits of a card), and require a distinct permission to reveal it.
- `API-243` Return consistent, generic errors that do not disclose existence, schema, or internals.
- `API-244` Set explicit `Content-Type` and `Content-Length`; disable content sniffing.

**MUST NOT**

- `API-245` Return an entire persistence model and rely on the client to display a subset.
- `API-246` Include stack traces, SQL, file paths, or internal hostnames in any response.

### Error response contract

| Status | Meaning | Body |
|---|---|---|
| `400` | Malformed request | `{"error":"bad_request","correlation_id":"…"}` |
| `401` | Missing or invalid authentication | `{"error":"unauthorized"}` |
| `403` | Authenticated, not permitted | `{"error":"forbidden"}` |
| `404` | Not found, or existence is confidential | `{"error":"not_found"}` |
| `409` | State conflict | `{"error":"conflict","correlation_id":"…"}` |
| `413` | Payload too large | `{"error":"payload_too_large"}` |
| `422` | Validation failure | `{"error":"validation_failed","errors":{…}}` |
| `429` | Rate limited | `{"error":"rate_limited","retry_after":42}` |
| `500` | Server error | `{"error":"server_error","correlation_id":"…"}` |

---

## Versioning and deprecation

**MUST**

- `API-260` Version the API explicitly (URI path `/v1/` or a media type parameter).
- `API-261` Introduce breaking changes only in a new version.
- `API-262` Publish a deprecation notice with a sunset date at least 90 days ahead, and emit `Deprecation` and `Sunset` response headers.
- `API-263` Apply the current security standard to all supported versions; an older version MUST NOT retain a weaker control.
- `API-264` Decommission versions on their sunset date and remove their code paths.

**MUST NOT**

- `API-265` Maintain more than two major versions concurrently without an approved exception.

---

## GraphQL

**MUST**

- `API-280` Disable introspection in production for non-public APIs.
- `API-281` Enforce query depth, complexity, and node-count limits.
- `API-282` Enforce a query timeout.
- `API-283` Authorise in every resolver, at the object and field level.
- `API-284` Limit or disable batched queries and aliases used to amplify a single request.
- `API-285` Use persisted queries for first-party clients on Tier 1 systems.
- `API-286` Rate limit by computed query cost, not by request count alone.
- `API-287` Return generic errors; disable stack traces and field suggestion hints.

**MUST NOT**

- `API-288` Expose a public, unauthenticated, unbounded GraphQL endpoint.

---

## Webhooks

### Receiving

**MUST**

- `API-300` Verify an HMAC signature over the raw, unparsed request body, compared in constant time.
- `API-301` Include a timestamp in the signed payload and reject requests outside a 5-minute window.
- `API-302` Reject replays by recording processed event identifiers.
- `API-303` Process asynchronously; respond quickly and idempotently.
- `API-304` Validate the payload against a schema before acting on it.
- `API-305` Restrict source addresses to the provider's published ranges where available.

### Sending

**MUST**

- `API-320` Sign outbound payloads with a per-subscriber secret and include a timestamp.
- `API-321` Support secret rotation with an overlap period, signing with both keys during the overlap.
- `API-322` Validate destination URLs against the SSRF controls in [SSRF.md](SSRF.md) at registration and at every delivery.
- `API-323` Require HTTPS destinations and verify certificates.
- `API-324` Bound retries with exponential backoff and a delivery expiry; disable endpoints that fail persistently.
- `API-325` Exclude Restricted data from webhook payloads; send identifiers that the receiver can resolve over an authenticated API.

---

## Verification

| Requirement | Method | Evidence |
|---|---|---|
| `API-001`, `API-002` | Test | Every route tested unauthenticated (`401`) and under-privileged (`403`) |
| `API-008`, `API-009` | Automated | Spec-vs-routes diff in CI fails on undocumented endpoints |
| `API-110`–`API-122` | Test | `alg:none`, wrong `aud`, wrong `iss`, expired, tampered signature, and `jku`-injected tokens all rejected |
| `API-140`–`API-149` | Test | Refresh rotation and reuse-detection revoke the family |
| `API-200`–`API-208` | Test | `429` with `Retry-After` after the threshold, verified across nodes |
| `API-220`–`API-226` | Test | `limit=100000` clamped or rejected; tampered cursor rejected |
| `API-240`–`API-246` | Test | Response snapshot excludes internal fields |
| `API-280`–`API-288` | Test | Introspection disabled; deep query rejected |
| `API-300`–`API-305` | Test | Invalid signature, stale timestamp, and replayed event all rejected |

---

## Implementation notes

Worked examples for every requirement in this document — configuration, code, and the tests that prove them: **[examples/api-security.md](examples/api-security.md)**
