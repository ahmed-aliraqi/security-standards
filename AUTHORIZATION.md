# Authorization

<!-- nav:start -->
[Home](README.md) › Identity and access › **Authorization** · [Examples →](examples/authorization.md)

<details>
<summary>All documents</summary>

<br>

**Foundations** — [Standard](SECURITY-STANDARD.md) · [Checklist](SECURITY-CHECKLIST.md) · [Lifecycle](SDLC.md) · [Code review](CODE-REVIEW.md) · [Release gate](PRODUCTION-READINESS.md) · [Compliance](COMPLIANCE.md) · [Glossary](GLOSSARY.md)

**Identity and access** — [Authentication](AUTHENTICATION.md) · **Authorization** · [Sessions](SESSION-MANAGEMENT.md) · [Passwords](PASSWORD-POLICY.md)

**Application security** — [Input validation](INPUT-VALIDATION.md) · [Injection](INJECTION.md) · [XSS](XSS.md) · [CSRF](CSRF.md) · [SSRF](SSRF.md) · [File uploads](FILE-UPLOADS.md) · [API security](API-SECURITY.md) · [Error handling](ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](ENCRYPTION.md) · [Secrets](SECRETS-MANAGEMENT.md) · [Database](DATABASE.md) · [Privacy](PRIVACY.md)

**Platform and operations** — [Security headers](SECURITY-HEADERS.md) · [CORS](CORS.md) · [Deployment](DEPLOYMENT.md) · [Logging](LOGGING.md) · [Monitoring](MONITORING.md) · [Incident response](INCIDENT-RESPONSE.md) · [Dependencies](DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](OWASP-TOP10.md) · [CWE mapping](CWE-MAPPING.md)

**Project** — [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

**Examples** — [Authentication](examples/authentication.md) · [Authorization](examples/authorization.md) · [Sessions](examples/session-management.md) · [Passwords](examples/password-policy.md) · [Input validation](examples/input-validation.md) · [Injection](examples/injection.md) · [XSS](examples/xss.md) · [CSRF](examples/csrf.md) · [SSRF](examples/ssrf.md) · [File uploads](examples/file-uploads.md) · [API security](examples/api-security.md) · [Error handling](examples/error-handling.md) · [Cryptography](examples/encryption.md) · [Secrets](examples/secrets-management.md) · [Database](examples/database.md) · [Security headers](examples/security-headers.md) · [CORS](examples/cors.md) · [Deployment](examples/deployment.md) · [Logging](examples/logging.md) · [Dependencies](examples/dependency-management.md)

</details>
<!-- nav:end -->

Broken access control is the most frequently exploited class of application vulnerability, and the cheapest to exploit — usually a single changed identifier in a URL. Every requirement here is enforced server-side, at the point of resource access.

## Purpose

- Make "deny by default" the structural property of the code, not a habit reviewers must police.
- Prevent object-level access control failures (IDOR) by scoping queries rather than checking after the fact.
- Keep privileged and administrative paths separated, audited, and time-bound.

## Scope

Every request to a protected resource: HTTP endpoints, APIs, GraphQL resolvers, background jobs, webhooks, file downloads, exports, and administrative tooling.

- **Related:** [AUTHENTICATION.md](AUTHENTICATION.md) · [API-SECURITY.md](API-SECURITY.md) · [DATABASE.md](DATABASE.md)
- **Maps to:** OWASP A01:2021 Broken Access Control · CWE-284, CWE-285, CWE-639, CWE-862, CWE-863, CWE-269, CWE-732

---

## Core requirements

**MUST**

- `AUTHZ-001` Deny by default. Access MUST be granted only by an explicit rule.
- `AUTHZ-002` Enforce authorization server-side on every request, including requests to APIs, background jobs, webhooks, file downloads, exports, and administrative tooling.
- `AUTHZ-003` Authorise at the point of resource access, evaluating the specific object and the specific action.
- `AUTHZ-004` Derive the acting principal exclusively from the authenticated session or verified token, never from a request parameter, header, or body field.
- `AUTHZ-005` Re-evaluate authorization on every request. Cached decisions MUST be invalidated on role, permission, tenant, or account-state change within 60 seconds.
- `AUTHZ-006` Fail closed on any error in the authorization path.
- `AUTHZ-007` Return `404` rather than `403` where the existence of a resource is itself sensitive; return `403` where existence is not sensitive and the principal is authenticated.
- `AUTHZ-008` Log every authorization denial with principal, resource, action, and decision reason. See [LOGGING.md](LOGGING.md).
- `AUTHZ-009` Centralise authorization logic in a single, tested layer (policy objects, guards, middleware). Duplicated ad-hoc checks are prohibited.

**MUST NOT**

- `AUTHZ-010` Rely on the UI hiding an action as an access control.
- `AUTHZ-011` Rely on unguessable identifiers, obscure routes, or undocumented endpoints as an access control.
- `AUTHZ-012` Accept a client-supplied role, permission, scope, tenant, or `user_id` for a decision.
- `AUTHZ-013` Authorise based on HTTP method alone, or on `Referer`, `Origin`, or `User-Agent`.
- `AUTHZ-014` Grant access to a resource because it was returned by a prior query — the prior query MUST itself have been scoped.

---

## Model

### Roles, permissions, and policies

| Concept | Definition | Rule |
|---|---|---|
| **Role** | A named collection of permissions assigned to a principal. | Roles MUST be coarse and few. Role explosion is a design failure. |
| **Permission** | An atomic capability: `invoice.read`, `user.suspend`. | Permissions MUST be verb-scoped and resource-scoped. |
| **Policy** | Code that decides whether a principal may perform an action on a specific object. | Policies MUST receive both the principal and the object. |
| **Scope** | The subset of a resource space a principal may act within (tenant, team, region). | Scope MUST be applied at the data-access layer, not only at the check. |

**MUST**

- `AUTHZ-020` Define permissions as the unit of enforcement; roles are only a grouping mechanism.
- `AUTHZ-021` Check permissions, not roles, at enforcement points. `hasRole('admin')` in business logic is prohibited; use `can('user.suspend')`.
- `AUTHZ-022` Declare the complete permission catalogue in version control, reviewed as code.
- `AUTHZ-023` Require review by a second maintainer to create or grant a new privileged permission.
- `AUTHZ-024` Assign the least-privileged role on principal creation.

**SHOULD**

- `AUTHZ-025` Prefer attribute-based rules (ownership, tenant, state) over proliferating roles.
- `AUTHZ-026` Model authorization declaratively so that the effective permission set of any principal can be computed and audited.

### Reference permission naming

```
<resource>.<action>[.<qualifier>]

invoice.read
invoice.read.all          # cross-tenant read, privileged
invoice.update
invoice.delete
user.impersonate          # privileged, requires MFA + audit
settings.billing.update
```

---

## Object-level authorization (IDOR)

Insecure Direct Object Reference is the dominant real-world failure mode. It is prevented by scoping queries, not by checking identifiers after retrieval.

**MUST**

- `AUTHZ-040` Scope every data query to the acting principal's authorised set at the query level.
- `AUTHZ-041` Verify ownership or an explicit grant for every object referenced by identifier in a request — including identifiers in bodies, arrays, filters, sort fields, and nested relations.
- `AUTHZ-042` Apply the same enforcement to bulk operations: every element of a batch MUST be authorised individually.
- `AUTHZ-043` Apply the same enforcement to indirect references: exports, reports, aggregates, search results, webhooks, and generated files.
- `AUTHZ-044` Enforce scoping in the persistence layer (global scopes, row-level security, repository constraints) so that a missing controller check cannot leak data.

**MUST NOT**

- `AUTHZ-045` Fetch an object by identifier and then check ownership only in the response serialiser.
- `AUTHZ-046` Trust a nested or related identifier because its parent was authorised.

**SHOULD**

- `AUTHZ-047` Use non-sequential external identifiers (UUIDv4, ULID) for user-visible resources. This is defence in depth, not a control.

### Required pattern

```
# PROHIBITED — ownership checked after the fact, and only sometimes
invoice = Invoice.find(params.id)
if invoice.user_id != session.user_id: deny()

# REQUIRED — scope is part of the query; unauthorised objects are unreachable
invoice = Invoice.where(tenant_id = principal.tenant_id)
                 .where(id = params.id)
                 .first_or_404()
authorize(principal, 'invoice.read', invoice)
```

---

## Multi-tenancy

**MUST**

- `AUTHZ-060` Derive the tenant identifier from the authenticated principal, never from a request parameter, subdomain alone, or header alone.
- `AUTHZ-061` Enforce tenant isolation at the data layer — row-level security, a mandatory global scope, or physically separate schemas.
- `AUTHZ-062` Include the tenant identifier in every unique constraint and every index used for lookup.
- `AUTHZ-063` Test cross-tenant access explicitly: for every resource type, an automated test MUST assert that tenant A cannot read, modify, or delete tenant B's object.
- `AUTHZ-064` Isolate tenant data in caches, queues, search indexes, object storage prefixes, and exported files.
- `AUTHZ-065` Scope background jobs and scheduled tasks to a tenant explicitly; a job MUST NOT inherit ambient tenant state.

**MUST NOT**

- `AUTHZ-066` Permit a "global" query path in application code that bypasses tenant scoping, except in an explicitly named, audited, permission-gated administrative context.

---

## Least privilege

**MUST**

- `AUTHZ-080` Grant each principal the minimum permissions required for its function.
- `AUTHZ-081` Time-bound elevated access. Standing production administrative access for individuals is prohibited; access MUST be just-in-time, approved, and expiring.
- `AUTHZ-082` Review all privileged grants at least quarterly, and revoke unused grants.
- `AUTHZ-083` Revoke all access within 24 hours of role change or termination.
- `AUTHZ-084` Apply least privilege to non-human identities equally: database users, cloud roles, container service accounts, CI tokens. See [DATABASE.md](DATABASE.md#privileges) and [DEPLOYMENT.md](DEPLOYMENT.md).
- `AUTHZ-085` Separate duties so that no single principal can both make and approve a privileged change.

**MUST NOT**

- `AUTHZ-086` Assign wildcard privileges (`*`, `ALL PRIVILEGES`, `cluster-admin`, `AdministratorAccess`) to application or service identities.
- `AUTHZ-087` Use a shared administrative account. Every privileged action MUST be attributable to an individual.

---

## Administrative access

**MUST**

- `AUTHZ-100` Separate administrative functionality from user-facing functionality at the routing and authorization layer.
- `AUTHZ-101` Require MFA for every administrative session on all tiers.
- `AUTHZ-102` Restrict administrative interfaces by network where feasible (VPN, private network, allow-listed source ranges).
- `AUTHZ-103` Require re-authentication for destructive or high-impact administrative actions.
- `AUTHZ-104` Log every administrative action with actor, target, before/after state summary, justification, and correlation ID, to an append-only store.
- `AUTHZ-105` Alert in real time on privilege grants, role changes, user impersonation, bulk exports, and configuration changes.
- `AUTHZ-106` Apply a short idle timeout to administrative sessions (default 15 minutes).

**MUST NOT**

- `AUTHZ-107` Expose administrative endpoints on the same public hostname without additional controls.
- `AUTHZ-108` Permit an administrator to read Restricted data (payment data, full identifiers, credentials) without a distinct, separately granted permission and an audit record.

### Impersonation / "log in as user"

**MUST**

- `AUTHZ-120` Gate impersonation behind a dedicated permission, MFA, and a recorded justification.
- `AUTHZ-121` Mark the impersonated session distinctly server-side and display it unambiguously in the UI.
- `AUTHZ-122` Log the impersonator identity on every action performed during impersonation.
- `AUTHZ-123` Time-limit impersonation sessions (default 30 minutes) and terminate them on the operator's logout.
- `AUTHZ-124` Prohibit impersonation of accounts with equal or higher privilege.
- `AUTHZ-125` Prohibit privilege-changing, credential-changing, and payment actions while impersonating.
- `AUTHZ-126` Notify the impersonated user where legally and contractually required.

---

## Service accounts and machine principals

**MUST**

- `AUTHZ-140` Register every service account with a named human owner and a documented purpose.
- `AUTHZ-141` Scope service account permissions to a single service, environment, and function.
- `AUTHZ-142` Issue short-lived, automatically rotated credentials. See [SECRETS-MANAGEMENT.md](SECRETS-MANAGEMENT.md).
- `AUTHZ-143` Restrict service account use by network origin where the platform supports it.
- `AUTHZ-144` Audit service account activity and alert on use outside expected patterns (time, volume, source, operation).
- `AUTHZ-145` Review and re-certify service accounts at least annually; disable unused accounts after 90 days of inactivity.

**MUST NOT**

- `AUTHZ-146` Share a service account across services, environments, or teams.
- `AUTHZ-147` Grant a service account permissions it does not exercise "in case they are needed later".

---

## Authorization in APIs

**MUST**

- `AUTHZ-160` Enforce both endpoint-level (can this principal call this operation?) and object-level (can it act on this object?) authorization.
- `AUTHZ-161` Validate token scopes against the operation, and intersect scopes with the principal's permissions — a scope MUST NOT grant more than the principal holds.
- `AUTHZ-162` Enforce field-level authorization on responses: filter attributes the principal may not see, at serialisation, from an allow list.
- `AUTHZ-163` Enforce field-level authorization on input: ignore or reject attributes the principal may not set (mass-assignment protection).
- `AUTHZ-164` Apply authorization to every operation in GraphQL resolvers, gRPC methods, and batch/JSON-RPC style endpoints individually.
- `AUTHZ-165` Apply authorization to pagination, filtering, and sorting parameters so they cannot be used to infer or reach unauthorised data.

**MUST NOT**

- `AUTHZ-166` Rely on a gateway-level check alone for object-level authorization.
- `AUTHZ-167` Return an object the principal may not access, even partially populated or with a `null` payload that discloses existence.

See [API-SECURITY.md](API-SECURITY.md).

---

## Authorization for non-request contexts

**MUST**

- `AUTHZ-180` Carry an explicit principal and scope into background jobs, queue consumers, and scheduled tasks; authorise inside the job.
- `AUTHZ-181` Authorise webhook processing by verifying the signature and mapping the payload to a scoped tenant/principal before acting.
- `AUTHZ-182` Authorise file and report generation at generation time **and** at download time, with signed, expiring, single-purpose URLs. See [FILE-UPLOADS.md](FILE-UPLOADS.md#serving-files).
- `AUTHZ-183` Authorise WebSocket and server-sent-event subscriptions at connection time and on every subscription change; re-check on privilege change.

**MUST NOT**

- `AUTHZ-184` Execute a job with ambient or elevated privilege because "it is internal".

---

## Verification

| Requirement | Method | Evidence |
|---|---|---|
| `AUTHZ-001`, `AUTHZ-002` | Manual review + Test | Route inventory with the enforcing policy for each; test asserting unauthenticated access denied |
| `AUTHZ-040`–`AUTHZ-046` | Test | Per resource type: principal A cannot read/update/delete principal B's object (expect `403`/`404`) |
| `AUTHZ-060`–`AUTHZ-065` | Test | Cross-tenant matrix test for every resource |
| `AUTHZ-021` | Automated | Lint/grep gate rejecting role checks in business logic |
| `AUTHZ-162`, `AUTHZ-163` | Test | Serialiser allow-list test; mass-assignment test with unauthorised fields |
| `AUTHZ-080`–`AUTHZ-087` | Documented | Access review notes committed to the repository |
| `AUTHZ-104`, `AUTHZ-105` | Test | Assert audit record emitted for each administrative action |

### Mandatory test matrix

For every protected resource, the repository MUST contain tests covering:

| Actor | Expected |
|---|---|
| Unauthenticated | `401` |
| Authenticated, no permission | `403` |
| Authenticated, permission, other owner's object | `403` or `404` |
| Authenticated, permission, other tenant's object | `404` |
| Authenticated, permission, own object | `200` |
| Authenticated, attempts to set privileged field | Field ignored or `422`; privilege unchanged |

---

## Implementation notes

Worked examples for every requirement in this document — configuration, code, and the tests that prove them: **[examples/authorization.md](examples/authorization.md)**
