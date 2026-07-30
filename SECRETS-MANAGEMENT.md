# Secrets Management

<!-- nav:start -->
[Home](README.md) › Data and cryptography › **Secrets** · [Examples →](examples/secrets-management.md)

<details>
<summary>All documents</summary>

<br>

**Foundations** — [Standard](SECURITY-STANDARD.md) · [Checklist](SECURITY-CHECKLIST.md) · [Lifecycle](SDLC.md) · [Code review](CODE-REVIEW.md) · [Release gate](PRODUCTION-READINESS.md) · [Compliance](COMPLIANCE.md) · [Glossary](GLOSSARY.md)

**Identity and access** — [Authentication](AUTHENTICATION.md) · [Authorization](AUTHORIZATION.md) · [Sessions](SESSION-MANAGEMENT.md) · [Passwords](PASSWORD-POLICY.md)

**Application security** — [Input validation](INPUT-VALIDATION.md) · [Injection](INJECTION.md) · [XSS](XSS.md) · [CSRF](CSRF.md) · [SSRF](SSRF.md) · [File uploads](FILE-UPLOADS.md) · [API security](API-SECURITY.md) · [Error handling](ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](ENCRYPTION.md) · **Secrets** · [Database](DATABASE.md) · [Privacy](PRIVACY.md)

**Platform and operations** — [Security headers](SECURITY-HEADERS.md) · [CORS](CORS.md) · [Deployment](DEPLOYMENT.md) · [Logging](LOGGING.md) · [Monitoring](MONITORING.md) · [Incident response](INCIDENT-RESPONSE.md) · [Dependencies](DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](OWASP-TOP10.md) · [CWE mapping](CWE-MAPPING.md)

**Project** — [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

**Examples** — [Authentication](examples/authentication.md) · [Authorization](examples/authorization.md) · [Sessions](examples/session-management.md) · [Passwords](examples/password-policy.md) · [Input validation](examples/input-validation.md) · [Injection](examples/injection.md) · [XSS](examples/xss.md) · [CSRF](examples/csrf.md) · [SSRF](examples/ssrf.md) · [File uploads](examples/file-uploads.md) · [API security](examples/api-security.md) · [Error handling](examples/error-handling.md) · [Cryptography](examples/encryption.md) · [Secrets](examples/secrets-management.md) · [Database](examples/database.md) · [Security headers](examples/security-headers.md) · [CORS](examples/cors.md) · [Deployment](examples/deployment.md) · [Logging](examples/logging.md) · [Dependencies](examples/dependency-management.md)

</details>
<!-- nav:end -->

Leaked credentials are one of the most common causes of breaches, and the leak is almost always mundane: a `.env` committed by accident, a key baked into a container image, a token pasted into a chat thread. Secrets need a lifecycle, not just a hiding place.

## Purpose

- Keep secrets out of source control, images, logs, and client bundles.
- Standardise how secrets reach a running process.
- Make rotation routine, and leak response fast and complete.

## Scope

Every credential the project uses or issues: database passwords, API keys, tokens, private keys, certificates, signing keys, webhook secrets, and SSH keys.

- **Related:** [ENCRYPTION.md](ENCRYPTION.md) · [DEPLOYMENT.md](DEPLOYMENT.md) · [DEPENDENCY-MANAGEMENT.md](DEPENDENCY-MANAGEMENT.md) · [LOGGING.md](LOGGING.md)
- **Maps to:** OWASP A02:2021, A05:2021, A07:2021 · CWE-798, CWE-522, CWE-540, CWE-312, CWE-256

---

## Core requirements

**MUST**

- `SECR-001` Store every secret in a managed secret store or the platform's encrypted secret facility.
- `SECR-002` Inject secrets at runtime — environment variables from the store, mounted files, or an SDK call.
- `SECR-003` Restrict access to each secret to the specific workload identity that needs it.
- `SECR-004` Encrypt secrets at rest and in transit.
- `SECR-005` Log every access to a secret: identity, secret name, time, source.
- `SECR-006` Rotate secrets on the schedule in [Rotation](#rotation) and immediately on suspected exposure.
- `SECR-007` Use a distinct secret per environment, per service, and per purpose.
- `SECR-008` Scan every commit, branch, and pull request for secrets, and block the merge on detection.
- `SECR-009` Redact secrets from logs, error messages, telemetry, crash dumps, and CI output.
- `SECR-010` Have a written, tested leak response procedure. See [Leak response](#leak-response).

**MUST NOT**

- `SECR-011` Commit a secret to version control, in any branch, at any point in history.
- `SECR-012` Bake secrets into container images, build artefacts, or AMIs.
- `SECR-013` Put secrets in client-side code, mobile binaries, or public configuration.
- `SECR-014` Send secrets over email, chat, ticketing systems, or documents.
- `SECR-015` Reuse a secret across environments, services, or tenants.
- `SECR-016` Store secrets in unencrypted configuration files on disk in deployed environments.
- `SECR-017` Print secrets to stdout, logs, or debug output — including "temporarily" while debugging.
- `SECR-018` Pass secrets as command-line arguments; they are visible in the process table.

---

## Where secrets live

| Location | Verdict | Notes |
|---|---|---|
| Managed secret store (Vault, AWS Secrets Manager, GCP Secret Manager, Azure Key Vault) | **Required** default | Access control, audit, rotation, versioning |
| Cloud KMS / HSM | **Required** for key material | Keys never leave the boundary |
| Kubernetes Secrets | Acceptable **with** encryption at rest, RBAC, and no cluster-wide read | Prefer an external store with CSI driver or operator |
| CI/CD encrypted secrets | Acceptable for pipeline-only credentials | Scope to environment; require approval for protected environments |
| Environment variables injected at runtime | Acceptable | Watch process listings, crash dumps, and child processes |
| `.env` file on a developer machine | Acceptable for local development only | Must be git-ignored and hold no production values |
| `.env` file in a deployed environment | **Prohibited** | Use the secret store |
| Configuration file in version control | **Prohibited** | Even in a private repository |
| Container image layer | **Prohibited** | Layers are extractable and often published |
| Source code | **Prohibited** | Including tests, fixtures, and comments |

---

## Local development

**MUST**

- `SECR-030` Add `.env`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, and credential files to `.gitignore` in every repository.
- `SECR-031` Commit a `.env.example` with keys and empty or obviously fake values.
- `SECR-032` Use non-production credentials locally, issued separately and scoped to development resources.
- `SECR-033` Install a pre-commit secret scanner (`gitleaks`, `detect-secrets`, `trufflehog`) so leaks are caught before they exist upstream.

**MUST NOT**

- `SECR-034` Use production credentials on a developer machine.
- `SECR-035` Share credentials between developers.

```bash
# .gitignore
.env
.env.*
!.env.example
*.pem
*.key
*.p12
*.pfx
credentials.json
secrets.yaml
```

```bash
# .env.example — keys only, no values
APP_KEY=
DATABASE_URL=postgres://user:password@localhost:5432/app_dev
JWT_PRIVATE_KEY_PATH=
STRIPE_SECRET_KEY=
```

---

## Application access

**MUST**

- `SECR-050` Fetch secrets at startup, or lazily with caching bounded by a short TTL.
- `SECR-051` Fail startup loudly if a required secret is missing — never fall back to a default or empty value.
- `SECR-052` Refresh cached secrets within 15 minutes of rotation, or support a reload signal.
- `SECR-053` Keep secrets in memory only; never write them to disk, temp files, or caches.
- `SECR-054` Authenticate to the secret store with workload identity (IAM role, service account, SPIFFE) rather than a bootstrap secret where the platform allows it.
- `SECR-055` Wrap secrets in a type whose `toString`/serialiser redacts the value, so accidental logging is structurally prevented.

**MUST NOT**

- `SECR-056` Include secrets in exception messages, stack traces, or telemetry attributes.
- `SECR-057` Expose secrets through a health, debug, config, or metrics endpoint.
- `SECR-058` Pass secrets to child processes that do not need them.

```php
// A secret type that cannot be logged by accident — SECR-055
final readonly class Secret implements JsonSerializable
{
    public function __construct(private string $value) {}

    public function expose(): string { return $this->value; }

    public function __toString(): string { return '[redacted]'; }
    public function jsonSerialize(): string { return '[redacted]'; }
    public function __debugInfo(): array { return ['value' => '[redacted]']; }
}
```

---

## Rotation

**MUST**

- `SECR-070` Define an owner and a rotation interval for every secret.
- `SECR-071` Automate rotation wherever the provider supports it.
- `SECR-072` Support overlapping validity — issue the new secret, deploy, then revoke the old one — so rotation never requires downtime.
- `SECR-073` Rotate immediately when someone with access leaves, when a secret is exposed, or when a dependency handling it is compromised.
- `SECR-074` Verify after rotation that the old secret no longer works.
- `SECR-075` Alert when a secret approaches its rotation deadline or expiry.

### Intervals

| Secret type | Maximum age |
|---|---|
| Database password | 90 days |
| API key / service credential | 90 days |
| Signing key (tokens) | 90 days, with overlapping validity |
| Webhook secret | 180 days, rotated with overlap |
| TLS certificate | 90 days, automated |
| SSH key | 365 days |
| Cloud access key | 90 days — prefer short-lived workload identity instead |
| Encryption key | See [ENCRYPTION.md](ENCRYPTION.md#rotation) |
| Any secret after exposure | Immediately |

---

## Certificates

**MUST**

- `SECR-090` Automate issuance and renewal (ACME or the platform's certificate manager).
- `SECR-091` Store private keys in a KMS/HSM, or with `0600` permissions owned by the service identity.
- `SECR-092` Alert at least 30 days before expiry, and page on expiry.
- `SECR-093` Maintain an inventory of every certificate, its expiry, and its owner.
- `SECR-094` Publish CAA records and monitor Certificate Transparency logs.
- `SECR-095` Have a documented revocation and re-issuance procedure.

**MUST NOT**

- `SECR-096` Use self-signed certificates in production, or wildcard certificates across trust boundaries.
- `SECR-097` Reuse a private key across environments or after a compromise.

---

## Secret scanning

**MUST**

- `SECR-110` Run secret scanning on every push and pull request, blocking on detection.
- `SECR-111` Enable provider-side push protection (for example GitHub secret scanning) where available.
- `SECR-112` Scan the full repository history when onboarding a project.
- `SECR-113` Scan container images and build artefacts as well as source.
- `SECR-114` Prefix issued credentials with a recognisable pattern (`svc_live_`, `sk_live_`) so scanners can detect them reliably.

**MUST NOT**

- `SECR-115` Add a scanner exclusion without a reviewed justification recorded next to it.

---

## Leak response

Assume any secret that reached a shared surface is compromised. Rewriting history is not remediation — rotation is.

**MUST**

- `SECR-130` Rotate the exposed secret immediately, before anything else.
- `SECR-131` Revoke the old value once traffic has moved.
- `SECR-132` Review access and audit logs for use of the exposed secret, from the moment of exposure.
- `SECR-133` Treat any use by an unrecognised source as an incident. See [INCIDENT-RESPONSE.md](INCIDENT-RESPONSE.md).
- `SECR-134` Remove the secret from history only after rotation, and only as cleanup.
- `SECR-135` Record the root cause and the control that will prevent a repeat.

**MUST NOT**

- `SECR-136` Treat deleting the commit, making the repository private, or force-pushing as sufficient.

### Response checklist

```
[ ] Rotate the secret
[ ] Deploy the new value; confirm the service is healthy
[ ] Revoke the old value; confirm it now fails
[ ] Review logs for use of the old value since exposure
[ ] Declare an incident if unauthorised use is found
[ ] Purge from git history / image layers / CI logs
[ ] Add or fix the control that allowed the leak
```

---

## Third-party and shared credentials

**MUST**

- `SECR-150` Keep an inventory of every third-party credential: provider, scope, owner, rotation date.
- `SECR-151` Grant third-party integrations the narrowest scope the integration actually uses.
- `SECR-152` Prefer OAuth with revocable, scoped tokens over long-lived API keys.
- `SECR-153` Review third-party access at least quarterly and revoke what is unused.
- `SECR-154` Revoke and rotate when an integration is removed or a vendor reports a breach.

---

## Verification

| Requirement | Method | Evidence |
|---|---|---|
| `SECR-008`, `SECR-110`–`SECR-113` | Automated | Secret scanning job fails the build on a planted test secret |
| `SECR-011`, `SECR-012` | Automated | History scan clean; image scan finds no credentials |
| `SECR-009`, `SECR-055`–`SECR-057` | Test | Logging a secret-typed value emits `[redacted]`; error responses carry no credentials |
| `SECR-051` | Test | Application refuses to start with a required secret missing |
| `SECR-070`–`SECR-075` | Documented | Secret inventory with owner and last rotation date |
| `SECR-090`–`SECR-093` | Automated | Certificate expiry monitor with alert thresholds |
| `SECR-130`–`SECR-135` | Documented | Leak response runbook, exercised at least annually |

---

## Implementation notes

Worked examples for every requirement in this document — configuration, code, and the tests that prove them: **[examples/secrets-management.md](examples/secrets-management.md)**
