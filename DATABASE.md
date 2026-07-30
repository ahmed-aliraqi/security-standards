# Database Security

<!-- nav:start -->
[Home](README.md) › Data and cryptography › **Database** · [Examples →](examples/database.md)

<details>
<summary>All documents</summary>

<br>

**Foundations** — [Standard](SECURITY-STANDARD.md) · [Checklist](SECURITY-CHECKLIST.md) · [Lifecycle](SDLC.md) · [Code review](CODE-REVIEW.md) · [Release gate](PRODUCTION-READINESS.md) · [Compliance](COMPLIANCE.md) · [Glossary](GLOSSARY.md)

**Identity and access** — [Authentication](AUTHENTICATION.md) · [Authorization](AUTHORIZATION.md) · [Sessions](SESSION-MANAGEMENT.md) · [Passwords](PASSWORD-POLICY.md)

**Application security** — [Input validation](INPUT-VALIDATION.md) · [Injection](INJECTION.md) · [XSS](XSS.md) · [CSRF](CSRF.md) · [SSRF](SSRF.md) · [File uploads](FILE-UPLOADS.md) · [API security](API-SECURITY.md) · [Error handling](ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](ENCRYPTION.md) · [Secrets](SECRETS-MANAGEMENT.md) · **Database** · [Privacy](PRIVACY.md)

**Platform and operations** — [Security headers](SECURITY-HEADERS.md) · [CORS](CORS.md) · [Deployment](DEPLOYMENT.md) · [Logging](LOGGING.md) · [Monitoring](MONITORING.md) · [Incident response](INCIDENT-RESPONSE.md) · [Dependencies](DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](OWASP-TOP10.md) · [CWE mapping](CWE-MAPPING.md)

**Project** — [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

**Examples** — [Authentication](examples/authentication.md) · [Authorization](examples/authorization.md) · [Sessions](examples/session-management.md) · [Passwords](examples/password-policy.md) · [Input validation](examples/input-validation.md) · [Injection](examples/injection.md) · [XSS](examples/xss.md) · [CSRF](examples/csrf.md) · [SSRF](examples/ssrf.md) · [File uploads](examples/file-uploads.md) · [API security](examples/api-security.md) · [Error handling](examples/error-handling.md) · [Cryptography](examples/encryption.md) · [Secrets](examples/secrets-management.md) · [Database](examples/database.md) · [Security headers](examples/security-headers.md) · [CORS](examples/cors.md) · [Deployment](examples/deployment.md) · [Logging](examples/logging.md) · [Dependencies](examples/dependency-management.md)

</details>
<!-- nav:end -->

The database is where a partial compromise becomes a full one. Whether an SQL injection reads one row or the whole schema, whether a leaked credential grants `SELECT` or `DROP`, and whether a restore is possible at all, are decided by configuration made long before the incident.

## Purpose

- Keep database reach limited: private network, least-privileged users, no wildcard grants.
- Make query safety and tenant isolation structural rather than convention.
- Ensure backups, encryption, and auditing exist and are actually verified.

## Scope

Relational databases, NoSQL stores, caches, and search indexes used by the application, plus their backups, replicas, and migrations.

- **Related:** [INJECTION.md](INJECTION.md) · [ENCRYPTION.md](ENCRYPTION.md) · [PRIVACY.md](PRIVACY.md) · [DEPLOYMENT.md](DEPLOYMENT.md)
- **Maps to:** OWASP A01:2021, A02:2021, A03:2021, A05:2021 · CWE-89, CWE-311, CWE-306, CWE-732, CWE-1188

---

## Core requirements

**MUST**

- `DB-001` Place database servers on a private network, unreachable from the internet.
- `DB-002` Require TLS for every client connection, with certificate verification enabled.
- `DB-003` Authenticate every connection; anonymous and trust authentication are prohibited.
- `DB-004` Grant each application a dedicated, least-privileged database user.
- `DB-005` Use parameterised queries exclusively. See [INJECTION.md](INJECTION.md#sql-injection).
- `DB-006` Encrypt data at rest.
- `DB-007` Encrypt Restricted fields at the application or column level, in addition to volume encryption.
- `DB-008` Take encrypted, access-controlled backups and test restoration.
- `DB-009` Enable auditing of privileged and schema-changing operations.
- `DB-010` Manage all schema changes through reviewed, version-controlled migrations.
- `DB-011` Remove default accounts, sample databases, and unused extensions after installation.

**MUST NOT**

- `DB-012` Expose a database port to the public internet or to a shared untrusted network.
- `DB-013` Use the administrative account (`root`, `postgres`, `sa`) as the application user.
- `DB-014` Store credentials in application code or version control. See [SECRETS-MANAGEMENT.md](SECRETS-MANAGEMENT.md).
- `DB-015` Share a database user between applications or environments.
- `DB-016` Restore production data into a non-production environment without irreversible anonymisation. See [PRIVACY.md](PRIVACY.md#non-production-data).

---

## Network and access

**MUST**

- `DB-030` Restrict inbound access by security group, firewall, or `pg_hba.conf`/equivalent to the application's subnets only.
- `DB-031` Require administrative access to traverse a bastion or an identity-aware proxy, with MFA and session recording.
- `DB-032` Disable remote administrative login for superuser accounts.
- `DB-033` Terminate idle connections and bound the maximum connection count.
- `DB-034` Bind the listener to a private interface only.

**SHOULD**

- `DB-035` Use IAM/workload-identity database authentication in place of static passwords where the platform supports it.

---

## Privileges

**MUST**

- `DB-050` Grant only the object-level privileges the application uses: typically `SELECT`, `INSERT`, `UPDATE`, `DELETE` on named tables.
- `DB-051` Use a separate, more privileged identity for migrations, used only by the deployment pipeline.
- `DB-052` Use a read-only identity for reporting, analytics, and read replicas.
- `DB-053` Revoke privileges on system catalogues, filesystem functions, and extension management from the application user.
- `DB-054` Review privilege grants quarterly.

**MUST NOT**

- `DB-055` Grant `ALL PRIVILEGES`, `SUPER`, `FILE`, `PROCESS`, `SHUTDOWN`, `CREATE USER`, `GRANT OPTION`, `rolsuper`, `rolcreaterole`, or `rolbypassrls` to an application user.
- `DB-056` Grant `DROP`, `CREATE`, or `ALTER` to the runtime application user.
- `DB-057` Permit the application user to create functions, load extensions, or execute language-defining statements.

### Reference grants

```sql
-- PostgreSQL: runtime application user
CREATE ROLE app_runtime LOGIN PASSWORD :'password';
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT CONNECT ON DATABASE appdb TO app_runtime;
GRANT USAGE  ON SCHEMA public  TO app_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO app_runtime;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO app_runtime;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO app_runtime;

-- Migration user, used only by the deployment pipeline
CREATE ROLE app_migrate LOGIN PASSWORD :'password';
GRANT CONNECT ON DATABASE appdb TO app_migrate;
GRANT CREATE, USAGE ON SCHEMA public TO app_migrate;

-- Read-only reporting user
CREATE ROLE app_readonly LOGIN PASSWORD :'password';
GRANT CONNECT ON DATABASE appdb TO app_readonly;
GRANT USAGE ON SCHEMA public TO app_readonly;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO app_readonly;
```

```sql
-- MySQL: runtime application user
CREATE USER 'app_runtime'@'10.0.%' IDENTIFIED BY '<from secret store>' REQUIRE SSL;
GRANT SELECT, INSERT, UPDATE, DELETE ON appdb.* TO 'app_runtime'@'10.0.%';
REVOKE FILE, PROCESS, SUPER ON *.* FROM 'app_runtime'@'10.0.%';
FLUSH PRIVILEGES;
```

---

## Query safety

**MUST**

- `DB-070` Use prepared statements or a parameterising query builder for every query.
- `DB-071` Map identifiers (table, column, sort direction) through a server-side allow list.
- `DB-072` Bound every query with an explicit `LIMIT` where the result set is user-influenced.
- `DB-073` Set a statement timeout at the connection or session level.
- `DB-074` Use transactions with an explicit isolation level for multi-statement invariants, and enforce those invariants with database constraints as well.
- `DB-075` Use optimistic locking (version column) or `SELECT … FOR UPDATE` for concurrent updates to the same row.

**MUST NOT**

- `DB-076` Enable multi-statement execution on connections that handle user-influenced queries.
- `DB-077` Return raw database errors to clients. See [ERROR-HANDLING.md](ERROR-HANDLING.md).

---

## Schema and constraints

**MUST**

- `DB-090` Enforce data integrity in the schema: `NOT NULL`, foreign keys, unique constraints, check constraints, and correct column types and lengths.
- `DB-091` Use the correct numeric type for money — integer minor units or `DECIMAL`. Floating point is prohibited for monetary values.
- `DB-092` Include the tenant identifier in every unique constraint and lookup index for multi-tenant tables. See [AUTHORIZATION.md](AUTHORIZATION.md#multi-tenancy).
- `DB-093` Store timestamps in UTC with timezone-aware types.
- `DB-094` Use surrogate keys and expose non-sequential external identifiers (UUIDv7/ULID) for user-visible resources.
- `DB-095` Review every migration for destructive operations, lock duration, and backward compatibility before merge.

**MUST NOT**

- `DB-096` Run destructive migrations without a tested rollback plan and a fresh verified backup.
- `DB-097` Store secrets, tokens, or password hashes in columns without the protections defined in [PASSWORD-POLICY.md](PASSWORD-POLICY.md) and [ENCRYPTION.md](ENCRYPTION.md).

---

## Row-level security

**MUST**

- `DB-110` Enforce tenant isolation at the data layer for multi-tenant Tier 1 systems, using row-level security or an equivalent mandatory scope that application code cannot omit.
- `DB-111` Ensure the application's runtime role does not hold `BYPASSRLS`.
- `DB-112` Set the tenant context from server-derived state at the start of every transaction.
- `DB-113` Test policy enforcement with automated cross-tenant tests.

```sql
ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;
ALTER TABLE invoices FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON invoices
  USING      (tenant_id = current_setting('app.tenant_id')::uuid)
  WITH CHECK (tenant_id = current_setting('app.tenant_id')::uuid);

-- Set per transaction, from the authenticated principal only
SET LOCAL app.tenant_id = '01J8Z5K5TENANTID000000000';
```

---

## Encryption

**MUST**

- `DB-130` Enable transparent data encryption or encrypted volumes for all database storage.
- `DB-131` Encrypt Restricted fields at the application layer with keys held in a key management service, so that database access alone does not disclose them.
- `DB-132` Encrypt backups, snapshots, replicas, and exports with the same or stronger controls as the primary.
- `DB-133` Use deterministic encryption only where equality search is required, and only for low-cardinality-resistant values; document the inference risk.
- `DB-134` Store a searchable blind index (keyed HMAC) rather than deterministic ciphertext where lookup is required.
- `DB-135` Enforce TLS for replication and for all inter-node traffic.

See [ENCRYPTION.md](ENCRYPTION.md).

---

## Auditing

**MUST**

- `DB-150` Log: authentication attempts, privilege and role changes, schema changes, and use of administrative accounts.
- `DB-151` Log access to tables containing Restricted data.
- `DB-152` Ship database logs to a centralised store outside the database administrator's unilateral control.
- `DB-153` Retain audit logs per [LOGGING.md](LOGGING.md#retention).
- `DB-154` Alert on: administrative login outside change windows, privilege grants, mass export, `DROP`/`TRUNCATE`, and disabled auditing.

**MUST NOT**

- `DB-155` Log query parameter values that contain credentials or Restricted data.

**SHOULD**

- `DB-156` Maintain application-level audit tables for business-critical entities, recording actor, action, timestamp, and before/after values with Restricted fields redacted.

---

## Backups

**MUST**

- `DB-170` Take automated backups on a defined schedule meeting the system's RPO.
- `DB-171` Encrypt backups at rest and in transit.
- `DB-172` Store backups in a separate account, subscription, or region from the primary.
- `DB-173` Restrict backup access to a dedicated role, separate from production database access.
- `DB-174` Apply immutability or object-lock to at least one backup copy to survive ransomware and insider deletion.
- `DB-175` Test a full restore at least quarterly and record the measured RTO.
- `DB-176` Apply the same retention and deletion obligations to backups as to primary data, documenting the lag. See [PRIVACY.md](PRIVACY.md#retention-and-deletion).
- `DB-177` Monitor and alert on backup failure.

**MUST NOT**

- `DB-178` Store backups only in the same account and region as the primary.
- `DB-179` Treat a replica as a backup — replication propagates deletion and corruption.

---

## Data lifecycle

**MUST**

- `DB-190` Define retention for every table containing personal data. See [PRIVACY.md](PRIVACY.md).
- `DB-191` Implement deletion that reaches primary storage, replicas, caches, search indexes, exports, and backups within the documented window.
- `DB-192` Distinguish soft delete from erasure; soft delete alone does not satisfy an erasure obligation.
- `DB-193` Anonymise or purge data that has exceeded its retention period on an automated schedule.

---

## Connection management

**MUST**

- `DB-210` Source credentials from a secret store at runtime. See [SECRETS-MANAGEMENT.md](SECRETS-MANAGEMENT.md).
- `DB-211` Support credential rotation without downtime (dual credentials or short-lived tokens).
- `DB-212` Set `sslmode=verify-full` (or the driver equivalent) with a pinned CA bundle.
- `DB-213` Bound pool size, connection lifetime, and acquisition timeout.
- `DB-214` Redact connection strings from logs, error messages, and telemetry.

**MUST NOT**

- `DB-215` Set `sslmode=disable`, `require` without verification, or otherwise skip certificate validation.

---

## NoSQL and cache stores

**MUST**

- `DB-230` Require authentication on Redis, Memcached, Elasticsearch/OpenSearch, MongoDB, and every other data store — default-open configurations are prohibited.
- `DB-231` Bind these services to private interfaces and restrict by firewall.
- `DB-232` Enable TLS for client connections.
- `DB-233` Disable or rename destructive and administrative commands where the engine supports it (`FLUSHALL`, `CONFIG`, `KEYS`, `EVAL`).
- `DB-234` Namespace cache keys by tenant and principal to prevent cross-tenant cache poisoning or disclosure.
- `DB-235` Set a TTL on cached data containing Confidential or Restricted values, and invalidate on permission change.
- `DB-236` Apply the NoSQL injection controls in [INJECTION.md](INJECTION.md#nosql-injection).

**MUST NOT**

- `DB-237` Cache authorization decisions beyond the invalidation window in `AUTHZ-005`.
- `DB-238` Store session data, tokens, or Restricted data in an unauthenticated cache.

---

## Verification

| Requirement | Method | Evidence |
|---|---|---|
| `DB-001`, `DB-030`, `DB-012` | Automated | External port scan; infrastructure-as-code policy check |
| `DB-002`, `DB-212` | Test | Connection with verification disabled fails; TLS asserted in connection test |
| `DB-050`–`DB-057` | Automated | Grant inventory diffed against the approved baseline in CI |
| `DB-110`–`DB-113` | Test | Cross-tenant query returns zero rows with RLS enforced |
| `DB-130`–`DB-135` | Documented | Encryption configuration captured in infrastructure code |
| `DB-170`–`DB-177` | Documented | Restore test notes with measured RTO |
| `DB-230`–`DB-233` | Automated | Configuration scan for unauthenticated data stores |

---

## Implementation notes

Worked examples for every requirement in this document — configuration, code, and the tests that prove them: **[examples/database.md](examples/database.md)**
