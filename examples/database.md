# Database — Examples

<!-- nav:start -->
[Home](../README.md) › Examples › **Database** · [Standard →](../DATABASE.md)

<details>
<summary>All documents</summary>

<br>

**Examples** — [Authentication](authentication.md) · [Authorization](authorization.md) · [Sessions](session-management.md) · [Passwords](password-policy.md) · [Input validation](input-validation.md) · [Injection](injection.md) · [XSS](xss.md) · [CSRF](csrf.md) · [SSRF](ssrf.md) · [File uploads](file-uploads.md) · [API security](api-security.md) · [Error handling](error-handling.md) · [Cryptography](encryption.md) · [Secrets](secrets-management.md) · **Database** · [Security headers](security-headers.md) · [CORS](cors.md) · [Deployment](deployment.md) · [Logging](logging.md) · [Dependencies](dependency-management.md)

**Foundations** — [Standard](../SECURITY-STANDARD.md) · [Checklist](../SECURITY-CHECKLIST.md) · [Lifecycle](../SDLC.md) · [Code review](../CODE-REVIEW.md) · [Release gate](../PRODUCTION-READINESS.md) · [Compliance](../COMPLIANCE.md) · [Glossary](../GLOSSARY.md)

**Identity and access** — [Authentication](../AUTHENTICATION.md) · [Authorization](../AUTHORIZATION.md) · [Sessions](../SESSION-MANAGEMENT.md) · [Passwords](../PASSWORD-POLICY.md)

**Application security** — [Input validation](../INPUT-VALIDATION.md) · [Injection](../INJECTION.md) · [XSS](../XSS.md) · [CSRF](../CSRF.md) · [SSRF](../SSRF.md) · [File uploads](../FILE-UPLOADS.md) · [API security](../API-SECURITY.md) · [Error handling](../ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](../ENCRYPTION.md) · [Secrets](../SECRETS-MANAGEMENT.md) · [Database](../DATABASE.md) · [Privacy](../PRIVACY.md)

**Platform and operations** — [Security headers](../SECURITY-HEADERS.md) · [CORS](../CORS.md) · [Deployment](../DEPLOYMENT.md) · [Logging](../LOGGING.md) · [Monitoring](../MONITORING.md) · [Incident response](../INCIDENT-RESPONSE.md) · [Dependencies](../DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](../OWASP-TOP10.md) · [CWE mapping](../CWE-MAPPING.md)

**Project** — [Contributing](../CONTRIBUTING.md) · [Security policy](../SECURITY.md)

</details>
<!-- nav:end -->

Implementation patterns for [DATABASE.md](../DATABASE.md).

---

## Least-privilege users

```sql
-- PostgreSQL — DB-050 to DB-057

-- Runtime: data only, no DDL
CREATE ROLE app_runtime LOGIN PASSWORD :'runtime_password';
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT CONNECT ON DATABASE appdb TO app_runtime;
GRANT USAGE  ON SCHEMA public  TO app_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES    IN SCHEMA public TO app_runtime;
GRANT USAGE, SELECT                  ON ALL SEQUENCES IN SCHEMA public TO app_runtime;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO app_runtime;

-- Migrations: pipeline only, never the running application
CREATE ROLE app_migrate LOGIN PASSWORD :'migrate_password';
GRANT CONNECT ON DATABASE appdb TO app_migrate;
GRANT CREATE, USAGE ON SCHEMA public TO app_migrate;

-- Reporting: read only
CREATE ROLE app_readonly LOGIN PASSWORD :'readonly_password';
GRANT CONNECT ON DATABASE appdb TO app_readonly;
GRANT USAGE  ON SCHEMA public TO app_readonly;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO app_readonly;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO app_readonly;

-- DB-055 — none of these roles are superusers
ALTER ROLE app_runtime  NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
ALTER ROLE app_migrate  NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
ALTER ROLE app_readonly NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
```

```sql
-- MySQL equivalent
CREATE USER 'app_runtime'@'10.0.%' IDENTIFIED BY 'from-the-secret-store' REQUIRE SSL;
GRANT SELECT, INSERT, UPDATE, DELETE ON appdb.* TO 'app_runtime'@'10.0.%';
REVOKE FILE, PROCESS, SUPER, RELOAD, SHUTDOWN ON *.* FROM 'app_runtime'@'10.0.%';

CREATE USER 'app_migrate'@'10.0.%' IDENTIFIED BY 'from-the-secret-store' REQUIRE SSL;
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, DROP, INDEX, REFERENCES
  ON appdb.* TO 'app_migrate'@'10.0.%';

FLUSH PRIVILEGES;
```

### Verifying grants in CI

```sql
-- DB-054 — diff against the approved baseline
SELECT grantee, table_name, string_agg(privilege_type, ',' ORDER BY privilege_type) AS privileges
  FROM information_schema.role_table_grants
 WHERE grantee IN ('app_runtime', 'app_migrate', 'app_readonly')
 GROUP BY grantee, table_name
 ORDER BY grantee, table_name;
```

```bash
psql "$DATABASE_URL" -Atf ci/grants.sql > /tmp/grants.actual
diff -u ci/grants.expected /tmp/grants.actual || { echo 'Database grants have drifted'; exit 1; }
```

---

## Connection configuration

```php
// config/database.php — DB-002, DB-073, DB-212, DB-213
'pgsql' => [
    'driver'   => 'pgsql',
    'host'     => env('DB_HOST'),
    'port'     => env('DB_PORT', 5432),
    'database' => env('DB_DATABASE'),
    'username' => env('DB_USERNAME'),
    'password' => fn () => app(SecretStore::class)->get('database/password')->expose(),

    'sslmode'     => 'verify-full',                        // DB-212, DB-215
    'sslrootcert' => env('DB_SSLROOTCERT', '/etc/ssl/certs/rds-ca.pem'),

    'options' => [
        PDO::ATTR_EMULATE_PREPARES   => false,             // real prepared statements
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_STRINGIFY_FETCHES  => false,
    ],
],
```

```php
// AppServiceProvider — statement timeout and slow query visibility
DB::listen(function (QueryExecuted $query) {
    if ($query->time > 1000) {
        Log::warning('slow_query', ['sql' => $query->sql, 'ms' => $query->time]);
    }
});

DB::statement("SET statement_timeout = '10s'");            // DB-073
DB::statement("SET idle_in_transaction_session_timeout = '30s'");
```

MySQL strict mode (`INJ-025`):

```php
'mysql' => [
    'strict' => true,
    'modes'  => [
        'ONLY_FULL_GROUP_BY', 'STRICT_TRANS_TABLES', 'NO_ZERO_IN_DATE',
        'NO_ZERO_DATE', 'ERROR_FOR_DIVISION_BY_ZERO', 'NO_ENGINE_SUBSTITUTION',
    ],
],
```

---

## Schema and constraints

```php
// database/migrations/..._create_invoices_table.php — DB-090 to DB-094
Schema::create('invoices', function (Blueprint $table) {
    $table->id();
    $table->ulid('public_id')->unique();                          // DB-094
    $table->foreignUlid('tenant_id')->constrained()->cascadeOnDelete();
    $table->foreignId('customer_id')->constrained();

    $table->string('reference', 64);
    $table->string('currency', 3);
    $table->unsignedBigInteger('total_minor');                    // DB-091 — integer minor units
    $table->string('status', 16)->default('draft');

    $table->timestampsTz();                                       // DB-093
    $table->softDeletesTz();

    // DB-092 — the tenant is part of every unique constraint and lookup index
    $table->unique(['tenant_id', 'reference']);
    $table->index(['tenant_id', 'status', 'created_at']);
});

DB::statement("ALTER TABLE invoices ADD CONSTRAINT invoices_total_non_negative CHECK (total_minor >= 0)");
DB::statement("ALTER TABLE invoices ADD CONSTRAINT invoices_currency_valid CHECK (currency IN ('SAR','USD','EUR'))");
DB::statement("ALTER TABLE invoices ADD CONSTRAINT invoices_status_valid CHECK (status IN ('draft','sent','paid','void'))");
```

Migration review checklist (`DB-095`, `DB-096`):

```
[ ] No column drops without a two-phase deploy
[ ] Indexes created CONCURRENTLY on large tables
[ ] Backfills batched, not one statement over the whole table
[ ] Lock duration considered for the table size
[ ] Rollback path exists and has been tested
[ ] Fresh verified backup before a destructive step
```

---

## Row-level security

```sql
-- DB-110 to DB-113
ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;
ALTER TABLE invoices FORCE  ROW LEVEL SECURITY;    -- applies to the table owner too

CREATE POLICY tenant_isolation ON invoices
  USING      (tenant_id = current_setting('app.tenant_id', true)::uuid)
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true)::uuid);

-- DB-111 — the runtime role must not be able to bypass it
ALTER ROLE app_runtime NOBYPASSRLS;
```

```php
// app/Providers/TenantServiceProvider.php — DB-112, set per transaction from server state
DB::listen(function () {
    if ($tenantId = app(TenantContext::class)->id()) {
        DB::statement('SET LOCAL app.tenant_id = ?', [$tenantId]);
    }
});
```

A cleaner hook for request-scoped work:

```php
// app/Http/Middleware/SetDatabaseTenant.php
public function handle(Request $request, Closure $next): Response
{
    if ($tenantId = $request->user()?->tenant_id) {
        DB::beginTransaction();
        DB::statement('SET LOCAL app.tenant_id = ?', [$tenantId]);

        try {
            $response = $next($request);
            DB::commit();

            return $response;
        } catch (Throwable $e) {
            DB::rollBack();
            throw $e;
        }
    }

    return $next($request);
}
```

---

## Concurrency

```php
// DB-075 — optimistic locking
Schema::table('invoices', fn (Blueprint $t) => $t->unsignedInteger('version')->default(0));

$affected = Invoice::where('id', $invoice->id)
    ->where('version', $invoice->version)
    ->update(['status' => 'paid', 'version' => $invoice->version + 1]);

abort_if($affected === 0, 409, 'This invoice was modified by someone else.');
```

```php
// DB-074, DB-075 — pessimistic locking where the invariant must hold across statements
DB::transaction(function () use ($accountId, $amount) {
    $account = Account::where('id', $accountId)->lockForUpdate()->firstOrFail();

    abort_if($account->balance_minor < $amount, 422, 'Insufficient balance.');

    $account->decrement('balance_minor', $amount);
}, attempts: 3);
```

The database enforces it too, so a missed lock cannot corrupt state:

```sql
ALTER TABLE accounts ADD CONSTRAINT accounts_balance_non_negative CHECK (balance_minor >= 0);
```

---

## Auditing

```sql
-- DB-150, DB-151 — PostgreSQL logging of privileged and DDL operations
ALTER SYSTEM SET log_connections = on;
ALTER SYSTEM SET log_disconnections = on;
ALTER SYSTEM SET log_statement = 'ddl';
ALTER SYSTEM SET log_min_duration_statement = 1000;
ALTER SYSTEM SET log_line_prefix = '%m [%p] %q%u@%d %a ';
SELECT pg_reload_conf();
```

```sql
-- pgaudit for object-level read auditing of Restricted tables
ALTER SYSTEM SET shared_preload_libraries = 'pgaudit';
ALTER DATABASE appdb SET pgaudit.log = 'write,ddl,role';
ALTER TABLE customers SET (pgaudit.log = 'read,write');
```

```php
// DB-156 — application-level audit for business-critical entities
final class AuditableObserver
{
    public function updated(Model $model): void
    {
        $redacted = config('security.redacted_columns', ['password', 'mfa_secret', 'national_id']);

        AuditLog::create([
            'actor_id'    => auth()->id(),
            'action'      => 'updated',
            'target_type' => $model::class,
            'target_id'   => $model->getKey(),
            'changes'     => collect($model->getChanges())
                                ->map(fn ($v, $k) => in_array($k, $redacted, true) ? '[redacted]' : $v),
            'ip'          => request()->ip(),
            'correlation_id' => request()->header('X-Request-Id'),
        ]);
    }
}
```

---

## Backups

```bash
#!/usr/bin/env bash
# DB-170 to DB-177
set -euo pipefail

TIMESTAMP=$(date -u +%Y%m%dT%H%M%SZ)
ARCHIVE="/tmp/appdb-${TIMESTAMP}.dump"

pg_dump --format=custom --compress=9 --no-owner --no-acl "$DATABASE_URL" > "$ARCHIVE"

# DB-171 — encrypted at rest, in a separate account, with object lock (DB-172, DB-174)
aws s3 cp "$ARCHIVE" "s3://${BACKUP_BUCKET}/postgres/appdb-${TIMESTAMP}.dump" \
  --sse aws:kms --sse-kms-key-id "$BACKUP_KMS_KEY" \
  --expected-bucket-owner "$BACKUP_ACCOUNT_ID"

shred -u "$ARCHIVE"

# DB-177 — a failed backup must page someone
curl -fsS --retry 3 "${HEARTBEAT_URL}" > /dev/null
```

```bash
#!/usr/bin/env bash
# Quarterly restore test — DB-175
set -euo pipefail

START=$(date +%s)
LATEST=$(aws s3 ls "s3://${BACKUP_BUCKET}/postgres/" | sort | tail -1 | awk '{print $4}')

aws s3 cp "s3://${BACKUP_BUCKET}/postgres/${LATEST}" /tmp/restore.dump
createdb restore_test
pg_restore --no-owner --dbname=restore_test /tmp/restore.dump

# Confirm the data is actually there, not just that the command exited 0
psql restore_test -c 'SELECT count(*) FROM invoices' | tee /tmp/restore-verification.txt

echo "RTO: $(( $(date +%s) - START )) seconds"
dropdb restore_test
```

---

## Caches and NoSQL

```
# redis.conf — DB-230 to DB-233
requirepass <from the secret store>
bind 10.0.1.10
protected-mode yes
port 0
tls-port 6379
tls-cert-file /etc/redis/tls/redis.crt
tls-key-file  /etc/redis/tls/redis.key
tls-ca-cert-file /etc/redis/tls/ca.crt

rename-command FLUSHALL ""
rename-command FLUSHDB  ""
rename-command CONFIG   ""
rename-command KEYS     ""
rename-command EVAL     ""
```

```php
// DB-234, DB-235 — namespace by tenant, always set a TTL on sensitive values
Cache::tags(["tenant:{$user->tenant_id}"])->put(
    "invoice:{$invoice->public_id}",
    $payload,
    now()->addMinutes(5)
);

// Invalidate on permission change — DB-237
Event::listen(function (RoleAssigned|RoleRevoked $event) {
    Cache::tags(["user:{$event->user->id}"])->flush();
});
```

---

## Tests

```php
it('has no wildcard grants for the runtime user', function () {
    $grants = DB::select("
        SELECT privilege_type FROM information_schema.role_table_grants
         WHERE grantee = 'app_runtime'
    ");

    expect(collect($grants)->pluck('privilege_type')->unique())
        ->not->toContain('CREATE')->not->toContain('DROP')->not->toContain('TRUNCATE');   // DB-056
});

it('enforces tenant isolation at the database', function () {
    $tenantA = Tenant::factory()->create();
    $tenantB = Tenant::factory()->create();

    Invoice::factory()->for($tenantB)->create();

    DB::statement('SET LOCAL app.tenant_id = ?', [$tenantA->id]);

    expect(DB::table('invoices')->count())->toBe(0);                    // DB-110
});

it('rejects a connection without TLS verification', function () {
    config(['database.connections.pgsql.sslmode' => 'disable']);

    expect(fn () => DB::connection('pgsql_test')->getPdo())
        ->toThrow(PDOException::class);                                 // DB-215
});

it('enforces the money check constraint', function () {
    expect(fn () => DB::table('accounts')->where('id', 1)->update(['balance_minor' => -1]))
        ->toThrow(QueryException::class);                               // DB-090
});

it('prevents duplicate references within a tenant but allows them across tenants', function () {
    $a = Invoice::factory()->create(['reference' => 'INV-1']);

    expect(fn () => Invoice::factory()->create([
        'tenant_id' => $a->tenant_id, 'reference' => 'INV-1',
    ]))->toThrow(UniqueConstraintViolationException::class);

    Invoice::factory()->for(Tenant::factory()->create())->create(['reference' => 'INV-1']);   // DB-092
})->throwsNoExceptions();

it('does not leak database errors to clients', function () {
    actingAs(User::factory()->create())
        ->getJson('/api/v1/invoices?sort='.urlencode("id; SELECT pg_sleep(5)--"))
        ->assertOk()
        ->assertJsonMissing(['message' => 'SQLSTATE']);                 // DB-077
});
```

Related: [INJECTION.md](../INJECTION.md) · [ENCRYPTION.md](../ENCRYPTION.md) · [examples/injection.md](injection.md)
