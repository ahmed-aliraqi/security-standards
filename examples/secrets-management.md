# Secrets Management — Examples

<!-- nav:start -->
[Home](../README.md) › Examples › **Secrets** · [Standard →](../SECRETS-MANAGEMENT.md)

<details>
<summary>All documents</summary>

<br>

**Examples** — [Authentication](authentication.md) · [Authorization](authorization.md) · [Sessions](session-management.md) · [Passwords](password-policy.md) · [Input validation](input-validation.md) · [Injection](injection.md) · [XSS](xss.md) · [CSRF](csrf.md) · [SSRF](ssrf.md) · [File uploads](file-uploads.md) · [API security](api-security.md) · [Error handling](error-handling.md) · [Cryptography](encryption.md) · **Secrets** · [Database](database.md) · [Security headers](security-headers.md) · [CORS](cors.md) · [Deployment](deployment.md) · [Logging](logging.md) · [Dependencies](dependency-management.md)

**Foundations** — [Standard](../SECURITY-STANDARD.md) · [Checklist](../SECURITY-CHECKLIST.md) · [Lifecycle](../SDLC.md) · [Code review](../CODE-REVIEW.md) · [Release gate](../PRODUCTION-READINESS.md) · [Compliance](../COMPLIANCE.md) · [Glossary](../GLOSSARY.md)

**Identity and access** — [Authentication](../AUTHENTICATION.md) · [Authorization](../AUTHORIZATION.md) · [Sessions](../SESSION-MANAGEMENT.md) · [Passwords](../PASSWORD-POLICY.md)

**Application security** — [Input validation](../INPUT-VALIDATION.md) · [Injection](../INJECTION.md) · [XSS](../XSS.md) · [CSRF](../CSRF.md) · [SSRF](../SSRF.md) · [File uploads](../FILE-UPLOADS.md) · [API security](../API-SECURITY.md) · [Error handling](../ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](../ENCRYPTION.md) · [Secrets](../SECRETS-MANAGEMENT.md) · [Database](../DATABASE.md) · [Privacy](../PRIVACY.md)

**Platform and operations** — [Security headers](../SECURITY-HEADERS.md) · [CORS](../CORS.md) · [Deployment](../DEPLOYMENT.md) · [Logging](../LOGGING.md) · [Monitoring](../MONITORING.md) · [Incident response](../INCIDENT-RESPONSE.md) · [Dependencies](../DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](../OWASP-TOP10.md) · [CWE mapping](../CWE-MAPPING.md)

**Project** — [Contributing](../CONTRIBUTING.md) · [Security policy](../SECURITY.md)

</details>
<!-- nav:end -->

Implementation patterns for [SECRETS-MANAGEMENT.md](../SECRETS-MANAGEMENT.md).

---

## Repository hygiene

```gitignore
# SECR-030
.env
.env.*
!.env.example
*.pem
*.key
*.p12
*.pfx
*.jks
credentials.json
secrets.yaml
auth.json
storage/oauth-*.key
```

```dotenv
# .env.example — keys only, obviously fake values (SECR-031)
APP_NAME="Example"
APP_ENV=local
APP_KEY=
APP_DEBUG=true
APP_URL=http://localhost

DB_CONNECTION=pgsql
DB_HOST=127.0.0.1
DB_DATABASE=app_dev
DB_USERNAME=app_dev
DB_PASSWORD=local-development-only

STRIPE_SECRET=
AWS_ACCESS_KEY_ID=
AWS_SECRET_ACCESS_KEY=

# Values stay empty here. A committed example that *looks* like a real credential
# trips secret scanners and teaches the wrong habit (SECR-031).
```

```yaml
# .pre-commit-config.yaml — SECR-033
repos:
  - repo: https://github.com/gitleaks/gitleaks
    rev: v8.21.2
    hooks:
      - id: gitleaks
```

```toml
# .gitleaks.toml — catch the credentials this project issues
[[rules]]
id          = "service-api-key"
description = "Service API key"
regex       = '''svc_(live|test)_[A-Za-z0-9]{43}'''
tags        = ["key", "api"]
```

---

## Fail-fast configuration

```php
// bootstrap/app.php — SECR-051
$requiredSecrets = ['APP_KEY', 'DB_PASSWORD', 'STRIPE_SECRET', 'JWT_PRIVATE_KEY'];

foreach ($requiredSecrets as $key) {
    if (blank(env($key))) {
        throw new RuntimeException("Required secret {$key} is not available. Refusing to start.");
    }
}

if (app()->environment('production')) {
    if (config('app.debug')) {
        throw new RuntimeException('APP_DEBUG must be false in production');
    }

    if (file_exists(base_path('.env'))) {
        throw new RuntimeException('.env file present in a deployed environment — use the secret store');
    }                                                     // SECR-016
}
```

---

## A secret type that resists logging

```php
// app/Support/Secret.php — SECR-055
final readonly class Secret implements JsonSerializable, Stringable
{
    public function __construct(private string $value) {}

    public function expose(): string
    {
        return $this->value;
    }

    public function __toString(): string
    {
        return '[redacted]';
    }

    public function jsonSerialize(): string
    {
        return '[redacted]';
    }

    public function __debugInfo(): array
    {
        return ['value' => '[redacted]'];
    }
}
```

```php
// Usage — the value only leaves through an explicit expose() call
$stripe = new Stripe\StripeClient(app(SecretStore::class)->get('stripe/secret')->expose());

Log::info('charging customer', ['secret' => $secret]);   // logs "[redacted]"
```

---

## Fetching from a secret store

```php
// app/Support/SecretStore.php — SECR-050, SECR-052, SECR-054
final class SecretStore
{
    public function __construct(private readonly SecretsManagerClient $client) {}

    public function get(string $name): Secret
    {
        // SECR-052 — short TTL so rotation propagates without a deploy
        $value = Cache::remember("secret:{$name}", now()->addMinutes(5), function () use ($name) {
            $result = $this->client->getSecretValue([
                'SecretId' => config('security.secret_prefix').$name,
            ]);

            Log::channel('security')->info('secret.accessed', [    // SECR-005
                'event' => 'secret.accessed', 'secret' => $name,
            ]);

            return (string) $result['SecretString'];
        });

        return new Secret($value);
    }
}
```

Authenticate to the store with workload identity — an IAM role or service account — rather than a bootstrap credential (`SECR-054`).

```php
// config/database.php — resolved at boot, never written to disk
'password' => fn () => app(SecretStore::class)->get('database/password')->expose(),
```

---

## Redaction everywhere a value can escape

```php
// app/Logging/RedactSecrets.php — SECR-009
final class RedactSecrets
{
    private const KEYS = [
        'password', 'password_confirmation', 'current_password', 'token', 'access_token',
        'refresh_token', 'secret', 'api_key', 'apikey', 'authorization', 'cookie',
        'private_key', 'client_secret', 'mfa_secret', 'card_number', 'cvv',
    ];

    public function __invoke(Logger $logger): void
    {
        foreach ($logger->getHandlers() as $handler) {
            $handler->pushProcessor(fn (LogRecord $record) => $record->with(
                context: $this->redact($record->context),
                extra:   $this->redact($record->extra),
            ));
        }
    }

    private function redact(array $data): array
    {
        foreach ($data as $key => $value) {
            $data[$key] = match (true) {
                in_array(Str::lower((string) $key), self::KEYS, true) => '[redacted]',
                is_array($value) => $this->redact($value),
                $value instanceof Secret => '[redacted]',
                default => $value,
            };
        }

        return $data;
    }
}
```

```php
// app/Exceptions/Handler.php — SECR-056
protected function context(): array
{
    return Arr::except(parent::context(), ['password', 'token', 'secret']);
}
```

Apply the same rules to third-party error trackers (`LOG-054`):

```php
// config/sentry.php
'before_send' => function (Event $event): ?Event {
    $request = $event->getRequest();
    $request['data'] = collect($request['data'] ?? [])
        ->map(fn ($v, $k) => in_array($k, ['password', 'token', 'secret'], true) ? '[redacted]' : $v)
        ->all();

    $event->setRequest($request);

    return $event;
},
'send_default_pii' => false,
```

Never expose configuration through an endpoint (`SECR-057`):

```php
// PROHIBITED
Route::get('/debug/config', fn () => config()->all());
```

---

## Rotation

```php
// app/Console/Commands/RotateDatabaseCredential.php — SECR-070 to SECR-074
public function handle(SecretsManagerClient $secrets): int
{
    $new = 'Db_'.Str::random(40);

    // 1. Create the new credential alongside the old one — SECR-072
    DB::statement('ALTER USER app_runtime WITH PASSWORD ?', [$new]);

    // 2. Publish it
    $secrets->putSecretValue([
        'SecretId'     => config('security.secret_prefix').'database/password',
        'SecretString' => $new,
    ]);

    // 3. Wait for caches to expire, then verify the old value is dead — SECR-074
    $this->info('New credential published. Verify after the cache TTL, then confirm the old value fails.');

    Log::channel('security')->info('secret.rotated', [
        'event' => 'secret.rotated', 'secret' => 'database/password',
    ]);

    return self::SUCCESS;
}
```

### Webhook secret rotation with overlap

```php
// SECR-072 — sign with both during the overlap window
Schema::table('webhook_subscriptions', function (Blueprint $table) {
    $table->string('secret');
    $table->string('previous_secret')->nullable();
    $table->timestamp('rotated_at')->nullable();
});
```

```php
public function rotate(WebhookSubscription $subscription): void
{
    $subscription->update([
        'previous_secret' => $subscription->secret,
        'secret'          => Str::random(64),
        'rotated_at'      => now(),
    ]);
}

// Clear the previous value after the overlap
WebhookSubscription::where('rotated_at', '<', now()->subDays(7))
    ->update(['previous_secret' => null, 'rotated_at' => null]);
```

### Rotation deadlines

```php
// app/Console/Commands/ReportSecretAges.php — SECR-075
public function handle(): int
{
    $overdue = SecretInventory::query()
        ->whereRaw('rotated_at < now() - (max_age_days || \' days\')::interval')
        ->get();

    foreach ($overdue as $secret) {
        Log::channel('security')->warning('secret.rotation.overdue', [
            'event' => 'secret.rotation.overdue',
            'secret' => $secret->name,
            'owner' => $secret->owner_id,
            'days_overdue' => now()->diffInDays($secret->due_at),
        ]);
    }

    return $overdue->isEmpty() ? self::SUCCESS : self::FAILURE;
}
```

---

## Secret inventory

```php
Schema::create('secret_inventories', function (Blueprint $table) {
    $table->id();
    $table->string('name')->unique();          // path in the secret store
    $table->string('type');                    // database | api_key | signing_key | certificate
    $table->foreignId('owner_id')->constrained('users');    // SECR-070
    $table->string('environment');
    $table->unsignedSmallInteger('max_age_days');
    $table->timestamp('rotated_at')->nullable();
    $table->timestamps();
});
```

This table holds metadata only — never the secret value.

---

## CI/CD secrets

```yaml
# GitHub Actions — SECR-001, DEP-173
jobs:
  deploy:
    environment: production            # requires approval; scopes the secrets
    permissions:
      id-token: write                  # OIDC instead of stored cloud keys
      contents: read
    steps:
      - uses: aws-actions/configure-aws-credentials@e3dd6a429d7300a6a4c196c26e071d42e0343502 # v4.0.2
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy-app
          aws-region: eu-west-1
```

```yaml
# Mask derived values so they never appear in logs — SECR-009
- run: |
    TOKEN=$(aws secretsmanager get-secret-value --secret-id deploy/token --query SecretString --output text)
    echo "::add-mask::$TOKEN"
    ./scripts/deploy.sh
```

```yaml
# PROHIBITED — a fork PR with access to production secrets (DEP-178)
on:
  pull_request_target:
jobs:
  build:
    steps:
      - uses: actions/checkout@v4
        with: { ref: ${{ github.event.pull_request.head.sha }} }   # runs untrusted code with secrets
```

---

## Leak response

```php
// app/Console/Commands/RespondToSecretLeak.php — SECR-130 to SECR-135
public function handle(): int
{
    $name = $this->argument('secret');

    $this->task('Rotating', fn () => $this->call('secret:rotate', ['name' => $name]));
    $this->task('Deploying new value', fn () => $this->call('deploy:refresh-secrets'));
    $this->task('Revoking old value', fn () => $this->call('secret:revoke-previous', ['name' => $name]));

    $this->newLine();
    $this->warn('Manual steps that remain:');
    $this->line('  [ ] Review access logs for use of the old value since exposure');
    $this->line('  [ ] Declare an incident if unauthorised use is found');
    $this->line('  [ ] Purge from git history, image layers, and CI logs');
    $this->line('  [ ] Record the root cause and the control that will prevent a repeat');

    return self::SUCCESS;
}
```

```bash
# Purge from history — only after rotation (SECR-134)
git filter-repo --path .env --invert-paths
git push --force-with-lease --all

# Verify no trace remains
git log --all --full-history -- .env
gitleaks detect --source . --log-opts="--all"
```

Rewriting history is cleanup. Rotation is the remediation (`SECR-136`).

---

## Tests

```php
it('refuses to start without a required secret', function () {
    putenv('STRIPE_SECRET=');

    expect(fn () => require base_path('bootstrap/app.php'))
        ->toThrow(RuntimeException::class);                       // SECR-051
});

it('redacts secrets from log context', function () {
    Log::spy();

    Log::info('charge attempted', [
        'password' => 'plain-text-password',
        'nested'   => ['api_key' => 'svc_live_abcdefghijklmnop'],
    ]);

    Log::shouldHaveReceived('info')->withArgs(function ($message, $context) {
        $encoded = json_encode($context);

        return ! str_contains($encoded, 'plain-text-password')
            && ! str_contains($encoded, 'svc_live_abcdefghijklmnop');
    });                                                           // SECR-009
});

it('never serialises a Secret value', function () {
    $secret = new Secret('super-sensitive-value');

    expect((string) $secret)->toBe('[redacted]')
        ->and(json_encode($secret))->toBe('"[redacted]"')
        ->and(print_r($secret, true))->not->toContain('super-sensitive-value');   // SECR-055
});

it('keeps no secrets in the repository', function () {
    $output = Process::run('gitleaks detect --no-git --redact --exit-code 1')->output();

    expect($output)->not->toContain('leaks found');                // SECR-008
});

it('excludes environment files from the deployed artefact', function () {
    expect(file_exists(base_path('.env')))->toBeFalse();           // SECR-016
})->skip(fn () => ! app()->isProduction());
```

Related: [ENCRYPTION.md](../ENCRYPTION.md) · [DEPENDENCY-MANAGEMENT.md](../DEPENDENCY-MANAGEMENT.md) · [examples/dependency-management.md](dependency-management.md)
