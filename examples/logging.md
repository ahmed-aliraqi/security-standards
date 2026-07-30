# Logging — Examples

<!-- nav:start -->
[Home](../README.md) › Examples › **Logging** · [Standard →](../LOGGING.md)

<details>
<summary>All documents</summary>

<br>

**Examples** — [Authentication](authentication.md) · [Authorization](authorization.md) · [Sessions](session-management.md) · [Passwords](password-policy.md) · [Input validation](input-validation.md) · [Injection](injection.md) · [XSS](xss.md) · [CSRF](csrf.md) · [SSRF](ssrf.md) · [File uploads](file-uploads.md) · [API security](api-security.md) · [Error handling](error-handling.md) · [Cryptography](encryption.md) · [Secrets](secrets-management.md) · [Database](database.md) · [Security headers](security-headers.md) · [CORS](cors.md) · [Deployment](deployment.md) · **Logging** · [Dependencies](dependency-management.md)

**Foundations** — [Standard](../SECURITY-STANDARD.md) · [Checklist](../SECURITY-CHECKLIST.md) · [Lifecycle](../SDLC.md) · [Code review](../CODE-REVIEW.md) · [Release gate](../PRODUCTION-READINESS.md) · [Compliance](../COMPLIANCE.md) · [Glossary](../GLOSSARY.md)

**Identity and access** — [Authentication](../AUTHENTICATION.md) · [Authorization](../AUTHORIZATION.md) · [Sessions](../SESSION-MANAGEMENT.md) · [Passwords](../PASSWORD-POLICY.md)

**Application security** — [Input validation](../INPUT-VALIDATION.md) · [Injection](../INJECTION.md) · [XSS](../XSS.md) · [CSRF](../CSRF.md) · [SSRF](../SSRF.md) · [File uploads](../FILE-UPLOADS.md) · [API security](../API-SECURITY.md) · [Error handling](../ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](../ENCRYPTION.md) · [Secrets](../SECRETS-MANAGEMENT.md) · [Database](../DATABASE.md) · [Privacy](../PRIVACY.md)

**Platform and operations** — [Security headers](../SECURITY-HEADERS.md) · [CORS](../CORS.md) · [Deployment](../DEPLOYMENT.md) · [Logging](../LOGGING.md) · [Monitoring](../MONITORING.md) · [Incident response](../INCIDENT-RESPONSE.md) · [Dependencies](../DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](../OWASP-TOP10.md) · [CWE mapping](../CWE-MAPPING.md)

**Project** — [Contributing](../CONTRIBUTING.md) · [Security policy](../SECURITY.md)

</details>
<!-- nav:end -->

Implementation patterns for [LOGGING.md](../LOGGING.md).

---

## Channels

```php
// config/logging.php
'channels' => [
    'stack' => [
        'driver'   => 'stack',
        'channels' => ['stdout', 'security'],
        'ignore_exceptions' => false,
    ],

    // Application logs — structured JSON to stdout for the platform to collect (LOG-004, LOG-015)
    'stdout' => [
        'driver'    => 'monolog',
        'handler'   => StreamHandler::class,
        'with'      => ['stream' => 'php://stdout'],
        'formatter' => JsonFormatter::class,               // LOG-001
        'level'     => env('LOG_LEVEL', 'info'),           // LOG-014
        'tap'       => [App\Logging\AddContext::class, App\Logging\RedactSecrets::class],
    ],

    // Security events — separate stream, longer retention (LOG-130)
    'security' => [
        'driver'    => 'monolog',
        'handler'   => StreamHandler::class,
        'with'      => ['stream' => 'php://stderr'],
        'formatter' => JsonFormatter::class,
        'level'     => 'info',
        'tap'       => [App\Logging\AddContext::class, App\Logging\RedactSecrets::class],
    ],
],
```

Writing to stdout/stderr keeps logs out of the container filesystem and hands collection to the platform (`LOG-004`).

---

## Correlation and context

```php
// app/Http/Middleware/AssignCorrelationId.php — LOG-002
class AssignCorrelationId
{
    public function handle(Request $request, Closure $next): Response
    {
        $correlationId = $request->header('X-Request-Id') ?: (string) Str::uuid();

        $request->headers->set('X-Request-Id', $correlationId);

        Log::withContext([
            'correlation_id' => $correlationId,
            'service'        => config('app.name'),
            'version'        => config('app.version'),
        ]);

        return $next($request)->header('X-Request-Id', $correlationId);
    }
}
```

```php
// app/Logging/AddContext.php — LOG-003, consistent fields everywhere
final class AddContext
{
    public function __invoke(Logger $logger): void
    {
        $logger->pushProcessor(function (LogRecord $record) {
            return $record->with(extra: [
                ...$record->extra,
                'timestamp' => now()->toIso8601ZuluString('millisecond'),
                'actor_id'  => auth()->id(),
                'tenant_id' => app(TenantContext::class)->id(),
                'ip'        => request()?->ip(),
                'path'      => request()?->path(),
            ]);
        });
    }
}
```

Propagate the identifier into queued jobs so async work stays traceable:

```php
// app/Providers/AppServiceProvider.php
Queue::createPayloadUsing(fn () => ['correlation_id' => request()?->header('X-Request-Id')]);

Queue::before(function (JobProcessing $event) {
    Log::withContext(['correlation_id' => $event->job->payload()['correlation_id'] ?? null]);
});
```

---

## Security event taxonomy

```php
// app/Logging/SecurityEvent.php — LOG-030, a closed set of names
enum SecurityEvent: string
{
    case LoginSucceeded      = 'auth.login.success';
    case LoginFailed         = 'auth.login.failed';
    case Logout              = 'auth.logout';
    case MfaChallenged       = 'auth.mfa.challenged';
    case MfaFailed           = 'auth.mfa.failed';
    case MfaEnrolled         = 'auth.mfa.enrolled';
    case MfaDisabled         = 'auth.mfa.disabled';
    case PasswordChanged     = 'auth.password.changed';
    case PasswordResetSent   = 'auth.password.reset_requested';
    case AccountLocked       = 'auth.account.locked';
    case TokenIssued         = 'auth.token.issued';
    case TokenRevoked        = 'auth.token.revoked';

    case AuthzDenied         = 'authz.denied';
    case RoleGranted         = 'authz.role.granted';
    case RoleRevoked         = 'authz.role.revoked';
    case CrossTenantAttempt  = 'authz.cross_tenant.attempt';

    case AdminAction         = 'admin.action';
    case ImpersonationStart  = 'admin.impersonation.started';
    case ImpersonationEnd    = 'admin.impersonation.ended';
    case ConfigChanged       = 'admin.config.changed';
    case DataExported        = 'admin.data.exported';

    case UploadReceived      = 'upload.received';
    case MalwareDetected     = 'upload.malware.detected';
    case SsrfBlocked         = 'ssrf.destination.blocked';
    case RateLimited         = 'ratelimit.exceeded';
    case CsrfRejected        = 'csrf.token.rejected';
    case ValidationSuspicious= 'validation.suspicious_payload';
    case SecretAccessed      = 'secret.accessed';
    case SecretRotated       = 'secret.rotated';
}
```

```php
// app/Logging/Security.php — one call site shape (LOG-006, LOG-031, LOG-032)
final class Security
{
    public static function record(
        SecurityEvent $event,
        string $outcome = 'success',
        array $target = [],
        array $context = [],
    ): void {
        $level = match ($event) {
            SecurityEvent::MalwareDetected, SecurityEvent::CrossTenantAttempt => 'alert',
            SecurityEvent::LoginFailed, SecurityEvent::AuthzDenied,
            SecurityEvent::MfaFailed, SecurityEvent::SsrfBlocked => 'warning',
            default => 'info',
        };

        Log::channel('security')->{$level}($event->value, [
            'event'   => $event->value,
            'outcome' => $outcome,
            'actor'   => [
                'id'     => auth()->id(),
                'type'   => auth()->user() ? 'user' : 'system',
                'tenant' => app(TenantContext::class)->id(),
            ],
            'target'  => $target,
            'source'  => [
                'ip'         => request()?->ip(),
                'user_agent' => Str::limit(request()?->userAgent() ?? '', 200),
            ],
            ...$context,
        ]);
    }
}
```

```php
// Call sites stay short
Security::record(SecurityEvent::AuthzDenied, 'failure',
    target: ['type' => 'invoice', 'id' => $invoice->public_id],
    context: ['action' => 'update', 'reason' => 'insufficient_permission'],
);
```

---

## Wiring the required events

```php
// app/Providers/EventServiceProvider.php — LOG-006
Event::listen(Login::class,          fn ($e) => Security::record(SecurityEvent::LoginSucceeded));
Event::listen(Failed::class,         fn ($e) => Security::record(SecurityEvent::LoginFailed, 'failure',
    context: ['email_masked' => Security::mask($e->credentials['email'] ?? '')]));
Event::listen(Logout::class,         fn ($e) => Security::record(SecurityEvent::Logout));
Event::listen(Lockout::class,        fn ($e) => Security::record(SecurityEvent::AccountLocked, 'failure'));
Event::listen(PasswordReset::class,  fn ($e) => Security::record(SecurityEvent::PasswordChanged));
```

```php
// Authorization denials — LOG-006
Gate::after(function (User $user, string $ability, ?bool $result, array $arguments) {
    if ($result === false) {
        Security::record(SecurityEvent::AuthzDenied, 'failure',
            target: ['type' => class_basename($arguments[0] ?? 'unknown')],
            context: ['action' => $ability],
        );
    }
});
```

```php
// Suspicious input — LOG-006, feeds the detections in MONITORING.md
Event::listen(ValidationFailed::class, function ($event) {
    $payload = json_encode($event->request->except(config('security.redacted_fields')));

    $signatures = ['union select', '../', '<script', '$ne', '${jndi:', 'onerror='];

    if (Str::contains(Str::lower($payload), $signatures)) {
        Security::record(SecurityEvent::ValidationSuspicious, 'failure',
            context: ['path' => $event->request->path()]);
    }
});
```

---

## Redaction

```php
// app/Logging/RedactSecrets.php — LOG-050 to LOG-055
final class RedactSecrets
{
    private const REDACT = [
        'password', 'password_confirmation', 'current_password', 'new_password',
        'token', 'access_token', 'refresh_token', 'api_key', 'apikey', 'secret',
        'client_secret', 'private_key', 'authorization', 'cookie', 'set-cookie',
        'mfa_secret', 'recovery_code', 'otp', 'card_number', 'cvv', 'cvc',
        'national_id', 'passport_number', 'iban', 'ssn',
    ];

    private const MASK = ['email' => 'email', 'phone' => 'phone', 'card_last_four' => 'keep'];

    public function __invoke(Logger $logger): void
    {
        foreach ($logger->getHandlers() as $handler) {
            $handler->pushProcessor(fn (LogRecord $record) => $record->with(
                context: $this->walk($record->context),
                extra:   $this->walk($record->extra),
            ));
        }
    }

    private function walk(array $data, int $depth = 0): array
    {
        if ($depth > 10) {
            return ['_truncated' => true];
        }

        foreach ($data as $key => $value) {
            $name = Str::lower((string) $key);

            $data[$key] = match (true) {
                in_array($name, self::REDACT, true) => '[redacted]',
                isset(self::MASK[$name])            => $this->mask($name, (string) $value),
                is_array($value)                    => $this->walk($value, $depth + 1),
                is_string($value)                   => Str::limit($value, 2000),   // LOG-112
                default                             => $value,
            };
        }

        return $data;
    }

    private function mask(string $type, string $value): string
    {
        return match ($type) {
            'email' => Str::substr($value, 0, 1).'***@'.Str::after($value, '@'),
            'phone' => str_repeat('*', max(0, Str::length($value) - 4)).Str::substr($value, -4),
            default => $value,
        };
    }
}
```

---

## Log injection

```php
// PROHIBITED — LOG-110, a CRLF in $email forges a second record
Log::info("Login failed for {$email} from {$ip}");

// REQUIRED — untrusted values stay discrete fields
Log::info('login failed', [
    'event'        => 'auth.login.failed',
    'email_masked' => Security::mask($email),
    'ip'           => $ip,
]);
```

```php
// LOG-111 — strip control characters at the processor, as a backstop
$logger->pushProcessor(fn (LogRecord $record) => $record->with(
    message: preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', '', $record->message)
));
```

---

## Personal data

```php
// LOG-070 — prefer opaque identifiers to names and addresses
Security::record(SecurityEvent::DataExported, 'success',
    target: ['type' => 'customer', 'id' => $customer->public_id],     // not the name or email
    context: ['record_count' => $rows->count()],
);
```

```php
// LOG-072 — erasure requests reach logs too, or the exemption is documented
public function pseudonymiseLogsFor(User $user): void
{
    // Logs are append-only, so pseudonymise the mapping instead of editing records
    PseudonymMap::where('subject_id', $user->id)->update([
        'subject_id' => null,
        'erased_at'  => now(),
    ]);
}
```

---

## Retention and integrity

```hcl
# LOG-090, LOG-130 — immutable storage with lifecycle expiry
resource "aws_s3_bucket_object_lock_configuration" "audit" {
  bucket = aws_s3_bucket.audit.id

  rule {
    default_retention {
      mode = "COMPLIANCE"
      days = 365
    }
  }
}

resource "aws_cloudwatch_log_group" "security" {
  name              = "/app/security"
  retention_in_days = 365                  # LOG-130
  kms_key_id        = aws_kms_key.logs.arn
}

resource "aws_cloudwatch_log_group" "application" {
  name              = "/app/application"
  retention_in_days = 90
}
```

```hcl
# LOG-012 — the application identity can write, never delete
data "aws_iam_policy_document" "app_logging" {
  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.security.arn}:*"]
  }
  # No logs:DeleteLogGroup, logs:DeleteLogStream, logs:PutRetentionPolicy
}
```

---

## Tests

```php
it('emits structured JSON with the required fields', function () {
    $records = captureLogs(fn () => Security::record(SecurityEvent::LoginSucceeded));

    expect($records[0])
        ->toHaveKeys(['event', 'outcome', 'actor', 'source', 'correlation_id'])
        ->and($records[0]['event'])->toBe('auth.login.success');      // LOG-001, LOG-030
});

it('never writes a credential to the log', function (string $field, string $value) {
    Log::spy();

    postJson('/login', [$field => $value, 'email' => 'a@example.com']);

    Log::shouldNotHaveReceived('info',
        fn ($m, $c = []) => str_contains(json_encode($c), $value));    // LOG-011, LOG-055
})->with([
    ['password', 'sup3r-s3cret-value'],
    ['token', 'svc_live_abcdefghijklmnopqrstuvwxyz'],
    ['card_number', '4242424242424242'],
]);

it('logs an authorization denial', function () {
    Log::spy();

    actingAs(User::factory()->create())
        ->getJson("/api/v1/invoices/".Invoice::factory()->create()->public_id)
        ->assertForbidden();

    Log::shouldHaveReceived('warning')
        ->withArgs(fn ($m, $c = []) => ($c['event'] ?? null) === 'authz.denied');   // LOG-006
});

it('keeps a CRLF payload inside one record', function () {
    $records = captureLogs(fn () => Log::info('upload received', [
        'original_name' => "invoice.pdf\r\n{\"event\":\"admin.action\"}",
    ]));

    expect($records)->toHaveCount(1)
        ->and(json_encode($records[0]))->not->toContain("\r\n");       // LOG-110, LOG-111
});

it('propagates the correlation identifier to queued jobs', function () {
    Queue::fake();

    $this->withHeader('X-Request-Id', 'test-correlation-id')
        ->postJson('/documents', ['file' => UploadedFile::fake()->image('a.png')]);

    Queue::assertPushed(ScanUpload::class, fn ($job) =>
        $job->payload()['correlation_id'] === 'test-correlation-id');  // LOG-002
});
```

Related: [MONITORING.md](../MONITORING.md) · [ERROR-HANDLING.md](../ERROR-HANDLING.md) · [examples/error-handling.md](error-handling.md)
