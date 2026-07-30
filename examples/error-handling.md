# Error Handling — Examples

<!-- nav:start -->
[Home](../README.md) › Examples › **Error handling** · [Standard →](../ERROR-HANDLING.md)

<details>
<summary>All documents</summary>

<br>

**Examples** — [Authentication](authentication.md) · [Authorization](authorization.md) · [Sessions](session-management.md) · [Passwords](password-policy.md) · [Input validation](input-validation.md) · [Injection](injection.md) · [XSS](xss.md) · [CSRF](csrf.md) · [SSRF](ssrf.md) · [File uploads](file-uploads.md) · [API security](api-security.md) · **Error handling** · [Cryptography](encryption.md) · [Secrets](secrets-management.md) · [Database](database.md) · [Security headers](security-headers.md) · [CORS](cors.md) · [Deployment](deployment.md) · [Logging](logging.md) · [Dependencies](dependency-management.md)

**Foundations** — [Standard](../SECURITY-STANDARD.md) · [Checklist](../SECURITY-CHECKLIST.md) · [Lifecycle](../SDLC.md) · [Code review](../CODE-REVIEW.md) · [Release gate](../PRODUCTION-READINESS.md) · [Compliance](../COMPLIANCE.md) · [Glossary](../GLOSSARY.md)

**Identity and access** — [Authentication](../AUTHENTICATION.md) · [Authorization](../AUTHORIZATION.md) · [Sessions](../SESSION-MANAGEMENT.md) · [Passwords](../PASSWORD-POLICY.md)

**Application security** — [Input validation](../INPUT-VALIDATION.md) · [Injection](../INJECTION.md) · [XSS](../XSS.md) · [CSRF](../CSRF.md) · [SSRF](../SSRF.md) · [File uploads](../FILE-UPLOADS.md) · [API security](../API-SECURITY.md) · [Error handling](../ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](../ENCRYPTION.md) · [Secrets](../SECRETS-MANAGEMENT.md) · [Database](../DATABASE.md) · [Privacy](../PRIVACY.md)

**Platform and operations** — [Security headers](../SECURITY-HEADERS.md) · [CORS](../CORS.md) · [Deployment](../DEPLOYMENT.md) · [Logging](../LOGGING.md) · [Monitoring](../MONITORING.md) · [Incident response](../INCIDENT-RESPONSE.md) · [Dependencies](../DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](../OWASP-TOP10.md) · [CWE mapping](../CWE-MAPPING.md)

**Project** — [Contributing](../CONTRIBUTING.md) · [Security policy](../SECURITY.md)

</details>
<!-- nav:end -->

Implementation patterns for [ERROR-HANDLING.md](../ERROR-HANDLING.md).

---

## Environment guardrails

```php
// bootstrap/app.php — ERR-030, ERR-031
if (app()->environment('production')) {
    if (config('app.debug')) {
        throw new RuntimeException('APP_DEBUG must be false in production');
    }

    foreach (['telescope', 'debugbar', 'ignition'] as $package) {
        if (config("{$package}.enabled")) {
            throw new RuntimeException("{$package} must be disabled in production");
        }
    }
}
```

```dotenv
APP_ENV=production
APP_DEBUG=false
LOG_LEVEL=info
TELESCOPE_ENABLED=false
DEBUGBAR_ENABLED=false
```

---

## Exception rendering

```php
// bootstrap/app.php — ERR-001 to ERR-006
->withExceptions(function (Exceptions $exceptions) {

    $exceptions->context(fn () => [
        'correlation_id' => request()?->header('X-Request-Id'),
        'tenant_id'      => app(TenantContext::class)->id(),
    ]);

    // ERR-014, ERR-076 — never echo raw input or internals back
    $exceptions->dontReport([
        AuthenticationException::class,
        AuthorizationException::class,
        ValidationException::class,
        ThrottleRequestsException::class,
    ]);

    $exceptions->render(function (Throwable $e, Request $request) {
        $correlationId = $request->header('X-Request-Id', (string) Str::uuid());

        [$status, $code] = ErrorMap::for($e);

        if ($status >= 500) {
            Log::error('request_failed', [                    // ERR-003 — full detail, server side
                'exception'      => $e,
                'correlation_id' => $correlationId,
                'path'           => $request->path(),
            ]);
        }

        if (! $request->expectsJson()) {
            return response()->view("errors.{$status}", [
                'correlationId' => $correlationId,
            ], $status);                                       // ERR-007
        }

        return response()->json(array_filter([
            'error'          => $code,
            'message'        => ErrorMap::message($status),    // ERR-052 — generic
            'correlation_id' => $correlationId,
            'errors'         => $e instanceof ValidationException ? $e->errors() : null,   // ERR-053
        ]), $status);
    });
})
```

```php
// app/Exceptions/ErrorMap.php — ERR-050, ERR-051
final class ErrorMap
{
    /** @return array{0:int,1:string} */
    public static function for(Throwable $e): array
    {
        return match (true) {
            $e instanceof AuthenticationException     => [401, 'unauthorized'],
            $e instanceof AuthorizationException      => [403, 'forbidden'],
            $e instanceof ModelNotFoundException,
            $e instanceof NotFoundHttpException       => [404, 'not_found'],
            $e instanceof MethodNotAllowedHttpException => [405, 'method_not_allowed'],
            $e instanceof ConflictHttpException       => [409, 'conflict'],
            $e instanceof PostTooLargeException       => [413, 'payload_too_large'],
            $e instanceof ValidationException         => [422, 'validation_failed'],
            $e instanceof ThrottleRequestsException   => [429, 'rate_limited'],
            $e instanceof ConnectionException,
            $e instanceof ServiceUnavailableHttpException => [503, 'service_unavailable'],
            default                                    => [500, 'server_error'],
        };
    }

    public static function message(int $status): string
    {
        return match ($status) {
            401 => 'Authentication is required.',
            403 => 'You do not have access to this resource.',
            404 => 'The requested resource was not found.',
            422 => 'The request could not be processed.',
            429 => 'Too many requests. Try again shortly.',
            503 => 'The service is temporarily unavailable.',
            default => 'Something went wrong. Please try again.',
        };
    }
}
```

---

## Error pages

```blade
{{-- resources/views/errors/500.blade.php — ERR-007, ERR-010 --}}
@extends('layouts.error')

@section('content')
    <h1>Something went wrong</h1>
    <p>We could not complete your request. Please try again.</p>

    <p class="muted">
        If you contact support, quote this reference:
        <code>{{ $correlationId }}</code>            {{-- ERR-002 --}}
    </p>
@endsection
```

Provide `403`, `404`, `419`, `429`, `500`, and `503` views so the default framework pages never appear.

---

## Failing closed

```php
// PROHIBITED — ERR-096, an outage becomes an authorization bypass
try {
    $this->authorize('view', $invoice);
} catch (ConnectionException $e) {
    Log::warning('authorization unavailable, allowing', ['exception' => $e]);
}

// REQUIRED — ERR-090
try {
    $this->authorize('view', $invoice);
} catch (ConnectionException $e) {
    Log::error('authorization_unavailable', ['exception' => $e]);

    abort(503, 'The service is temporarily unavailable.');
}
```

```php
// ERR-091 — breach screening failure blocks password creation, not login
public function screen(string $password): bool
{
    try {
        return app(BreachChecker::class)->isBreached($password);
    } catch (ConnectionException) {
        if (request()->routeIs('login')) {
            Log::warning('breach_check_unavailable_on_login');

            return false;                    // fail open on login to avoid a self-inflicted outage
        }

        abort(503, 'Password cannot be validated right now. Please try again.');   // fail closed on create
    }
}
```

```php
// ERR-095 — feature flags default to the safe value
public function enabled(string $flag): bool
{
    try {
        return app(FlagClient::class)->boolean($flag);
    } catch (Throwable $e) {
        Log::warning('flag_lookup_failed', ['flag' => $flag, 'exception' => $e]);

        return config("features.defaults.{$flag}", false);      // most restrictive
    }
}
```

---

## Resource cleanup

```php
// ERR-008 — temporary files disappear on every path
$temp = tempnam(sys_get_temp_dir(), 'import');

try {
    file_put_contents($temp, $bytes);

    return $this->process($temp);
} finally {
    @unlink($temp);
}
```

```php
// ERR-009 — partial state never survives a failure
DB::transaction(function () use ($order) {
    $order->markPaid();
    $this->inventory->reserve($order);       // throws → the whole transaction rolls back
    $this->ledger->record($order);
});
```

---

## Timeouts, retries, and breakers

```php
// ERR-110 to ERR-113
$response = Http::withOptions(['verify' => true])
    ->connectTimeout(3)
    ->timeout(5)
    ->retry(3, 200, function (Exception $e, PendingRequest $request) {
        // ERR-115 — never retry authentication or authorization failures
        return $e instanceof ConnectionException
            || ($e instanceof RequestException && $e->response->status() >= 500);
    }, throw: false)
    ->withHeaders(['Idempotency-Key' => $idempotencyKey])       // ERR-112
    ->post($endpoint, $payload);
```

```php
// app/Support/CircuitBreaker.php — ERR-113
final class CircuitBreaker
{
    public function __construct(
        private readonly string $service,
        private readonly int $threshold = 5,
        private readonly int $cooldownSeconds = 60,
    ) {}

    public function call(callable $operation, ?callable $fallback = null): mixed
    {
        if ($this->isOpen()) {
            return $fallback
                ? $fallback()
                : abort(503, 'The service is temporarily unavailable.');
        }

        try {
            $result = $operation();
            Cache::forget($this->key());

            return $result;
        } catch (Throwable $e) {
            $failures = Cache::increment($this->key());
            Cache::put($this->key(), $failures, now()->addSeconds($this->cooldownSeconds));

            throw $e;
        }
    }

    private function isOpen(): bool
    {
        return Cache::get($this->key(), 0) >= $this->threshold;
    }

    private function key(): string
    {
        return "breaker:{$this->service}";
    }
}
```

Degradation must never remove a control (`ERR-114`) — a payment provider being down means "cannot pay", not "pay without charging".

---

## Background jobs

```php
// app/Jobs/Concerns/ReportsFailures.php — ERR-130 to ERR-134
trait ReportsFailures
{
    public int $tries = 3;
    public array $backoff = [10, 60, 300];               // ERR-131

    public function failed(Throwable $e): void
    {
        Log::error('job_failed', [
            'job'            => static::class,
            'exception'      => $e,
            'correlation_id' => $this->correlationId ?? null,
            'payload'        => Arr::except($this->safePayload(), config('security.redacted_fields')),
        ]);                                              // ERR-130, ERR-134

        Security::record(SecurityEvent::JobFailed, 'failure',
            context: ['job' => class_basename(static::class)]);
    }
}
```

```php
// Monitor the dead-letter queue — ERR-132
Schedule::call(function () {
    $count = DB::table('failed_jobs')->where('failed_at', '>', now()->subHour())->count();

    if ($count > 10) {
        Log::channel('security')->warning('dead_letter_growth', ['count' => $count]);
    }
})->hourly();
```

---

## Information disclosure

```php
// app/Http/Middleware/RemoveFingerprints.php — ERR-070
public function handle(Request $request, Closure $next): Response
{
    $response = $next($request);

    foreach (['X-Powered-By', 'Server', 'X-AspNet-Version', 'X-Runtime'] as $header) {
        $response->headers->remove($header);
    }

    return $response;
}
```

```php
// routes — ERR-074, development tooling never reachable in production
if (! app()->isProduction()) {
    Route::get('/telescope/{any?}', ...)->where('any', '.*');
}
```

Server-level blocking for dotfiles and development paths is in [examples/deployment.md](deployment.md#error-pages-and-information-disclosure).

---

## Consistent responses for enumeration-sensitive cases

```php
// ERR-071 — the same shape whether the record is missing or forbidden
public function show(Request $request, string $publicId): JsonResponse
{
    $invoice = Invoice::query()
        ->where('tenant_id', $request->user()->tenant_id)
        ->where('public_id', $publicId)
        ->first();

    if (! $invoice || $request->user()->cannot('view', $invoice)) {
        return response()->json(['error' => 'not_found'], 404);
    }

    return InvoiceResource::make($invoice)->response();
}
```

---

## Tests

```php
it('returns a generic error with a correlation identifier', function () {
    Route::get('/_test/boom', fn () => throw new RuntimeException('database credentials: hunter2'));

    $response = getJson('/_test/boom')->assertStatus(500);

    expect($response->json())
        ->toHaveKeys(['error', 'message', 'correlation_id'])
        ->and($response->getContent())
            ->not->toContain('hunter2')
            ->not->toContain('RuntimeException')
            ->not->toContain(base_path());                   // ERR-001, ERR-010
});

it('refuses to boot with debug enabled in production', function () {
    config(['app.debug' => true, 'app.env' => 'production']);

    expect(fn () => require base_path('bootstrap/app.php'))
        ->toThrow(RuntimeException::class);                  // ERR-031
});

it('returns 503 rather than allowing when authorization is unavailable', function () {
    Gate::shouldReceive('authorize')->andThrow(new ConnectionException('policy store down'));

    actingAs(User::factory()->create())
        ->getJson('/api/v1/invoices/'.Invoice::factory()->create()->public_id)
        ->assertStatus(503);                                 // ERR-090
});

it('does not distinguish missing from forbidden', function () {
    $user = User::factory()->create();

    $missing   = actingAs($user)->getJson('/api/v1/invoices/01JZZZNONEXISTENT00000000');
    $forbidden = actingAs($user)->getJson('/api/v1/invoices/'.Invoice::factory()->create()->public_id);

    expect($missing->status())->toBe($forbidden->status())
        ->and($missing->json('error'))->toBe($forbidden->json('error'));   // ERR-071
});

it('emits no fingerprinting headers', function () {
    $headers = get('/')->headers;

    expect($headers->get('X-Powered-By'))->toBeNull()
        ->and($headers->get('X-Runtime'))->toBeNull();       // ERR-070
});

it('blocks development artefacts in production', function (string $path) {
    get($path)->assertNotFound();
})->with(['/telescope', '/_debugbar/open', '/phpinfo.php', '/.env', '/.git/config']);   // ERR-073, ERR-074

it('cleans up temporary files when processing fails', function () {
    $before = count(glob(sys_get_temp_dir().'/import*'));

    rescue(fn () => app(ImportService::class)->import('malformed-content'));

    expect(count(glob(sys_get_temp_dir().'/import*')))->toBe($before);     // ERR-008
});
```

Related: [LOGGING.md](../LOGGING.md) · [API-SECURITY.md](../API-SECURITY.md) · [examples/logging.md](logging.md)
