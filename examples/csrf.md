# CSRF — Examples

<!-- nav:start -->
[Home](../README.md) › Examples › **CSRF** · [Standard →](../CSRF.md)

<details>
<summary>All documents</summary>

<br>

**Examples** — [Authentication](authentication.md) · [Authorization](authorization.md) · [Sessions](session-management.md) · [Passwords](password-policy.md) · [Input validation](input-validation.md) · [Injection](injection.md) · [XSS](xss.md) · **CSRF** · [SSRF](ssrf.md) · [File uploads](file-uploads.md) · [API security](api-security.md) · [Error handling](error-handling.md) · [Cryptography](encryption.md) · [Secrets](secrets-management.md) · [Database](database.md) · [Security headers](security-headers.md) · [CORS](cors.md) · [Deployment](deployment.md) · [Logging](logging.md) · [Dependencies](dependency-management.md)

**Foundations** — [Standard](../SECURITY-STANDARD.md) · [Checklist](../SECURITY-CHECKLIST.md) · [Lifecycle](../SDLC.md) · [Code review](../CODE-REVIEW.md) · [Release gate](../PRODUCTION-READINESS.md) · [Compliance](../COMPLIANCE.md) · [Glossary](../GLOSSARY.md)

**Identity and access** — [Authentication](../AUTHENTICATION.md) · [Authorization](../AUTHORIZATION.md) · [Sessions](../SESSION-MANAGEMENT.md) · [Passwords](../PASSWORD-POLICY.md)

**Application security** — [Input validation](../INPUT-VALIDATION.md) · [Injection](../INJECTION.md) · [XSS](../XSS.md) · [CSRF](../CSRF.md) · [SSRF](../SSRF.md) · [File uploads](../FILE-UPLOADS.md) · [API security](../API-SECURITY.md) · [Error handling](../ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](../ENCRYPTION.md) · [Secrets](../SECRETS-MANAGEMENT.md) · [Database](../DATABASE.md) · [Privacy](../PRIVACY.md)

**Platform and operations** — [Security headers](../SECURITY-HEADERS.md) · [CORS](../CORS.md) · [Deployment](../DEPLOYMENT.md) · [Logging](../LOGGING.md) · [Monitoring](../MONITORING.md) · [Incident response](../INCIDENT-RESPONSE.md) · [Dependencies](../DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](../OWASP-TOP10.md) · [CWE mapping](../CWE-MAPPING.md)

**Project** — [Contributing](../CONTRIBUTING.md) · [Security policy](../SECURITY.md)

</details>
<!-- nav:end -->

Implementation patterns for [CSRF.md](../CSRF.md).

---

## Framework protection

Laravel enables synchronizer-token CSRF protection by default. The work is keeping it that way.

```php
// bootstrap/app.php
->withMiddleware(function (Middleware $middleware) {
    $middleware->validateCsrfTokens(except: [
        // CSRF-151 — every exclusion carries its justification inline
        'webhooks/stripe',      // Verified by Stripe-Signature HMAC over the raw body
        'webhooks/ses',         // Verified by SNS signature; source ranges restricted at the proxy
    ]);
})
```

```blade
{{-- Forms --}}
<form method="POST" action="{{ route('invoices.store') }}">
    @csrf
    {{-- ... --}}
</form>

{{-- Method spoofing still requires the token --}}
<form method="POST" action="{{ route('invoices.destroy', $invoice) }}">
    @csrf
    @method('DELETE')
    <button type="submit">Delete</button>
</form>
```

```php
// config/session.php — CSRF-002, defence in depth
'same_site' => 'lax',        // 'strict' for admin and financial applications
```

---

## Token rotation

```php
// CSRF-007 — rotate on authentication and privilege change
Event::listen(Login::class,  fn () => session()->regenerateToken());
Event::listen(Logout::class, fn () => session()->regenerateToken());

Event::listen(function (RoleAssigned|RoleRevoked|TenantSwitched $event) {
    session()->regenerateToken();
});
```

---

## JavaScript clients

```blade
{{-- Same-origin SPA: expose the token in a meta tag, never in a URL (CSRF-014) --}}
<meta name="csrf-token" content="{{ csrf_token() }}">
```

```js
const token = document.querySelector('meta[name="csrf-token"]').content;

await fetch('/api/v1/invoices', {
  method: 'POST',
  credentials: 'same-origin',
  headers: {
    'Content-Type': 'application/json',      // CSRF-112 — forces a preflight
    'X-CSRF-TOKEN': token,                   // CSRF-033
    'Accept': 'application/json',
  },
  body: JSON.stringify(payload),
});
```

For Sanctum's cookie mode, fetch the XSRF cookie first; the value is read from the cookie and echoed as a header:

```js
await fetch('/sanctum/csrf-cookie', { credentials: 'include' });   // sets XSRF-TOKEN

await fetch('https://api.example.com/api/v1/invoices', {
  method: 'POST',
  credentials: 'include',
  headers: {
    'Content-Type': 'application/json',
    'X-XSRF-TOKEN': decodeURIComponent(getCookie('XSRF-TOKEN')),
  },
  body: JSON.stringify(payload),
});
```

Cookie-authenticated APIs still need full CSRF protection (`CSRF-110`) — being "an API" changes nothing.

---

## Origin verification

```php
// app/Http/Middleware/VerifyOrigin.php — CSRF-008, CSRF-090 to CSRF-095
class VerifyOrigin
{
    private const SAFE_METHODS = ['GET', 'HEAD', 'OPTIONS', 'TRACE'];

    public function handle(Request $request, Closure $next): Response
    {
        if (in_array($request->method(), self::SAFE_METHODS, true)) {
            return $next($request);
        }

        $origin = $request->headers->get('Origin')
            ?? $this->originOf($request->headers->get('Referer'));

        if ($origin === null) {
            return $this->reject($request, 'origin_missing');           // CSRF-092
        }

        // CSRF-093 — expected origins come from configuration, never from the Host header
        if (! in_array($origin, config('security.allowed_origins'), true)) {   // CSRF-091, CSRF-094
            return $this->reject($request, 'origin_mismatch');
        }

        return $next($request);
    }

    private function originOf(?string $referer): ?string
    {
        if ($referer === null) {
            return null;
        }

        $parts = parse_url($referer);

        return isset($parts['scheme'], $parts['host'])
            ? $parts['scheme'].'://'.$parts['host'].(isset($parts['port']) ? ':'.$parts['port'] : '')
            : null;
    }

    private function reject(Request $request, string $reason): Response
    {
        Log::channel('security')->warning('csrf.origin.rejected', [
            'event' => 'csrf.origin.rejected', 'reason' => $reason,
            'path' => $request->path(), 'ip' => $request->ip(),
        ]);

        return response()->json(['error' => 'forbidden'], 403);          // CSRF-006
    }
}
```

```php
// config/security.php
'allowed_origins' => array_filter([
    env('APP_URL'),
    env('FRONTEND_URL'),
]),
```

---

## Step-up for high-value actions

```php
// CSRF-070 — a token is not enough for these
Route::middleware(['auth', 'password.confirm'])->group(function () {
    Route::put('/settings/email',        [EmailController::class, 'update']);
    Route::put('/settings/password',     [PasswordController::class, 'update']);
    Route::post('/settings/mfa',         [MfaController::class, 'enable']);
    Route::delete('/settings/mfa',       [MfaController::class, 'disable']);
    Route::post('/billing/payment-method', [BillingController::class, 'updateCard']);
    Route::post('/transfers',            [TransferController::class, 'store']);
    Route::post('/users/{user}/roles',   [RoleController::class, 'store']);
    Route::delete('/account',            [AccountController::class, 'destroy']);
});
```

---

## Webhook receivers

The only defensible reason to exclude a route (`CSRF-150`).

```php
// app/Http/Controllers/StripeWebhookController.php
public function handle(Request $request): Response
{
    $payload   = $request->getContent();                    // raw body, before any parsing
    $signature = $request->header('Stripe-Signature', '');

    try {
        // Verifies the HMAC in constant time and enforces a 5-minute tolerance (API-300, API-301)
        $event = Webhook::constructEvent($payload, $signature, config('services.stripe.webhook_secret'), 300);
    } catch (SignatureVerificationException|UnexpectedValueException) {
        Log::channel('security')->warning('webhook.signature.invalid', [
            'event' => 'webhook.signature.invalid', 'provider' => 'stripe', 'ip' => $request->ip(),
        ]);

        return response()->noContent(400);
    }

    // API-302 — replay protection
    if (! ProcessedWebhook::claim('stripe', $event->id)) {
        return response()->noContent(200);
    }

    ProcessStripeEvent::dispatch($event->id, $event->type);   // API-303 — process asynchronously

    return response()->noContent(202);
}
```

```php
// app/Models/ProcessedWebhook.php — idempotent claim
public static function claim(string $provider, string $eventId): bool
{
    try {
        static::create(['provider' => $provider, 'event_id' => $eventId, 'claimed_at' => now()]);
        return true;
    } catch (UniqueConstraintViolationException) {
        return false;
    }
}
```

A generic verifier for providers without an SDK:

```php
function verifyWebhookSignature(string $rawBody, string $header, string $secret, int $tolerance = 300): bool
{
    // Header format: t=1774900000,v1=<hex hmac>
    parse_str(str_replace(',', '&', $header), $parts);

    $timestamp = (int) ($parts['t'] ?? 0);
    $presented = (string) ($parts['v1'] ?? '');

    if (abs(time() - $timestamp) > $tolerance) {
        return false;                                        // API-301
    }

    $expected = hash_hmac('sha256', "{$timestamp}.{$rawBody}", $secret);

    return hash_equals($expected, $presented);               // CSRF-005
}
```

---

## Tests

```php
it('rejects a state-changing request without a token', function () {
    $user = User::factory()->create();

    $this->withMiddleware()                                   // CSRF middleware active
        ->actingAs($user)
        ->post('/invoices', ['reference' => 'INV-1'])
        ->assertStatus(419);                                  // CSRF-004
});

it('rejects a token from another session', function () {
    $foreignToken = 'a-token-generated-in-another-session';

    $this->withMiddleware()
        ->actingAs(User::factory()->create())
        ->post('/invoices', ['_token' => $foreignToken])
        ->assertStatus(419);                                  // CSRF-039
});

it('rotates the token on login', function () {
    $before = csrf_token();

    post('/login', ['email' => $user->email, 'password' => 'password']);

    expect(csrf_token())->not->toBe($before);                 // CSRF-007
});

it('rejects a cross-origin state-changing request', function () {
    actingAs(User::factory()->create())
        ->withHeaders(['Origin' => 'https://evil.example.net'])
        ->postJson('/api/v1/invoices', validPayload())
        ->assertForbidden();                                  // CSRF-091
});

it('exposes no state-changing GET routes', function () {
    $offenders = collect(Route::getRoutes())
        ->filter(fn (Route $route) => in_array('GET', $route->methods(), true))
        ->filter(fn (Route $route) => Str::contains($route->getActionMethod(),
            ['store', 'update', 'destroy', 'delete', 'create'], ignoreCase: true))
        ->map->uri();

    expect($offenders)->toBeEmpty();                          // CSRF-003, CSRF-016
});

it('rejects a webhook with an invalid signature', function () {
    postJson('/webhooks/stripe', ['id' => 'evt_1'], ['Stripe-Signature' => 't=1,v1=deadbeef'])
        ->assertStatus(400);                                  // API-300
});

it('ignores a replayed webhook', function () {
    $payload = validStripePayload();

    postWebhook($payload)->assertStatus(202);
    postWebhook($payload)->assertStatus(200);                 // API-302

    expect(ProcessedWebhook::count())->toBe(1);
});

it('keeps the CSRF exclusion list small and justified', function () {
    $excluded = (new ReflectionClass(ValidateCsrfToken::class))
        ->getProperty('except')->getValue(app(ValidateCsrfToken::class));

    expect($excluded)->toHaveCount(2);                        // fails when someone adds one silently
});
```

Related: [SESSION-MANAGEMENT.md](../SESSION-MANAGEMENT.md) · [CORS.md](../CORS.md) · [examples/api-security.md](api-security.md)
