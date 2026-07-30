# Session Management — Examples

<!-- nav:start -->
[Home](../README.md) › Examples › **Sessions** · [Standard →](../SESSION-MANAGEMENT.md)

<details>
<summary>All documents</summary>

<br>

**Examples** — [Authentication](authentication.md) · [Authorization](authorization.md) · **Sessions** · [Passwords](password-policy.md) · [Input validation](input-validation.md) · [Injection](injection.md) · [XSS](xss.md) · [CSRF](csrf.md) · [SSRF](ssrf.md) · [File uploads](file-uploads.md) · [API security](api-security.md) · [Error handling](error-handling.md) · [Cryptography](encryption.md) · [Secrets](secrets-management.md) · [Database](database.md) · [Security headers](security-headers.md) · [CORS](cors.md) · [Deployment](deployment.md) · [Logging](logging.md) · [Dependencies](dependency-management.md)

**Foundations** — [Standard](../SECURITY-STANDARD.md) · [Checklist](../SECURITY-CHECKLIST.md) · [Lifecycle](../SDLC.md) · [Code review](../CODE-REVIEW.md) · [Release gate](../PRODUCTION-READINESS.md) · [Compliance](../COMPLIANCE.md) · [Glossary](../GLOSSARY.md)

**Identity and access** — [Authentication](../AUTHENTICATION.md) · [Authorization](../AUTHORIZATION.md) · [Sessions](../SESSION-MANAGEMENT.md) · [Passwords](../PASSWORD-POLICY.md)

**Application security** — [Input validation](../INPUT-VALIDATION.md) · [Injection](../INJECTION.md) · [XSS](../XSS.md) · [CSRF](../CSRF.md) · [SSRF](../SSRF.md) · [File uploads](../FILE-UPLOADS.md) · [API security](../API-SECURITY.md) · [Error handling](../ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](../ENCRYPTION.md) · [Secrets](../SECRETS-MANAGEMENT.md) · [Database](../DATABASE.md) · [Privacy](../PRIVACY.md)

**Platform and operations** — [Security headers](../SECURITY-HEADERS.md) · [CORS](../CORS.md) · [Deployment](../DEPLOYMENT.md) · [Logging](../LOGGING.md) · [Monitoring](../MONITORING.md) · [Incident response](../INCIDENT-RESPONSE.md) · [Dependencies](../DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](../OWASP-TOP10.md) · [CWE mapping](../CWE-MAPPING.md)

**Project** — [Contributing](../CONTRIBUTING.md) · [Security policy](../SECURITY.md)

</details>
<!-- nav:end -->

Implementation patterns for [SESSION-MANAGEMENT.md](../SESSION-MANAGEMENT.md).

---

## Session configuration

```php
// config/session.php
return [
    'driver'          => env('SESSION_DRIVER', 'redis'),   // SESS-100 — shared across nodes
    'connection'      => 'sessions',
    'lifetime'        => 30,                               // SESS-080 — idle, minutes
    'expire_on_close' => false,
    'encrypt'         => true,                             // SESS-102

    'cookie'    => '__Host-session',                       // SESS-024
    'path'      => '/',                                    // required by the __Host- prefix
    'domain'    => null,                                   // required by the __Host- prefix
    'secure'    => true,                                   // SESS-020
    'http_only' => true,                                   // SESS-021
    'same_site' => 'lax',                                  // SESS-022

    // Not a framework setting — enforced by middleware below
    'absolute_lifetime' => 720,                            // SESS-080 — minutes
];
```

```dotenv
SESSION_DRIVER=redis
SESSION_SECURE_COOKIE=true
SESSION_LIFETIME=30
```

Laravel generates a 40-character random session identifier via `Str::random()`, which uses `random_bytes()` — satisfying `SESS-001` and `SESS-002`. For PHP's native handler, set:

```ini
session.sid_length             = 48
session.sid_bits_per_character = 6
session.use_strict_mode        = On     ; SESS-044 — reject client-supplied identifiers
session.use_only_cookies       = On     ; SESS-008
```

---

## Absolute timeout

Laravel enforces idle expiry only. Absolute expiry needs middleware:

```php
// app/Http/Middleware/AbsoluteSessionTimeout.php — SESS-080, SESS-082
class AbsoluteSessionTimeout
{
    public function handle(Request $request, Closure $next): Response
    {
        $startedAt = $request->session()->get('auth.started_at');

        if ($startedAt === null && Auth::check()) {
            $request->session()->put('auth.started_at', now()->timestamp);
            $startedAt = now()->timestamp;
        }

        $maxMinutes = $request->user()?->isAdministrator()
            ? 240                                          // shorter for privileged sessions
            : config('session.absolute_lifetime', 720);

        if ($startedAt && now()->timestamp - $startedAt > $maxMinutes * 60) {
            Auth::logout();
            $request->session()->invalidate();
            $request->session()->regenerateToken();

            return $request->expectsJson()
                ? response()->json(['error' => 'session_expired'], 401)
                : redirect()->route('login')->with('status', 'Your session has expired.');
        }

        return $next($request);
    }
}
```

Set the marker on login so the clock starts at authentication:

```php
Event::listen(Login::class, function (Login $event) {
    session()->put('auth.started_at', now()->timestamp);
});
```

---

## Rotation on privilege change

```php
// SESS-041 — rotate whenever the principal's authority changes
Event::listen(function (RoleAssigned|RoleRevoked|TenantSwitched $event) {
    if (session()->getId() && auth()->id() === $event->user->id) {
        session()->regenerate();
    }
});
```

```php
// Impersonation boundaries also rotate
Auth::login($target);
$request->session()->regenerate();      // start
// ...
Auth::login($operator);
$request->session()->regenerate();      // end
```

---

## Logout

```php
// SESS-160 to SESS-163
public function destroy(Request $request): RedirectResponse
{
    $userId = $request->user()?->id;

    Auth::guard('web')->logout();

    $request->session()->invalidate();          // destroys server-side state first
    $request->session()->regenerateToken();

    $response = redirect('/')->withCookie(
        Cookie::forget('__Host-session', '/')   // matching attributes — SESS-161
    );

    Log::channel('security')->info('auth.logout', ['event' => 'auth.logout', 'actor_id' => $userId]);

    return $response->header('Cache-Control', 'no-store');   // SESS-162
}
```

Logout must be a `POST` protected against CSRF (`AUTH-201`):

```blade
<form method="POST" action="{{ route('logout') }}">
    @csrf
    <button type="submit">Sign out</button>
</form>
```

---

## Revocation across nodes

```php
// SESS-104, SESS-105 — invalidate everything for a principal
class SessionRegistry
{
    public function terminateAllFor(User $user, ?string $except = null): void
    {
        DB::table('sessions')
            ->where('user_id', $user->id)
            ->when($except, fn ($q) => $q->where('id', '!=', $except))
            ->delete();

        $user->tokens()->delete();                 // API tokens
        $user->rememberTokens()->delete();

        // Token-based clients: publish revocation so all nodes pick it up within 60s
        Cache::put("revoked:user:{$user->id}", now()->timestamp, now()->addDay());
    }
}
```

```php
// Middleware for token clients — SESS-143, API-147
public function handle(Request $request, Closure $next): Response
{
    $token = $request->user()?->currentAccessToken();

    if ($token && Cache::get("revoked:user:{$request->user()->id}", 0) > $token->created_at->timestamp) {
        $token->delete();
        return response()->json(['error' => 'token_revoked'], 401);
    }

    return $next($request);
}
```

Trigger it wherever authority changes:

```php
Event::listen(function (PasswordReset|MfaDisabled|UserSuspended $event) {
    app(SessionRegistry::class)->terminateAllFor($event->user);      // SESS-105
});
```

---

## Cache headers on authenticated responses

```php
// app/Http/Middleware/NoStoreForAuthenticated.php — SESS-162, HDR-190
public function handle(Request $request, Closure $next): Response
{
    $response = $next($request);

    if ($request->user()) {
        $response->headers->set('Cache-Control', 'no-store');
        $response->headers->set('Vary', 'Cookie, Authorization', replace: false);
    }

    return $response;
}
```

---

## SPA and mobile clients

```php
// config/sanctum.php — cookie-based SPA sessions on the same site (SESS-140)
'stateful' => explode(',', env('SANCTUM_STATEFUL_DOMAINS', 'app.example.com')),
```

Cookie mode keeps the token out of JavaScript (`SESS-141`) but requires CSRF protection (`CSRF-110`). See [examples/csrf.md](csrf.md).

For mobile clients, store tokens in the platform secure store (`SESS-144`) — Keychain on iOS, Keystore on Android — never in plain preferences or files.

---

## Hijacking signals

```php
// SESS-122, SESS-123 — treat a material change as a risk signal, not an automatic logout
class SessionFingerprint
{
    public function handle(Request $request, Closure $next): Response
    {
        if (! $request->user()) {
            return $next($request);
        }

        $current  = $this->fingerprint($request);
        $recorded = $request->session()->get('fingerprint');

        if ($recorded === null) {
            $request->session()->put('fingerprint', $current);
        } elseif ($recorded !== $current) {
            Log::channel('security')->warning('session.fingerprint.changed', [
                'event' => 'session.fingerprint.changed',
                'actor_id' => $request->user()->id,
                'ip' => $request->ip(),
            ]);

            $request->session()->put('requires_step_up', true);      // step up, do not drop
        }

        return $next($request);
    }

    private function fingerprint(Request $request): string
    {
        // Coarse and stable: browser family and ASN, never the raw IP (SESS-125)
        return hash('sha256', implode('|', [
            Str::before($request->userAgent() ?? '', '/'),
            geoip($request->ip())->asn ?? 'unknown',
        ]));
    }
}
```

---

## Tests

```php
it('sets the required cookie attributes', function () {
    $response = post('/login', ['email' => 'a@example.com', 'password' => 'password']);

    $cookie = collect($response->headers->getCookies())
        ->firstWhere(fn ($c) => $c->getName() === '__Host-session');

    expect($cookie->isSecure())->toBeTrue()                 // SESS-020
        ->and($cookie->isHttpOnly())->toBeTrue()            // SESS-021
        ->and($cookie->getSameSite())->toBe('lax')          // SESS-022
        ->and($cookie->getDomain())->toBeNull()             // SESS-024
        ->and($cookie->getPath())->toBe('/');
});

it('rejects a session identifier the server never issued', function () {
    $this->withCookie('__Host-session', 'forged-session-identifier')
        ->get('/dashboard')
        ->assertRedirect('/login');                          // SESS-043
});

it('expires a session past the absolute lifetime', function () {
    $user = User::factory()->create();
    actingAs($user)->get('/dashboard')->assertOk();

    session()->put('auth.started_at', now()->subHours(13)->timestamp);

    get('/dashboard')->assertRedirect('/login');             // SESS-080
});

it('destroys server-side state on logout', function () {
    $user = User::factory()->create();
    actingAs($user);
    $id = session()->getId();

    post('/logout');

    expect(DB::table('sessions')->where('id', $id)->exists())->toBeFalse();   // SESS-160
});

it('terminates every session when the password changes', function () {
    $user = User::factory()->create();
    actingAs($user)->get('/dashboard');

    app(SessionRegistry::class)->terminateAllFor($user);

    expect(DB::table('sessions')->where('user_id', $user->id)->count())->toBe(0);  // SESS-105
});

it('sends no-store on authenticated responses', function () {
    actingAs(User::factory()->create())
        ->get('/dashboard')
        ->assertHeader('Cache-Control', 'no-store, private');                     // SESS-162
});
```

Related: [AUTHENTICATION.md](../AUTHENTICATION.md) · [CSRF.md](../CSRF.md) · [examples/csrf.md](csrf.md)
