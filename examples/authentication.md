# Authentication — Examples

<!-- nav:start -->
[Home](../README.md) › Examples › **Authentication** · [Standard →](../AUTHENTICATION.md)

<details>
<summary>All documents</summary>

<br>

**Examples** — **Authentication** · [Authorization](authorization.md) · [Sessions](session-management.md) · [Passwords](password-policy.md) · [Input validation](input-validation.md) · [Injection](injection.md) · [XSS](xss.md) · [CSRF](csrf.md) · [SSRF](ssrf.md) · [File uploads](file-uploads.md) · [API security](api-security.md) · [Error handling](error-handling.md) · [Cryptography](encryption.md) · [Secrets](secrets-management.md) · [Database](database.md) · [Security headers](security-headers.md) · [CORS](cors.md) · [Deployment](deployment.md) · [Logging](logging.md) · [Dependencies](dependency-management.md)

**Foundations** — [Standard](../SECURITY-STANDARD.md) · [Checklist](../SECURITY-CHECKLIST.md) · [Lifecycle](../SDLC.md) · [Code review](../CODE-REVIEW.md) · [Release gate](../PRODUCTION-READINESS.md) · [Compliance](../COMPLIANCE.md) · [Glossary](../GLOSSARY.md)

**Identity and access** — [Authentication](../AUTHENTICATION.md) · [Authorization](../AUTHORIZATION.md) · [Sessions](../SESSION-MANAGEMENT.md) · [Passwords](../PASSWORD-POLICY.md)

**Application security** — [Input validation](../INPUT-VALIDATION.md) · [Injection](../INJECTION.md) · [XSS](../XSS.md) · [CSRF](../CSRF.md) · [SSRF](../SSRF.md) · [File uploads](../FILE-UPLOADS.md) · [API security](../API-SECURITY.md) · [Error handling](../ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](../ENCRYPTION.md) · [Secrets](../SECRETS-MANAGEMENT.md) · [Database](../DATABASE.md) · [Privacy](../PRIVACY.md)

**Platform and operations** — [Security headers](../SECURITY-HEADERS.md) · [CORS](../CORS.md) · [Deployment](../DEPLOYMENT.md) · [Logging](../LOGGING.md) · [Monitoring](../MONITORING.md) · [Incident response](../INCIDENT-RESPONSE.md) · [Dependencies](../DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](../OWASP-TOP10.md) · [CWE mapping](../CWE-MAPPING.md)

**Project** — [Contributing](../CONTRIBUTING.md) · [Security policy](../SECURITY.md)

</details>
<!-- nav:end -->

Implementation patterns for [AUTHENTICATION.md](../AUTHENTICATION.md). Laravel 11/12 conventions; the shapes translate to any framework.

---

## Non-enumerable login

```php
// app/Actions/AttemptLogin.php
public function handle(string $email, string $password, Request $request): ?User
{
    $email = Str::lower(trim(Normalizer::normalize($email, Normalizer::FORM_KC)));  // AUTH-021

    $user = User::where('email', $email)->first();

    // AUTH-022 — always run a verification of equivalent cost
    $hash = $user?->password ?? config('auth.dummy_hash');

    if (! Hash::check($password, $hash) || ! $user) {
        Log::channel('security')->warning('auth.login.failed', [
            'event'        => 'auth.login.failed',
            'email_masked' => $this->mask($email),
            'ip'           => $request->ip(),
            'reason'       => 'invalid_credentials',
        ]);

        return null;                                    // AUTH-003, AUTH-010
    }

    if (! $user->isActive()) {
        return null;                                    // AUTH-025 — same generic outcome
    }

    $request->session()->regenerate();                  // AUTH-005

    if (Hash::needsRehash($user->password)) {           // PWD-044
        $user->forceFill(['password' => Hash::make($password)])->save();
    }

    Log::channel('security')->info('auth.login.success', [
        'event' => 'auth.login.success', 'actor_id' => $user->id, 'ip' => $request->ip(),
    ]);

    return $user;
}
```

`config('auth.dummy_hash')` holds a hash generated once with the current parameters, so the failure path costs the same as the success path.

### Controller

```php
public function store(LoginRequest $request): JsonResponse
{
    $user = app(AttemptLogin::class)->handle(
        $request->string('email'), $request->string('password'), $request
    );

    if (! $user) {
        return response()->json(['error' => 'invalid_credentials'], 401);   // AUTH-024
    }

    if ($user->hasMfaEnabled()) {
        return response()->json([
            'mfa_required' => true,
            'challenge_id' => app(MfaChallenges::class)->issue($user)->id,  // AUTH-082
        ]);
    }

    Auth::login($user);
    return response()->json(['ok' => true]);
}
```

---

## Rate limiting and lockout

```php
// app/Providers/AppServiceProvider.php — AUTH-006, AUTH-140, AUTH-141
RateLimiter::for('login', fn (Request $r) => [
    Limit::perMinute(5)->by(Str::lower($r->input('email', '')).'|'.$r->ip()),
    Limit::perMinute(20)->by($r->ip()),
]);

RateLimiter::for('password-reset', fn (Request $r) =>
    Limit::perHour(3)->by(Str::lower($r->input('email', '')))       // AUTH-109
);

RateLimiter::for('mfa', fn (Request $r) =>
    Limit::perMinute(5)->by($r->input('challenge_id', ''))          // AUTH-083
);
```

```php
Route::post('/login',          LoginController::class)->middleware('throttle:login');
Route::post('/password/email', SendResetLink::class)->middleware('throttle:password-reset');
Route::post('/mfa/verify',     VerifyMfa::class)->middleware('throttle:mfa');
```

Laravel returns `429` with `Retry-After` automatically (`AUTH-143`). Notify the account owner on lockout (`AUTH-144`):

```php
Event::listen(Lockout::class, function (Lockout $event) {
    $email = Str::lower($event->request->input('email', ''));
    optional(User::where('email', $email)->first())
        ->notify(new AccountLockedNotification($event->request->ip()));
});
```

---

## Registration

```php
// app/Http/Controllers/RegisterController.php
public function store(RegisterRequest $request): JsonResponse
{
    $email = Str::lower($request->string('email'));

    // AUTH-042, AUTH-043 — identical response whether or not the account exists
    if ($existing = User::where('email', $email)->first()) {
        $existing->notify(new RegistrationAttemptedNotification());
        return $this->genericResponse();
    }

    $user = User::create([
        'email'    => $email,
        'name'     => $request->string('name'),
        'password' => Hash::make($request->string('password')),
        // AUTH-049 — role, status, and verification are never client-supplied
    ]);

    $user->assignRole('member');                        // AUTH-047 — least privilege
    $user->sendEmailVerificationNotification();          // AUTH-044

    return $this->genericResponse();
}

private function genericResponse(): JsonResponse
{
    return response()->json([
        'message' => 'If the address can be registered, a verification email has been sent.',
    ], 202);
}
```

---

## Email verification

```php
// AUTH-060 to AUTH-065
public function issue(User $user): string
{
    $token = Str::random(64);                            // CSPRNG via random_bytes

    DB::table('email_verifications')->where('user_id', $user->id)->delete();   // AUTH-064
    DB::table('email_verifications')->insert([
        'user_id'    => $user->id,
        'email'      => $user->email,                    // AUTH-065 — bound to the identifier
        'token_hash' => hash('sha256', $token),          // AUTH-061
        'expires_at' => now()->addDay(),                 // AUTH-062
        'created_at' => now(),
    ]);

    return URL::to("/verify-email/{$token}");            // base URL from config — AUTH-113
}

public function consume(string $token): ?User
{
    $record = DB::table('email_verifications')
        ->where('token_hash', hash('sha256', $token))
        ->where('expires_at', '>', now())
        ->first();

    if (! $record) {
        return null;
    }

    DB::table('email_verifications')->where('id', $record->id)->delete();   // AUTH-063

    $user = User::find($record->user_id);
    // Only verify if the address has not changed since the token was issued
    return $user && $user->email === $record->email
        ? tap($user)->forceFill(['email_verified_at' => now()])->save()
        : null;
}
```

---

## Password reset

```php
// config/auth.php
'passwords' => [
    'users' => [
        'provider' => 'users',
        'table'    => 'password_reset_tokens',
        'expire'   => 60,          // AUTH-103 — minutes
        'throttle' => 60,
    ],
],
```

```php
// Request — always the same response (AUTH-100)
public function sendResetLink(Request $request): JsonResponse
{
    Password::sendResetLink(['email' => Str::lower($request->string('email'))]);

    return response()->json([
        'message' => 'If an account exists for this address, a reset link has been sent.',
    ]);
}
```

```php
// Completion — invalidate everything (AUTH-107)
public function reset(ResetPasswordRequest $request): JsonResponse
{
    $status = Password::reset($request->validated(), function (User $user, string $password) {
        $user->forceFill([
            'password'       => Hash::make($password),
            'remember_token' => Str::random(60),
        ])->save();

        $user->tokens()->delete();                                       // API tokens
        DB::table('sessions')->where('user_id', $user->id)->delete();     // sessions
        DB::table('remember_tokens')->where('user_id', $user->id)->delete();

        PasswordHistory::record($user, $user->password);                  // PWD-030
        $user->notify(new PasswordChangedNotification());                 // AUTH-108
    });

    return response()->json(['message' => __($status)]);
}
```

Force reset URLs to come from configuration, never the request host (`AUTH-113`):

```php
// app/Providers/AppServiceProvider.php
URL::forceRootUrl(config('app.url'));
URL::forceScheme('https');
```

---

## Multi-factor authentication

```php
// Enrolment requires re-authentication (AUTH-088)
Route::middleware(['auth', 'password.confirm'])->group(function () {
    Route::post('/settings/mfa',            [MfaController::class, 'enable']);
    Route::post('/settings/mfa/confirm',    [MfaController::class, 'confirm']);
    Route::delete('/settings/mfa',          [MfaController::class, 'disable']);
});
```

```php
public function enable(Request $request, Google2FA $g2fa): JsonResponse
{
    $secret = $g2fa->generateSecretKey(32);              // AUTH-084 — 160+ bits

    $request->user()->forceFill([
        'mfa_secret'       => encrypt($secret),          // AUTH-086
        'mfa_confirmed_at' => null,
    ])->save();

    return response()->json([
        'qr'             => $g2fa->getQRCodeUrl(config('app.name'), $request->user()->email, $secret),
        'recovery_codes' => $this->issueRecoveryCodes($request->user()),   // AUTH-087
    ]);
}

private function issueRecoveryCodes(User $user): array
{
    $codes = collect(range(1, 10))->map(fn () => Str::random(20))->all();

    $user->recoveryCodes()->delete();
    $user->recoveryCodes()->createMany(
        collect($codes)->map(fn ($c) => ['code_hash' => Hash::make($c)])->all()
    );

    return $codes;                                       // displayed once
}
```

```php
// Verification — single use, replay-protected (AUTH-085)
public function verify(Request $request, Google2FA $g2fa): JsonResponse
{
    $challenge = MfaChallenge::valid($request->string('challenge_id'))->firstOr(
        fn () => abort(401, 'Invalid or expired challenge.')             // AUTH-082
    );

    $user   = $challenge->user;
    $secret = decrypt($user->mfa_secret);
    $code   = $request->string('code')->toString();

    $timestamp = $g2fa->verifyKeyNewer($secret, $code, $user->mfa_last_step, window: 1);

    if ($timestamp === false) {
        $challenge->increment('attempts');
        if ($challenge->attempts >= 5) {
            $challenge->delete();                                        // AUTH-083
        }
        return response()->json(['error' => 'invalid_code'], 401);
    }

    $user->forceFill(['mfa_last_step' => $timestamp])->save();           // AUTH-085
    $challenge->delete();

    Auth::login($user);
    $request->session()->regenerate();                                   // AUTH-005

    return response()->json(['ok' => true]);
}
```

```php
// Disable — re-authentication, notification, session invalidation (AUTH-088, AUTH-089)
public function disable(Request $request): JsonResponse
{
    $user = $request->user();
    $user->forceFill(['mfa_secret' => null, 'mfa_confirmed_at' => null])->save();
    $user->recoveryCodes()->delete();

    DB::table('sessions')->where('user_id', $user->id)
        ->where('id', '!=', $request->session()->getId())->delete();

    $user->notify(new MfaDisabledNotification());

    return response()->json(['ok' => true]);
}
```

---

## Remember me

Laravel's built-in remember token is a single value that is not rotated. For `AUTH-220`–`AUTH-223`, use a selector/verifier pair with theft detection:

```php
Schema::create('remember_tokens', function (Blueprint $table) {
    $table->id();
    $table->foreignId('user_id')->constrained()->cascadeOnDelete();
    $table->string('selector', 32)->unique();      // public lookup key
    $table->string('verifier_hash');               // hash of the secret half
    $table->uuid('family');                        // rotation family for theft detection
    $table->timestamp('expires_at');
    $table->timestamps();
});
```

```php
public function issue(User $user, ?string $family = null): string
{
    $selector = Str::random(32);
    $verifier = Str::random(64);                                  // AUTH-221

    $user->rememberTokens()->create([
        'selector'      => $selector,
        'verifier_hash' => hash('sha256', $verifier),
        'family'        => $family ?? (string) Str::uuid(),
        'expires_at'    => now()->addDays(30),                    // AUTH-224
    ]);

    return "{$selector}:{$verifier}";
}

public function consume(string $cookie): ?User
{
    [$selector, $verifier] = array_pad(explode(':', $cookie, 2), 2, '');

    $token = RememberToken::where('selector', $selector)->first();

    if (! $token || $token->expires_at->isPast()) {
        return null;
    }

    if (! hash_equals($token->verifier_hash, hash('sha256', $verifier))) {
        // AUTH-223 — a valid selector with a wrong verifier means the token was stolen
        RememberToken::where('family', $token->family)->delete();
        DB::table('sessions')->where('user_id', $token->user_id)->delete();
        Log::channel('security')->alert('auth.remember.theft_detected', [
            'event' => 'auth.remember.theft_detected', 'actor_id' => $token->user_id,
        ]);
        return null;
    }

    $token->delete();
    $this->issue($token->user, $token->family);                   // AUTH-222 — rotate on use

    return $token->user;
}
```

A remember-me session must not satisfy re-authentication for sensitive actions (`AUTH-225`) — Laravel's `password.confirm` middleware already forces a fresh password check.

---

## Sensitive action confirmation

```php
// AUTH-026 — re-authenticate before sensitive operations
Route::middleware(['auth', 'password.confirm'])->group(function () {
    Route::put('/settings/email',    [EmailController::class, 'update']);
    Route::put('/settings/password', [PasswordController::class, 'update']);
    Route::post('/api-keys',         [ApiKeyController::class, 'store']);
    Route::delete('/account',        [AccountController::class, 'destroy']);
});

// config/auth.php — how long a confirmation lasts
'password_timeout' => 900,          // AUTH-090 — 15 minutes
```

---

## Session and device management

```php
// AUTH-240 — list active sessions
public function index(Request $request): JsonResponse
{
    $sessions = DB::table('sessions')
        ->where('user_id', $request->user()->id)
        ->orderByDesc('last_activity')
        ->get()
        ->map(fn ($s) => [
            'id'         => hash('sha256', $s->id),          // never expose the identifier
            'current'    => $s->id === $request->session()->getId(),
            'ip'         => $s->ip_address,
            'agent'      => Str::limit($s->user_agent, 120),
            'last_seen'  => Carbon::createFromTimestamp($s->last_activity),
        ]);

    return response()->json(['sessions' => $sessions]);
}

// AUTH-241 — revoke everything else
public function destroyOthers(Request $request): JsonResponse
{
    Auth::logoutOtherDevices($request->string('password'));

    DB::table('sessions')
        ->where('user_id', $request->user()->id)
        ->where('id', '!=', $request->session()->getId())
        ->delete();

    $request->user()->rememberTokens()->delete();
    $request->user()->tokens()->delete();

    return response()->json(['ok' => true]);
}
```

---

## Tests

```php
it('returns identical responses for known and unknown emails', function () {
    User::factory()->create(['email' => 'known@example.com']);

    $a = postJson('/login', ['email' => 'known@example.com',   'password' => 'wrong-password']);
    $b = postJson('/login', ['email' => 'unknown@example.com', 'password' => 'wrong-password']);

    expect($a->status())->toBe($b->status())
        ->and($a->json())->toBe($b->json());                  // AUTH-003, AUTH-028
});

it('regenerates the session identifier on login', function () {
    $user = User::factory()->create();

    $before = session()->getId();
    post('/login', ['email' => $user->email, 'password' => 'password']);

    expect(session()->getId())->not->toBe($before);           // AUTH-005
});

it('throttles repeated failures', function () {
    $user = User::factory()->create();

    collect(range(1, 5))->each(fn () =>
        postJson('/login', ['email' => $user->email, 'password' => 'wrong'])
    );

    postJson('/login', ['email' => $user->email, 'password' => 'wrong'])
        ->assertStatus(429)
        ->assertHeader('Retry-After');                        // AUTH-143
});

it('invalidates every session after a password reset', function () {
    $user  = User::factory()->create();
    $token = Password::createToken($user);

    $session = $this->actingAs($user)->get('/dashboard')->assertOk();

    post('/password/reset', [
        'token' => $token, 'email' => $user->email,
        'password' => 'a-completely-new-password', 'password_confirmation' => 'a-completely-new-password',
    ]);

    expect(DB::table('sessions')->where('user_id', $user->id)->count())->toBe(0);   // AUTH-107
});

it('rejects a reset token after first use', function () {
    $user  = User::factory()->create();
    $token = Password::createToken($user);
    $payload = fn () => [
        'token' => $token, 'email' => $user->email,
        'password' => 'another-new-password', 'password_confirmation' => 'another-new-password',
    ];

    post('/password/reset', $payload())->assertSessionHasNoErrors();
    post('/password/reset', $payload())->assertSessionHasErrors();                  // AUTH-104
});

it('never logs a password', function () {
    Log::spy();
    postJson('/login', ['email' => 'a@example.com', 'password' => 'sup3r-s3cret']);

    Log::shouldNotHaveReceived('info',
        fn ($message, $context = []) => str_contains(json_encode($context), 'sup3r-s3cret'));  // AUTH-012
});
```

---

## Packages

| Need | Package |
|---|---|
| TOTP | `pragmarx/google2fa-laravel` |
| WebAuthn / passkeys | `laragear/webauthn` |
| Breach screening | Built into `Illuminate\Validation\Rules\Password::uncompromised()` |

Related: [PASSWORD-POLICY.md](../PASSWORD-POLICY.md) · [SESSION-MANAGEMENT.md](../SESSION-MANAGEMENT.md) · [examples/session-management.md](session-management.md)
