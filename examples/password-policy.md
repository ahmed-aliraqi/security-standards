# Password Policy — Examples

<!-- nav:start -->
[Home](../README.md) › Examples › **Passwords** · [Standard →](../PASSWORD-POLICY.md)

<details>
<summary>All documents</summary>

<br>

**Examples** — [Authentication](authentication.md) · [Authorization](authorization.md) · [Sessions](session-management.md) · **Passwords** · [Input validation](input-validation.md) · [Injection](injection.md) · [XSS](xss.md) · [CSRF](csrf.md) · [SSRF](ssrf.md) · [File uploads](file-uploads.md) · [API security](api-security.md) · [Error handling](error-handling.md) · [Cryptography](encryption.md) · [Secrets](secrets-management.md) · [Database](database.md) · [Security headers](security-headers.md) · [CORS](cors.md) · [Deployment](deployment.md) · [Logging](logging.md) · [Dependencies](dependency-management.md)

**Foundations** — [Standard](../SECURITY-STANDARD.md) · [Checklist](../SECURITY-CHECKLIST.md) · [Lifecycle](../SDLC.md) · [Code review](../CODE-REVIEW.md) · [Release gate](../PRODUCTION-READINESS.md) · [Compliance](../COMPLIANCE.md) · [Glossary](../GLOSSARY.md)

**Identity and access** — [Authentication](../AUTHENTICATION.md) · [Authorization](../AUTHORIZATION.md) · [Sessions](../SESSION-MANAGEMENT.md) · [Passwords](../PASSWORD-POLICY.md)

**Application security** — [Input validation](../INPUT-VALIDATION.md) · [Injection](../INJECTION.md) · [XSS](../XSS.md) · [CSRF](../CSRF.md) · [SSRF](../SSRF.md) · [File uploads](../FILE-UPLOADS.md) · [API security](../API-SECURITY.md) · [Error handling](../ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](../ENCRYPTION.md) · [Secrets](../SECRETS-MANAGEMENT.md) · [Database](../DATABASE.md) · [Privacy](../PRIVACY.md)

**Platform and operations** — [Security headers](../SECURITY-HEADERS.md) · [CORS](../CORS.md) · [Deployment](../DEPLOYMENT.md) · [Logging](../LOGGING.md) · [Monitoring](../MONITORING.md) · [Incident response](../INCIDENT-RESPONSE.md) · [Dependencies](../DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](../OWASP-TOP10.md) · [CWE mapping](../CWE-MAPPING.md)

**Project** — [Contributing](../CONTRIBUTING.md) · [Security policy](../SECURITY.md)

</details>
<!-- nav:end -->

Implementation patterns for [PASSWORD-POLICY.md](../PASSWORD-POLICY.md).

---

## Hashing configuration

```php
// config/hashing.php — PWD-040, PWD-045
return [
    'driver' => 'argon2id',

    'argon' => [
        'memory'  => 65536,     // 64 MiB
        'threads' => 2,
        'time'    => 3,
    ],

    // If Argon2 is unavailable in the runtime:
    'bcrypt' => [
        'rounds' => 13,
        'verify' => true,
    ],

    'rehash_on_login' => true,  // PWD-044
];
```

Benchmark on production-class hardware and tune so one verification lands in the 250–500 ms band (`PWD-045`):

```php
// php artisan hash:benchmark
$start = hrtime(true);
Hash::make('benchmark-password-value');
$ms = (hrtime(true) - $start) / 1_000_000;

$this->line(sprintf('Hash time: %.1f ms (target 250-500 ms)', $ms));
```

### bcrypt and the 72-byte limit

```php
// PWD-053 — bcrypt silently truncates at 72 bytes; pre-hash if that is reachable
final class BcryptPasswordHasher
{
    public function make(string $password): string
    {
        return password_hash($this->prepare($password), PASSWORD_BCRYPT, ['cost' => 13]);
    }

    public function check(string $password, string $hash): bool
    {
        return password_verify($this->prepare($password), $hash);
    }

    private function prepare(string $password): string
    {
        $normalised = Normalizer::normalize($password, Normalizer::FORM_KC);   // PWD-004

        return base64_encode(hash('sha384', $normalised, binary: true));
    }
}
```

Argon2id has no such limit, which is one more reason to prefer it.

---

## Validation rules

```php
// app/Rules/PasswordRules.php
final class PasswordRules
{
    public static function default(): Password
    {
        return Password::min(12)                    // PWD-001
            ->max(128)                              // PWD-002
            ->uncompromised(1);                     // PWD-005, PWD-060
    }

    public static function privileged(): Password
    {
        return Password::min(16)->max(128)->uncompromised(1);
    }
}
```

```php
// app/Http/Requests/RegisterRequest.php
public function rules(): array
{
    return [
        'name'     => ['required', 'string', 'max:120'],
        'email'    => ['required', 'email:rfc,strict', 'max:254'],
        'password' => ['required', 'confirmed', PasswordRules::default(), new NotSimilarToIdentifier()],
    ];
}
```

`Password::uncompromised()` performs a k-anonymity range query — only the first five characters of the SHA-1 hash leave the process (`PWD-062`).

### Identifier similarity

```php
// app/Rules/NotSimilarToIdentifier.php — PWD-006
class NotSimilarToIdentifier implements ValidationRule
{
    public function validate(string $attribute, mixed $value, Closure $fail): void
    {
        $needles = array_filter([
            Str::before(request()->input('email', ''), '@'),
            request()->input('name'),
            config('app.name'),
        ]);

        $normalised = Str::lower($value);

        foreach ($needles as $needle) {
            if (Str::length($needle) >= 4 && str_contains($normalised, Str::lower($needle))) {
                $fail('The password must not contain your name, email address, or the application name.');
                return;
            }
        }
    }
}
```

### Repetitive and sequential values

```php
// app/Rules/NotTrivial.php — PWD-007
public function validate(string $attribute, mixed $value, Closure $fail): void
{
    if (preg_match('/^(.)\1+$/u', $value)) {
        $fail('The password must not be a single repeated character.');
    }

    $sequences = ['0123456789', 'abcdefghijklmnopqrstuvwxyz', 'qwertyuiop'];

    foreach ($sequences as $sequence) {
        for ($i = 0; $i + 6 <= mb_strlen($sequence); $i++) {
            $run = mb_substr($sequence, $i, 6);
            if (str_contains(Str::lower($value), $run) || str_contains(Str::lower($value), strrev($run))) {
                $fail('The password must not contain a long sequential run.');
                return;
            }
        }
    }
}
```

---

## Password history

```php
Schema::create('password_histories', function (Blueprint $table) {
    $table->id();
    $table->foreignId('user_id')->constrained()->cascadeOnDelete();   // PWD-032
    $table->string('password_hash');
    $table->timestamp('created_at');

    $table->index(['user_id', 'created_at']);
});
```

```php
// app/Rules/NotPreviouslyUsed.php — PWD-030, PWD-031
class NotPreviouslyUsed implements ValidationRule
{
    public function __construct(private readonly User $user) {}

    public function validate(string $attribute, mixed $value, Closure $fail): void
    {
        $recent = PasswordHistory::where('user_id', $this->user->id)
            ->latest('created_at')
            ->limit(5)
            ->pluck('password_hash')
            ->push($this->user->password);

        foreach ($recent as $hash) {
            if ($hash && Hash::check($value, $hash)) {          // uses each entry's own parameters
                $fail('This password has been used before. Choose a different one.');
                return;
            }
        }
    }
}
```

```php
// Record on every change
Event::listen(PasswordChanged::class, function (PasswordChanged $event) {
    PasswordHistory::create([
        'user_id'       => $event->user->id,
        'password_hash' => $event->previousHash,
        'created_at'    => now(),
    ]);

    PasswordHistory::where('user_id', $event->user->id)
        ->latest('created_at')->skip(5)->take(PHP_INT_MAX)
        ->delete();      // retain only what the policy needs
});
```

---

## Password change

```php
// app/Http/Controllers/PasswordController.php — PWD-070 to PWD-075
public function update(UpdatePasswordRequest $request): JsonResponse
{
    $user = $request->user();

    // The route is behind 'password.confirm', so recent re-authentication is guaranteed
    $previousHash = $user->password;

    $user->forceFill([
        'password'       => Hash::make($request->string('password')),
        'remember_token' => Str::random(60),
    ])->save();

    event(new PasswordChanged($user, $previousHash));

    app(SessionRegistry::class)->terminateAllFor($user, except: $request->session()->getId());  // PWD-073

    $user->notify(new PasswordChangedNotification($request->ip()));    // PWD-074

    return response()->json(['ok' => true]);
}
```

```php
// The request rules
public function rules(): array
{
    return [
        'password' => [
            'required', 'confirmed',
            PasswordRules::default(),
            new NotPreviouslyUsed($this->user()),
            new NotSimilarToIdentifier(),
        ],
    ];
}
```

Rate limit the endpoint (`PWD-075`):

```php
Route::put('/settings/password', [PasswordController::class, 'update'])
    ->middleware(['auth', 'password.confirm', 'throttle:6,1']);
```

---

## Pepper

```php
// app/Support/PepperedHasher.php — PWD-054 to PWD-056
final class PepperedHasher
{
    /** @param array<string,string> $peppers versioned, from the secret store */
    public function __construct(
        private readonly array $peppers,
        private readonly string $currentVersion,
    ) {}

    public function make(string $password): string
    {
        return $this->currentVersion.'$'.Hash::make($this->pepper($password, $this->currentVersion));
    }

    public function check(string $password, string $stored): bool
    {
        [$version, $hash] = explode('$', $stored, 2);

        return isset($this->peppers[$version])
            && Hash::check($this->pepper($password, $version), $hash);
    }

    public function needsUpgrade(string $stored): bool
    {
        return ! str_starts_with($stored, $this->currentVersion.'$');    // PWD-056
    }

    private function pepper(string $password, string $version): string
    {
        return hash_hmac('sha256', $password, $this->peppers[$version]);
    }
}
```

Peppers live in the secret store, never in the database (`PWD-055`). See [examples/secrets-management.md](secrets-management.md).

---

## Machine credentials

```php
// PWD-080 to PWD-084 — high entropy, fast hash is fine for verification
public function issue(ServiceAccount $account, array $permissions): string
{
    $raw = 'svc_live_'.Str::random(43);                       // ~256 bits, greppable prefix

    $account->credentials()->create([
        'key_hash'    => hash('sha256', $raw),                // PWD-083
        'permissions' => $permissions,
        'expires_at'  => now()->addDays(90),                  // PWD-082
    ]);

    return $raw;                                               // PWD-084 — shown once
}
```

---

## Re-screening stored credentials

```php
// app/Console/Commands/RescreenPasswords.php — PWD-064
public function handle(BreachChecker $checker): int
{
    // We cannot test stored hashes against the corpus directly, so we flag at next login
    // and force a change for any account whose password matched during verification.
    Setting::put('password_rescreen_after', now()->toIso8601String());

    $this->info('Accounts will be re-screened at their next successful sign-in.');

    return self::SUCCESS;
}
```

```php
// Hook into the login flow, where the plaintext is briefly available
Event::listen(Login::class, function (Login $event) {
    $cutoff = Setting::get('password_rescreen_after');

    if ($cutoff && $event->user->password_screened_at?->lt($cutoff) !== false) {
        dispatch(new ScreenPasswordAtLogin($event->user->id, request()->string('password')))
            ->afterResponse();
    }
});
```

The job checks the corpus and, on a match, forces a reset and notifies the owner (`PWD-020`, `AUTH-163`).

---

## Tests

```php
it('rejects passwords below the minimum length', function () {
    postJson('/register', [
        'name' => 'A', 'email' => 'a@example.com',
        'password' => 'Short-11chr', 'password_confirmation' => 'Short-11chr',
    ])->assertJsonValidationErrors('password');                       // PWD-001
});

it('accepts a long passphrase with spaces', function () {
    $passphrase = 'correct horse battery staple thunder river';

    postJson('/register', [
        'name' => 'A', 'email' => 'b@example.com',
        'password' => $passphrase, 'password_confirmation' => $passphrase,
    ])->assertSuccessful();                                            // PWD-003, PWD-009
});

it('rejects a breached password', function () {
    postJson('/register', [
        'name' => 'A', 'email' => 'c@example.com',
        'password' => 'Password123!', 'password_confirmation' => 'Password123!',
    ])->assertJsonValidationErrors('password');                        // PWD-005
});

it('stores an argon2id hash', function () {
    $user = User::factory()->create(['password' => Hash::make('a-strong-passphrase-here')]);

    expect($user->password)->toStartWith('$argon2id$')                  // PWD-040
        ->and($user->password)->not->toContain('a-strong-passphrase-here');
});

it('upgrades a weak stored hash on login', function () {
    $user = User::factory()->create([
        'password' => password_hash('a-strong-passphrase-here', PASSWORD_BCRYPT, ['cost' => 8]),
    ]);

    post('/login', ['email' => $user->email, 'password' => 'a-strong-passphrase-here']);

    expect($user->fresh()->password)->toStartWith('$argon2id$');        // PWD-044
});

it('rejects a previously used password', function () {
    $user = User::factory()->create();
    PasswordHistory::create([
        'user_id' => $user->id,
        'password_hash' => Hash::make('the-previous-passphrase'),
        'created_at' => now()->subMonth(),
    ]);

    actingAs($user)->putJson('/settings/password', [
        'password' => 'the-previous-passphrase',
        'password_confirmation' => 'the-previous-passphrase',
    ])->assertJsonValidationErrors('password');                        // PWD-030
});

it('terminates other sessions on password change', function () {
    $user = User::factory()->create();
    actingAs($user)->get('/dashboard');

    actingAs($user)->putJson('/settings/password', [
        'password' => 'a-brand-new-passphrase-value',
        'password_confirmation' => 'a-brand-new-passphrase-value',
    ]);

    expect(DB::table('sessions')->where('user_id', $user->id)->count())->toBeLessThanOrEqual(1);  // PWD-073
});
```

Related: [AUTHENTICATION.md](../AUTHENTICATION.md) · [ENCRYPTION.md](../ENCRYPTION.md) · [examples/authentication.md](authentication.md)
