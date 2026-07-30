# API Security — Examples

<!-- nav:start -->
[Home](../README.md) › Examples › **API security** · [Standard →](../API-SECURITY.md)

<details>
<summary>All documents</summary>

<br>

**Examples** — [Authentication](authentication.md) · [Authorization](authorization.md) · [Sessions](session-management.md) · [Passwords](password-policy.md) · [Input validation](input-validation.md) · [Injection](injection.md) · [XSS](xss.md) · [CSRF](csrf.md) · [SSRF](ssrf.md) · [File uploads](file-uploads.md) · **API security** · [Error handling](error-handling.md) · [Cryptography](encryption.md) · [Secrets](secrets-management.md) · [Database](database.md) · [Security headers](security-headers.md) · [CORS](cors.md) · [Deployment](deployment.md) · [Logging](logging.md) · [Dependencies](dependency-management.md)

**Foundations** — [Standard](../SECURITY-STANDARD.md) · [Checklist](../SECURITY-CHECKLIST.md) · [Lifecycle](../SDLC.md) · [Code review](../CODE-REVIEW.md) · [Release gate](../PRODUCTION-READINESS.md) · [Compliance](../COMPLIANCE.md) · [Glossary](../GLOSSARY.md)

**Identity and access** — [Authentication](../AUTHENTICATION.md) · [Authorization](../AUTHORIZATION.md) · [Sessions](../SESSION-MANAGEMENT.md) · [Passwords](../PASSWORD-POLICY.md)

**Application security** — [Input validation](../INPUT-VALIDATION.md) · [Injection](../INJECTION.md) · [XSS](../XSS.md) · [CSRF](../CSRF.md) · [SSRF](../SSRF.md) · [File uploads](../FILE-UPLOADS.md) · [API security](../API-SECURITY.md) · [Error handling](../ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](../ENCRYPTION.md) · [Secrets](../SECRETS-MANAGEMENT.md) · [Database](../DATABASE.md) · [Privacy](../PRIVACY.md)

**Platform and operations** — [Security headers](../SECURITY-HEADERS.md) · [CORS](../CORS.md) · [Deployment](../DEPLOYMENT.md) · [Logging](../LOGGING.md) · [Monitoring](../MONITORING.md) · [Incident response](../INCIDENT-RESPONSE.md) · [Dependencies](../DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](../OWASP-TOP10.md) · [CWE mapping](../CWE-MAPPING.md)

**Project** — [Contributing](../CONTRIBUTING.md) · [Security policy](../SECURITY.md)

</details>
<!-- nav:end -->

Implementation patterns for [API-SECURITY.md](../API-SECURITY.md).

---

## Route structure

```php
// routes/api.php — API-260, versioned and explicit
Route::prefix('v1')->middleware(['api', 'throttle:api'])->group(function () {

    // Public, unauthenticated, tightly limited
    Route::middleware('throttle:public')->group(function () {
        Route::get('/status', StatusController::class);
    });

    Route::middleware(['auth:sanctum', 'ensure.token.valid'])->group(function () {
        Route::middleware('ability:invoice.read')->group(function () {
            Route::get('/invoices',      [InvoiceController::class, 'index']);
            Route::get('/invoices/{id}', [InvoiceController::class, 'show']);
        });

        Route::middleware(['ability:invoice.create', 'throttle:write'])
            ->post('/invoices', [InvoiceController::class, 'store']);

        Route::middleware(['ability:invoice.read.all', 'throttle:exports'])
            ->post('/invoices/export', [InvoiceExportController::class, 'store']);
    });
});
```

Every route is authenticated unless deliberately public (`API-001`), and each carries an ability check (`API-092`).

---

## API keys

```php
// app/Actions/IssueApiKey.php — API-050 to API-055
public function handle(ServiceAccount $account, array $permissions, User $issuer): string
{
    $raw = sprintf('svc_%s_%s', app()->environment('production') ? 'live' : 'test', Str::random(43));

    $account->credentials()->create([
        'key_hash'    => hash('sha256', $raw),           // API-051
        'last_four'   => Str::substr($raw, -4),
        'permissions' => $permissions,                    // API-053
        'expires_at'  => now()->addDays(90),              // API-055
        'issued_by'   => $issuer->id,
    ]);

    Log::channel('security')->info('api_key.issued', [
        'event' => 'api_key.issued', 'actor_id' => $issuer->id, 'service_account' => $account->name,
    ]);

    return $raw;      // API-054 — displayed once, never retrievable
}
```

```php
// Verification — constant time, expiry and revocation enforced
public function verify(string $presented): ?ApiCredential
{
    $credential = ApiCredential::query()
        ->where('key_hash', hash('sha256', $presented))
        ->whereNull('revoked_at')
        ->where('expires_at', '>', now())
        ->first();

    if (! $credential) {
        return null;
    }

    $credential->forceFill(['last_used_at' => now()])->saveQuietly();

    return $credential;
}
```

The `svc_live_` prefix makes the credential greppable by secret scanners (`API-052`).

---

## Sanctum tokens

```php
// API-140 — short-lived tokens with narrow abilities
$token = $user->createToken(
    name: 'mobile-ios',
    abilities: ['invoice.read', 'invoice.create'],
    expiresAt: now()->addMinutes(15),
);

return ['access_token' => $token->plainTextToken];
```

```php
// config/sanctum.php
'expiration'     => 15,                    // minutes — API-113
'token_prefix'   => env('SANCTUM_TOKEN_PREFIX', 'app_'),
'stateful'       => explode(',', env('SANCTUM_STATEFUL_DOMAINS', 'app.example.com')),
```

### Refresh with rotation and reuse detection

```php
// app/Actions/RotateRefreshToken.php — API-141, API-142
public function handle(string $presented): TokenPair
{
    $hash = hash('sha256', $presented);

    $record = RefreshToken::where('token_hash', $hash)->first();

    if (! $record) {
        throw new AuthenticationException('invalid_token');
    }

    if ($record->used_at !== null) {
        // Reuse of a rotated token means it was stolen — kill the whole family
        RefreshToken::where('family', $record->family)->delete();
        $record->user->tokens()->delete();
        DB::table('sessions')->where('user_id', $record->user_id)->delete();

        Log::channel('security')->alert('token.refresh.reuse_detected', [
            'event' => 'token.refresh.reuse_detected', 'actor_id' => $record->user_id,
        ]);

        throw new AuthenticationException('token_revoked');
    }

    if ($record->expires_at->isPast() || $record->family_expires_at->isPast()) {
        throw new AuthenticationException('token_expired');    // API-144
    }

    $record->forceFill(['used_at' => now()])->save();

    return $this->issuePair($record->user, $record->family, $record->family_expires_at);
}
```

```php
private function issuePair(User $user, string $family, Carbon $familyExpiry): TokenPair
{
    $refresh = Str::random(64);

    RefreshToken::create([
        'user_id'           => $user->id,
        'family'            => $family,
        'token_hash'        => hash('sha256', $refresh),      // API-146
        'expires_at'        => now()->addDays(14),
        'family_expires_at' => $familyExpiry,                 // absolute cap — API-144
    ]);

    $access = $user->createToken('access', $user->abilities(), now()->addMinutes(15));

    return new TokenPair($access->plainTextToken, $refresh);
}
```

---

## JWT verification

Where tokens are issued by an external identity provider:

```php
// app/Support/AccessTokenVerifier.php — API-110 to API-122
use Firebase\JWT\JWT;
use Firebase\JWT\JWK;

final class AccessTokenVerifier
{
    public function verify(string $token): object
    {
        $keys = Cache::remember('jwks', now()->addHour(), function () {
            // API-115 — pinned discovery URL from configuration, fetched safely
            $body = app(SafeFetcher::class)->get(config('services.idp.jwks_url'));

            return JWK::parseKeySet(json_decode($body, true));
        });

        JWT::$leeway = 30;                                    // API-112

        // The algorithm comes from configuration, never from the token header — API-110, API-118
        $claims = JWT::decode($token, $keys);

        $this->assert($claims->iss ?? null === config('services.idp.issuer'), 'issuer');
        $this->assert(in_array(config('services.idp.audience'), (array) ($claims->aud ?? []), true), 'audience');
        $this->assert(($claims->typ ?? 'at+jwt') === 'at+jwt', 'token_type');            // API-116

        if (Cache::has("jti:revoked:{$claims->jti}")) {       // API-114
            throw new AuthenticationException('token_revoked');
        }

        return $claims;
    }

    private function assert(bool $condition, string $reason): void
    {
        if (! $condition) {
            throw new AuthenticationException("invalid_token:{$reason}");
        }
    }
}
```

`firebase/php-jwt` requires an explicit key set and ignores `jku`, `x5u`, and embedded `jwk` headers, which is what `API-119` demands.

---

## Rate limiting

```php
// app/Providers/AppServiceProvider.php — API-200 to API-206
RateLimiter::for('api', fn (Request $r) =>
    Limit::perMinute(300)->by($r->user()?->id ?: $r->ip())
        ->response(fn () => $this->tooMany(60))
);

RateLimiter::for('write', fn (Request $r) => Limit::perMinute(60)->by($r->user()->id));
RateLimiter::for('exports', fn (Request $r) => Limit::perHour(5)->by($r->user()->id));   // API-205
RateLimiter::for('public', fn (Request $r) => Limit::perMinute(60)->by($r->ip()));       // API-208
```

```php
// Standard headers on every response — API-202
class RateLimitHeaders
{
    public function handle(Request $request, Closure $next): Response
    {
        $response = $next($request);
        $key = 'api|'.($request->user()?->id ?: $request->ip());

        return $response->withHeaders([
            'RateLimit-Limit'     => 300,
            'RateLimit-Remaining' => RateLimiter::remaining($key, 300),
            'RateLimit-Reset'     => RateLimiter::availableIn($key),
        ]);
    }
}
```

Rate limit state must live in a shared store, not per-process memory (`API-203`, `API-207`):

```dotenv
CACHE_STORE=redis
```

---

## Pagination

```php
// app/Http/Controllers/InvoiceController.php — API-220 to API-226
public function index(Request $request): JsonResponse
{
    $perPage = min($request->integer('per_page', 25), 100);      // API-221

    $invoices = Invoice::query()
        ->where('tenant_id', $request->user()->tenant_id)        // API-223 — scope before paginate
        ->when($request->filled('cursor'), fn ($q) =>
            $q->where('id', '<', $this->decodeCursor($request->string('cursor'))))
        ->orderByDesc('id')
        ->limit($perPage + 1)
        ->get();

    $hasMore = $invoices->count() > $perPage;
    $page    = $invoices->take($perPage);

    return response()->json([
        'data'        => InvoiceResource::collection($page),
        'next_cursor' => $hasMore ? $this->encodeCursor($page->last()->id) : null,
    ]);
}

// API-222, API-226 — opaque and integrity-protected
private function encodeCursor(int $id): string
{
    return Crypt::encryptString((string) $id);
}

private function decodeCursor(string $cursor): int
{
    try {
        return (int) Crypt::decryptString($cursor);
    } catch (DecryptException) {
        abort(422, 'Invalid cursor.');
    }
}
```

---

## Responses

```php
// app/Http/Resources/InvoiceResource.php — API-240 to API-242
public function toArray(Request $request): array
{
    $viewer = $request->user();

    return [
        'id'         => $this->public_id,               // never the auto-increment key
        'reference'  => $this->reference,
        'status'     => $this->status,
        'currency'   => $this->currency,
        'total'      => $this->total_minor / 100,
        'customer'   => CustomerResource::make($this->whenLoaded('customer')),
        'created_at' => $this->created_at->toIso8601String(),

        'internal_notes' => $this->when($viewer->can('invoice.read.internal'), $this->internal_notes),
        'card_last_four' => $this->when($viewer->can('billing.read'), $this->card_last_four),   // API-242
        // tenant_id, deleted_at, provider_reference, audit columns deliberately absent
    ];
}
```

```php
// A test that fails when someone adds a field without thinking (API-241)
it('exposes only the agreed invoice fields', function () {
    $invoice = Invoice::factory()->create();

    $keys = array_keys(InvoiceResource::make($invoice)->resolve(request()));

    expect($keys)->toEqualCanonicalizing([
        'id', 'reference', 'status', 'currency', 'total', 'customer', 'created_at',
    ]);
});
```

---

## Error contract

```php
// bootstrap/app.php — API-243, API-246
$exceptions->render(function (Throwable $e, Request $request) {
    if (! $request->is('api/*')) {
        return null;
    }

    $correlationId = $request->header('X-Request-Id', (string) Str::uuid());

    [$status, $code] = match (true) {
        $e instanceof AuthenticationException      => [401, 'unauthorized'],
        $e instanceof AuthorizationException       => [403, 'forbidden'],
        $e instanceof ModelNotFoundException,
        $e instanceof NotFoundHttpException        => [404, 'not_found'],
        $e instanceof ValidationException          => [422, 'validation_failed'],
        $e instanceof ThrottleRequestsException    => [429, 'rate_limited'],
        $e instanceof HttpExceptionInterface       => [$e->getStatusCode(), 'request_failed'],
        default                                     => [500, 'server_error'],
    };

    if ($status >= 500) {
        Log::error('api_request_failed', ['exception' => $e, 'correlation_id' => $correlationId]);
    }

    return response()->json(array_filter([
        'error'          => $code,
        'correlation_id' => $correlationId,
        'errors'         => $e instanceof ValidationException ? $e->errors() : null,
    ]), $status);
});
```

---

## Versioning and deprecation

```php
// app/Http/Middleware/AnnounceDeprecation.php — API-262
public function handle(Request $request, Closure $next, string $sunset): Response
{
    return $next($request)->withHeaders([
        'Deprecation' => 'true',
        'Sunset'      => Carbon::parse($sunset)->toRfc7231String(),
        'Link'        => '<https://docs.example.com/api/v2>; rel="successor-version"',
    ]);
}
```

```php
Route::prefix('v1')->middleware('deprecated:2027-01-01')->group(base_path('routes/api_v1.php'));
```

Older versions keep the current security controls (`API-263`) — never leave a `v1` behind on weaker rules.

---

## GraphQL

```php
// config/lighthouse.php — API-280 to API-287
'security' => [
    'max_query_complexity'  => 200,     // API-281
    'max_query_depth'       => 10,
    'disable_introspection' => app()->isProduction(),   // API-280
],

'debug' => false,                        // API-287
```

```php
// Authorise in every resolver, not at the route (API-283)
final class InvoiceQuery
{
    public function __invoke($_, array $args, GraphQLContext $context): Invoice
    {
        $invoice = Invoice::query()
            ->where('tenant_id', $context->user()->tenant_id)
            ->where('public_id', $args['id'])
            ->firstOrFail();

        Gate::forUser($context->user())->authorize('view', $invoice);

        return $invoice;
    }
}
```

Rate limit by computed cost rather than request count (`API-286`), and disable alias-based amplification (`API-284`).

---

## Outbound webhooks

```php
// app/Jobs/DeliverWebhook.php — API-320 to API-325
public function handle(): void
{
    $payload = json_encode($this->event->toPayload(), JSON_THROW_ON_ERROR);
    $timestamp = now()->timestamp;

    // Sign with the current secret and, during rotation, the previous one (API-321)
    $signatures = collect([$this->subscription->secret, $this->subscription->previous_secret])
        ->filter()
        ->map(fn ($secret) => 'v1='.hash_hmac('sha256', "{$timestamp}.{$payload}", $secret))
        ->implode(',');

    // API-322 — SSRF validation at every delivery, not only registration
    app(SafeFetcher::class)->validatePublicDestination($this->subscription->endpoint);

    $response = Http::withHeaders([
            'Content-Type'      => 'application/json',
            'X-Signature'       => "t={$timestamp},{$signatures}",
            'X-Event-Id'        => $this->event->id,
        ])
        ->timeout(5)
        ->connectTimeout(3)
        ->withoutRedirecting()
        ->send('POST', $this->subscription->endpoint, ['body' => $payload]);

    if ($response->failed()) {
        $this->release($this->backoff());                     // API-324
    }
}
```

Payloads carry identifiers rather than Restricted data; the receiver fetches details over an authenticated API (`API-325`).

---

## Tests

```php
it('requires authentication on every non-public route', function () {
    $public = ['api/v1/status'];

    $routes = collect(Route::getRoutes())
        ->filter(fn ($r) => Str::startsWith($r->uri(), 'api/'))
        ->reject(fn ($r) => in_array($r->uri(), $public, true));

    foreach ($routes as $route) {
        expect($route->gatherMiddleware())->toContain('auth:sanctum');   // API-001
    }
});

it('rejects tokens with the wrong algorithm, issuer, or audience', function (array $overrides) {
    $token = forgeJwt($overrides);

    expect(fn () => app(AccessTokenVerifier::class)->verify($token))
        ->toThrow(AuthenticationException::class);                        // API-110 to API-118
})->with([
    [['alg' => 'none']],
    [['alg' => 'HS256']],                       // algorithm confusion
    [['iss' => 'https://evil.example.net']],
    [['aud' => 'another-service']],
    [['exp' => now()->subMinute()->timestamp]],
]);

it('revokes the token family when a refresh token is reused', function () {
    [$access, $refresh] = issueTokenPair($user = User::factory()->create());

    postJson('/api/v1/token/refresh', ['refresh_token' => $refresh])->assertOk();
    postJson('/api/v1/token/refresh', ['refresh_token' => $refresh])->assertUnauthorized();

    expect(RefreshToken::where('user_id', $user->id)->count())->toBe(0);   // API-142
});

it('clamps the page size', function () {
    Invoice::factory()->count(150)->create(['tenant_id' => $user->tenant_id]);

    actingAs($user)->getJson('/api/v1/invoices?per_page=100000')
        ->assertJsonCount(100, 'data');                                    // API-221
});

it('rejects a tampered cursor', function () {
    actingAs(User::factory()->create())
        ->getJson('/api/v1/invoices?cursor='.base64_encode('999999'))
        ->assertStatus(422);                                               // API-226
});

it('returns 429 with Retry-After beyond the limit', function () {
    $user = User::factory()->create();

    collect(range(1, 61))->each(fn () => actingAs($user)->postJson('/api/v1/invoices', validPayload()));

    actingAs($user)->postJson('/api/v1/invoices', validPayload())
        ->assertStatus(429)
        ->assertHeader('Retry-After');                                     // API-202
});

it('never returns internal fields', function () {
    $invoice = Invoice::factory()->create();

    actingAs(User::factory()->withPermission('invoice.read')->create())
        ->getJson("/api/v1/invoices/{$invoice->public_id}")
        ->assertJsonMissingPath('data.tenant_id')
        ->assertJsonMissingPath('data.internal_notes');                    // API-241
});
```

---

## Specification drift

```bash
# API-008, API-009 — fail the build when routes and the specification disagree
php artisan route:list --json --path=api \
  | jq -r '.[] | "\(.method|ascii_downcase) /\(.uri)"' | sort > /tmp/routes.txt

yq -r '.paths | to_entries[] | .key as $p | .value | keys[] | "\(.) \($p)"' openapi.yaml \
  | sort > /tmp/spec.txt

diff /tmp/routes.txt /tmp/spec.txt || { echo 'API specification is out of date'; exit 1; }
```

Related: [AUTHORIZATION.md](../AUTHORIZATION.md) · [CORS.md](../CORS.md) · [examples/cors.md](cors.md)
