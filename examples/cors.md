# CORS — Examples

<!-- nav:start -->
[Home](../README.md) › Examples › **CORS** · [Standard →](../CORS.md)

<details>
<summary>All documents</summary>

<br>

**Examples** — [Authentication](authentication.md) · [Authorization](authorization.md) · [Sessions](session-management.md) · [Passwords](password-policy.md) · [Input validation](input-validation.md) · [Injection](injection.md) · [XSS](xss.md) · [CSRF](csrf.md) · [SSRF](ssrf.md) · [File uploads](file-uploads.md) · [API security](api-security.md) · [Error handling](error-handling.md) · [Cryptography](encryption.md) · [Secrets](secrets-management.md) · [Database](database.md) · [Security headers](security-headers.md) · **CORS** · [Deployment](deployment.md) · [Logging](logging.md) · [Dependencies](dependency-management.md)

**Foundations** — [Standard](../SECURITY-STANDARD.md) · [Checklist](../SECURITY-CHECKLIST.md) · [Lifecycle](../SDLC.md) · [Code review](../CODE-REVIEW.md) · [Release gate](../PRODUCTION-READINESS.md) · [Compliance](../COMPLIANCE.md) · [Glossary](../GLOSSARY.md)

**Identity and access** — [Authentication](../AUTHENTICATION.md) · [Authorization](../AUTHORIZATION.md) · [Sessions](../SESSION-MANAGEMENT.md) · [Passwords](../PASSWORD-POLICY.md)

**Application security** — [Input validation](../INPUT-VALIDATION.md) · [Injection](../INJECTION.md) · [XSS](../XSS.md) · [CSRF](../CSRF.md) · [SSRF](../SSRF.md) · [File uploads](../FILE-UPLOADS.md) · [API security](../API-SECURITY.md) · [Error handling](../ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](../ENCRYPTION.md) · [Secrets](../SECRETS-MANAGEMENT.md) · [Database](../DATABASE.md) · [Privacy](../PRIVACY.md)

**Platform and operations** — [Security headers](../SECURITY-HEADERS.md) · [CORS](../CORS.md) · [Deployment](../DEPLOYMENT.md) · [Logging](../LOGGING.md) · [Monitoring](../MONITORING.md) · [Incident response](../INCIDENT-RESPONSE.md) · [Dependencies](../DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](../OWASP-TOP10.md) · [CWE mapping](../CWE-MAPPING.md)

**Project** — [Contributing](../CONTRIBUTING.md) · [Security policy](../SECURITY.md)

</details>
<!-- nav:end -->

Implementation patterns for [CORS.md](../CORS.md). The safe default is no cross-origin access at all; everything below is about granting the narrowest possible exception.

---

## Application configuration

```php
// config/cors.php — CORS-002, CORS-011
return [
    // CORS-001 — only the paths that genuinely need it
    'paths' => ['api/v1/*', 'sanctum/csrf-cookie'],

    'allowed_methods' => ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'],   // CORS-004

    // Exact origins from configuration. Never '*', never a pattern.
    'allowed_origins' => array_filter(explode(',', env('CORS_ALLOWED_ORIGINS', ''))),

    'allowed_origins_patterns' => [],                                 // CORS-014

    'allowed_headers' => ['Authorization', 'Content-Type', 'X-Requested-With', 'X-XSRF-TOKEN'],

    'exposed_headers' => ['RateLimit-Limit', 'RateLimit-Remaining', 'RateLimit-Reset', 'X-Request-Id'],

    'max_age' => 600,                                                 // CORS-007

    'supports_credentials' => true,                                   // CORS-030
];
```

```dotenv
CORS_ALLOWED_ORIGINS=https://app.example.com,https://admin.example.com
```

Fail the boot rather than shipping a wildcard:

```php
// bootstrap/app.php — CORS-011, CORS-016
if (app()->environment('production')) {
    $origins = config('cors.allowed_origins');

    if (in_array('*', $origins, true) && config('cors.supports_credentials')) {
        throw new RuntimeException('CORS: wildcard origin with credentials is prohibited');
    }

    foreach ($origins as $origin) {
        if (str_starts_with($origin, 'http://')) {
            throw new RuntimeException("CORS: plaintext origin {$origin} is prohibited in production");
        }
    }
}
```

---

## Manual middleware

When you need behaviour the package does not give you:

```php
// app/Http/Middleware/HandleCors.php
final class HandleCors
{
    public function handle(Request $request, Closure $next): Response
    {
        $origin  = $request->headers->get('Origin');
        $allowed = $origin !== null && in_array($origin, config('cors.allowed_origins'), true);

        // CORS-051 — preflight answered without reaching the application
        if ($request->getMethod() === 'OPTIONS') {
            $response = response()->noContent(204);

            return $allowed ? $this->decorate($response, $origin, preflight: true) : $this->bare($response);
        }

        $response = $next($request);

        return $allowed ? $this->decorate($response, $origin) : $this->bare($response);
    }

    private function decorate(Response $response, string $origin, bool $preflight = false): Response
    {
        $response->headers->set('Access-Control-Allow-Origin', $origin);        // CORS-031
        $response->headers->set('Access-Control-Allow-Credentials', 'true');
        $response->headers->set('Vary', 'Origin', replace: false);              // CORS-008

        if ($preflight) {
            $response->headers->set('Access-Control-Allow-Methods', implode(', ', config('cors.allowed_methods')));
            $response->headers->set('Access-Control-Allow-Headers', implode(', ', config('cors.allowed_headers')));
            $response->headers->set('Access-Control-Max-Age', (string) config('cors.max_age'));
        } else {
            $response->headers->set('Access-Control-Expose-Headers', implode(', ', config('cors.exposed_headers')));
        }

        return $response;
    }

    // CORS-032 — an unmatched origin gets no CORS headers at all, not an error page with them
    private function bare(Response $response): Response
    {
        $response->headers->set('Vary', 'Origin', replace: false);

        return $response;
    }
}
```

---

## What not to write

```php
// CORS-013 — reflecting the origin makes every site an allowed origin
$response->headers->set('Access-Control-Allow-Origin', $request->headers->get('Origin'));
$response->headers->set('Access-Control-Allow-Credentials', 'true');

// CORS-014 — all of these match attacker-controlled hosts
Str::endsWith($origin, 'example.com');            // evil-example.com
Str::startsWith($origin, 'https://example.com');  // https://example.com.evil.net
preg_match('/example\.com/', $origin);            // https://evil.net/#example.com
in_array($origin, ['null'], true);                // CORS-015 — sandboxed iframes present null
```

A test that catches the whole family:

```php
it('rejects lookalike origins', function (string $origin) {
    $response = withHeaders(['Origin' => $origin])->getJson('/api/v1/status');

    expect($response->headers->get('Access-Control-Allow-Origin'))->toBeNull();
})->with([
    'https://evil.example.net',
    'https://app.example.com.evil.net',
    'https://evil-app.example.com',
    'https://appexample.com',
    'http://app.example.com',            // scheme downgrade
    'https://app.example.com:8443',      // port mismatch
    'null',
]);
```

---

## Preflight and content type

```php
// CORS-053 — requiring JSON forces a preflight, so a cross-origin form cannot reach the endpoint
final class RequireJsonContentType
{
    public function handle(Request $request, Closure $next): Response
    {
        if (in_array($request->method(), ['POST', 'PUT', 'PATCH'], true)
            && ! $request->isJson()) {
            return response()->json(['error' => 'unsupported_media_type'], 415);
        }

        return $next($request);
    }
}
```

```php
Route::prefix('v1')->middleware(['api', 'json.only'])->group(base_path('routes/api_v1.php'));
```

---

## Proxy-level CORS

Prefer the application, where the allow list lives with the rest of the configuration. Where the proxy must do it:

```nginx
# CORS-002 — a map gives exact matching; an unmatched origin yields an empty value
map $http_origin $cors_origin {
    default                     "";
    "https://app.example.com"   "https://app.example.com";
    "https://admin.example.com" "https://admin.example.com";
}

server {
    location /api/ {
        add_header Access-Control-Allow-Origin      $cors_origin always;
        add_header Access-Control-Allow-Credentials "true" always;
        add_header Vary                             "Origin" always;

        if ($request_method = OPTIONS) {
            add_header Access-Control-Allow-Origin  $cors_origin always;
            add_header Access-Control-Allow-Methods "GET, POST, PUT, PATCH, DELETE" always;
            add_header Access-Control-Allow-Headers "Authorization, Content-Type, X-CSRF-Token" always;
            add_header Access-Control-Max-Age       600 always;
            add_header Vary                         "Origin" always;
            return 204;
        }

        try_files $uri /index.php?$query_string;
    }
}
```

Nginx omits a header whose value is empty, which is exactly the behaviour `CORS-032` requires.

---

## Related cross-origin surfaces

CORS is not the only way data crosses an origin boundary.

```js
// CORS-070 — postMessage is not governed by CORS
window.addEventListener('message', (event) => {
  if (event.origin !== 'https://app.example.com') return;      // check first, always
  handle(event.data);
});

parent.postMessage(payload, 'https://app.example.com');        // never '*'
```

```php
// CORS-071 — WebSockets bypass CORS entirely; validate Origin at the handshake
public function onOpen(ConnectionInterface $connection): void
{
    $origin = $connection->httpRequest->getHeaderLine('Origin');

    if (! in_array($origin, config('cors.allowed_origins'), true)) {
        Security::record(SecurityEvent::CorsRejected, 'failure', context: ['origin' => $origin]);
        $connection->close();

        return;
    }

    $user = $this->authenticateFromToken($connection);          // in-band authentication
    abort_unless($user, 401);
}
```

```nginx
# CORS-072 — legacy policy files should not exist at all
location = /crossdomain.xml       { return 404; }
location = /clientaccesspolicy.xml { return 404; }
```

`Cross-Origin-Resource-Policy` and `frame-ancestors` are set in [examples/security-headers.md](security-headers.md) (`CORS-073`, `CORS-074`).

---

## Tests

```php
it('sends no CORS headers by default', function () {
    $headers = getJson('/api/v1/status')->headers;

    expect($headers->get('Access-Control-Allow-Origin'))->toBeNull();     // CORS-001
});

it('allows a configured origin', function () {
    withHeaders(['Origin' => 'https://app.example.com'])
        ->getJson('/api/v1/status')
        ->assertHeader('Access-Control-Allow-Origin', 'https://app.example.com')
        ->assertHeader('Access-Control-Allow-Credentials', 'true')
        ->assertHeader('Vary', 'Origin');                                 // CORS-002, CORS-008
});

it('never combines a wildcard with credentials', function () {
    expect(config('cors.allowed_origins'))->not->toContain('*');          // CORS-012
});

it('answers preflight with 204 and no body', function () {
    $response = call('OPTIONS', '/api/v1/invoices', [], [], [], [
        'HTTP_ORIGIN' => 'https://app.example.com',
        'HTTP_ACCESS_CONTROL_REQUEST_METHOD' => 'POST',
    ]);

    expect($response->status())->toBe(204)
        ->and($response->getContent())->toBe('')
        ->and($response->headers->get('Access-Control-Max-Age'))->toBe('600');   // CORS-051
});

it('still enforces authentication for an allowed origin', function () {
    withHeaders(['Origin' => 'https://app.example.com'])
        ->getJson('/api/v1/invoices')
        ->assertUnauthorized();                                           // CORS-009
});

it('rejects a non-JSON content type on writes', function () {
    actingAs(User::factory()->create())
        ->post('/api/v1/invoices', validPayload(), ['Content-Type' => 'text/plain'])
        ->assertStatus(415);                                              // CORS-053
});
```

```bash
# CORS-013 — a quick external probe
for origin in https://evil.example.net https://app.example.com.evil.net null; do
  echo -n "$origin -> "
  curl -s -o /dev/null -D - -H "Origin: $origin" https://api.example.com/v1/status \
    | grep -i 'access-control-allow-origin' || echo 'no header (correct)'
done
```

Related: [API-SECURITY.md](../API-SECURITY.md) · [CSRF.md](../CSRF.md) · [examples/csrf.md](csrf.md)
