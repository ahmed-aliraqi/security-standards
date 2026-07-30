# Security Headers — Examples

<!-- nav:start -->
[Home](../README.md) › Examples › **Security headers** · [Standard →](../SECURITY-HEADERS.md)

<details>
<summary>All documents</summary>

<br>

**Examples** — [Authentication](authentication.md) · [Authorization](authorization.md) · [Sessions](session-management.md) · [Passwords](password-policy.md) · [Input validation](input-validation.md) · [Injection](injection.md) · [XSS](xss.md) · [CSRF](csrf.md) · [SSRF](ssrf.md) · [File uploads](file-uploads.md) · [API security](api-security.md) · [Error handling](error-handling.md) · [Cryptography](encryption.md) · [Secrets](secrets-management.md) · [Database](database.md) · **Security headers** · [CORS](cors.md) · [Deployment](deployment.md) · [Logging](logging.md) · [Dependencies](dependency-management.md)

**Foundations** — [Standard](../SECURITY-STANDARD.md) · [Checklist](../SECURITY-CHECKLIST.md) · [Lifecycle](../SDLC.md) · [Code review](../CODE-REVIEW.md) · [Release gate](../PRODUCTION-READINESS.md) · [Compliance](../COMPLIANCE.md) · [Glossary](../GLOSSARY.md)

**Identity and access** — [Authentication](../AUTHENTICATION.md) · [Authorization](../AUTHORIZATION.md) · [Sessions](../SESSION-MANAGEMENT.md) · [Passwords](../PASSWORD-POLICY.md)

**Application security** — [Input validation](../INPUT-VALIDATION.md) · [Injection](../INJECTION.md) · [XSS](../XSS.md) · [CSRF](../CSRF.md) · [SSRF](../SSRF.md) · [File uploads](../FILE-UPLOADS.md) · [API security](../API-SECURITY.md) · [Error handling](../ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](../ENCRYPTION.md) · [Secrets](../SECRETS-MANAGEMENT.md) · [Database](../DATABASE.md) · [Privacy](../PRIVACY.md)

**Platform and operations** — [Security headers](../SECURITY-HEADERS.md) · [CORS](../CORS.md) · [Deployment](../DEPLOYMENT.md) · [Logging](../LOGGING.md) · [Monitoring](../MONITORING.md) · [Incident response](../INCIDENT-RESPONSE.md) · [Dependencies](../DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](../OWASP-TOP10.md) · [CWE mapping](../CWE-MAPPING.md)

**Project** — [Contributing](../CONTRIBUTING.md) · [Security policy](../SECURITY.md)

</details>
<!-- nav:end -->

Implementation patterns for [SECURITY-HEADERS.md](../SECURITY-HEADERS.md). Headers are set once, at a single layer, so no route can be missed.

---

## Application middleware

```php
// app/Http/Middleware/SecurityHeaders.php — HDR-001, HDR-002
final class SecurityHeaders
{
    private const STATIC_HEADERS = [
        'Strict-Transport-Security'     => 'max-age=63072000; includeSubDomains; preload',
        'X-Content-Type-Options'        => 'nosniff',
        'X-Frame-Options'               => 'DENY',
        'Referrer-Policy'               => 'strict-origin-when-cross-origin',
        'Cross-Origin-Opener-Policy'    => 'same-origin',
        'Cross-Origin-Resource-Policy'  => 'same-origin',
        'X-XSS-Protection'              => '0',            // XSS-012
        'Permissions-Policy'            => 'accelerometer=(), camera=(), geolocation=(), '
                                          .'gyroscope=(), magnetometer=(), microphone=(), '
                                          .'payment=(), usb=(), interest-cohort=()',
    ];

    public function handle(Request $request, Closure $next): Response
    {
        $nonce = base64_encode(random_bytes(16));          // HDR-062
        View::share('cspNonce', $nonce);
        Vite::useCspNonce($nonce);

        $response = $next($request);

        foreach (self::STATIC_HEADERS as $header => $value) {
            $response->headers->set($header, $value);
        }

        // HDR-004 — remove what the stack advertises about itself
        foreach (['X-Powered-By', 'Server', 'X-AspNet-Version', 'X-Runtime'] as $header) {
            $response->headers->remove($header);
        }

        $response->headers->set('Content-Security-Policy', $this->policy($request, $nonce));

        if ($request->user() || $request->is('api/*')) {
            $response->headers->set('Cache-Control', 'no-store');           // HDR-190
            $response->headers->set('Vary', 'Cookie, Authorization', replace: false);
        }

        return $response;
    }

    private function policy(Request $request, string $nonce): string
    {
        // HDR-065 — API responses need almost nothing
        if ($request->is('api/*')) {
            return "default-src 'none'; frame-ancestors 'none'";
        }

        return implode('; ', [
            "default-src 'none'",
            "script-src 'self' 'nonce-{$nonce}' 'strict-dynamic'",          // HDR-061
            "style-src 'self' 'nonce-{$nonce}'",
            "img-src 'self' data: https://cdn.example.com",
            "font-src 'self'",
            "connect-src 'self' https://api.example.com",
            "form-action 'self'",                                            // HDR-064
            "frame-ancestors 'none'",
            "base-uri 'none'",                                               // HDR-063
            "object-src 'none'",
            'upgrade-insecure-requests',
            'report-uri /csp-report',
        ]);
    }
}
```

```php
// bootstrap/app.php — applied globally, not per route
->withMiddleware(function (Middleware $middleware) {
    $middleware->append(SecurityHeaders::class);
})
```

```blade
{{-- Every inline or bundled script carries the nonce --}}
<script nonce="{{ $cspNonce }}" src="{{ Vite::asset('resources/js/app.js') }}"></script>
```

---

## Reverse proxy

Setting headers at both layers risks conflicting values (`HDR-006`). Pick one owner per header: the application owns CSP (it needs the nonce), the proxy owns the static set for anything the application does not serve.

```nginx
# /etc/nginx/conf.d/headers.conf — HDR-001
# 'always' so error responses carry them too

add_header Strict-Transport-Security    "max-age=63072000; includeSubDomains; preload" always;
add_header X-Content-Type-Options       "nosniff" always;
add_header X-Frame-Options              "DENY" always;
add_header Referrer-Policy              "strict-origin-when-cross-origin" always;
add_header Permissions-Policy           "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()" always;
add_header Cross-Origin-Opener-Policy   "same-origin" always;
add_header Cross-Origin-Resource-Policy "same-origin" always;
add_header X-XSS-Protection             "0" always;

proxy_hide_header X-Powered-By;
proxy_hide_header X-AspNet-Version;
proxy_hide_header X-Runtime;
server_tokens off;
```

**Caution:** `add_header` inside a `location` block discards every inherited header rather than adding to them. If you add one header in a location, repeat the whole set there, or use the `headers-more` module:

```nginx
more_set_headers "X-Content-Type-Options: nosniff";
more_clear_headers "Server";
```

Static hosting without an application layer needs a static CSP (`HDR-060`):

```nginx
add_header Content-Security-Policy "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'" always;
```

---

## Transport

```nginx
# HDR-021 — browsers get a redirect
server {
    listen 80;
    server_name example.com www.example.com;

    location /.well-known/acme-challenge/ { root /var/www/certbot; }
    location / { return 301 https://$host$request_uri; }
}

# HDR-022 — API hosts reject instead; a redirect arrives after the credential was already sent
server {
    listen 80;
    server_name api.example.com;
    return 426;
}
```

TLS parameters are in [examples/deployment.md](deployment.md#tls).

---

## CSP rollout

```php
// HDR-114 — enforce today's policy while reporting on tomorrow's, stricter one
$response->headers->set('Content-Security-Policy', $this->enforcedPolicy($nonce));
$response->headers->set('Content-Security-Policy-Report-Only', $this->candidatePolicy($nonce));
```

```php
// routes/web.php — HDR-066
Route::post('/csp-report', function (Request $request) {
    $report = $request->json('csp-report', []);

    Log::channel('security')->info('csp.violation', [
        'event'              => 'csp.violation',
        'blocked_uri'        => Str::limit($report['blocked-uri'] ?? '', 200),
        'violated_directive' => Str::limit($report['violated-directive'] ?? '', 100),
        'document_uri'       => Str::limit($report['document-uri'] ?? '', 200),
    ]);

    return response()->noContent();
})->middleware('throttle:60,1');
```

Fix the application rather than loosening the policy. The common blockers and their real fixes:

| Violation | Fix |
|---|---|
| Inline `<script>` | Move to a file, or add the nonce |
| Inline event handler (`onclick`) | Attach the listener in JavaScript |
| `eval` in a dependency | Update or replace the dependency — never add `'unsafe-eval'` |
| Inline styles from a component library | Nonce the `<style>` tag, or use CSS files |
| Third-party widget | Add its exact origin to the specific directive it needs |

---

## Caching

```php
// HDR-190 to HDR-193
final class CacheHeaders
{
    public function handle(Request $request, Closure $next, string $profile = 'private'): Response
    {
        $response = $next($request);

        $value = match ($profile) {
            'authenticated' => 'no-store',
            'public-asset'  => 'public, max-age=31536000, immutable',
            'public-page'   => 'public, max-age=300',
            default         => 'private, no-store',
        };

        $response->headers->set('Cache-Control', $value);

        if ($profile === 'authenticated') {
            $response->headers->set('Vary', 'Cookie, Authorization');        // HDR-192
            $response->headers->set('Pragma', 'no-cache');
        }

        return $response;
    }
}
```

```nginx
# Fingerprinted assets only — anything else stays uncached
location ~* \.(css|js|woff2?|png|jpg|svg)$ {
    expires 1y;
    add_header Cache-Control "public, max-age=31536000, immutable" always;
    add_header X-Content-Type-Options "nosniff" always;
    access_log off;
}
```

---

## Tests

```php
it('sets the full header set on HTML responses', function () {
    $headers = get('/')->headers;

    expect($headers->get('Strict-Transport-Security'))->toContain('max-age=63072000')
        ->and($headers->get('X-Content-Type-Options'))->toBe('nosniff')
        ->and($headers->get('X-Frame-Options'))->toBe('DENY')
        ->and($headers->get('Referrer-Policy'))->toBe('strict-origin-when-cross-origin')
        ->and($headers->get('Cross-Origin-Opener-Policy'))->toBe('same-origin')
        ->and($headers->get('Permissions-Policy'))->toContain('camera=()');   // HDR-001
});

it('sets the header set on error responses too', function () {
    get('/a-path-that-does-not-exist')
        ->assertNotFound()
        ->assertHeader('X-Content-Type-Options', 'nosniff')
        ->assertHeader('Strict-Transport-Security');                          // HDR-001
});

it('ships a CSP without unsafe directives', function () {
    $csp = get('/')->headers->get('Content-Security-Policy');

    expect($csp)
        ->toContain("default-src 'none'")
        ->toContain("object-src 'none'")
        ->toContain("base-uri 'none'")
        ->toContain("frame-ancestors 'none'")
        ->not->toContain('unsafe-inline')
        ->not->toContain('unsafe-eval')
        ->not->toContain('script-src *');                                     // HDR-069, HDR-070
});

it('issues a fresh nonce per response', function () {
    $nonceOf = fn ($r) => Str::match("/'nonce-([^']+)'/", $r->headers->get('Content-Security-Policy'));

    expect($nonceOf(get('/')))->not->toBe($nonceOf(get('/')));                // HDR-062
});

it('sends no-store on authenticated responses', function () {
    actingAs(User::factory()->create())
        ->get('/dashboard')
        ->assertHeader('Cache-Control', 'no-store');                          // HDR-190
});

it('emits no fingerprinting headers', function () {
    $headers = get('/')->headers;

    expect($headers->get('X-Powered-By'))->toBeNull()
        ->and($headers->get('Server'))->not->toMatch('/\d+\.\d+/');           // HDR-004
});
```

---

## External verification

```bash
# Headers on success and error paths
curl -sI https://example.com          | grep -iE 'strict-transport|content-security|x-frame|x-content-type'
curl -sI https://example.com/nope-404 | grep -iE 'strict-transport|x-content-type'

# No version banner
curl -sI https://example.com | grep -i '^server:'
```

Aim for a clean report from [securityheaders.com](https://securityheaders.com), [Mozilla Observatory](https://observatory.mozilla.org), and [CSP Evaluator](https://csp-evaluator.withgoogle.com), and grade A or better from [SSL Labs](https://www.ssllabs.com/ssltest/).

Related: [XSS.md](../XSS.md) · [CORS.md](../CORS.md) · [examples/xss.md](xss.md)
