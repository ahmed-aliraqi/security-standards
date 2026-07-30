# Cross-Site Scripting — Examples

<!-- nav:start -->
[Home](../README.md) › Examples › **XSS** · [Standard →](../XSS.md)

<details>
<summary>All documents</summary>

<br>

**Examples** — [Authentication](authentication.md) · [Authorization](authorization.md) · [Sessions](session-management.md) · [Passwords](password-policy.md) · [Input validation](input-validation.md) · [Injection](injection.md) · **XSS** · [CSRF](csrf.md) · [SSRF](ssrf.md) · [File uploads](file-uploads.md) · [API security](api-security.md) · [Error handling](error-handling.md) · [Cryptography](encryption.md) · [Secrets](secrets-management.md) · [Database](database.md) · [Security headers](security-headers.md) · [CORS](cors.md) · [Deployment](deployment.md) · [Logging](logging.md) · [Dependencies](dependency-management.md)

**Foundations** — [Standard](../SECURITY-STANDARD.md) · [Checklist](../SECURITY-CHECKLIST.md) · [Lifecycle](../SDLC.md) · [Code review](../CODE-REVIEW.md) · [Release gate](../PRODUCTION-READINESS.md) · [Compliance](../COMPLIANCE.md) · [Glossary](../GLOSSARY.md)

**Identity and access** — [Authentication](../AUTHENTICATION.md) · [Authorization](../AUTHORIZATION.md) · [Sessions](../SESSION-MANAGEMENT.md) · [Passwords](../PASSWORD-POLICY.md)

**Application security** — [Input validation](../INPUT-VALIDATION.md) · [Injection](../INJECTION.md) · [XSS](../XSS.md) · [CSRF](../CSRF.md) · [SSRF](../SSRF.md) · [File uploads](../FILE-UPLOADS.md) · [API security](../API-SECURITY.md) · [Error handling](../ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](../ENCRYPTION.md) · [Secrets](../SECRETS-MANAGEMENT.md) · [Database](../DATABASE.md) · [Privacy](../PRIVACY.md)

**Platform and operations** — [Security headers](../SECURITY-HEADERS.md) · [CORS](../CORS.md) · [Deployment](../DEPLOYMENT.md) · [Logging](../LOGGING.md) · [Monitoring](../MONITORING.md) · [Incident response](../INCIDENT-RESPONSE.md) · [Dependencies](../DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](../OWASP-TOP10.md) · [CWE mapping](../CWE-MAPPING.md)

**Project** — [Contributing](../CONTRIBUTING.md) · [Security policy](../SECURITY.md)

</details>
<!-- nav:end -->

Implementation patterns for [XSS.md](../XSS.md).

---

## Output encoding in templates

```blade
{{-- Escaped by default — XSS-002 --}}
<p>{{ $user->name }}</p>
<input type="text" value="{{ old('name') }}">

{{-- PROHIBITED unless the value came from a server-side sanitiser — XSS-010 --}}
{!! $post->body !!}

{{-- Attribute context: always quote, always escape — XSS-020 --}}
<a href="{{ $url }}" title="{{ $title }}">…</a>

{{-- URL context: validate the scheme first — XSS-071 --}}
@php($safeUrl = Str::startsWith($url, ['https://', 'http://', 'mailto:']) ? $url : '#')
<a href="{{ $safeUrl }}" rel="noopener noreferrer" target="_blank">…</a>
```

### Passing data to JavaScript

```blade
{{-- PROHIBITED — string interpolation into a script block — XSS-011 --}}
<script>const user = "{{ $user->name }}";</script>

{{-- REQUIRED — serialise as JSON in a data block and parse it — XSS-020 --}}
<script type="application/json" id="bootstrap-data">
    @json(['name' => $user->name, 'locale' => app()->getLocale()])
</script>

<script nonce="{{ $cspNonce }}">
    const data = JSON.parse(document.getElementById('bootstrap-data').textContent);
</script>
```

`@json()` uses `JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_HEX_AMP`, so a `</script>` inside a value cannot break out.

### Blade escaping in components

```blade
{{-- Component attributes are escaped; merged classes are not user input --}}
<x-alert :message="$message" class="mt-4" />

{{-- PROHIBITED — attribute bag from request input --}}
<div {{ $attributes->merge(request()->all()) }}>
```

---

## HTML sanitisation

```php
// app/Providers/AppServiceProvider.php — XSS-091, XSS-092
use Symfony\Component\HtmlSanitizer\HtmlSanitizer;
use Symfony\Component\HtmlSanitizer\HtmlSanitizerConfig;

$this->app->singleton(HtmlSanitizer::class, function () {
    $config = (new HtmlSanitizerConfig())
        ->allowStaticElements()
        ->allowElement('p')->allowElement('br')->allowElement('hr')
        ->allowElement('strong')->allowElement('em')->allowElement('u')->allowElement('s')
        ->allowElement('ul')->allowElement('ol')->allowElement('li')
        ->allowElement('blockquote')->allowElement('code')->allowElement('pre')
        ->allowElement('h1')->allowElement('h2')->allowElement('h3')->allowElement('h4')
        ->allowElement('table')->allowElement('thead')->allowElement('tbody')
        ->allowElement('tr')->allowElement('th', ['colspan', 'rowspan', 'scope'])
        ->allowElement('td', ['colspan', 'rowspan'])
        ->allowElement('a', ['href', 'title'])
        ->allowElement('img', ['src', 'alt', 'title', 'width', 'height'])

        // XSS-094 — scheme allow list
        ->allowLinkSchemes(['https', 'http', 'mailto'])
        ->allowMediaSchemes(['https', 'data'])

        // XSS-093, XSS-097 — everything else is dropped
        ->blockElement('script')->blockElement('style')->blockElement('iframe')
        ->blockElement('object')->blockElement('embed')->blockElement('form')
        ->blockElement('base')->blockElement('link')->blockElement('meta')
        ->blockElement('svg')->blockElement('math')

        ->withMaxInputLength(500_000)
        ->forceHttpsUrls()
        ->forceAttribute('a', 'rel', 'noopener noreferrer');    // XSS-095

    return new HtmlSanitizer($config);
});
```

```php
// app/Models/Post.php — sanitise on write, store both (XSS-030, XSS-031)
protected static function booted(): void
{
    static::saving(function (Post $post) {
        if ($post->isDirty('body')) {
            $post->body_sanitised = app(HtmlSanitizer::class)->sanitize($post->body);
            $post->sanitiser_version = config('security.sanitiser_version');   // XSS-032
        }
    });
}
```

```blade
{{-- Render only the sanitised copy --}}
<div class="prose">{!! $post->body_sanitised !!}</div>
```

Re-sanitise stored content when the policy or library version changes (`XSS-032`):

```php
Post::where('sanitiser_version', '<', config('security.sanitiser_version'))
    ->chunkById(500, fn ($posts) => $posts->each->touch());   // triggers the saving hook
```

---

## Content Security Policy

```php
// app/Http/Middleware/ContentSecurityPolicy.php — XSS-110 to XSS-118
class ContentSecurityPolicy
{
    public function handle(Request $request, Closure $next): Response
    {
        $nonce = base64_encode(random_bytes(16));      // XSS-113 — fresh per response
        View::share('cspNonce', $nonce);
        $request->attributes->set('csp_nonce', $nonce);

        $response = $next($request);

        if (! str_contains($response->headers->get('Content-Type', ''), 'text/html')) {
            return $response;
        }

        $policy = implode('; ', [
            "default-src 'none'",
            "script-src 'self' 'nonce-{$nonce}' 'strict-dynamic'",     // XSS-111
            "style-src 'self' 'nonce-{$nonce}'",
            "img-src 'self' data: https://cdn.example.com",
            "font-src 'self'",
            "connect-src 'self'",
            "form-action 'self'",
            "frame-ancestors 'none'",                                  // XSS-130
            "base-uri 'none'",                                         // XSS-112
            "object-src 'none'",
            'upgrade-insecure-requests',
            'report-uri /csp-report',
        ]);

        $response->headers->set('Content-Security-Policy', $policy);
        $response->headers->set('Cache-Control', 'no-store', replace: false);   // XSS-118

        return $response;
    }
}
```

```blade
<script nonce="{{ $cspNonce }}" src="{{ Vite::asset('resources/js/app.js') }}"></script>
```

With Vite:

```php
// AppServiceProvider — Laravel injects the nonce into generated tags
Vite::useCspNonce($nonce);
```

### Violation reports

```php
// routes/web.php — XSS-115
Route::post('/csp-report', function (Request $request) {
    $report = $request->json('csp-report', []);

    Log::channel('security')->info('csp.violation', [
        'event'              => 'csp.violation',
        'blocked_uri'        => Str::limit($report['blocked-uri'] ?? '', 200),
        'violated_directive' => $report['violated-directive'] ?? null,
        'document_uri'       => Str::limit($report['document-uri'] ?? '', 200),
    ]);

    return response()->noContent();
})->middleware('throttle:60,1');
```

### Rollout

```php
// XSS-114 — enforce the current policy, report on the next, stricter one
$response->headers->set('Content-Security-Policy', $enforced);
$response->headers->set('Content-Security-Policy-Report-Only', $candidate);
```

---

## DOM sinks

```js
// PROHIBITED — XSS-075
element.innerHTML = userValue;
element.insertAdjacentHTML('beforeend', userValue);
document.write(userValue);

// REQUIRED — XSS-070
element.textContent = userValue;
element.setAttribute('title', userValue);
element.append(document.createTextNode(userValue));
```

```js
// URL sinks — validate the scheme (XSS-071, XSS-078)
function safeHref(value) {
  try {
    const url = new URL(value, window.location.origin);
    return ['https:', 'http:', 'mailto:'].includes(url.protocol) ? url.href : '#';
  } catch {
    return '#';
  }
}
```

```js
// postMessage — always check the origin (XSS-072)
window.addEventListener('message', (event) => {
  if (event.origin !== 'https://app.example.com') return;
  handle(event.data);
});

target.postMessage(payload, 'https://app.example.com');   // never '*'
```

### Trusted Types

```php
// Header — XSS-074
"require-trusted-types-for 'script'; trusted-types default dompurify"
```

```js
// A single vetted policy for the whole application
if (window.trustedTypes?.createPolicy) {
  window.trustedTypes.createPolicy('default', {
    createHTML: (input) => DOMPurify.sanitize(input, { RETURN_TRUSTED_TYPE: false }),
    createScriptURL: (input) => {
      const url = new URL(input, window.location.origin);
      if (url.origin !== window.location.origin) throw new TypeError('blocked script URL');
      return url.href;
    },
    createScript: () => { throw new TypeError('inline script creation is blocked'); },
  });
}
```

### Framework rules

| Framework | Prohibited with untrusted data | Use instead |
|---|---|---|
| Blade | `{!! !!}` | `{{ }}`, or a sanitised value |
| Livewire | `wire:ignore` around raw HTML | Sanitised server-side value |
| Vue | `v-html` | `{{ }}`, `v-text` |
| React | `dangerouslySetInnerHTML` | JSX children |
| Alpine | `x-html` | `x-text` |

---

## CSV and spreadsheet exports

```php
// app/Support/Csv.php — XSS-036
function neutraliseFormula(?string $value): string
{
    $value = (string) $value;

    return preg_match('/^[=+\-@\t\r]/', $value) ? "'".$value : $value;
}
```

```php
// XSS-037 — correct type and disposition
return response()->streamDownload(function () use ($rows) {
    $out = fopen('php://output', 'w');
    fputcsv($out, ['Reference', 'Customer', 'Total']);

    foreach ($rows as $row) {
        fputcsv($out, [
            neutraliseFormula($row->reference),
            neutraliseFormula($row->customer_name),
            $row->total_minor / 100,
        ]);
    }

    fclose($out);
}, 'invoices.csv', [
    'Content-Type'           => 'text/csv; charset=UTF-8',
    'Content-Disposition'    => 'attachment; filename="invoices.csv"',
    'X-Content-Type-Options' => 'nosniff',
]);
```

---

## Other sinks that get missed

```php
// XSS-033 — emails render HTML too
return (new MailMessage)
    ->subject('New comment')
    ->line(e($comment->body));            // escape, or use a Markdown mailable with sanitised input

// PDF renderers execute the HTML you give them
$pdf = Pdf::loadView('invoices.pdf', [
    'notes' => e($invoice->notes),         // escaped before the renderer sees it
])->setOption('isRemoteEnabled', false);   // also prevents SSRF via <img src>
```

---

## Tests

```php
it('escapes user content in HTML output', function () {
    $user = User::factory()->create(['name' => '<script>alert(1)</script>']);

    actingAs($user)->get('/profile')
        ->assertSee('&lt;script&gt;', escape: false)
        ->assertDontSee('<script>alert(1)</script>', escape: false);      // XSS-001
});

it('strips dangerous markup from stored HTML', function (string $payload) {
    $post = Post::factory()->create(['body' => $payload]);

    expect($post->body_sanitised)
        ->not->toContain('<script')
        ->not->toContain('javascript:')
        ->not->toContain('onerror')
        ->not->toContain('<iframe');                                     // XSS-090
})->with([
    '<script>alert(1)</script>',
    '<img src=x onerror=alert(1)>',
    '<a href="javascript:alert(1)">click</a>',
    '<svg><script>alert(1)</script></svg>',
    '<iframe src="https://evil.example.net"></iframe>',
    '<div style="background:url(javascript:alert(1))">x</div>',
    '<math><mtext><table><mglyph><style><img src=x onerror=alert(1)>',   // mXSS
]);

it('sends a CSP without unsafe-inline', function () {
    $csp = get('/')->headers->get('Content-Security-Policy');

    expect($csp)
        ->toContain("default-src 'none'")
        ->toContain("frame-ancestors 'none'")
        ->toContain("base-uri 'none'")
        ->not->toContain('unsafe-inline')
        ->not->toContain('unsafe-eval');                                 // XSS-116
});

it('issues a unique nonce per response', function () {
    $extract = fn ($response) => Str::match("/'nonce-([^']+)'/", $response->headers->get('Content-Security-Policy'));

    expect($extract(get('/')))->not->toBe($extract(get('/')));           // XSS-113
});

it('neutralises formulas in exports', function () {
    Invoice::factory()->create(['reference' => '=cmd|calc']);

    $csv = actingAs(User::factory()->withPermission('invoice.read')->create())
        ->get('/invoices/export')->streamedContent();

    expect($csv)->toContain("'=cmd|calc");                               // XSS-036
});

it('serves uploaded HTML as an attachment', function () {
    $doc = Document::factory()->create(['mime' => 'text/html', 'original_name' => 'evil.html']);

    actingAs($doc->uploader)->get("/documents/{$doc->public_id}/download")
        ->assertHeader('Content-Disposition', 'attachment; filename="evil.html"')
        ->assertHeader('X-Content-Type-Options', 'nosniff');             // XSS-008
});
```

---

## Static analysis

```bash
# Flag raw output directives for review (XSS-010)
grep -rn '{!!' resources/views/ && echo 'Review each raw echo above'

# Client-side sinks (XSS-075)
semgrep --config p/xss --config p/javascript --error resources/js/
```

Related: [SECURITY-HEADERS.md](../SECURITY-HEADERS.md) · [FILE-UPLOADS.md](../FILE-UPLOADS.md) · [examples/security-headers.md](security-headers.md)
