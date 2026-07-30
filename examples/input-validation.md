# Input Validation — Examples

<!-- nav:start -->
[Home](../README.md) › Examples › **Input validation** · [Standard →](../INPUT-VALIDATION.md)

<details>
<summary>All documents</summary>

<br>

**Examples** — [Authentication](authentication.md) · [Authorization](authorization.md) · [Sessions](session-management.md) · [Passwords](password-policy.md) · **Input validation** · [Injection](injection.md) · [XSS](xss.md) · [CSRF](csrf.md) · [SSRF](ssrf.md) · [File uploads](file-uploads.md) · [API security](api-security.md) · [Error handling](error-handling.md) · [Cryptography](encryption.md) · [Secrets](secrets-management.md) · [Database](database.md) · [Security headers](security-headers.md) · [CORS](cors.md) · [Deployment](deployment.md) · [Logging](logging.md) · [Dependencies](dependency-management.md)

**Foundations** — [Standard](../SECURITY-STANDARD.md) · [Checklist](../SECURITY-CHECKLIST.md) · [Lifecycle](../SDLC.md) · [Code review](../CODE-REVIEW.md) · [Release gate](../PRODUCTION-READINESS.md) · [Compliance](../COMPLIANCE.md) · [Glossary](../GLOSSARY.md)

**Identity and access** — [Authentication](../AUTHENTICATION.md) · [Authorization](../AUTHORIZATION.md) · [Sessions](../SESSION-MANAGEMENT.md) · [Passwords](../PASSWORD-POLICY.md)

**Application security** — [Input validation](../INPUT-VALIDATION.md) · [Injection](../INJECTION.md) · [XSS](../XSS.md) · [CSRF](../CSRF.md) · [SSRF](../SSRF.md) · [File uploads](../FILE-UPLOADS.md) · [API security](../API-SECURITY.md) · [Error handling](../ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](../ENCRYPTION.md) · [Secrets](../SECRETS-MANAGEMENT.md) · [Database](../DATABASE.md) · [Privacy](../PRIVACY.md)

**Platform and operations** — [Security headers](../SECURITY-HEADERS.md) · [CORS](../CORS.md) · [Deployment](../DEPLOYMENT.md) · [Logging](../LOGGING.md) · [Monitoring](../MONITORING.md) · [Incident response](../INCIDENT-RESPONSE.md) · [Dependencies](../DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](../OWASP-TOP10.md) · [CWE mapping](../CWE-MAPPING.md)

**Project** — [Contributing](../CONTRIBUTING.md) · [Security policy](../SECURITY.md)

</details>
<!-- nav:end -->

Implementation patterns for [INPUT-VALIDATION.md](../INPUT-VALIDATION.md).

---

## Form requests as the validation boundary

```php
// app/Http/Requests/CreateInvoiceRequest.php
class CreateInvoiceRequest extends FormRequest
{
    public function rules(): array
    {
        return [
            'reference'   => ['required', 'string', 'max:64', 'regex:/^[A-Za-z0-9\-]+$/'],  // VAL-035
            'currency'    => ['required', Rule::in(['SAR', 'USD', 'EUR'])],                 // VAL-002
            'due_at'      => ['required', 'date_format:Y-m-d', 'after:today', 'before:+2 years'],
            'customer_id' => ['required', 'ulid', Rule::exists('customers', 'public_id')
                                  ->where('tenant_id', $this->user()->tenant_id)],          // VAL-073
            'lines'                => ['required', 'array', 'min:1', 'max:200'],            // VAL-111
            'lines.*.sku'          => ['required', 'string', 'max:32'],
            'lines.*.qty'          => ['required', 'integer', 'min:1', 'max:1000'],         // VAL-032
            'lines.*.discount_pct' => ['nullable', 'integer', 'between:0,50'],
            // Prices are resolved server-side — VAL-072
        ];
    }

    protected function prepareForValidation(): void
    {
        $this->merge([
            'reference' => trim(Normalizer::normalize((string) $this->input('reference'), Normalizer::FORM_KC)),
        ]);                                                                                  // VAL-050, VAL-051
    }

    public function messages(): array
    {
        return [
            'reference.regex' => 'Use letters, numbers, and hyphens only.',                  // VAL-172
        ];
    }
}
```

```php
// Controller — never touch $request->all() again
public function store(CreateInvoiceRequest $request): JsonResponse
{
    $invoice = app(CreateInvoice::class)->handle(
        $request->user(),
        $request->safe()->except('lines'),      // VAL-092
        $request->safe()->collect('lines'),
    );

    return InvoiceResource::make($invoice)->response()->setStatusCode(201);
}
```

---

## Closed schemas

```php
// app/Providers/AppServiceProvider.php
Validator::excludeUnvalidatedArrayKeys();                    // VAL-031

// Surface silent model mistakes in development, and never mass-assign blindly
Model::preventSilentlyDiscardingAttributes(! app()->isProduction());
Model::preventAccessingMissingAttributes(! app()->isProduction());
Model::preventLazyLoading(! app()->isProduction());
```

Reject unknown keys explicitly where the API contract is strict:

```php
// app/Http/Middleware/RejectUnknownFields.php — VAL-031
public function handle(Request $request, Closure $next, string $requestClass): Response
{
    $allowed = array_keys(app($requestClass)->rules());
    $unknown = array_diff(array_keys($request->all()), $this->rootKeys($allowed));

    if ($unknown !== []) {
        return response()->json([
            'error'  => 'validation_failed',
            'errors' => ['_' => ['Unknown fields: '.implode(', ', $unknown)]],
        ], 422);
    }

    return $next($request);
}
```

---

## Mass assignment

```php
// PROHIBITED — VAL-095
User::create($request->all());
$user->fill($request->all())->save();

// REQUIRED — an explicit, validated field set (VAL-090)
$user->fill($request->safe()->only(['name', 'email']))->save();
```

```php
// app/Models/User.php — VAL-091
class User extends Authenticatable
{
    protected $fillable = ['name', 'email'];      // never is_admin, tenant_id, status, email_verified_at

    protected $hidden   = ['password', 'remember_token', 'mfa_secret'];
}
```

```php
// Privileged fields require a privileged principal — VAL-093
protected function passedValidation(): void
{
    if (! $this->user()->can('user.suspend')) {
        $this->offsetUnset('status');
    }
}
```

---

## Server-authoritative values

```php
// app/Actions/CreateInvoice.php — VAL-072, VAL-075
public function handle(User $actor, array $attributes, Collection $lines): Invoice
{
    $products = Product::query()
        ->where('tenant_id', $actor->tenant_id)
        ->whereIn('sku', $lines->pluck('sku'))
        ->get()
        ->keyBy('sku');

    abort_if($products->count() !== $lines->pluck('sku')->unique()->count(), 422);

    $resolved = $lines->map(function (array $line) use ($products, $actor) {
        $product = $products[$line['sku']];

        return [
            'sku'              => $product->sku,
            'qty'              => $line['qty'],
            'unit_price_minor' => $product->price_minor,                     // from the catalogue
            'discount_pct'     => $this->allowedDiscount($actor, $line['discount_pct'] ?? 0),
        ];
    });

    return DB::transaction(fn () => Invoice::create([
        ...$attributes,
        'tenant_id'   => $actor->tenant_id,
        'total_minor' => $this->total($resolved),                            // computed, never sent
        'status'      => InvoiceStatus::Draft,
    ])->tap(fn (Invoice $i) => $i->lines()->createMany($resolved->all())));
}

private function allowedDiscount(User $actor, int $requested): int
{
    $ceiling = $actor->can('invoice.discount.extended') ? 50 : 10;           // VAL-074

    return min($requested, $ceiling);
}
```

---

## State transitions

```php
// app/Enums/InvoiceStatus.php — VAL-071
enum InvoiceStatus: string
{
    case Draft = 'draft';
    case Sent = 'sent';
    case Paid = 'paid';
    case Void = 'void';

    /** @return array<int,self> */
    public function allowedTransitions(): array
    {
        return match ($this) {
            self::Draft => [self::Sent, self::Void],
            self::Sent  => [self::Paid, self::Void],
            self::Paid, self::Void => [],
        };
    }

    public function canTransitionTo(self $target): bool
    {
        return in_array($target, $this->allowedTransitions(), true);
    }
}
```

```php
public function transition(Invoice $invoice, InvoiceStatus $target): void
{
    abort_unless($invoice->status->canTransitionTo($target), 422, 'Invalid status transition.');

    $invoice->update(['status' => $target]);
}
```

---

## Canonicalisation and paths

```php
// VAL-054 — resolve, then confirm containment
function resolveWithinBase(string $base, string $candidate): string
{
    $baseReal = realpath($base) ?: throw new RuntimeException('base_missing');
    $target   = realpath($baseReal.DIRECTORY_SEPARATOR.$candidate);

    if ($target === false || ! str_starts_with($target, $baseReal.DIRECTORY_SEPARATOR)) {
        throw new DomainException('path_outside_base');
    }

    return $target;
}
```

```php
// VAL-053, VAL-055 — reject control and bidirectional characters in identifiers
Validator::extend('printable', function ($attribute, $value) {
    return is_string($value)
        && ! preg_match('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F\x{202A}-\x{202E}\x{2066}-\x{2069}]/u', $value);
});
```

---

## Safe regular expressions

```php
// PROHIBITED — nested quantifier, catastrophic backtracking (VAL-037)
'/^(\w+\s?)+$/'

// REQUIRED — anchored, bounded, linear (VAL-035)
'/^[\w]{1,64}(?:\s[\w]{1,64}){0,9}$/'
```

```bash
# CI gate — flag unanchored or nested-quantifier patterns (VAL-035, VAL-036)
grep -rnE "preg_match\(['\"]/[^^]" app/ --include='*.php' && echo 'Unanchored pattern found' && exit 1
grep -rnE "\([^)]*[+*]\)[+*]" app/ --include='*.php' && echo 'Nested quantifier found' && exit 1
```

PHP's PCRE backtrack limit is a backstop, not a control — set it explicitly:

```ini
pcre.backtrack_limit = 100000
pcre.jit             = 1
```

---

## Size and resource limits

```php
// bootstrap/app.php — VAL-110
$middleware->append(ValidatePayloadSize::class);
```

```php
class ValidatePayloadSize
{
    public function handle(Request $request, Closure $next, int $maxKb = 1024): Response
    {
        if ((int) $request->header('Content-Length') > $maxKb * 1024) {
            return response()->json(['error' => 'payload_too_large'], 413);   // VAL-170
        }

        return $next($request);
    }
}
```

```php
// VAL-111 — bound JSON nesting depth before decoding
$decoded = json_decode($raw, associative: true, depth: 20, flags: JSON_THROW_ON_ERROR);
```

```php
// VAL-112 — decompression ratio guard
function safeGunzip(string $compressed, int $maxBytes = 50_000_000, int $maxRatio = 100): string
{
    $out = @gzdecode($compressed);

    if ($out === false) {
        throw new DomainException('invalid_archive');
    }

    if (strlen($out) > $maxBytes || strlen($out) / max(strlen($compressed), 1) > $maxRatio) {
        throw new DomainException('decompression_limit_exceeded');
    }

    return $out;
}
```

Matching limits at the proxy and runtime are in [examples/deployment.md](deployment.md).

---

## Deserialisation

```php
// PROHIBITED — VAL-135
$data = unserialize($request->input('payload'));

// REQUIRED — data-only format, schema-validated (VAL-130, VAL-131)
$data = json_decode($request->getContent(), true, 20, JSON_THROW_ON_ERROR);
$validated = Validator::make($data, WebhookPayload::rules())->validate();
```

If a legacy integration forces PHP serialisation, restrict the classes that may be instantiated (`VAL-136`):

```php
$data = unserialize($payload, ['allowed_classes' => false]);
```

XML parsing (`VAL-133`) is covered in [examples/ssrf.md](ssrf.md#xml-parsing).

---

## Validation error responses

```php
// bootstrap/app.php — VAL-170, VAL-171
$exceptions->render(function (ValidationException $e, Request $request) {
    if (! $request->expectsJson()) {
        return null;
    }

    return response()->json([
        'error'          => 'validation_failed',
        'message'        => 'The request could not be processed.',
        'correlation_id' => $request->header('X-Request-Id'),
        'errors'         => $e->errors(),        // all fields at once — VAL-171
    ], 422);
});
```

---

## Tests

```php
it('rejects unknown fields', function () {
    actingAs(User::factory()->create())
        ->postJson('/api/v1/invoices', [...validPayload(), 'total_minor' => 1])
        ->assertStatus(422);                                    // VAL-031
});

it('ignores a client-supplied price', function () {
    $product = Product::factory()->create(['price_minor' => 5000]);

    actingAs($user = User::factory()->withPermission('invoice.create')->create())
        ->postJson('/api/v1/invoices', [
            ...validPayload(),
            'lines' => [['sku' => $product->sku, 'qty' => 1, 'unit_price_minor' => 1]],
        ])->assertCreated();

    expect(Invoice::latest('id')->first()->total_minor)->toBe(5000);   // VAL-072
});

it('rejects an oversized payload', function () {
    actingAs(User::factory()->create())
        ->postJson('/api/v1/invoices', ['notes' => str_repeat('a', 2_000_000)])
        ->assertStatus(413);                                    // VAL-110
});

it('rejects a deeply nested payload', function () {
    $deep = array_reduce(range(1, 40), fn ($carry) => ['child' => $carry], ['leaf' => true]);

    actingAs(User::factory()->create())
        ->postJson('/api/v1/invoices', $deep)
        ->assertStatus(422);                                    // VAL-111
});

it('rejects traversal payloads', function (string $payload) {
    actingAs(User::factory()->create())
        ->getJson("/api/v1/documents/{$payload}")
        ->assertNotFound();
})->with([
    '../../etc/passwd',
    '%2e%2e%2f%2e%2e%2fetc%2fpasswd',
    '..%252f..%252fetc%252fpasswd',
    '..\\..\\windows\\win.ini',
]);                                                             // VAL-054

it('rejects a status transition that is not allowed', function () {
    $invoice = Invoice::factory()->paid()->create();

    actingAs(User::factory()->withPermission('invoice.update')->create())
        ->patchJson("/api/v1/invoices/{$invoice->public_id}", ['status' => 'draft'])
        ->assertStatus(422);                                    // VAL-071
});
```

Related: [INJECTION.md](../INJECTION.md) · [FILE-UPLOADS.md](../FILE-UPLOADS.md) · [examples/injection.md](injection.md)
