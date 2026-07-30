# Authorization — Examples

<!-- nav:start -->
[Home](../README.md) › Examples › **Authorization** · [Standard →](../AUTHORIZATION.md)

<details>
<summary>All documents</summary>

<br>

**Examples** — [Authentication](authentication.md) · **Authorization** · [Sessions](session-management.md) · [Passwords](password-policy.md) · [Input validation](input-validation.md) · [Injection](injection.md) · [XSS](xss.md) · [CSRF](csrf.md) · [SSRF](ssrf.md) · [File uploads](file-uploads.md) · [API security](api-security.md) · [Error handling](error-handling.md) · [Cryptography](encryption.md) · [Secrets](secrets-management.md) · [Database](database.md) · [Security headers](security-headers.md) · [CORS](cors.md) · [Deployment](deployment.md) · [Logging](logging.md) · [Dependencies](dependency-management.md)

**Foundations** — [Standard](../SECURITY-STANDARD.md) · [Checklist](../SECURITY-CHECKLIST.md) · [Lifecycle](../SDLC.md) · [Code review](../CODE-REVIEW.md) · [Release gate](../PRODUCTION-READINESS.md) · [Compliance](../COMPLIANCE.md) · [Glossary](../GLOSSARY.md)

**Identity and access** — [Authentication](../AUTHENTICATION.md) · [Authorization](../AUTHORIZATION.md) · [Sessions](../SESSION-MANAGEMENT.md) · [Passwords](../PASSWORD-POLICY.md)

**Application security** — [Input validation](../INPUT-VALIDATION.md) · [Injection](../INJECTION.md) · [XSS](../XSS.md) · [CSRF](../CSRF.md) · [SSRF](../SSRF.md) · [File uploads](../FILE-UPLOADS.md) · [API security](../API-SECURITY.md) · [Error handling](../ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](../ENCRYPTION.md) · [Secrets](../SECRETS-MANAGEMENT.md) · [Database](../DATABASE.md) · [Privacy](../PRIVACY.md)

**Platform and operations** — [Security headers](../SECURITY-HEADERS.md) · [CORS](../CORS.md) · [Deployment](../DEPLOYMENT.md) · [Logging](../LOGGING.md) · [Monitoring](../MONITORING.md) · [Incident response](../INCIDENT-RESPONSE.md) · [Dependencies](../DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](../OWASP-TOP10.md) · [CWE mapping](../CWE-MAPPING.md)

**Project** — [Contributing](../CONTRIBUTING.md) · [Security policy](../SECURITY.md)

</details>
<!-- nav:end -->

Implementation patterns for [AUTHORIZATION.md](../AUTHORIZATION.md).

---

## Permissions, not roles

```php
// database/seeders/PermissionSeeder.php — AUTHZ-022, the catalogue lives in version control
$permissions = [
    'invoice.read', 'invoice.read.all', 'invoice.create', 'invoice.update', 'invoice.delete',
    'user.read', 'user.read.email', 'user.suspend', 'user.impersonate',
    'settings.billing.update',
];

foreach ($permissions as $name) {
    Permission::firstOrCreate(['name' => $name]);
}

Role::firstOrCreate(['name' => 'member'])->syncPermissions(['invoice.read', 'invoice.create']);
Role::firstOrCreate(['name' => 'manager'])->syncPermissions([
    'invoice.read', 'invoice.create', 'invoice.update', 'user.read',
]);
```

```php
// PROHIBITED — AUTHZ-021
if ($user->hasRole('admin')) { /* ... */ }

// REQUIRED
if ($user->can('user.suspend')) { /* ... */ }
```

Enforce it with a lint rule so it cannot creep back in:

```bash
# CI check — AUTHZ-021
! grep -rn "hasRole(\|->role ===" app/ --include='*.php' \
  || { echo 'Role checks in business logic are prohibited; check permissions.'; exit 1; }
```

---

## Policies

```php
// app/Policies/InvoicePolicy.php
class InvoicePolicy
{
    public function viewAny(User $user): bool
    {
        return $user->can('invoice.read');
    }

    public function view(User $user, Invoice $invoice): bool
    {
        return $user->tenant_id === $invoice->tenant_id          // AUTHZ-041
            && $user->can('invoice.read');
    }

    public function update(User $user, Invoice $invoice): bool
    {
        return $user->tenant_id === $invoice->tenant_id
            && $user->can('invoice.update')
            && $invoice->status === InvoiceStatus::Draft;        // VAL-071
    }

    public function delete(User $user, Invoice $invoice): bool
    {
        return $user->tenant_id === $invoice->tenant_id
            && $user->can('invoice.delete')
            && $invoice->status !== InvoiceStatus::Paid;
    }
}
```

```php
// AppServiceProvider — deny by default (AUTHZ-001)
Gate::before(function (User $user, string $ability) {
    return null;    // no implicit super-user bypass
});

Gate::after(function () {
    return null;    // never turn an undecided gate into an allow
});
```

```php
// Controller — authorise the specific object (AUTHZ-003)
public function update(UpdateInvoiceRequest $request, Invoice $invoice): JsonResponse
{
    $this->authorize('update', $invoice);

    $invoice->update($request->validated());        // VAL-090 via FormRequest

    return InvoiceResource::make($invoice)->response();
}
```

Fail closed on missing policies:

```php
// Reject any model reaching a gate with no registered policy
Gate::guessPolicyNamesUsing(fn (string $modelClass) => throw new LogicException(
    "No policy registered for {$modelClass}"
));
```

---

## Object-level scoping (IDOR prevention)

```php
// PROHIBITED — fetch, then hope someone checks (AUTHZ-045)
$invoice = Invoice::find($request->id);
if ($invoice->tenant_id !== auth()->user()->tenant_id) abort(403);

// REQUIRED — unauthorised objects are unreachable (AUTHZ-040)
$invoice = Invoice::query()
    ->where('tenant_id', $request->user()->tenant_id)
    ->where('public_id', $request->route('invoice'))
    ->firstOrFail();                                 // 404, not 403 — AUTHZ-007
```

### Batch operations

```php
// AUTHZ-042 — every element authorised individually
public function bulkDelete(BulkDeleteRequest $request): JsonResponse
{
    $ids = $request->collect('ids');                 // validated: array, max 200

    $invoices = Invoice::query()
        ->where('tenant_id', $request->user()->tenant_id)
        ->whereIn('public_id', $ids)
        ->get();

    abort_if($invoices->count() !== $ids->count(), 404);       // no partial silent success

    $invoices->each(fn (Invoice $i) => $this->authorize('delete', $i));
    $invoices->each->delete();

    return response()->json(['deleted' => $invoices->count()]);
}
```

---

## Tenant isolation

```php
// app/Models/Scopes/TenantScope.php — AUTHZ-044, AUTHZ-061
class TenantScope implements Scope
{
    public function apply(Builder $builder, Model $model): void
    {
        $tenantId = app(TenantContext::class)->id();

        if ($tenantId === null) {
            $builder->whereRaw('1 = 0');             // STD-004 — fail closed
            return;
        }

        $builder->where($model->qualifyColumn('tenant_id'), $tenantId);
    }
}
```

```php
// app/Models/Concerns/BelongsToTenant.php
trait BelongsToTenant
{
    protected static function bootBelongsToTenant(): void
    {
        static::addGlobalScope(new TenantScope);

        static::creating(function (Model $model) {
            $model->tenant_id ??= app(TenantContext::class)->id();   // AUTHZ-060
        });
    }
}
```

```php
// app/Http/Middleware/ResolveTenant.php — derived from the principal, never the request
public function handle(Request $request, Closure $next): Response
{
    if ($user = $request->user()) {
        app(TenantContext::class)->set($user->tenant_id);            // AUTHZ-060
    }

    return $next($request);
}
```

Background jobs must carry the tenant explicitly (`AUTHZ-065`, `AUTHZ-180`):

```php
class GenerateMonthlyStatements implements ShouldQueue
{
    public function __construct(public string $tenantId, public string $actorId) {}

    public function handle(): void
    {
        app(TenantContext::class)->set($this->tenantId);   // never ambient

        $actor = User::withoutGlobalScopes()->findOrFail($this->actorId);
        abort_unless($actor->can('invoice.read.all'), 403);

        Invoice::query()->each(fn (Invoice $i) => $this->render($i));
    }
}
```

Database-level enforcement is in [examples/database.md](database.md) (row-level security).

---

## Field-level authorization

```php
// app/Http/Resources/UserResource.php — AUTHZ-162, API-240
public function toArray(Request $request): array
{
    $viewer = $request->user();

    return [
        'id'         => $this->public_id,
        'name'       => $this->name,
        'created_at' => $this->created_at,
        'email'      => $this->when($viewer?->can('user.read.email'), $this->email),
        'roles'      => $this->when($viewer?->can('user.read.roles'),
                            fn () => $this->roles->pluck('name')),
        // internal_notes, tenant_id, password, is_admin deliberately absent
    ];
}
```

```php
// Input side — the writable field set varies by privilege (AUTHZ-163, VAL-093)
public function rules(): array
{
    $rules = [
        'name'  => ['sometimes', 'string', 'max:120'],
        'email' => ['sometimes', 'email:rfc', 'max:254'],
    ];

    if ($this->user()->can('user.suspend')) {
        $rules['status'] = ['sometimes', Rule::enum(UserStatus::class)];
    }

    return $rules;
}
```

---

## Administrative separation

```php
// routes/admin.php — AUTHZ-100 to AUTHZ-106
Route::domain(config('app.admin_domain'))
    ->middleware(['auth', 'mfa.required', 'admin.network', 'admin.idle:15'])
    ->group(function () {
        Route::post('/users/{user}/suspend', [AdminUserController::class, 'suspend'])
            ->middleware('password.confirm');                     // AUTHZ-103
    });
```

```php
// app/Http/Middleware/RequireMfa.php — AUTHZ-101
public function handle(Request $request, Closure $next): Response
{
    abort_unless($request->user()?->hasMfaEnabled(), 403, 'MFA is required for this area.');
    abort_unless($request->session()->get('mfa.verified_at') >= now()->subMinutes(15)->timestamp, 403);

    return $next($request);
}
```

```php
// app/Http/Middleware/AdminNetwork.php — AUTHZ-102
public function handle(Request $request, Closure $next): Response
{
    $allowed = config('security.admin_cidrs', []);

    abort_unless(
        collect($allowed)->contains(fn ($cidr) => IpUtils::checkIp($request->ip(), $cidr)),
        404                                                       // do not confirm the area exists
    );

    return $next($request);
}
```

Audit every administrative action (`AUTHZ-104`):

```php
// app/Listeners/RecordAdminAction.php
public function handle(AdminActionPerformed $event): void
{
    AuditLog::create([
        'actor_id'       => $event->actor->id,
        'action'         => $event->action,
        'target_type'    => $event->target::class,
        'target_id'      => $event->target->getKey(),
        'changes'        => Arr::except($event->changes, config('security.redacted_fields')),
        'justification'  => $event->justification,
        'ip'             => request()->ip(),
        'correlation_id' => request()->header('X-Request-Id'),
    ]);

    Log::channel('security')->info('admin.action', [
        'event' => 'admin.action', 'action' => $event->action,
        'actor_id' => $event->actor->id, 'target_id' => $event->target->getKey(),
    ]);
}
```

---

## Impersonation

```php
// AUTHZ-120 to AUTHZ-126
public function start(Request $request, User $target): RedirectResponse
{
    $operator = $request->user();

    abort_unless($operator->can('user.impersonate'), 403);
    abort_if($target->isAtLeastAsPrivilegedAs($operator), 403);         // AUTHZ-124

    $request->validate(['justification' => ['required', 'string', 'min:10', 'max:500']]);

    $request->session()->put('impersonation', [
        'operator_id'   => $operator->id,
        'started_at'    => now()->timestamp,
        'expires_at'    => now()->addMinutes(30)->timestamp,            // AUTHZ-123
        'justification' => $request->string('justification'),
    ]);

    Auth::login($target);
    $request->session()->regenerate();                                  // SESS-041

    Log::channel('security')->warning('admin.impersonation.started', [
        'event' => 'admin.impersonation.started',
        'actor_id' => $operator->id, 'target_id' => $target->id,
    ]);

    return redirect('/');
}
```

```php
// app/Http/Middleware/ImpersonationGuard.php — AUTHZ-121, AUTHZ-125
public function handle(Request $request, Closure $next): Response
{
    $context = $request->session()->get('impersonation');

    if (! $context) {
        return $next($request);
    }

    if ($context['expires_at'] < now()->timestamp) {
        return $this->end($request);
    }

    // Prohibited actions while impersonating
    if ($request->routeIs('password.*', 'mfa.*', 'billing.*', 'api-keys.*')) {
        abort(403, 'Not available during impersonation.');
    }

    View::share('impersonating', true);          // visible banner in the UI
    Log::withContext(['impersonator_id' => $context['operator_id']]);   // AUTHZ-122

    return $next($request);
}
```

---

## Service accounts

```php
// AUTHZ-140 to AUTHZ-147
Schema::create('service_accounts', function (Blueprint $table) {
    $table->ulid('id')->primary();
    $table->string('name')->unique();
    $table->foreignId('owner_id')->constrained('users');     // AUTHZ-140 — a named owner
    $table->string('purpose');
    $table->string('environment');                            // AUTHZ-141
    $table->json('permissions');
    $table->json('allowed_cidrs')->nullable();                // AUTHZ-143
    $table->timestamp('last_used_at')->nullable();
    $table->timestamp('expires_at');
    $table->timestamps();
});
```

```php
// Disable accounts unused for 90 days (AUTHZ-145)
ServiceAccount::query()
    ->where('last_used_at', '<', now()->subDays(90))
    ->orWhereNull('last_used_at')->where('created_at', '<', now()->subDays(90))
    ->each(function (ServiceAccount $account) {
        $account->tokens()->delete();
        $account->owner->notify(new ServiceAccountDisabledNotification($account));
    });
```

---

## Tests

The matrix from [AUTHORIZATION.md](../AUTHORIZATION.md#mandatory-test-matrix), as a reusable dataset:

```php
// tests/Feature/Security/AuthorizationMatrixTest.php
dataset('resources', [
    'invoices'  => ['invoices',  Invoice::class],
    'documents' => ['documents', Document::class],
    'customers' => ['customers', Customer::class],
]);

it('denies unauthenticated access', function (string $path) {
    getJson("/api/v1/{$path}")->assertUnauthorized();
})->with('resources');

it('denies a principal without the permission', function (string $path, string $model) {
    $user   = User::factory()->create();                 // no permissions
    $record = $model::factory()->for($user->tenant)->create();

    actingAs($user)->getJson("/api/v1/{$path}/{$record->public_id}")->assertForbidden();
})->with('resources');

it('hides another tenant\'s record', function (string $path, string $model) {
    $user   = User::factory()->withPermission("{$path}.read")->create();
    $record = $model::factory()->for(Tenant::factory()->create())->create();

    actingAs($user)->getJson("/api/v1/{$path}/{$record->public_id}")->assertNotFound();
})->with('resources');                                   // AUTHZ-063

it('allows the owner', function (string $path, string $model) {
    $user   = User::factory()->withPermission("{$path}.read")->create();
    $record = $model::factory()->for($user->tenant)->create();

    actingAs($user)->getJson("/api/v1/{$path}/{$record->public_id}")->assertOk();
})->with('resources');

it('ignores privileged fields', function () {
    $user = User::factory()->create(['is_admin' => false]);

    actingAs($user)->patchJson('/api/v1/profile', ['name' => 'New', 'is_admin' => true])
        ->assertOk();

    expect($user->fresh()->is_admin)->toBeFalse();       // AUTHZ-163
});

it('scopes a batch operation to the tenant', function () {
    $user   = User::factory()->withPermission('invoice.delete')->create();
    $theirs = Invoice::factory()->for(Tenant::factory()->create())->create();

    actingAs($user)->deleteJson('/api/v1/invoices/bulk', ['ids' => [$theirs->public_id]])
        ->assertNotFound();

    expect($theirs->fresh())->not->toBeNull();           // AUTHZ-042
});
```

---

## Packages

| Need | Package |
|---|---|
| Roles and permissions | `spatie/laravel-permission` |
| Audit trail | `owen-it/laravel-auditing`, or a purpose-built `audit_logs` table |
| CIDR matching | `Symfony\Component\HttpFoundation\IpUtils` (bundled) |

Related: [AUTHENTICATION.md](../AUTHENTICATION.md) · [DATABASE.md](../DATABASE.md) · [examples/database.md](database.md)
