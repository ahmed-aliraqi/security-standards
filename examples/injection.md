# Injection — Examples

<!-- nav:start -->
[Home](../README.md) › Examples › **Injection** · [Standard →](../INJECTION.md)

<details>
<summary>All documents</summary>

<br>

**Examples** — [Authentication](authentication.md) · [Authorization](authorization.md) · [Sessions](session-management.md) · [Passwords](password-policy.md) · [Input validation](input-validation.md) · **Injection** · [XSS](xss.md) · [CSRF](csrf.md) · [SSRF](ssrf.md) · [File uploads](file-uploads.md) · [API security](api-security.md) · [Error handling](error-handling.md) · [Cryptography](encryption.md) · [Secrets](secrets-management.md) · [Database](database.md) · [Security headers](security-headers.md) · [CORS](cors.md) · [Deployment](deployment.md) · [Logging](logging.md) · [Dependencies](dependency-management.md)

**Foundations** — [Standard](../SECURITY-STANDARD.md) · [Checklist](../SECURITY-CHECKLIST.md) · [Lifecycle](../SDLC.md) · [Code review](../CODE-REVIEW.md) · [Release gate](../PRODUCTION-READINESS.md) · [Compliance](../COMPLIANCE.md) · [Glossary](../GLOSSARY.md)

**Identity and access** — [Authentication](../AUTHENTICATION.md) · [Authorization](../AUTHORIZATION.md) · [Sessions](../SESSION-MANAGEMENT.md) · [Passwords](../PASSWORD-POLICY.md)

**Application security** — [Input validation](../INPUT-VALIDATION.md) · [Injection](../INJECTION.md) · [XSS](../XSS.md) · [CSRF](../CSRF.md) · [SSRF](../SSRF.md) · [File uploads](../FILE-UPLOADS.md) · [API security](../API-SECURITY.md) · [Error handling](../ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](../ENCRYPTION.md) · [Secrets](../SECRETS-MANAGEMENT.md) · [Database](../DATABASE.md) · [Privacy](../PRIVACY.md)

**Platform and operations** — [Security headers](../SECURITY-HEADERS.md) · [CORS](../CORS.md) · [Deployment](../DEPLOYMENT.md) · [Logging](../LOGGING.md) · [Monitoring](../MONITORING.md) · [Incident response](../INCIDENT-RESPONSE.md) · [Dependencies](../DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](../OWASP-TOP10.md) · [CWE mapping](../CWE-MAPPING.md)

**Project** — [Contributing](../CONTRIBUTING.md) · [Security policy](../SECURITY.md)

</details>
<!-- nav:end -->

Implementation patterns for [INJECTION.md](../INJECTION.md).

---

## SQL

```php
// PROHIBITED — INJ-026
User::whereRaw("email = '{$request->email}'")->get();
DB::select("SELECT * FROM invoices WHERE tenant_id = {$tenantId}");
DB::table('invoices')->orderByRaw($request->input('sort'))->get();

// REQUIRED — values are bound, never interpolated (INJ-020, INJ-021)
User::where('email', $request->string('email'))->get();
DB::select('SELECT * FROM invoices WHERE tenant_id = ? LIMIT 100', [$tenantId]);
```

### Identifiers that cannot be bound

```php
// INJ-022 — map through a server-side allow list to fixed literals
$sortable = [
    'created' => 'created_at',
    'total'   => 'total_minor',
    'ref'     => 'reference',
];

$column    = $sortable[$request->string('sort')->toString()] ?? 'created_at';
$direction = $request->string('dir')->toString() === 'asc' ? 'asc' : 'desc';

Invoice::query()
    ->orderBy($column, $direction)
    ->limit(min($request->integer('limit', 25), 100))       // INJ-021, API-221
    ->get();
```

### LIKE patterns

```php
// INJ-023 — escape the wildcards and the escape character itself
$term = addcslashes($request->string('q')->toString(), '%_\\');

Invoice::where('reference', 'like', "%{$term}%")->limit(50)->get();
```

For raw SQL, declare the escape character explicitly:

```sql
SELECT * FROM invoices WHERE reference LIKE ? ESCAPE '\';
```

### Dynamic filters

```php
// A filter DSL built from an allow list, never from user-supplied SQL fragments
final class InvoiceFilter
{
    private const FIELDS = [
        'status'   => ['column' => 'status',      'type' => 'enum', 'values' => ['draft','sent','paid','void']],
        'currency' => ['column' => 'currency',    'type' => 'enum', 'values' => ['SAR','USD','EUR']],
        'min'      => ['column' => 'total_minor', 'type' => 'int',  'operator' => '>='],
        'max'      => ['column' => 'total_minor', 'type' => 'int',  'operator' => '<='],
    ];

    public function apply(Builder $query, array $input): Builder
    {
        foreach ($input as $key => $value) {
            $spec = self::FIELDS[$key] ?? null;

            if ($spec === null) {
                continue;                                    // unknown keys are dropped
            }

            match ($spec['type']) {
                'enum' => in_array($value, $spec['values'], true)
                    ? $query->where($spec['column'], $value)   // bound
                    : abort(422, 'Invalid filter value.'),
                'int'  => $query->where($spec['column'], $spec['operator'], (int) $value),
            };
        }

        return $query;
    }
}
```

### Full-text and raw expressions

```php
// Raw expressions are acceptable when no user input reaches the string (INJ-020)
Invoice::selectRaw('date_trunc(?, created_at) AS bucket, sum(total_minor) AS total', ['month'])
    ->where('tenant_id', $tenantId)
    ->groupBy('bucket')
    ->get();
```

```php
// PostgreSQL full-text search with a bound query
DB::select(
    "SELECT id, reference FROM invoices
      WHERE tenant_id = ? AND search_vector @@ websearch_to_tsquery('english', ?)
      LIMIT 50",
    [$tenantId, $request->string('q')]
);
```

### Stored procedures

```sql
-- PROHIBITED — INJ-030: the procedure builds dynamic SQL from its parameter
CREATE FUNCTION find_invoices(sort text) RETURNS SETOF invoices AS $$
BEGIN
    RETURN QUERY EXECUTE 'SELECT * FROM invoices ORDER BY ' || sort;
END;
$$ LANGUAGE plpgsql;

-- REQUIRED — the sort key is mapped inside the procedure
CREATE FUNCTION find_invoices(sort text) RETURNS SETOF invoices AS $$
BEGIN
    RETURN QUERY EXECUTE format(
        'SELECT * FROM invoices ORDER BY %I',
        CASE sort WHEN 'total' THEN 'total_minor' ELSE 'created_at' END
    );
END;
$$ LANGUAGE plpgsql;
```

---

## NoSQL

```php
// PROHIBITED — a body of {"email":"a@b.c","password":{"$ne":null}} authenticates any user
$user = $collection->findOne([
    'email'    => $request->input('email'),
    'password' => $request->input('password'),
]);

// REQUIRED — primitive types enforced before the value reaches the driver (INJ-040)
$email = (string) $request->input('email');

$user = $collection->findOne(['email' => $email]);

if (! $user || ! Hash::check((string) $request->input('password'), $user['password_hash'])) {
    return $this->deny();
}
```

```php
// INJ-041 — reject operator-prefixed keys in any user-derived document
function assertNoOperators(mixed $value): void
{
    if (! is_array($value)) {
        return;
    }

    foreach ($value as $key => $child) {
        if (is_string($key) && str_starts_with($key, '$')) {
            throw new DomainException('operator_injection_rejected');
        }

        assertNoOperators($child);
    }
}
```

Disable server-side JavaScript at the database (`INJ-045`):

```yaml
# mongod.conf
security:
  javascriptEnabled: false
```

---

## OS commands

```php
// PROHIBITED — INJ-066
shell_exec("convert {$file} -resize 100x100 {$out}");
exec("git clone {$url}");

// REQUIRED — executable plus argument array, no shell involved (INJ-061)
$process = new Symfony\Component\Process\Process(
    ['/usr/bin/convert', $file, '-resize', '100x100', $out],
    cwd: $workDir,
    env: [],                       // INJ-064 — minimal environment
    timeout: 10,
);

$process->mustRun();
```

```php
// INJ-063, INJ-067 — user input only ever supplies argument values, validated first
$format = match ($request->string('format')->toString()) {
    'png'   => 'png',
    'jpeg'  => 'jpeg',
    default => abort(422, 'Unsupported format.'),
};

$process = new Process(['/usr/bin/convert', $source, '-strip', "{$format}:{$destination}"]);
```

Pass `--` before user-controlled values so a leading `-` cannot become a flag:

```php
$process = new Process(['/usr/bin/git', 'clone', '--depth', '1', '--', $url, $target], timeout: 30);
```

Remove the dangerous functions entirely where the application never needs them (`INJ-010`):

```ini
; php.ini
disable_functions = exec,passthru,shell_exec,system,proc_open,popen,pcntl_exec,dl
```

---

## LDAP

```php
// PROHIBITED — input "*)(uid=*" returns every entry (INJ-085)
$filter = "(&(objectClass=user)(uid={$username}))";

// REQUIRED — RFC 4515 filter escaping (INJ-080)
$filter = sprintf(
    '(&(objectClass=user)(uid=%s))',
    ldap_escape($username, flags: LDAP_ESCAPE_FILTER)
);

// Distinguished names use a different escaping ruleset (INJ-081)
$dn = sprintf('cn=%s,ou=people,dc=example,dc=com', ldap_escape($commonName, flags: LDAP_ESCAPE_DN));
```

```php
// INJ-082, INJ-083 — bounded search base, least-privileged bind account
$connection = ldap_connect(config('ldap.host'));
ldap_set_option($connection, LDAP_OPT_PROTOCOL_VERSION, 3);
ldap_start_tls($connection);
ldap_bind($connection, config('ldap.bind_dn'), config('ldap.bind_password'));

$result = ldap_search(
    $connection,
    'ou=people,dc=example,dc=com',      // narrow base
    $filter,
    ['uid', 'mail', 'cn'],              // only the attributes needed
    sizelimit: 10,
    timelimit: 5,
);
```

---

## XPath

```php
// PROHIBITED — INJ-103
$nodes = $xpath->query("//user[username='{$username}']");

// REQUIRED — bind the value instead of interpolating it (INJ-100)
$xpath->registerNamespace('php', 'http://php.net/xpath');
$xpath->registerPHPFunctions(['strcmp']);       // explicit allow list, or none at all

$nodes = $xpath->query('//user[username=$name]', contextnode: null, registerNodeNS: false);
```

Where the parser offers no variable binding, restrict the value to an allow list (`INJ-101`) and disable entity resolution (`INJ-102`) — see [examples/ssrf.md](ssrf.md#xml-parsing).

---

## Templates

```php
// PROHIBITED — INJ-124, the template source comes from user input
Blade::render($request->input('template'), ['user' => $user]);

// REQUIRED — user data is context, never source (INJ-121)
return view('emails.notification', [
    'body' => $request->string('body'),      // escaped by Blade at render
]);
```

Where users legitimately supply templates (email campaigns, report layouts), use a sandboxed logic-less engine with an explicit variable allow list (`INJ-122`):

```php
use LightnCandy\LightnCandy;                 // Handlebars — logic-less

$compiled = LightnCandy::compile($userTemplate, [
    'flags'   => LightnCandy::FLAG_ERROR_EXCEPTION | LightnCandy::FLAG_HANDLEBARSJS,
    'helpers' => ['formatDate' => fn ($v) => Carbon::parse($v)->toFormattedDateString()],
]);

$render = LightnCandy::prepare($compiled);

echo $render([                                // INJ-125 — only these values are reachable
    'customer_name' => $customer->name,
    'invoice_total' => $invoice->formatted_total,
]);
```

Never disable auto-escaping globally (`INJ-126`).

---

## Headers, logs, and redirects

```php
// INJ-160 — strip CR/LF before any value reaches a header
function headerSafe(string $value): string
{
    return preg_replace('/[\r\n\x00]/', '', $value) ?? '';
}

return response()->download($path, $name, [
    'Content-Disposition' => 'attachment; filename="'.headerSafe($safeName).'"',
]);
```

```php
// INJ-162 — untrusted values are discrete log fields, never message text
Log::info('upload received', [
    'event'         => 'upload.received',
    'original_name' => Str::limit(headerSafe($file->getClientOriginalName()), 200),
]);
```

```php
// INJ-180 to INJ-184 — redirect targets from an allow list
function safeRedirectTarget(?string $target): string
{
    if ($target === null || str_starts_with($target, '//') || str_contains($target, '\\')) {
        return '/';
    }

    $parsed = parse_url($target);

    // Relative paths only, or an exactly matched registered origin
    if (isset($parsed['scheme']) || isset($parsed['host'])) {
        $origin = ($parsed['scheme'] ?? '').'://'.($parsed['host'] ?? '');

        return in_array($origin, config('security.allowed_redirect_origins'), true)
            ? $target
            : '/';
    }

    return '/'.ltrim($target, '/');
}
```

---

## Tests

```php
it('rejects SQL injection payloads in every filterable parameter', function (string $payload) {
    $user = User::factory()->withPermission('invoice.read')->create();

    actingAs($user)->getJson("/api/v1/invoices?sort={$payload}&dir={$payload}&q={$payload}")
        ->assertOk();                       // falls back to defaults, never errors or leaks

    expect(DB::table('invoices')->count())->toBeGreaterThanOrEqual(0);   // schema intact
})->with([
    "created_at; DROP TABLE invoices--",
    "1' OR '1'='1",
    "' UNION SELECT null,version()--",
    "created_at/**/DESC",
]);

it('rejects operator injection in a document query', function () {
    postJson('/login', ['email' => 'a@example.com', 'password' => ['$ne' => null]])
        ->assertStatus(422);                                            // INJ-040
});

it('does not execute shell metacharacters in a filename', function () {
    Process::fake();

    app(ConvertImage::class)->handle('photo; rm -rf /.png', 'out.png');

    Process::assertRan(fn ($process) =>
        is_array($process->command) && ! str_contains(implode(' ', $process->command), 'rm -rf')
    );                                                                  // INJ-061
});

it('strips CRLF from a downloaded filename', function () {
    $doc = Document::factory()->create(['original_name' => "report\r\nSet-Cookie: a=b.pdf"]);

    $response = actingAs($doc->uploader)->get("/documents/{$doc->public_id}/download");

    expect($response->headers->get('Content-Disposition'))
        ->not->toContain("\r")->not->toContain("\n");                   // INJ-160
});

it('refuses to redirect to an external origin', function () {
    actingAs(User::factory()->create())
        ->get('/dashboard?redirect=https://evil.example.net/phish')
        ->assertRedirectContains('/');                                  // INJ-183
})->with(['https://evil.example.net', '//evil.example.net', '/\\evil.example.net', 'javascript:alert(1)']);
```

---

## Static analysis

```bash
# Taint analysis catches interpolation into query APIs (INJ-020)
vendor/bin/psalm --taint-analysis

# Pattern rules for the obvious cases
semgrep --config p/php --config p/sql-injection --error .

# Repository grep as a cheap backstop
grep -rnE '(whereRaw|selectRaw|orderByRaw|DB::(raw|statement|select))\(.*\$' app/ --include='*.php'
```

Related: [INPUT-VALIDATION.md](../INPUT-VALIDATION.md) · [DATABASE.md](../DATABASE.md) · [examples/database.md](database.md)
