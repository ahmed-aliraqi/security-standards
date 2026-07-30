# Cryptography — Examples

<!-- nav:start -->
[Home](../README.md) › Examples › **Cryptography** · [Standard →](../ENCRYPTION.md)

<details>
<summary>All documents</summary>

<br>

**Examples** — [Authentication](authentication.md) · [Authorization](authorization.md) · [Sessions](session-management.md) · [Passwords](password-policy.md) · [Input validation](input-validation.md) · [Injection](injection.md) · [XSS](xss.md) · [CSRF](csrf.md) · [SSRF](ssrf.md) · [File uploads](file-uploads.md) · [API security](api-security.md) · [Error handling](error-handling.md) · **Cryptography** · [Secrets](secrets-management.md) · [Database](database.md) · [Security headers](security-headers.md) · [CORS](cors.md) · [Deployment](deployment.md) · [Logging](logging.md) · [Dependencies](dependency-management.md)

**Foundations** — [Standard](../SECURITY-STANDARD.md) · [Checklist](../SECURITY-CHECKLIST.md) · [Lifecycle](../SDLC.md) · [Code review](../CODE-REVIEW.md) · [Release gate](../PRODUCTION-READINESS.md) · [Compliance](../COMPLIANCE.md) · [Glossary](../GLOSSARY.md)

**Identity and access** — [Authentication](../AUTHENTICATION.md) · [Authorization](../AUTHORIZATION.md) · [Sessions](../SESSION-MANAGEMENT.md) · [Passwords](../PASSWORD-POLICY.md)

**Application security** — [Input validation](../INPUT-VALIDATION.md) · [Injection](../INJECTION.md) · [XSS](../XSS.md) · [CSRF](../CSRF.md) · [SSRF](../SSRF.md) · [File uploads](../FILE-UPLOADS.md) · [API security](../API-SECURITY.md) · [Error handling](../ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](../ENCRYPTION.md) · [Secrets](../SECRETS-MANAGEMENT.md) · [Database](../DATABASE.md) · [Privacy](../PRIVACY.md)

**Platform and operations** — [Security headers](../SECURITY-HEADERS.md) · [CORS](../CORS.md) · [Deployment](../DEPLOYMENT.md) · [Logging](../LOGGING.md) · [Monitoring](../MONITORING.md) · [Incident response](../INCIDENT-RESPONSE.md) · [Dependencies](../DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](../OWASP-TOP10.md) · [CWE mapping](../CWE-MAPPING.md)

**Project** — [Contributing](../CONTRIBUTING.md) · [Security policy](../SECURITY.md)

</details>
<!-- nav:end -->

Implementation patterns for [ENCRYPTION.md](../ENCRYPTION.md).

---

## Application key

```dotenv
# Generated with: php artisan key:generate --show
# Stored in the secret store, injected at runtime — CRY-091
APP_KEY=base64:...
APP_PREVIOUS_KEYS=base64:...      # decrypt-only during rotation — CRY-111
```

Laravel's `Crypt` facade uses AES-256-GCM with a random IV and an authentication tag, satisfying `CRY-003` and `CRY-014`.

```php
// config/app.php
'cipher' => 'aes-256-gcm',
'previous_keys' => array_filter(explode(',', env('APP_PREVIOUS_KEYS', ''))),
```

---

## Field-level encryption

```php
// app/Models/Customer.php — CRY-041
class Customer extends Model
{
    protected function casts(): array
    {
        return [
            'national_id' => 'encrypted',
            'bank_iban'   => 'encrypted',
            'notes'       => 'encrypted',
            'metadata'    => 'encrypted:array',
        ];
    }
}
```

For Restricted data that must be bound to its record (`CRY-043`), use an explicit envelope rather than the generic cast:

```php
// app/Support/FieldCipher.php
final class FieldCipher
{
    private const VERSION = 'v1';

    public function __construct(private readonly KeyRing $keys) {}

    public function encrypt(string $plaintext, string $aad): string
    {
        [$keyId, $key] = $this->keys->current();

        $nonce = random_bytes(12);                       // CRY-004, CRY-014
        $tag   = '';

        $ciphertext = openssl_encrypt(
            $plaintext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce, $tag, $aad, 16
        );

        if ($ciphertext === false) {
            throw new RuntimeException('encryption_failed');
        }

        // CRY-006, CRY-044 — self-describing envelope
        return self::VERSION.'|'.$keyId.'|'.base64_encode($nonce.$tag.$ciphertext);
    }

    public function decrypt(string $envelope, string $aad): string
    {
        [$version, $keyId, $payload] = explode('|', $envelope, 3);

        if ($version !== self::VERSION) {
            throw new RuntimeException('unsupported_ciphertext_version');
        }

        $raw = base64_decode($payload, strict: true);

        $plaintext = openssl_decrypt(
            substr($raw, 28), 'aes-256-gcm', $this->keys->get($keyId), OPENSSL_RAW_DATA,
            substr($raw, 0, 12), substr($raw, 12, 16), $aad
        );

        if ($plaintext === false) {
            throw new RuntimeException('decryption_failed');    // CRY-010 — never fall through
        }

        return $plaintext;
    }
}
```

```php
// Binding ciphertext to its row prevents substitution between records
$cipher->encrypt($customer->national_id, aad: "customer:{$customer->id}:national_id");
```

---

## Key management

```php
// app/Support/KeyRing.php — CRY-090 to CRY-095
final class KeyRing
{
    /** @return array{0:string,1:string} */
    public function current(): array
    {
        $keyId = config('security.current_key_id');

        return [$keyId, $this->get($keyId)];
    }

    public function get(string $keyId): string
    {
        return Cache::remember("kek:{$keyId}", now()->addMinutes(15), function () use ($keyId) {
            // CRY-091 — the KMS holds the key; the application never stores it
            $result = app('kms')->decrypt([
                'CiphertextBlob'    => base64_decode(config("security.wrapped_keys.{$keyId}")),
                'EncryptionContext' => ['app' => config('app.name'), 'purpose' => 'field-encryption'],
            ]);

            Log::channel('security')->info('key.used', [        // CRY-093
                'event' => 'key.used', 'key_id' => $keyId, 'operation' => 'unwrap',
            ]);

            return $result['Plaintext'];
        });
    }
}
```

### Envelope encryption with per-object data keys

```php
// CRY-042 — a fresh data key per object, stored wrapped alongside it
public function encryptDocument(string $contents, Document $document): array
{
    $generated = app('kms')->generateDataKey([
        'KeyId'   => config('security.kms_key_arn'),
        'KeySpec' => 'AES_256',
        'EncryptionContext' => ['document' => $document->public_id],
    ]);

    $nonce = random_bytes(12);
    $tag   = '';

    $ciphertext = openssl_encrypt(
        $contents, 'aes-256-gcm', $generated['Plaintext'], OPENSSL_RAW_DATA, $nonce, $tag
    );

    sodium_memzero($generated['Plaintext']);              // do not leave the key in memory

    return [
        'ciphertext'  => $nonce.$tag.$ciphertext,
        'wrapped_key' => $generated['CiphertextBlob'],    // CRY-046 — stored with the object
    ];
}
```

### Rotation

```php
// app/Console/Commands/RotateFieldKeys.php — CRY-110 to CRY-112
public function handle(FieldCipher $cipher): int
{
    $target = config('security.current_key_id');

    Customer::query()
        ->whereRaw("split_part(national_id, '|', 2) <> ?", [$target])
        ->chunkById(500, function (Collection $customers) use ($cipher, $target) {
            foreach ($customers as $customer) {
                $aad = "customer:{$customer->id}:national_id";

                $customer->forceFill([
                    'national_id' => $cipher->encrypt($cipher->decrypt($customer->national_id, $aad), $aad),
                ])->saveQuietly();
            }

            $this->output->progressAdvance($customers->count());
        });

    $remaining = Customer::whereRaw("split_part(national_id, '|', 2) <> ?", [$target])->count();
    $this->line("Remaining under old keys: {$remaining}");   // CRY-112

    return self::SUCCESS;
}
```

---

## Blind indexes

Deterministic ciphertext leaks equality across the whole column. A keyed HMAC gives lookup without that (`DB-134`):

```php
// app/Models/Concerns/HasBlindIndex.php
trait HasBlindIndex
{
    protected static function bootHasBlindIndex(): void
    {
        static::saving(function (Model $model) {
            foreach ($model->blindIndexes() as $source => $index) {
                if ($model->isDirty($source)) {
                    $model->{$index} = static::blindIndex($model->{$source});
                }
            }
        });
    }

    public static function blindIndex(?string $value): ?string
    {
        if ($value === null) {
            return null;
        }

        return hash_hmac(
            'sha256',
            Str::upper(preg_replace('/\s+/', '', $value)),      // normalise before hashing
            app(KeyRing::class)->blindIndexKey()
        );
    }
}
```

```php
// Lookup
Customer::where('national_id_index', Customer::blindIndex($needle))->first();
```

Index cardinality matters: a blind index over a low-entropy field (a country, a status) tells an attacker with database access almost as much as plaintext. Document the inference risk (`DB-133`).

---

## Hashing and MACs

```php
// CRY-130, CRY-131 — integrity vs authenticity
$digest = hash('sha256', $contents);                                   // integrity only
$mac    = hash_hmac('sha256', $contents, $key);                        // authenticity

// CRY-133 — always constant-time
if (! hash_equals($expectedMac, $presentedMac)) {
    throw new DomainException('integrity_check_failed');
}
```

```php
// PROHIBITED — CRY-136, length-extension vulnerable
$signature = hash('sha256', $secret.$message);

// REQUIRED
$signature = hash_hmac('sha256', $message, $secret);
```

---

## Signed values and URLs

```php
// CRY-170 to CRY-174 — expiry, purpose, and key identifier in the signed payload
public function signedDownloadUrl(Document $document, User $viewer): string
{
    return URL::temporarySignedRoute(
        'documents.download',
        now()->addMinutes(15),                     // CRY-171
        [
            'document' => $document->public_id,
            'viewer'   => $viewer->public_id,
            'purpose'  => 'download',
        ]
    );
}
```

```php
// The route still authorises — a signature proves integrity, not entitlement
Route::get('/documents/{document}/download', DownloadController::class)
    ->name('documents.download')
    ->middleware(['signed', 'auth']);
```

Restricted data never goes into a client-held signed value (`CRY-174`) — it is readable, only tamper-evident.

---

## Randomness

```php
// CRY-150 to CRY-153 — approved sources only
$token   = bin2hex(random_bytes(32));            // 256 bits
$otp     = str_pad((string) random_int(0, 999999), 6, '0', STR_PAD_LEFT);
$ulid    = (string) Str::ulid();
$uuid    = (string) Str::uuid();                 // v4, random

// PROHIBITED — CRY-154
$weak = mt_rand();
$weak = rand();
$weak = uniqid();
$weak = md5(microtime());
$weak = (string) Str::uuid1();                   // encodes time and MAC address
```

```bash
# CI gate — CRY-154
grep -rnE '\b(mt_rand|rand|uniqid|shuffle|str_shuffle|array_rand)\s*\(' app/ --include='*.php' \
  && { echo 'Non-cryptographic randomness in application code'; exit 1; } || echo ok
```

---

## TLS in outbound clients

```php
// CRY-061, CRY-068 — verification is never disabled
Http::withOptions([
    'verify'  => config('services.ca_bundle', true),
    'timeout' => 5,
])->get($url);

// PROHIBITED
Http::withoutVerifying()->get($url);
curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
```

```bash
# CI gate — CRY-068
grep -rnE 'withoutVerifying|CURLOPT_SSL_VERIFYPEER\s*(,|=>)\s*(false|0)|verify.*=>.*false' app/ config/ \
  && { echo 'TLS verification disabled'; exit 1; } || echo ok
```

Server-side TLS configuration is in [examples/deployment.md](deployment.md#tls).

---

## Certificate monitoring

```php
// app/Console/Commands/CheckCertificateExpiry.php — CRY-065, SECR-092
public function handle(): int
{
    foreach (config('security.monitored_hosts') as $host) {
        $context = stream_context_create(['ssl' => ['capture_peer_cert' => true]]);
        $client  = @stream_socket_client("ssl://{$host}:443", $errno, $error, 5,
            STREAM_CLIENT_CONNECT, $context);

        if (! $client) {
            $this->error("{$host}: {$error}");
            continue;
        }

        $certificate = openssl_x509_parse(
            stream_context_get_params($client)['options']['ssl']['peer_certificate']
        );

        $daysLeft = Carbon::createFromTimestamp($certificate['validTo_time_t'])->diffInDays(now());

        if ($daysLeft <= 30) {
            Log::channel('security')->warning('certificate.expiring', [
                'event' => 'certificate.expiring', 'host' => $host, 'days_left' => $daysLeft,
            ]);
        }
    }

    return self::SUCCESS;
}
```

---

## Tests

```php
it('produces different ciphertext for the same plaintext', function () {
    $cipher = app(FieldCipher::class);

    $a = $cipher->encrypt('1234567890', 'customer:1:national_id');
    $b = $cipher->encrypt('1234567890', 'customer:1:national_id');

    expect($a)->not->toBe($b);                              // CRY-014 — unique nonce
});

it('rejects ciphertext moved to another record', function () {
    $cipher = app(FieldCipher::class);
    $envelope = $cipher->encrypt('1234567890', 'customer:1:national_id');

    expect(fn () => $cipher->decrypt($envelope, 'customer:2:national_id'))
        ->toThrow(RuntimeException::class);                 // CRY-043
});

it('rejects tampered ciphertext', function () {
    $cipher = app(FieldCipher::class);
    $envelope = $cipher->encrypt('1234567890', 'aad');

    [$v, $k, $payload] = explode('|', $envelope, 3);
    $raw = base64_decode($payload);
    $raw[30] = chr(ord($raw[30]) ^ 0x01);                   // flip a bit in the ciphertext

    expect(fn () => $cipher->decrypt("{$v}|{$k}|".base64_encode($raw), 'aad'))
        ->toThrow(RuntimeException::class);                 // CRY-003
});

it('stores encrypted fields as ciphertext', function () {
    $customer = Customer::factory()->create(['national_id' => '1234567890']);

    $raw = DB::table('customers')->where('id', $customer->id)->value('national_id');

    expect($raw)->not->toContain('1234567890');             // CRY-041
});

it('can decrypt values written under a previous key', function () {
    $envelope = app(FieldCipher::class)->encrypt('secret-value', 'aad');   // written under key v1

    config(['security.current_key_id' => 'v2']);

    expect(app(FieldCipher::class)->decrypt($envelope, 'aad'))->toBe('secret-value');   // CRY-111
});

it('uses a cryptographic source for tokens', function () {
    $tokens = collect(range(1, 1000))->map(fn () => Str::random(32));

    expect($tokens->unique())->toHaveCount(1000)            // CRY-151
        ->and(Str::length($tokens->first()))->toBe(32);
});
```

Related: [SECRETS-MANAGEMENT.md](../SECRETS-MANAGEMENT.md) · [DATABASE.md](../DATABASE.md) · [examples/secrets-management.md](secrets-management.md)
