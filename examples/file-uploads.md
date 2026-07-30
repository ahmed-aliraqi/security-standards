# File Uploads — Examples

<!-- nav:start -->
[Home](../README.md) › Examples › **File uploads** · [Standard →](../FILE-UPLOADS.md)

<details>
<summary>All documents</summary>

<br>

**Examples** — [Authentication](authentication.md) · [Authorization](authorization.md) · [Sessions](session-management.md) · [Passwords](password-policy.md) · [Input validation](input-validation.md) · [Injection](injection.md) · [XSS](xss.md) · [CSRF](csrf.md) · [SSRF](ssrf.md) · **File uploads** · [API security](api-security.md) · [Error handling](error-handling.md) · [Cryptography](encryption.md) · [Secrets](secrets-management.md) · [Database](database.md) · [Security headers](security-headers.md) · [CORS](cors.md) · [Deployment](deployment.md) · [Logging](logging.md) · [Dependencies](dependency-management.md)

**Foundations** — [Standard](../SECURITY-STANDARD.md) · [Checklist](../SECURITY-CHECKLIST.md) · [Lifecycle](../SDLC.md) · [Code review](../CODE-REVIEW.md) · [Release gate](../PRODUCTION-READINESS.md) · [Compliance](../COMPLIANCE.md) · [Glossary](../GLOSSARY.md)

**Identity and access** — [Authentication](../AUTHENTICATION.md) · [Authorization](../AUTHORIZATION.md) · [Sessions](../SESSION-MANAGEMENT.md) · [Passwords](../PASSWORD-POLICY.md)

**Application security** — [Input validation](../INPUT-VALIDATION.md) · [Injection](../INJECTION.md) · [XSS](../XSS.md) · [CSRF](../CSRF.md) · [SSRF](../SSRF.md) · [File uploads](../FILE-UPLOADS.md) · [API security](../API-SECURITY.md) · [Error handling](../ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](../ENCRYPTION.md) · [Secrets](../SECRETS-MANAGEMENT.md) · [Database](../DATABASE.md) · [Privacy](../PRIVACY.md)

**Platform and operations** — [Security headers](../SECURITY-HEADERS.md) · [CORS](../CORS.md) · [Deployment](../DEPLOYMENT.md) · [Logging](../LOGGING.md) · [Monitoring](../MONITORING.md) · [Incident response](../INCIDENT-RESPONSE.md) · [Dependencies](../DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](../OWASP-TOP10.md) · [CWE mapping](../CWE-MAPPING.md)

**Project** — [Contributing](../CONTRIBUTING.md) · [Security policy](../SECURITY.md)

</details>
<!-- nav:end -->

Implementation patterns for [FILE-UPLOADS.md](../FILE-UPLOADS.md).

---

## Accepting an upload

```php
// app/Http/Requests/UploadDocumentRequest.php
public function rules(): array
{
    return [
        'file' => [
            'required',
            File::types(['pdf', 'png', 'jpg'])      // validates the detected MIME type
                ->max(10 * 1024),                    // UPL-002 — kilobytes
        ],
    ];
}

public function authorize(): bool
{
    return $this->user()->can('document.create');    // UPL-001
}
```

```php
// Route with per-principal rate limiting and quota (UPL-011)
Route::post('/documents', [DocumentController::class, 'store'])
    ->middleware(['auth', 'throttle:uploads', 'quota:storage']);
```

```php
RateLimiter::for('uploads', fn (Request $r) => [
    Limit::perMinute(10)->by($r->user()->id),
    Limit::perHour(100)->by($r->user()->tenant_id),
]);
```

---

## Storing

```php
// app/Actions/StoreUpload.php
final class StoreUpload
{
    private const ALLOWED = [
        'application/pdf' => 'pdf',
        'image/png'       => 'png',
        'image/jpeg'      => 'jpg',
    ];

    public function handle(UploadedFile $file, User $actor): Document
    {
        // UPL-051 — the truth comes from the content, not the extension or Content-Type
        $mime = (new finfo(FILEINFO_MIME_TYPE))->file($file->getRealPath());

        abort_unless(isset(self::ALLOWED[$mime]), 422, 'Unsupported file type.');

        $extension = self::ALLOWED[$mime];

        $contents = $this->normalise($file->getRealPath(), $mime);      // UPL-053, UPL-100

        // UPL-080, UPL-082, UPL-085 — every path component is server-controlled
        $key = sprintf(
            'uploads/%s/%s/%s.%s',
            $actor->tenant_id,
            now()->format('Y/m'),
            (string) Str::ulid(),
            $extension,
        );

        Storage::disk('private')->put($key, $contents, ['visibility' => 'private']);   // UPL-006

        $document = Document::create([
            'tenant_id'     => $actor->tenant_id,
            'uploaded_by'   => $actor->id,
            'storage_key'   => $key,
            'original_name' => $this->safeName($file->getClientOriginalName()),   // UPL-081
            'mime'          => $mime,
            'size'          => strlen($contents),
            'scan_status'   => ScanStatus::Pending,                                // UPL-122
        ]);

        ScanUpload::dispatch($document);

        Log::channel('security')->info('upload.received', [           // UPL-012
            'event' => 'upload.received',
            'actor_id' => $actor->id,
            'document_id' => $document->public_id,
            'mime' => $mime,
            'size' => $document->size,
        ]);

        return $document;
    }

    private function normalise(string $path, string $mime): string
    {
        if (! str_starts_with($mime, 'image/')) {
            return file_get_contents($path);
        }

        // UPL-035 — bound decoder memory before decoding
        [$width, $height] = getimagesize($path) ?: [0, 0];
        abort_if($width * $height > 50_000_000, 422, 'Image dimensions are too large.');

        // UPL-100 — re-encoding drops EXIF, GPS, XMP, and embedded thumbnails
        return (string) Image::read($path)
            ->encodeByMediaType($mime, quality: 85);
    }

    private function safeName(string $name): string
    {
        $name = Normalizer::normalize($name, Normalizer::FORM_KC) ?: $name;      // UPL-055
        $name = preg_replace('/[\x00-\x1F\x7F\x{202A}-\x{202E}]/u', '', $name);  // control, bidi
        $name = str_replace(['/', '\\', "\r", "\n"], '', $name);

        return Str::limit(trim($name, ". \t"), 120, '');
    }
}
```

### Filenames to reject outright

```php
// UPL-054
$prohibited = [
    '/\.(php\d?|phtml|phar|pl|py|rb|sh|jsp|asp|aspx|cgi|exe|dll|so|jar|war|bat|cmd|ps1|msi)$/i',
    '/\.[^.]+\.[^.]+$/',                       // double extensions: report.pdf.php
    '/^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)/i',   // Windows device names
    '/^\.(htaccess|htpasswd|env|git)/i',
];

foreach ($prohibited as $pattern) {
    abort_if(preg_match($pattern, $original), 422, 'Unsupported file name.');
}
```

---

## Archives

```php
// UPL-053 — Zip Slip, symlinks, and expansion ratio
final class SafeZipExtractor
{
    public function extract(string $archivePath, string $destination, int $maxBytes = 200_000_000): void
    {
        $zip = new ZipArchive();

        abort_unless($zip->open($archivePath, ZipArchive::RDONLY) === true, 422, 'Invalid archive.');

        $base  = realpath($destination) ?: throw new RuntimeException('destination_missing');
        $total = 0;

        for ($i = 0; $i < $zip->numFiles; $i++) {
            $stat = $zip->statIndex($i);
            $name = $stat['name'];

            // Absolute paths, traversal, and backslashes
            abort_if(str_starts_with($name, '/') || str_contains($name, '..') || str_contains($name, '\\'),
                422, 'Invalid archive entry.');

            $total += $stat['size'];
            abort_if($total > $maxBytes, 422, 'Archive expands beyond the permitted size.');
            abort_if($stat['size'] > 0 && $stat['size'] / max($stat['comp_size'], 1) > 100,
                422, 'Archive compression ratio is not permitted.');   // UPL-034

            $target = $base.DIRECTORY_SEPARATOR.$name;

            // Confirm containment after resolution
            abort_unless(str_starts_with(realpath(dirname($target)) ?: '', $base), 422, 'Invalid archive entry.');
        }

        $zip->extractTo($destination);
        $zip->close();

        // Symlinks survive extraction on some platforms — remove them
        foreach (File::allFiles($destination, hidden: true) as $file) {
            if (is_link($file->getPathname())) {
                unlink($file->getPathname());
            }
        }
    }
}
```

---

## SVG

```php
// UPL-053 — treat SVG as HTML, or rasterise and discard the source
public function handleSvg(string $path): string
{
    if (config('security.svg_mode') === 'rasterise') {
        return (string) Image::read($path)->encode(new PngEncoder());
    }

    $svg = file_get_contents($path);

    $clean = app(HtmlSanitizer::class)->sanitizeFor('svg', $svg);

    abort_if(
        preg_match('/<script|on\w+\s*=|xlink:href\s*=\s*["\']?(?!#)|<foreignObject/i', $clean),
        422,
        'Unsupported file content.'
    );

    return $clean;
}
```

Never serve raw SVG from the application origin (`UPL-188`).

---

## Malware scanning

```php
// app/Jobs/ScanUpload.php — UPL-120 to UPL-123
class ScanUpload implements ShouldQueue
{
    public int $tries = 3;
    public array $backoff = [10, 60, 300];

    public function __construct(public Document $document) {}

    public function handle(ClamAvScanner $scanner): void
    {
        $stream = Storage::disk('private')->readStream($this->document->storage_key);

        $result = $scanner->scanStream($stream);           // runs in an isolated container

        if ($result->isInfected()) {
            Storage::disk('quarantine')->put(
                $this->document->storage_key,
                Storage::disk('private')->get($this->document->storage_key)
            );
            Storage::disk('private')->delete($this->document->storage_key);

            $this->document->update(['scan_status' => ScanStatus::Infected]);

            Log::channel('security')->alert('upload.malware.detected', [   // UPL-121
                'event' => 'upload.malware.detected',
                'document_id' => $this->document->public_id,
                'signature' => $result->signature,
                'actor_id' => $this->document->uploaded_by,
            ]);

            return;
        }

        $this->document->update(['scan_status' => ScanStatus::Clean]);
    }

    public function failed(Throwable $e): void
    {
        // UPL-122 — stays pending and unreachable; it does not become available
        Log::channel('security')->error('upload.scan.failed', [
            'event' => 'upload.scan.failed', 'document_id' => $this->document->public_id,
        ]);
    }
}
```

---

## Serving

```php
// app/Http/Controllers/DocumentDownloadController.php
public function __invoke(Request $request, string $publicId): Response
{
    // UPL-180 — scoped query plus policy check
    $document = Document::query()
        ->where('tenant_id', $request->user()->tenant_id)
        ->where('public_id', $publicId)
        ->firstOrFail();

    $this->authorize('view', $document);

    abort_unless($document->scan_status === ScanStatus::Clean, 404);

    Log::channel('security')->info('document.downloaded', [
        'event' => 'document.downloaded',
        'actor_id' => $request->user()->id, 'document_id' => $document->public_id,
    ]);

    return Storage::disk('private')->download(
        $document->storage_key,
        $document->original_name,
        [
            'Content-Type'            => $document->mime,               // UPL-184 — detected type
            'X-Content-Type-Options'  => 'nosniff',                     // UPL-183
            'Content-Security-Policy' => "default-src 'none'; sandbox", // UPL-185
            'Cache-Control'           => 'private, no-store',           // UPL-187
        ]
    );
}
```

Laravel encodes the filename correctly for both `filename` and `filename*` (`UPL-182`, `UPL-189`).

### Handing off to the web server

For large files, authorise in the application and let Nginx serve the bytes:

```php
return response()->noContent()->withHeaders([
    'X-Accel-Redirect'        => '/protected/'.$document->storage_key,
    'Content-Type'            => $document->mime,
    'Content-Disposition'     => 'attachment; filename="'.rawurlencode($document->original_name).'"',
    'X-Content-Type-Options'  => 'nosniff',
    'Content-Security-Policy' => "default-src 'none'; sandbox",
    'Cache-Control'           => 'private, no-store',
]);
```

The matching `internal` location block is in [examples/deployment.md](deployment.md#upload-directories).

---

## Direct-to-storage uploads

```php
// UPL-160 to UPL-163 — a pre-signed URL scoped to one key, method, type, and size
public function presign(PresignRequest $request): JsonResponse
{
    $this->authorize('create', Document::class);

    $key = sprintf('uploads/%s/%s/%s.%s',
        $request->user()->tenant_id, now()->format('Y/m'), Str::ulid(), $request->string('extension'));

    $command = app('s3')->getCommand('PutObject', [
        'Bucket'         => config('filesystems.disks.private.bucket'),
        'Key'            => $key,
        'ContentType'    => $request->string('content_type'),
        'ContentLength'  => $request->integer('size'),
        'ServerSideEncryption' => 'aws:kms',
    ]);

    $url = (string) app('s3')->createPresignedRequest($command, '+15 minutes')->getUri();   // UPL-161

    PendingUpload::create([
        'tenant_id' => $request->user()->tenant_id,
        'key'       => $key,
        'expires_at'=> now()->addMinutes(15),
    ]);

    return response()->json(['url' => $url, 'key' => $key]);
}
```

The object stays untrusted until a post-upload event triggers content validation and scanning (`UPL-162`, `UPL-163`).

---

## Storage configuration

```php
// config/filesystems.php — UPL-140 to UPL-142
'private' => [
    'driver' => 's3',
    'key'    => env('AWS_ACCESS_KEY_ID'),
    'secret' => env('AWS_SECRET_ACCESS_KEY'),
    'region' => env('AWS_DEFAULT_REGION'),
    'bucket' => env('AWS_PRIVATE_BUCKET'),
    'visibility' => 'private',
    'options' => ['ServerSideEncryption' => 'aws:kms'],
    'throw'  => true,
],
```

```hcl
# Bucket-level public access block — UPL-147
resource "aws_s3_bucket_public_access_block" "uploads" {
  bucket                  = aws_s3_bucket.uploads.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "uploads" {                 # UPL-143
  bucket = aws_s3_bucket.uploads.id
  versioning_configuration { status = "Enabled" }
}
```

For local filesystems, mount `noexec,nosuid,nodev` and keep the path outside the document root (`UPL-145`, `UPL-202`).

---

## Tests

```php
it('rejects files whose content does not match the extension', function (string $name, string $bytes) {
    Storage::fake('private');

    actingAs(User::factory()->withPermission('document.create')->create())
        ->postJson('/documents', ['file' => UploadedFile::fake()->createWithContent($name, $bytes)])
        ->assertStatus(422);                                    // UPL-003, UPL-051
})->with([
    ['shell.php.jpg', '<?php system($_GET["c"]); ?>'],
    ['polyglot.jpg',  "GIF89a;<?php system($_GET['c']); ?>"],
    ['evil.svg',      '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'],
    ['.htaccess',     'AddType application/x-httpd-php .jpg'],
    ['big.pdf',       'not really a pdf'],
]);

it('generates a random storage key unrelated to the client filename', function () {
    Storage::fake('private');

    actingAs($user = User::factory()->withPermission('document.create')->create())
        ->postJson('/documents', ['file' => UploadedFile::fake()->image('../../evil.png')]);

    $document = Document::latest('id')->first();

    expect($document->storage_key)
        ->toStartWith("uploads/{$user->tenant_id}/")
        ->not->toContain('..')
        ->not->toContain('evil');                               // UPL-005, UPL-084
});

it('strips image metadata', function () {
    Storage::fake('private');
    $withGps = UploadedFile::fake()->createWithContent('photo.jpg', file_get_contents(base_path('tests/fixtures/gps.jpg')));

    actingAs(User::factory()->withPermission('document.create')->create())
        ->postJson('/documents', ['file' => $withGps]);

    $stored = Storage::disk('private')->get(Document::latest('id')->first()->storage_key);

    expect(@exif_read_data('data://image/jpeg;base64,'.base64_encode($stored)))
        ->not->toHaveKey('GPSLatitude');                        // UPL-100
});

it('rejects an oversized upload', function () {
    actingAs(User::factory()->withPermission('document.create')->create())
        ->postJson('/documents', ['file' => UploadedFile::fake()->create('big.pdf', 20 * 1024)])
        ->assertStatus(422);                                    // UPL-002
});

it('keeps a document unavailable until it is scanned', function () {
    $document = Document::factory()->create(['scan_status' => ScanStatus::Pending]);

    actingAs($document->uploader)->get("/documents/{$document->public_id}/download")
        ->assertNotFound();                                     // UPL-122
});

it('quarantines an infected upload', function () {
    Storage::fake('private');
    Storage::fake('quarantine');

    $document = Document::factory()->create();
    Storage::disk('private')->put($document->storage_key, file_get_contents(base_path('tests/fixtures/eicar.txt')));

    (new ScanUpload($document))->handle(app(ClamAvScanner::class));

    expect($document->fresh()->scan_status)->toBe(ScanStatus::Infected)
        ->and(Storage::disk('private')->exists($document->storage_key))->toBeFalse();   // UPL-121
});

it('does not serve another tenant\'s document', function () {
    $theirs = Document::factory()->for(Tenant::factory()->create())->clean()->create();

    actingAs(User::factory()->withPermission('document.read')->create())
        ->get("/documents/{$theirs->public_id}/download")
        ->assertNotFound();                                     // UPL-180
});

it('serves downloads as attachments with nosniff', function () {
    $document = Document::factory()->clean()->create();

    actingAs($document->uploader)->get("/documents/{$document->public_id}/download")
        ->assertHeader('X-Content-Type-Options', 'nosniff')
        ->assertHeader('Cache-Control', 'private, no-store')
        ->assertHeaderMissing('Content-Type', 'text/html');      // UPL-182, UPL-183
});
```

Related: [XSS.md](../XSS.md) · [SSRF.md](../SSRF.md) · [examples/deployment.md](deployment.md)
