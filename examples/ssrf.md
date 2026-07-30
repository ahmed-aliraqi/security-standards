# SSRF — Examples

<!-- nav:start -->
[Home](../README.md) › Examples › **SSRF** · [Standard →](../SSRF.md)

<details>
<summary>All documents</summary>

<br>

**Examples** — [Authentication](authentication.md) · [Authorization](authorization.md) · [Sessions](session-management.md) · [Passwords](password-policy.md) · [Input validation](input-validation.md) · [Injection](injection.md) · [XSS](xss.md) · [CSRF](csrf.md) · **SSRF** · [File uploads](file-uploads.md) · [API security](api-security.md) · [Error handling](error-handling.md) · [Cryptography](encryption.md) · [Secrets](secrets-management.md) · [Database](database.md) · [Security headers](security-headers.md) · [CORS](cors.md) · [Deployment](deployment.md) · [Logging](logging.md) · [Dependencies](dependency-management.md)

**Foundations** — [Standard](../SECURITY-STANDARD.md) · [Checklist](../SECURITY-CHECKLIST.md) · [Lifecycle](../SDLC.md) · [Code review](../CODE-REVIEW.md) · [Release gate](../PRODUCTION-READINESS.md) · [Compliance](../COMPLIANCE.md) · [Glossary](../GLOSSARY.md)

**Identity and access** — [Authentication](../AUTHENTICATION.md) · [Authorization](../AUTHORIZATION.md) · [Sessions](../SESSION-MANAGEMENT.md) · [Passwords](../PASSWORD-POLICY.md)

**Application security** — [Input validation](../INPUT-VALIDATION.md) · [Injection](../INJECTION.md) · [XSS](../XSS.md) · [CSRF](../CSRF.md) · [SSRF](../SSRF.md) · [File uploads](../FILE-UPLOADS.md) · [API security](../API-SECURITY.md) · [Error handling](../ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](../ENCRYPTION.md) · [Secrets](../SECRETS-MANAGEMENT.md) · [Database](../DATABASE.md) · [Privacy](../PRIVACY.md)

**Platform and operations** — [Security headers](../SECURITY-HEADERS.md) · [CORS](../CORS.md) · [Deployment](../DEPLOYMENT.md) · [Logging](../LOGGING.md) · [Monitoring](../MONITORING.md) · [Incident response](../INCIDENT-RESPONSE.md) · [Dependencies](../DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](../OWASP-TOP10.md) · [CWE mapping](../CWE-MAPPING.md)

**Project** — [Contributing](../CONTRIBUTING.md) · [Security policy](../SECURITY.md)

</details>
<!-- nav:end -->

Implementation patterns for [SSRF.md](../SSRF.md).

---

## Safe outbound fetcher

```php
// app/Support/SafeFetcher.php
final class SafeFetcher
{
    private const ALLOWED_SCHEMES = ['https'];

    private const BLOCKED_V4 = [
        '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16',
        '172.16.0.0/12', '192.0.0.0/24', '192.0.2.0/24', '192.168.0.0/16',
        '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/4',
        '240.0.0.0/4', '255.255.255.255/32',
    ];

    public function __construct(
        private readonly ?array $allowedHosts = null,     // SSRF-002 where the set is bounded
        private readonly int $maxBytes = 5_000_000,
        private readonly int $maxHops = 3,
    ) {}

    public function get(string $rawUrl): string
    {
        $url = $rawUrl;

        for ($hop = 0; $hop <= $this->maxHops; $hop++) {
            $parts = $this->validateUrl($url);
            $pinned = $this->resolveAndValidate($parts['host']);       // SSRF-004, SSRF-005

            [$body, $status, $redirect] = $this->request($url, $parts['host'], $pinned);

            if (in_array($status, [301, 302, 303, 307, 308], true)) {
                if (! $redirect) {
                    throw new DomainException('fetch_failed');
                }

                $url = $this->absolutise($redirect, $parts);           // SSRF-042
                continue;
            }

            return $body;
        }

        throw new DomainException('fetch_failed');                     // SSRF-071 — one generic error
    }

    /** @return array{scheme:string,host:string} */
    private function validateUrl(string $url): array
    {
        $parts = parse_url($url);

        if ($parts === false || ! isset($parts['scheme'], $parts['host'])) {
            throw new DomainException('fetch_failed');
        }

        if (! in_array($parts['scheme'], self::ALLOWED_SCHEMES, true)) {
            throw new DomainException('fetch_failed');                 // SSRF-003
        }

        if (isset($parts['user']) || isset($parts['pass'])) {
            throw new DomainException('fetch_failed');                 // user:pass@ smuggling
        }

        if (($parts['port'] ?? 443) !== 443) {
            throw new DomainException('fetch_failed');
        }

        if ($this->allowedHosts !== null
            && ! in_array(Str::lower($parts['host']), $this->allowedHosts, true)) {
            throw new DomainException('fetch_failed');                 // SSRF-002, exact match
        }

        return ['scheme' => $parts['scheme'], 'host' => $parts['host']];
    }

    private function resolveAndValidate(string $host): string
    {
        $v4 = gethostbynamel($host) ?: [];
        $v6 = array_column(@dns_get_record($host, DNS_AAAA) ?: [], 'ipv6');

        $addresses = [...$v4, ...$v6];

        if ($addresses === []) {
            throw new DomainException('fetch_failed');
        }

        foreach ($addresses as $address) {                             // SSRF-041 — every address
            if ($this->isBlocked($address)) {
                Log::channel('security')->warning('ssrf.destination.blocked', [
                    'event' => 'ssrf.destination.blocked', 'host' => $host, 'address' => $address,
                ]);                                                    // SSRF-011, SSRF-072

                throw new DomainException('fetch_failed');
            }
        }

        return $addresses[0];                                          // SSRF-005 — pin this one
    }

    private function isBlocked(string $address): bool
    {
        // Unmap IPv4-mapped and NAT64 forms before checking
        if (preg_match('/^(?:::ffff:|64:ff9b::)(\d+\.\d+\.\d+\.\d+)$/i', $address, $m)) {
            $address = $m[1];
        }

        if (filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            return ! filter_var($address, FILTER_VALIDATE_IP,
                FILTER_FLAG_IPV6 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE);
        }

        if (! filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            return true;                                               // unparseable is blocked
        }

        foreach (self::BLOCKED_V4 as $cidr) {
            [$subnet, $bits] = explode('/', $cidr);
            $mask = -1 << (32 - (int) $bits);

            if ((ip2long($address) & $mask) === (ip2long($subnet) & $mask)) {
                return true;
            }
        }

        return false;
    }

    /** @return array{0:string,1:int,2:?string} */
    private function request(string $url, string $host, string $pinned): array
    {
        $ch = curl_init($url);

        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => false,                           // SSRF-006
            CURLOPT_CONNECTTIMEOUT => 3,
            CURLOPT_TIMEOUT        => 5,                               // SSRF-007
            CURLOPT_MAXFILESIZE    => $this->maxBytes,
            CURLOPT_SSL_VERIFYPEER => true,                            // CRY-068
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_PROTOCOLS      => CURLPROTO_HTTPS,
            CURLOPT_RESOLVE        => ["{$host}:443:{$pinned}"],       // connect to the pinned address
            CURLOPT_HTTPHEADER     => ['User-Agent: example-fetcher/1.0'],  // SSRF-008
        ]);

        $body     = curl_exec($ch);
        $status   = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $redirect = curl_getinfo($ch, CURLINFO_REDIRECT_URL) ?: null;

        curl_close($ch);

        if ($body === false) {
            throw new DomainException('fetch_failed');
        }

        return [(string) $body, $status, $redirect];
    }

    private function absolutise(string $location, array $parts): string
    {
        return str_starts_with($location, 'http')
            ? $location
            : $parts['scheme'].'://'.$parts['host'].'/'.ltrim($location, '/');
    }
}
```

### Using it

```php
// Webhook delivery — validate at registration and at every send (API-322)
$fetcher = new SafeFetcher();
$fetcher->get($subscription->endpoint);

// A bounded integration — allow list, not just range checks
$maps = new SafeFetcher(allowedHosts: ['api.maps.example.com']);
$maps->get("https://api.maps.example.com/geocode?q={$encoded}");
```

---

## Webhook endpoint registration

```php
// app/Rules/SafeWebhookUrl.php — validate before storing (SSRF-002)
class SafeWebhookUrl implements ValidationRule
{
    public function validate(string $attribute, mixed $value, Closure $fail): void
    {
        try {
            app(SafeFetcher::class)->validatePublicDestination((string) $value);
        } catch (DomainException) {
            $fail('This URL cannot be used as a webhook destination.');
        }
    }
}
```

Re-validate at delivery time too — DNS records change after registration (`SSRF-040`).

---

## Headless rendering

PDF and screenshot renderers follow every `<img>`, `<link>`, `@import`, and `fetch()` in the document.

```php
// dompdf
$pdf = Pdf::loadView('invoices.pdf', $data)
    ->setOption('isRemoteEnabled', false)          // no outbound requests at all
    ->setOption('isPhpEnabled', false)
    ->setOption('chroot', storage_path('app/pdf-assets'));
```

```php
// Browsershot / headless Chromium — run in an egress-restricted sandbox (SSRF-111)
Browsershot::html($html)
    ->noSandbox(false)
    ->setOption('args', ['--disable-features=NetworkService', '--host-resolver-rules=MAP * ~NOTFOUND'])
    ->blockDomains(config('security.blocked_render_domains'))
    ->timeout(20)
    ->pdf();
```

Prefer embedding assets as local files or data URIs so the renderer never needs network access.

---

## XML parsing

```php
// SSRF-090 to SSRF-092 — no DTDs, no external entities, no network
libxml_set_external_entity_loader(static fn () => null);

$previous = libxml_use_internal_errors(true);

$document = new DOMDocument();
$loaded = $document->loadXML($xml, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING | LIBXML_COMPACT);

libxml_use_internal_errors($previous);

if (! $loaded) {
    throw new DomainException('invalid_xml');
}
```

```php
// SimpleXML equivalent
$element = simplexml_load_string($xml, 'SimpleXMLElement', LIBXML_NONET | LIBXML_NOENT & ~LIBXML_NOENT);
```

```php
// Bound entity expansion for the billion-laughs case (SSRF-092)
if (substr_count($xml, '<!ENTITY') > 0) {
    throw new DomainException('dtd_not_allowed');
}
```

---

## Image and file imports from a URL

```php
// SSRF-001 + FILE-UPLOADS controls together
public function importFromUrl(string $url, User $actor): Document
{
    $bytes = app(SafeFetcher::class)->get($url);           // SSRF validation

    $temp = tempnam(sys_get_temp_dir(), 'import');
    file_put_contents($temp, $bytes);

    try {
        $mime = (new finfo(FILEINFO_MIME_TYPE))->file($temp);   // UPL-051

        abort_unless(in_array($mime, ['image/png', 'image/jpeg', 'application/pdf'], true), 422);

        return app(StoreUpload::class)->handleFile($temp, $mime, $actor);
    } finally {
        @unlink($temp);                                         // UPL-033
    }
}
```

---

## Network-layer controls

Application checks are one layer; egress restriction is the other (`SSRF-009`, `SSRF-110`).

```bash
# Block the metadata endpoint from containers on the host (DEP-152)
iptables -I DOCKER-USER -d 169.254.169.254 -j DROP
iptables -I DOCKER-USER -d fd00:ec2::254   -j DROP
```

```hcl
# Terraform — require IMDSv2 and stop the hop from reaching containers (DEP-150, DEP-151)
resource "aws_instance" "app" {
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"   # IMDSv2
    http_put_response_hop_limit = 1
  }
}
```

```hcl
# Default-deny egress, with explicit destinations (SSRF-110)
resource "aws_security_group" "app" {
  name = "app"

  egress {
    description = "HTTPS to approved endpoints via the forward proxy"
    from_port   = 3128
    to_port     = 3128
    protocol    = "tcp"
    cidr_blocks = [var.proxy_subnet_cidr]
  }
}
```

Route user-influenced fetches through a proxy that enforces the allow list (`SSRF-010`):

```
# squid.conf
acl approved_destinations dstdomain .maps.example.com .payments.example.com
acl SSL_ports port 443
http_access deny !approved_destinations
http_access deny CONNECT !SSL_ports
http_access allow approved_destinations
http_access deny all
```

---

## Tests

```php
it('rejects destinations that resolve into blocked ranges', function (string $url) {
    expect(fn () => app(SafeFetcher::class)->get($url))
        ->toThrow(DomainException::class);                    // SSRF-004
})->with([
    'http://127.0.0.1/',
    'https://127.0.0.1/',
    'https://localhost/',
    'https://169.254.169.254/latest/meta-data/',
    'https://[::1]/',
    'https://[::ffff:127.0.0.1]/',
    'https://0177.0.0.1/',                 // octal
    'https://2130706433/',                 // decimal
    'https://0x7f000001/',                 // hex
    'https://10.0.0.1/',
    'https://192.168.1.1/',
    'https://metadata.google.internal/',
    'file:///etc/passwd',
    'gopher://127.0.0.1:6379/_INFO',
    'https://user@evil.example.net@internal.example.com/',
]);

it('rejects a redirect into a blocked range', function () {
    Http::fake(['https://redirector.example.com/*' => Http::response('', 302, [
        'Location' => 'http://169.254.169.254/latest/meta-data/',
    ])]);

    expect(fn () => app(SafeFetcher::class)->get('https://redirector.example.com/go'))
        ->toThrow(DomainException::class);                    // SSRF-006, SSRF-042
});

it('returns one generic error for every failure mode', function () {
    $messages = collect([
        'http://127.0.0.1/', 'https://does-not-resolve.invalid/', 'ftp://example.com/',
    ])->map(function (string $url) {
        try {
            app(SafeFetcher::class)->get($url);
            return null;
        } catch (DomainException $e) {
            return $e->getMessage();
        }
    })->unique();

    expect($messages)->toHaveCount(1);                        // SSRF-071
});

it('refuses to resolve external entities', function () {
    $xml = '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>';

    expect(fn () => app(XmlParser::class)->parse($xml))
        ->toThrow(DomainException::class);                    // SSRF-090
});

it('logs blocked destinations for alerting', function () {
    Log::spy();

    rescue(fn () => app(SafeFetcher::class)->get('http://169.254.169.254/'));

    Log::shouldHaveReceived('warning')
        ->withArgs(fn ($m, $c = []) => ($c['event'] ?? null) === 'ssrf.destination.blocked');   // SSRF-072
});
```

Related: [FILE-UPLOADS.md](../FILE-UPLOADS.md) · [DEPLOYMENT.md](../DEPLOYMENT.md) · [examples/deployment.md](deployment.md)
