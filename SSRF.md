# Server-Side Request Forgery (SSRF)

<!-- nav:start -->
[Home](README.md) › Application security › **SSRF** · [Examples →](examples/ssrf.md)

<details>
<summary>All documents</summary>

<br>

**Foundations** — [Standard](SECURITY-STANDARD.md) · [Checklist](SECURITY-CHECKLIST.md) · [Lifecycle](SDLC.md) · [Code review](CODE-REVIEW.md) · [Release gate](PRODUCTION-READINESS.md) · [Compliance](COMPLIANCE.md) · [Glossary](GLOSSARY.md)

**Identity and access** — [Authentication](AUTHENTICATION.md) · [Authorization](AUTHORIZATION.md) · [Sessions](SESSION-MANAGEMENT.md) · [Passwords](PASSWORD-POLICY.md)

**Application security** — [Input validation](INPUT-VALIDATION.md) · [Injection](INJECTION.md) · [XSS](XSS.md) · [CSRF](CSRF.md) · **SSRF** · [File uploads](FILE-UPLOADS.md) · [API security](API-SECURITY.md) · [Error handling](ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](ENCRYPTION.md) · [Secrets](SECRETS-MANAGEMENT.md) · [Database](DATABASE.md) · [Privacy](PRIVACY.md)

**Platform and operations** — [Security headers](SECURITY-HEADERS.md) · [CORS](CORS.md) · [Deployment](DEPLOYMENT.md) · [Logging](LOGGING.md) · [Monitoring](MONITORING.md) · [Incident response](INCIDENT-RESPONSE.md) · [Dependencies](DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](OWASP-TOP10.md) · [CWE mapping](CWE-MAPPING.md)

**Project** — [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

**Examples** — [Authentication](examples/authentication.md) · [Authorization](examples/authorization.md) · [Sessions](examples/session-management.md) · [Passwords](examples/password-policy.md) · [Input validation](examples/input-validation.md) · [Injection](examples/injection.md) · [XSS](examples/xss.md) · [CSRF](examples/csrf.md) · [SSRF](examples/ssrf.md) · [File uploads](examples/file-uploads.md) · [API security](examples/api-security.md) · [Error handling](examples/error-handling.md) · [Cryptography](examples/encryption.md) · [Secrets](examples/secrets-management.md) · [Database](examples/database.md) · [Security headers](examples/security-headers.md) · [CORS](examples/cors.md) · [Deployment](examples/deployment.md) · [Logging](examples/logging.md) · [Dependencies](examples/dependency-management.md)

</details>
<!-- nav:end -->

SSRF turns your application into a proxy into your own network — cloud metadata endpoints, internal admin panels, and databases that trust anything arriving from inside. Application-layer validation alone is not enough; **network-layer egress control is required** for any service that fetches user-supplied URLs.

## Purpose

- Give a single, ordered validation procedure for every outbound request influenced by user input.
- Close the bypasses that defeat naive checks: alternate IP encodings, IPv6 mapping, redirects, and DNS rebinding.
- Ensure a successful SSRF reaches nothing useful, through egress restriction and metadata hardening.

## Scope

Any code path where user input influences an outbound request: webhooks, URL imports, avatar fetching, link previews, PDF and HTML renderers, XML/JSON schema resolution, and OAuth/JWKS discovery.

- **Related:** [INPUT-VALIDATION.md](INPUT-VALIDATION.md) · [FILE-UPLOADS.md](FILE-UPLOADS.md) · [DEPLOYMENT.md](DEPLOYMENT.md)
- **Maps to:** OWASP A10:2021 Server-Side Request Forgery · CWE-918, CWE-611, CWE-441, CWE-406

---

## Core requirements

**MUST**

- `SSRF-001` Treat every outbound request whose destination is influenced by user input as untrusted.
- `SSRF-002` Validate the destination against an allow list of hosts or domains wherever the set of legitimate destinations is bounded.
- `SSRF-003` Restrict the URL scheme to an allow list — `https` only, unless `http` is explicitly justified.
- `SSRF-004` Resolve the hostname and validate **every** resulting IP address against a deny list of private, loopback, link-local, multicast, broadcast, and reserved ranges ([Blocked address ranges](#blocked-address-ranges)), for both IPv4 and IPv6.
- `SSRF-005` Prevent DNS rebinding by pinning the validated IP address for the connection (see [DNS rebinding](#dns-rebinding)).
- `SSRF-006` Disable automatic redirect following, or re-validate the destination at every redirect hop, with a maximum hop count.
- `SSRF-007` Enforce connect and read timeouts, and a maximum response size.
- `SSRF-008` Strip inbound credentials, cookies, and internal headers from outbound requests; send only what the destination requires.
- `SSRF-009` Restrict egress at the network layer to an allow list of destinations. See [DEPLOYMENT.md](DEPLOYMENT.md#network-controls).
- `SSRF-010` Route user-influenced outbound requests through a dedicated forward proxy that enforces the allow list, on Tier 1 systems.
- `SSRF-011` Log every user-influenced outbound request with the requested URL, the resolved address, and the outcome.

**MUST NOT**

- `SSRF-012` Fetch a URL supplied by a user without allow-list or deny-list validation.
- `SSRF-013` Validate a URL by regular expression or string matching alone.
- `SSRF-014` Rely on a deny list of hostnames (`localhost`, `127.0.0.1`) — encodings, alternate representations, and DNS records defeat it.
- `SSRF-015` Return the raw upstream response body, status, headers, or timing to the requester where this creates an oracle.
- `SSRF-016` Attach cloud instance credentials, service tokens, or internal authentication to a user-influenced outbound request.

---

## Validation procedure

Every user-influenced outbound request MUST follow this sequence, in order:

1. **Parse** the URL with a standards-compliant parser. Reject on parse failure.
2. **Scheme check** against the allow list (`https`, optionally `http`).
3. **Reject** embedded credentials (`user:pass@`), non-default ports outside the allow list, and any fragment or control character.
4. **Host allow list** check, where a bounded set exists. Exact match or registrable-domain match — never substring.
5. **Resolve** the hostname to all A and AAAA records.
6. **Validate every** resolved address against the blocked ranges in [Blocked address ranges](#blocked-address-ranges). Reject if *any* address is blocked.
7. **Pin** one validated address and connect to it directly, supplying the original hostname for TLS SNI and `Host`.
8. **Do not follow redirects** automatically; if redirects are required, repeat steps 1–7 for each `Location`, with a maximum of 3 hops.
9. **Bound** the request: connect timeout, read timeout, maximum response size, maximum duration.
10. **Sanitise** what is returned to the caller.

---

## Blocked address ranges

**MUST** — reject any destination resolving into these ranges unless an explicit, reviewed exception exists:

### IPv4

| Range | Description |
|---|---|
| `0.0.0.0/8` | Current network |
| `10.0.0.0/8` | Private |
| `100.64.0.0/10` | Carrier-grade NAT |
| `127.0.0.0/8` | Loopback |
| `169.254.0.0/16` | Link-local, **cloud metadata (`169.254.169.254`)** |
| `172.16.0.0/12` | Private |
| `192.0.0.0/24`, `192.0.2.0/24` | IETF protocol assignments, TEST-NET-1 |
| `192.168.0.0/16` | Private |
| `198.18.0.0/15` | Benchmarking |
| `198.51.100.0/24`, `203.0.113.0/24` | TEST-NET-2, TEST-NET-3 |
| `224.0.0.0/4` | Multicast |
| `240.0.0.0/4` | Reserved |
| `255.255.255.255/32` | Broadcast |

### IPv6

| Range | Description |
|---|---|
| `::/128` | Unspecified |
| `::1/128` | Loopback |
| `::ffff:0:0/96` | IPv4-mapped — MUST be unmapped and re-validated as IPv4 |
| `64:ff9b::/96` | NAT64 — MUST be unmapped and re-validated |
| `100::/64` | Discard-only |
| `2001:db8::/32` | Documentation |
| `fc00::/7` | Unique local |
| `fe80::/10` | Link-local |
| `ff00::/8` | Multicast |

### Cloud metadata endpoints

**MUST** block: `169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`, `100.100.100.200`, and `169.254.170.2`.

**MUST** enforce IMDSv2 (session-token required) or disable the instance metadata service entirely on hosts running services that perform outbound fetches. See [DEPLOYMENT.md](DEPLOYMENT.md#cloud-instance-metadata).

---

## DNS rebinding

The gap between validation-time and connection-time resolution is exploitable.

**MUST**

- `SSRF-040` Resolve once, validate, and connect to the pinned IP address — not re-resolve the hostname at connect time.
- `SSRF-041` Validate **all** returned addresses, not only the first.
- `SSRF-042` Re-validate on every redirect hop.

**SHOULD**

- `SSRF-043` Use a resolver that enforces a minimum TTL and rejects records pointing into blocked ranges.

### Reference implementation

```php
final class SafeFetcher
{
    private const ALLOWED_SCHEMES = ['https'];

    private const BLOCKED_V4 = [
        '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16',
        '172.16.0.0/12', '192.0.0.0/24', '192.0.2.0/24', '192.168.0.0/16',
        '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/4',
        '240.0.0.0/4', '255.255.255.255/32',
    ];

    public function fetch(string $rawUrl, int $maxBytes = 5_000_000, int $maxHops = 3): string
    {
        $url = $rawUrl;

        for ($hop = 0; $hop <= $maxHops; $hop++) {
            $parts = parse_url($url);

            // SSRF-003 / credentials / port
            if (! in_array($parts['scheme'] ?? '', self::ALLOWED_SCHEMES, true)) {
                throw new DomainException('scheme_not_allowed');
            }
            if (isset($parts['user']) || isset($parts['pass'])) {
                throw new DomainException('credentials_not_allowed');
            }
            if (($parts['port'] ?? 443) !== 443) {
                throw new DomainException('port_not_allowed');
            }

            // SSRF-004 / SSRF-041: validate every resolved address, v4 and v6
            $addresses = array_merge(
                gethostbynamel($parts['host']) ?: [],
                array_column(@dns_get_record($parts['host'], DNS_AAAA) ?: [], 'ipv6'),
            );
            if ($addresses === []) {
                throw new DomainException('resolution_failed');
            }
            foreach ($addresses as $address) {
                if ($this->isBlocked($address)) {
                    throw new DomainException('destination_blocked');
                }
            }

            $pinned = $addresses[0];                      // SSRF-005: pin and connect directly
            $ch = curl_init($url);
            curl_setopt_array($ch, [
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_FOLLOWLOCATION => false,          // SSRF-006: handle hops ourselves
                CURLOPT_CONNECTTIMEOUT => 3,
                CURLOPT_TIMEOUT        => 5,              // SSRF-007
                CURLOPT_MAXFILESIZE    => $maxBytes,
                CURLOPT_SSL_VERIFYPEER => true,
                CURLOPT_SSL_VERIFYHOST => 2,
                CURLOPT_RESOLVE        => ["{$parts['host']}:443:{$pinned}"],
                CURLOPT_HTTPHEADER     => ['User-Agent: example-fetcher/1.0'],  // SSRF-008
            ]);

            $body   = curl_exec($ch);
            $status = curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
            $next   = curl_getinfo($ch, CURLINFO_REDIRECT_URL);
            curl_close($ch);

            if ($body === false) {
                throw new DomainException('fetch_failed');   // SSRF-071: one generic error
            }

            if (in_array($status, [301, 302, 303, 307, 308], true) && $next) {
                $url = $next;                                // SSRF-042: re-validate the hop
                continue;
            }

            return (string) $body;
        }

        throw new DomainException('too_many_redirects');
    }

    private function isBlocked(string $address): bool
    {
        // Unmap IPv4-mapped IPv6 before checking (::ffff:127.0.0.1)
        if (str_contains($address, ':') && preg_match('/::ffff:(\d+\.\d+\.\d+\.\d+)$/i', $address, $m)) {
            $address = $m[1];
        }

        if (filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            return ! filter_var(
                $address,
                FILTER_VALIDATE_IP,
                FILTER_FLAG_IPV6 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
            );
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
}
```

---

## Common SSRF sinks

Every one of these MUST apply the [validation procedure](#validation-procedure) when the destination is user-influenced:

| Sink | Notes |
|---|---|
| Webhook URL registration | Validate at registration **and** at each delivery |
| "Import from URL" / remote file fetch | Also apply [FILE-UPLOADS.md](FILE-UPLOADS.md) to the fetched content |
| Avatar / image fetch by URL | Image processors are themselves an attack surface |
| PDF and HTML-to-image renderers | Headless browsers follow `<img>`, `<link>`, `<iframe>`, `@import`, and JS `fetch`. Run in an egress-restricted sandbox with `file:` disabled. |
| SVG rendering | May reference external entities and remote resources |
| XML/JSON schema resolution | Disable remote schema fetching |
| OAuth/OIDC discovery, JWKS fetch | Pin issuer and JWKS URLs by configuration |
| Link preview / URL unfurling | Classic SSRF vector |
| Proxy, gateway, and "fetch on behalf" endpoints | Require an allow list |
| Database federation (`FEDERATED`, `postgres_fdw`, `dblink`) | Restrict at the database |
| Git / package / plugin URLs | Restrict to approved registries |
| Server-side markdown with remote includes | Disable remote includes |

---

## Blind SSRF

**MUST**

- `SSRF-070` Apply the same controls even when the response is not returned to the user; timing, status differences, and out-of-band effects remain exploitable.
- `SSRF-071` Return a single generic error for all outbound failure modes; do not disclose DNS resolution results, connection errors, status codes, or timing differences.
- `SSRF-072` Alert on outbound requests to blocked destinations — these indicate active exploitation attempts.

---

## XML external entities (XXE)

**CWE-611**

**MUST**

- `SSRF-090` Disable DTD processing, external general entities, external parameter entities, and external schema/XInclude resolution in every XML parser.
- `SSRF-091` Apply the same configuration to every parser in the dependency tree, including those used by SOAP, SAML, Office document, SVG, and configuration loaders.
- `SSRF-092` Set an entity expansion limit to prevent billion-laughs denial of service.

```php
// PHP — libxml
libxml_set_external_entity_loader(null);
$dom = new DOMDocument();
$dom->loadXML($xml, LIBXML_NONET | LIBXML_NOENT & ~LIBXML_NOENT);
```

```java
// Java
var f = DocumentBuilderFactory.newInstance();
f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
f.setFeature("http://xml.org/sax/features/external-general-entities", false);
f.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
f.setXIncludeAware(false);
f.setExpandEntityReferences(false);
```

```python
# Python — use defusedxml; the stdlib parsers are not safe by default
from defusedxml.ElementTree import fromstring
```

---

## Network-layer controls

**MUST**

- `SSRF-110` Deny outbound traffic by default from application workloads; allow only required destinations and ports.
- `SSRF-111` Place components performing user-influenced fetches (renderers, importers, scrapers) in a dedicated network segment with no route to internal services.
- `SSRF-112` Block access to the instance metadata service from application containers.
- `SSRF-113` Require internal services to authenticate callers; network position MUST NOT imply trust.
- `SSRF-114` Log and alert on denied egress attempts.

---

## Verification

| Requirement | Method | Evidence |
|---|---|---|
| `SSRF-002`–`SSRF-004` | Test | Payload corpus rejected: `http://127.0.0.1`, `http://169.254.169.254/latest/meta-data/`, `http://[::1]`, `http://0177.0.0.1`, `http://2130706433`, `http://localtest.me`, `file:///etc/passwd`, `gopher://`, `http://user@evil.com@internal/` |
| `SSRF-005`, `SSRF-040`–`SSRF-042` | Test | Rebinding harness: DNS returning public then private address is rejected |
| `SSRF-006` | Test | Redirect to `127.0.0.1` rejected at the hop |
| `SSRF-090`–`SSRF-092` | Test | XXE payload returns a parse error, not file contents; billion-laughs bounded |
| `SSRF-110`–`SSRF-114` | Documented | Egress policy defined in infrastructure code |

---

## Implementation notes

Worked examples for every requirement in this document — configuration, code, and the tests that prove them: **[examples/ssrf.md](examples/ssrf.md)**
