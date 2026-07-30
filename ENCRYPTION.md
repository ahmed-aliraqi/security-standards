# Cryptography and Encryption

<!-- nav:start -->
[Home](README.md) › Data and cryptography › **Cryptography** · [Examples →](examples/encryption.md)

<details>
<summary>All documents</summary>

<br>

**Foundations** — [Standard](SECURITY-STANDARD.md) · [Checklist](SECURITY-CHECKLIST.md) · [Lifecycle](SDLC.md) · [Code review](CODE-REVIEW.md) · [Release gate](PRODUCTION-READINESS.md) · [Compliance](COMPLIANCE.md) · [Glossary](GLOSSARY.md)

**Identity and access** — [Authentication](AUTHENTICATION.md) · [Authorization](AUTHORIZATION.md) · [Sessions](SESSION-MANAGEMENT.md) · [Passwords](PASSWORD-POLICY.md)

**Application security** — [Input validation](INPUT-VALIDATION.md) · [Injection](INJECTION.md) · [XSS](XSS.md) · [CSRF](CSRF.md) · [SSRF](SSRF.md) · [File uploads](FILE-UPLOADS.md) · [API security](API-SECURITY.md) · [Error handling](ERROR-HANDLING.md)

**Data and cryptography** — **Cryptography** · [Secrets](SECRETS-MANAGEMENT.md) · [Database](DATABASE.md) · [Privacy](PRIVACY.md)

**Platform and operations** — [Security headers](SECURITY-HEADERS.md) · [CORS](CORS.md) · [Deployment](DEPLOYMENT.md) · [Logging](LOGGING.md) · [Monitoring](MONITORING.md) · [Incident response](INCIDENT-RESPONSE.md) · [Dependencies](DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](OWASP-TOP10.md) · [CWE mapping](CWE-MAPPING.md)

**Project** — [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

**Examples** — [Authentication](examples/authentication.md) · [Authorization](examples/authorization.md) · [Sessions](examples/session-management.md) · [Passwords](examples/password-policy.md) · [Input validation](examples/input-validation.md) · [Injection](examples/injection.md) · [XSS](examples/xss.md) · [CSRF](examples/csrf.md) · [SSRF](examples/ssrf.md) · [File uploads](examples/file-uploads.md) · [API security](examples/api-security.md) · [Error handling](examples/error-handling.md) · [Cryptography](examples/encryption.md) · [Secrets](examples/secrets-management.md) · [Database](examples/database.md) · [Security headers](examples/security-headers.md) · [CORS](examples/cors.md) · [Deployment](examples/deployment.md) · [Logging](examples/logging.md) · [Dependencies](examples/dependency-management.md)

</details>
<!-- nav:end -->

Cryptography fails quietly. Code that uses ECB mode, a reused nonce, or an unauthenticated cipher produces output that looks exactly like correct output. The rule of thumb: pick from a short list of approved primitives, use a maintained library, and never invent anything.

## Purpose

- Provide a definitive list of approved and prohibited algorithms so choices are not re-litigated per project.
- Define key lifecycle: generation, storage, rotation, and compromise response.
- Standardise TLS configuration and randomness sources.

## Scope

All encryption, hashing, signing, and random number generation in application code, data stores, and transport.

- **Related:** [SECRETS-MANAGEMENT.md](SECRETS-MANAGEMENT.md) · [PASSWORD-POLICY.md](PASSWORD-POLICY.md) · [DATABASE.md](DATABASE.md) · [SECURITY-HEADERS.md](SECURITY-HEADERS.md)
- **Maps to:** OWASP A02:2021 Cryptographic Failures · CWE-327, CWE-326, CWE-330, CWE-338, CWE-311, CWE-321, CWE-323, CWE-347, CWE-916

---

## Core requirements

**MUST**

- `CRY-001` Use only the algorithms and parameters listed in [Approved algorithms](#approved-algorithms).
- `CRY-002` Use vetted, maintained cryptographic libraries provided by the platform or a well-reviewed third party.
- `CRY-003` Use authenticated encryption (AEAD) for all confidentiality operations.
- `CRY-004` Generate all keys, salts, nonces, and tokens from a cryptographically secure random source.
- `CRY-005` Store all keys in a key management service, HSM, or approved secret store. See [SECRETS-MANAGEMENT.md](SECRETS-MANAGEMENT.md).
- `CRY-006` Version every ciphertext and signature with an algorithm and key identifier, to permit rotation and migration.
- `CRY-007` Compare secrets, MACs, and tokens in constant time.
- `CRY-008` Encrypt Restricted data at rest and all data in transit.
- `CRY-009` Define and document a rotation schedule for every key.
- `CRY-010` Fail closed on any cryptographic error; a decryption or verification failure MUST NOT fall through to unprotected behaviour.

**MUST NOT**

- `CRY-011` Design or implement custom cryptographic primitives, modes, protocols, or padding schemes.
- `CRY-012` Use encoding (Base64, hex, URL encoding) or obfuscation as a confidentiality control.
- `CRY-013` Use a prohibited algorithm from [Prohibited](#prohibited).
- `CRY-014` Reuse a nonce or IV with the same key.
- `CRY-015` Use unauthenticated encryption modes (ECB, CBC without a MAC, CTR without a MAC).
- `CRY-016` Hard-code keys, IVs, or salts in source code, configuration files in version control, or container images.
- `CRY-017` Log, print, or transmit key material.
- `CRY-018` Use the same key for more than one purpose (encryption, signing, token generation).

---

## Approved algorithms

### Symmetric encryption

| Use | Required | Notes |
|---|---|---|
| General data at rest and in transit | **AES-256-GCM** | 96-bit random nonce; never reuse per key |
| Nonce-misuse resistance required | **AES-256-GCM-SIV** | Preferred where nonce uniqueness cannot be guaranteed |
| No AES hardware acceleration | **ChaCha20-Poly1305** | 96-bit nonce |
| Large volume under one key | Rekey before 2^32 messages | Or use a key hierarchy with per-object data keys |

### Asymmetric, hashing, and derivation

| Use | Required | Minimum |
|---|---|---|
| Digital signature | Ed25519, ECDSA P-256, RSA-PSS | RSA ≥ 3072 bits |
| Key exchange | X25519, ECDH P-256 | — |
| Key transport | RSA-OAEP (SHA-256) | RSA ≥ 3072 bits |
| Hashing / integrity | SHA-256, SHA-384, SHA-512, SHA-3 | — |
| Message authentication | HMAC-SHA-256 | 256-bit key |
| Password hashing | Argon2id, bcrypt | See [PASSWORD-POLICY.md](PASSWORD-POLICY.md#parameter-baseline) |
| Key derivation from a key | HKDF-SHA-256 | Distinct `info` per purpose |
| Key derivation from a password | Argon2id, PBKDF2-SHA-256 (≥ 600,000 iterations) | — |
| High-entropy token hashing | SHA-256 | Slow hashing unnecessary for ≥ 128-bit tokens |

### Prohibited

**MUST NOT** be used for any security purpose:

| Category | Prohibited |
|---|---|
| Ciphers | DES, 3DES, RC2, RC4, Blowfish, IDEA, export/anonymous/NULL suites |
| Modes | ECB; CBC/CTR/OFB/CFB without an authenticated MAC |
| Hashes | MD2, MD4, MD5, SHA-0, SHA-1 (for signatures, integrity, or passwords) |
| Password storage | Any fast general-purpose hash, plain or salted |
| Asymmetric | RSA < 2048 bits (3072 required for new systems), DSA, ECC curves below 256 bits, custom curves |
| Padding | PKCS#1 v1.5 for encryption; unauthenticated PKCS#7 |
| Randomness | `rand()`, `mt_rand()`, `Math.random()`, `java.util.Random`, `random.random()`, time-seeded generators |
| Protocols | SSLv2, SSLv3, TLS 1.0, TLS 1.1 |

Legacy compatibility with a prohibited algorithm REQUIRES a time-bound exception under [COMPLIANCE.md](COMPLIANCE.md#exceptions), with a migration plan.

---

## Encryption at rest

**MUST**

- `CRY-040` Encrypt all storage volumes, databases, object storage, backups, snapshots, and message queues holding Confidential or Restricted data.
- `CRY-041` Apply application-layer or column-level encryption to Restricted fields in addition to volume encryption, so that database or storage access alone does not disclose them.
- `CRY-042` Use envelope encryption: a key management service holds the key-encryption key; per-object or per-tenant data-encryption keys are generated fresh and stored wrapped.
- `CRY-043` Bind ciphertext to its context using additional authenticated data (record identifier, tenant, field name) to prevent ciphertext substitution.
- `CRY-044` Store the algorithm identifier, key identifier, nonce, and ciphertext in a self-describing envelope.
- `CRY-045` Encrypt logs, caches, temporary files, and swap that may contain Restricted data — or prevent such data reaching them.

**MUST NOT**

- `CRY-046` Store an encryption key in the same store as the data it protects.
- `CRY-047` Use a single static key for the lifetime of the system with no rotation path.

### Reference envelope

```
version || key_id || nonce(12) || ciphertext || tag(16)
```

```php
// PHP — AES-256-GCM with AAD binding, versioned envelope
function encryptField(string $plaintext, string $key, string $keyId, string $aad): string {
    $nonce = random_bytes(12);
    $tag   = '';
    $ct    = openssl_encrypt(
        $plaintext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce, $tag, $aad, 16
    );
    if ($ct === false) { throw new RuntimeException('encryption_failed'); }
    return base64_encode("v1|{$keyId}|" . $nonce . $tag . $ct);
}
```

```php
// Decryption verifies the tag and the AAD binding before returning anything — CRY-010, CRY-043
function decryptField(string $envelope, callable $keyResolver, string $aad): string
{
    [$version, $keyId, $payload] = explode('|', $envelope, 3);

    if ($version !== 'v1') {
        throw new RuntimeException('unsupported_ciphertext_version');   // CRY-006
    }

    $raw   = base64_decode($payload, strict: true);
    $nonce = substr($raw, 0, 12);
    $tag   = substr($raw, 12, 16);
    $ct    = substr($raw, 28);

    $plaintext = openssl_decrypt(
        $ct, 'aes-256-gcm', $keyResolver($keyId), OPENSSL_RAW_DATA, $nonce, $tag, $aad
    );

    if ($plaintext === false) {
        throw new RuntimeException('decryption_failed');                // never fall through
    }

    return $plaintext;
}
```

---

## Encryption in transit

**MUST**

- `CRY-060` Use TLS 1.2 or higher for every network connection carrying application data. TLS 1.3 SHOULD be the default.
- `CRY-061` Verify certificates fully: chain, hostname, expiry, and revocation status.
- `CRY-062` Use only approved cipher suites ([Approved TLS configuration](#approved-tls-configuration)) with forward secrecy.
- `CRY-063` Enable HSTS with `max-age` of at least one year, `includeSubDomains`, and preload eligibility. See [SECURITY-HEADERS.md](SECURITY-HEADERS.md#strict-transport-security).
- `CRY-064` Encrypt internal service-to-service traffic crossing a host or network boundary; mutual TLS SHOULD be used.
- `CRY-065` Automate certificate issuance and renewal, and alert at least 30 days before expiry.
- `CRY-066` Publish CAA DNS records restricting which authorities may issue for the domain.
- `CRY-067` Monitor Certificate Transparency logs for unexpected issuance.

**MUST NOT**

- `CRY-068` Disable certificate verification in any environment handling real data.
- `CRY-069` Support renegotiation, compression (CRIME), or session tickets without rotation.
- `CRY-070` Pin certificates in a way that cannot be updated out-of-band — pin failure is an outage with no remote remedy.

### Approved TLS configuration

```
TLS 1.3:
  TLS_AES_256_GCM_SHA384
  TLS_CHACHA20_POLY1305_SHA256
  TLS_AES_128_GCM_SHA256

TLS 1.2 (ECDHE only, AEAD only):
  ECDHE-ECDSA-AES256-GCM-SHA384
  ECDHE-RSA-AES256-GCM-SHA384
  ECDHE-ECDSA-CHACHA20-POLY1305
  ECDHE-RSA-CHACHA20-POLY1305
  ECDHE-ECDSA-AES128-GCM-SHA256
  ECDHE-RSA-AES128-GCM-SHA256

Curves:  X25519, prime256v1, secp384r1
DH:      ≥ 2048-bit, generated per deployment
```

Target: Qualys SSL Labs grade **A** or better for all internet-facing endpoints, verified at least quarterly.

---

## Key management

**MUST**

- `CRY-090` Generate keys inside a key management service or HSM where the platform supports it; otherwise generate with a CSPRNG on a trusted host.
- `CRY-091` Store keys in a KMS, HSM, or approved secret store — never in application code, configuration in version control, environment files committed to a repository, or container images.
- `CRY-092` Restrict key access to the specific workload identity that requires it, by policy.
- `CRY-093` Log every key use (encrypt, decrypt, sign, unwrap) for Restricted data keys, and alert on anomalous volume or origin.
- `CRY-094` Separate keys by environment, tenant class, and purpose.
- `CRY-095` Define a documented key hierarchy: root/master key → key-encryption keys → data-encryption keys.
- `CRY-096` Support key revocation and define the compromise response, including re-encryption scope.
- `CRY-097` Back up key material in escrow with dual control where loss would render data unrecoverable.
- `CRY-098` Destroy retired key material securely, after confirming no ciphertext depends on it.

**MUST NOT**

- `CRY-099` Transmit key material over an unencrypted channel, by email, or through a chat system.
- `CRY-100` Grant a single individual unilateral access to root key material.

### Rotation

**MUST**

- `CRY-110` Rotate keys on the schedule below, and immediately on suspected compromise, on the departure of anyone with access, and on any change in the key's trust assumptions.
- `CRY-111` Support decryption with retired keys during the migration window, and re-encrypt data on access or by a background job.
- `CRY-112` Track and report the proportion of data re-encrypted under the current key.

| Key type | Maximum lifetime |
|---|---|
| TLS certificate | 90 days (automated) — 398 days maximum |
| Data-encryption key | 1 year, or per volume limits |
| Key-encryption key | 1 year |
| Root / master key | 3 years, with annual review |
| Signing key (tokens) | 90 days, with overlapping validity |
| API key / service credential | 90 days | 
| Session signing key | 90 days |
| Webhook signing secret | 180 days, rotated with overlap |

---

## Hashing and integrity

**MUST**

- `CRY-130` Use SHA-256 or stronger for integrity.
- `CRY-131` Use HMAC-SHA-256 with a secret key where authenticity, not merely integrity, is required.
- `CRY-132` Verify integrity before acting on data — verify-then-decrypt, verify-then-parse, verify-then-deserialise.
- `CRY-133` Compare digests in constant time.
- `CRY-134` Use Subresource Integrity for externally hosted scripts and stylesheets.

**MUST NOT**

- `CRY-135` Use an unkeyed hash where authenticity is required.
- `CRY-136` Use a naive `hash(secret || message)` construction; use HMAC.
- `CRY-137` Truncate a MAC below 128 bits.

---

## Random number generation

**MUST**

- `CRY-150` Use a cryptographically secure random source for every security-relevant value: session identifiers, tokens, nonces, IVs, salts, keys, one-time codes, and CSRF tokens.
- `CRY-151` Use at least 128 bits of entropy for identifiers and tokens; 256 bits for long-lived secrets.
- `CRY-152` Use rejection sampling for bounded ranges to avoid modulo bias.
- `CRY-153` Verify entropy availability on constrained hosts and container images at startup.

**MUST NOT**

- `CRY-154` Use a non-cryptographic PRNG, a time-based seed, a UUIDv1 (which encodes a MAC address and timestamp), or a hash of predictable data for a security value.

### Approved sources

| Platform | Required API |
|---|---|
| PHP | `random_bytes()`, `random_int()` |
| Node.js | `crypto.randomBytes()`, `crypto.randomUUID()`, `crypto.randomInt()` |
| Browser | `crypto.getRandomValues()`, `crypto.randomUUID()` |
| Python | `secrets` module |
| Java | `SecureRandom` (default provider, no explicit seed) |
| Go | `crypto/rand` |
| .NET | `RandomNumberGenerator` |
| Ruby | `SecureRandom` |
| Rust | `rand::rngs::OsRng`, `getrandom` |

---

## Tokens and signed values

**MUST**

- `CRY-170` Sign and verify all client-held state (signed cookies, signed URLs, download tokens) with HMAC-SHA-256 or an approved asymmetric signature.
- `CRY-171` Include an expiry and a purpose/audience in every signed value, and verify both.
- `CRY-172` Include a key identifier so signing keys can rotate.
- `CRY-173` Verify the signature before parsing or deserialising the payload.
- `CRY-174` Treat all client-held state as readable; Restricted data MUST NOT be placed in it.

See [API-SECURITY.md](API-SECURITY.md#json-web-tokens).

---

## Cryptographic agility

**MUST**

- `CRY-190` Centralise cryptographic operations behind a single internal module so that algorithms can be changed in one place.
- `CRY-191` Version every ciphertext, signature, and hash so that a migration can identify what must be re-processed.
- `CRY-192` Maintain an inventory of algorithms, key types, and their locations, reviewed annually.

**SHOULD**

- `CRY-193` Plan for post-quantum migration: prefer hybrid key exchange where supported, and inventory long-lived encrypted data whose confidentiality must outlast the transition.

---

## Verification

| Requirement | Method | Evidence |
|---|---|---|
| `CRY-001`, `CRY-013` | Automated | SAST rules prohibiting deprecated algorithms; dependency scan |
| `CRY-003`, `CRY-015` | Manual review | Every encryption call site uses an AEAD mode |
| `CRY-004`, `CRY-150`–`CRY-154` | Automated | Lint rule prohibiting non-CSPRNG APIs |
| `CRY-060`–`CRY-067` | Automated | TLS scan in pipeline; grade A asserted |
| `CRY-068` | Automated | SAST rule prohibiting verification bypass flags |
| `CRY-091`, `CRY-016` | Automated | Secret scanning; image scan for embedded keys |
| `CRY-110`–`CRY-112` | Documented | Key inventory with last-rotation dates |
| `CRY-007`, `CRY-133` | Manual review | Constant-time comparison at every secret comparison site |

---

## Implementation notes

Worked examples for every requirement in this document — configuration, code, and the tests that prove them: **[examples/encryption.md](examples/encryption.md)**
