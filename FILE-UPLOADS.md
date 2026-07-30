# File Upload Security

<!-- nav:start -->
[Home](README.md) › Application security › **File uploads** · [Examples →](examples/file-uploads.md)

<details>
<summary>All documents</summary>

<br>

**Foundations** — [Standard](SECURITY-STANDARD.md) · [Checklist](SECURITY-CHECKLIST.md) · [Lifecycle](SDLC.md) · [Code review](CODE-REVIEW.md) · [Release gate](PRODUCTION-READINESS.md) · [Compliance](COMPLIANCE.md) · [Glossary](GLOSSARY.md)

**Identity and access** — [Authentication](AUTHENTICATION.md) · [Authorization](AUTHORIZATION.md) · [Sessions](SESSION-MANAGEMENT.md) · [Passwords](PASSWORD-POLICY.md)

**Application security** — [Input validation](INPUT-VALIDATION.md) · [Injection](INJECTION.md) · [XSS](XSS.md) · [CSRF](CSRF.md) · [SSRF](SSRF.md) · **File uploads** · [API security](API-SECURITY.md) · [Error handling](ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](ENCRYPTION.md) · [Secrets](SECRETS-MANAGEMENT.md) · [Database](DATABASE.md) · [Privacy](PRIVACY.md)

**Platform and operations** — [Security headers](SECURITY-HEADERS.md) · [CORS](CORS.md) · [Deployment](DEPLOYMENT.md) · [Logging](LOGGING.md) · [Monitoring](MONITORING.md) · [Incident response](INCIDENT-RESPONSE.md) · [Dependencies](DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](OWASP-TOP10.md) · [CWE mapping](CWE-MAPPING.md)

**Project** — [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

**Examples** — [Authentication](examples/authentication.md) · [Authorization](examples/authorization.md) · [Sessions](examples/session-management.md) · [Passwords](examples/password-policy.md) · [Input validation](examples/input-validation.md) · [Injection](examples/injection.md) · [XSS](examples/xss.md) · [CSRF](examples/csrf.md) · [SSRF](examples/ssrf.md) · [File uploads](examples/file-uploads.md) · [API security](examples/api-security.md) · [Error handling](examples/error-handling.md) · [Cryptography](examples/encryption.md) · [Secrets](examples/secrets-management.md) · [Database](examples/database.md) · [Security headers](examples/security-headers.md) · [CORS](examples/cors.md) · [Deployment](examples/deployment.md) · [Logging](examples/logging.md) · [Dependencies](examples/dependency-management.md)

</details>
<!-- nav:end -->

File upload is the rare feature that combines untrusted content, filesystem or storage access, and content serving in one request. A single missing control — an extension check without content inspection, a file written inside the web root — turns it into remote code execution.

## Purpose

- Define independent controls at each layer: accept, validate, store, scan, and serve.
- Stop the classic bypasses: double extensions, polyglots, path traversal, zip bombs, and SVG scripting.
- Prevent uploaded content from ever executing or rendering in the application's own origin.

## Scope

Every upload path, including direct-to-storage uploads with pre-signed URLs, server-side imports from a URL, and any endpoint that later serves the stored content back.

- **Related:** [INPUT-VALIDATION.md](INPUT-VALIDATION.md) · [XSS.md](XSS.md) · [SSRF.md](SSRF.md) · [AUTHORIZATION.md](AUTHORIZATION.md)
- **Maps to:** OWASP A01:2021, A03:2021, A04:2021, A05:2021 · CWE-434, CWE-22, CWE-73, CWE-646, CWE-616, CWE-409

---

## Core requirements

**MUST**

- `UPL-001` Authenticate and authorise every upload request.
- `UPL-002` Enforce a maximum file size at the edge and in the application.
- `UPL-003` Validate the file type by content inspection, not by extension or client-supplied `Content-Type`.
- `UPL-004` Accept only file types on an explicit allow list, per upload context.
- `UPL-005` Generate a new, random server-side filename; never use the client-supplied name on disk.
- `UPL-006` Store uploaded files outside the web root, or in object storage with no public read.
- `UPL-007` Store files without execute permission, and on a mount with `noexec` where available.
- `UPL-008` Scan uploads for malware before they become accessible.
- `UPL-009` Serve uploads through an authorising handler, or via short-lived signed URLs.
- `UPL-010` Set `Content-Type`, `Content-Disposition`, and `X-Content-Type-Options: nosniff` on every download response.
- `UPL-011` Rate limit uploads by principal and by source, and enforce per-principal storage quotas.
- `UPL-012` Log every upload with principal, original name, stored key, size, detected type, and scan result.

**MUST NOT**

- `UPL-013` Trust the client-supplied filename, extension, `Content-Type`, or file size.
- `UPL-014` Place uploaded files in a directory served directly by the web server.
- `UPL-015` Allow user input to determine the storage path, directory, or bucket.
- `UPL-016` Execute, `include`, `require`, evaluate, or interpret an uploaded file.
- `UPL-017` Serve user-uploaded content from the application's own origin without the isolation controls in [Serving files](#serving-files).

---

## Size and resource limits

**MUST**

- `UPL-030` Enforce limits at three layers: reverse proxy, application server, and application code.
- `UPL-031` Reject over-limit requests early, before buffering the full body, and return `413`.
- `UPL-032` Limit the number of files per request and the total request size.
- `UPL-033` Enforce a disk and memory quota for temporary upload storage, and clean up temporary files on every code path including error paths.
- `UPL-034` Enforce a decompression ratio limit and a maximum expanded size for archives and compressed formats.
- `UPL-035` Enforce a maximum pixel count (not only byte size) for images, to bound decoder memory use.
- `UPL-036` Enforce a processing timeout for every transformation.

### Baseline limits

| Context | Maximum size | Maximum count |
|---|---|---|
| Profile image | 5 MB | 1 |
| Document attachment | 25 MB | 10 per request |
| Bulk import (CSV/XLSX) | 50 MB | 1 |
| Media | 500 MB (chunked/resumable) | 1 |
| Image dimensions | 50 megapixels | — |
| Archive expansion ratio | 100:1 | — |

---

## Type validation

Validation MUST apply, in order: extension allow list → declared type consistency → content inspection → format-specific structural validation.

**MUST**

- `UPL-050` Maintain an allow list of permitted extensions per upload context.
- `UPL-051` Determine the true type by inspecting file content (magic bytes / `libmagic`), and require it to match the allow list.
- `UPL-052` Require consistency between the extension, the detected content type, and the declared `Content-Type`; reject on mismatch.
- `UPL-053` Perform format-specific structural validation: decode images, parse PDFs, open archives without extracting, and reject malformed files.
- `UPL-054` Reject files with multiple extensions (`report.pdf.php`), trailing dots or spaces, control characters, or reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`).
- `UPL-055` Normalise Unicode in the original filename before validation and reject bidirectional override characters.

**MUST NOT**

- `UPL-056` Use a deny list of dangerous extensions.
- `UPL-057` Rely on the extension alone.
- `UPL-058` Rely on the client-supplied `Content-Type` header.
- `UPL-059` Accept executable, script, or server-interpretable types in a user-facing upload context: `.php*`, `.phtml`, `.jsp*`, `.asp*`, `.aspx`, `.cgi`, `.pl`, `.py`, `.rb`, `.sh`, `.exe`, `.dll`, `.so`, `.jar`, `.war`, `.bat`, `.cmd`, `.ps1`, `.msi`, `.htaccess`, `.htpasswd`, `web.config`.

### Type-specific requirements

| Type | Requirement |
|---|---|
| **Images** | Decode fully and re-encode to a canonical format. Strip all metadata. Reject on decode failure. |
| **SVG** | Treat as HTML. Sanitise with an allow-list sanitiser removing `<script>`, event handlers, `<foreignObject>`, and external references — or convert to raster and discard the source. Never serve raw SVG from the application origin. |
| **PDF** | Validate structure. Reject or strip embedded JavaScript, launch actions, and embedded files. Render in a sandboxed viewer. |
| **Office documents** | Reject macro-enabled formats (`.docm`, `.xlsm`, `.pptm`) unless a documented business need exists; scan and quarantine where accepted. |
| **Archives** | Enforce expansion ratio and total size. Reject entries with absolute paths, `..` segments, symlinks, or hard links (Zip Slip). Extract to an isolated directory and re-validate each entry. |
| **CSV / spreadsheet** | Enforce row, column, and cell length limits. Neutralise formula-leading characters on export. See [XSS.md](XSS.md#csv--spreadsheet-injection). |
| **Video / audio** | Transcode in a sandboxed, resource-limited worker. Never pass user-controlled values to the encoder's command line. See [INJECTION.md](INJECTION.md#os-command-injection). |
| **Fonts, archives of code, binaries** | Prohibited unless the product function requires them, with a documented threat model. |

---

## Filename and path handling

**MUST**

- `UPL-080` Generate the stored filename server-side from a CSPRNG (UUIDv4 / ULID) plus a validated extension derived from the *detected* type.
- `UPL-081` Store the original filename as metadata only, encoded at output.
- `UPL-082` Construct storage paths from server-controlled components only.
- `UPL-083` Resolve the final path canonically and verify it is inside the intended base directory before any write.
- `UPL-084` Reject path traversal sequences in any form: `../`, `..\\`, URL-encoded, double-encoded, and Unicode variants.
- `UPL-085` Partition storage by a server-derived key (tenant, principal, date) to bound directory size and enforce isolation.

**MUST NOT**

- `UPL-086` Concatenate any client-supplied value into a filesystem path or object key.
- `UPL-087` Allow the client to influence the stored extension.

```
# REQUIRED shape
uploads/{tenant_id}/{yyyy}/{mm}/{ulid}.{detected_ext}
```

---

## Metadata stripping

**MUST**

- `UPL-100` Strip EXIF, IPTC, XMP, GPS, and all other metadata from images before storage or serving.
- `UPL-101` Strip document metadata (author, organisation, revision history, comments, tracked changes) from documents made available to other users.
- `UPL-102` Strip embedded thumbnails, which can retain the pre-edit image.
- `UPL-103` Where metadata must be retained for a product function, store it separately with the same access controls as the file, and never in the served artefact.

**Rationale:** GPS coordinates and device identifiers in user photographs are a privacy incident by default. See [PRIVACY.md](PRIVACY.md).

---

## Malware scanning

**MUST**

- `UPL-120` Scan every uploaded file with an anti-malware engine before it is made accessible to any principal.
- `UPL-121` Quarantine on detection, notify the security team, and log the event.
- `UPL-122` Fail closed: if scanning is unavailable, hold the file in a pending state; do not release it unscanned.
- `UPL-123` Scan in an isolated environment with no access to production data or internal services.
- `UPL-124` Keep signatures current — at least daily.
- `UPL-125` Rescan stored files on signature updates for retained, shareable content on Tier 1 systems.

**SHOULD**

- `UPL-126` Add content disarm and reconstruction (CDR) for documents in high-risk contexts.
- `UPL-127` Use more than one engine for files shared between organisations.

---

## Storage

**MUST**

- `UPL-140` Store files in object storage with public access blocked at the bucket level, or on a filesystem outside the web root.
- `UPL-141` Enforce server-side encryption at rest. See [ENCRYPTION.md](ENCRYPTION.md).
- `UPL-142` Apply least-privilege storage credentials: the application identity MUST be limited to the specific bucket and prefix.
- `UPL-143` Enable versioning and deletion protection for business-critical content.
- `UPL-144` Enforce retention and deletion per [PRIVACY.md](PRIVACY.md#retention-and-deletion).
- `UPL-145` Mount upload directories `noexec`, `nosuid`, `nodev` where a local filesystem is used.
- `UPL-146` Set restrictive file permissions (`0640` or tighter) and ownership distinct from the web server user where possible.

**MUST NOT**

- `UPL-147` Enable public-read ACLs or list permissions on upload buckets.
- `UPL-148` Store uploads on the same volume as application code or configuration.

### Direct-to-storage uploads

**MUST**

- `UPL-160` Issue pre-signed upload URLs server-side after authorisation, scoped to a single object key, a single method, a maximum size, and a content type.
- `UPL-161` Expire pre-signed upload URLs within 15 minutes.
- `UPL-162` Validate and scan the object after upload, on notification, before marking it available.
- `UPL-163` Treat the object as untrusted until post-upload validation completes.

---

## Serving files

**MUST**

- `UPL-180` Authorise every download request against the requesting principal and the specific object. See [AUTHORIZATION.md](AUTHORIZATION.md#object-level-authorization-idor).
- `UPL-181` Serve user-uploaded content from a separate origin (a distinct domain, not a subdomain sharing cookies) where inline rendering is required.
- `UPL-182` Set `Content-Disposition: attachment; filename="…"` with an encoded, sanitised filename for any type not explicitly safe to render inline.
- `UPL-183` Set `X-Content-Type-Options: nosniff` on every file response.
- `UPL-184` Set the `Content-Type` from the server's *detected* type, never from stored client input.
- `UPL-185` Apply a restrictive CSP to responses serving user content: `default-src 'none'; sandbox`.
- `UPL-186` Use short-lived signed URLs (≤ 15 minutes) where direct storage access is used, scoped to a single object.
- `UPL-187` Set `Cache-Control: private, no-store` for non-public content.

**MUST NOT**

- `UPL-188` Serve user-uploaded HTML, SVG, or XML inline from the application origin.
- `UPL-189` Reflect the client-supplied filename into `Content-Disposition` without encoding — CRLF and quote injection are possible. See [INJECTION.md](INJECTION.md#header-log-and-protocol-injection).
- `UPL-190` Use long-lived or unscoped signed URLs.

### Reference response

```
HTTP/1.1 200 OK
Content-Type: application/pdf
Content-Disposition: attachment; filename="report.pdf"; filename*=UTF-8''report.pdf
X-Content-Type-Options: nosniff
Content-Security-Policy: default-src 'none'; sandbox
Cache-Control: private, no-store
```

---

## Server configuration

**MUST**

- `UPL-200` Disable script execution in upload directories at the web server and runtime level.
- `UPL-201` Disable directory listing.
- `UPL-202` Ensure the upload path cannot be reached by a request path, where files are stored locally.

Web server configuration for upload paths: [examples/deployment.md](examples/deployment.md).

---

## Verification

| Requirement | Method | Evidence |
|---|---|---|
| `UPL-003`, `UPL-050`–`UPL-059` | Test | Polyglot and double-extension corpus rejected (`shell.php.jpg`, GIF-header PHP, SVG with `<script>`, `.htaccess`) |
| `UPL-005`, `UPL-080`–`UPL-087` | Test | Traversal payloads rejected; stored name is random and unrelated to input |
| `UPL-002`, `UPL-030`–`UPL-036` | Test | Over-limit upload returns `413`; zip bomb rejected |
| `UPL-100`–`UPL-102` | Test | GPS-tagged image round-trips with no EXIF |
| `UPL-120`–`UPL-122` | Test | EICAR test file quarantined; scanner outage leaves file pending |
| `UPL-180`, `UPL-186` | Test | Another principal's object returns `403`/`404`; expired signed URL rejected |
| `UPL-182`–`UPL-185`, `UPL-188` | Test | Uploaded `.html`/`.svg` does not execute in the application origin |
| `UPL-200` | Test | Request for an uploaded `.php` returns `403`/`404`, not executed output |

---

## Implementation notes

Worked examples for every requirement in this document — configuration, code, and the tests that prove them: **[examples/file-uploads.md](examples/file-uploads.md)**
