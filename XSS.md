# Cross-Site Scripting (XSS)

<!-- nav:start -->
[Home](README.md) › Application security › **XSS** · [Examples →](examples/xss.md)

<details>
<summary>All documents</summary>

<br>

**Foundations** — [Standard](SECURITY-STANDARD.md) · [Checklist](SECURITY-CHECKLIST.md) · [Lifecycle](SDLC.md) · [Code review](CODE-REVIEW.md) · [Release gate](PRODUCTION-READINESS.md) · [Compliance](COMPLIANCE.md) · [Glossary](GLOSSARY.md)

**Identity and access** — [Authentication](AUTHENTICATION.md) · [Authorization](AUTHORIZATION.md) · [Sessions](SESSION-MANAGEMENT.md) · [Passwords](PASSWORD-POLICY.md)

**Application security** — [Input validation](INPUT-VALIDATION.md) · [Injection](INJECTION.md) · **XSS** · [CSRF](CSRF.md) · [SSRF](SSRF.md) · [File uploads](FILE-UPLOADS.md) · [API security](API-SECURITY.md) · [Error handling](ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](ENCRYPTION.md) · [Secrets](SECRETS-MANAGEMENT.md) · [Database](DATABASE.md) · [Privacy](PRIVACY.md)

**Platform and operations** — [Security headers](SECURITY-HEADERS.md) · [CORS](CORS.md) · [Deployment](DEPLOYMENT.md) · [Logging](LOGGING.md) · [Monitoring](MONITORING.md) · [Incident response](INCIDENT-RESPONSE.md) · [Dependencies](DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](OWASP-TOP10.md) · [CWE mapping](CWE-MAPPING.md)

**Project** — [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

**Examples** — [Authentication](examples/authentication.md) · [Authorization](examples/authorization.md) · [Sessions](examples/session-management.md) · [Passwords](examples/password-policy.md) · [Input validation](examples/input-validation.md) · [Injection](examples/injection.md) · [XSS](examples/xss.md) · [CSRF](examples/csrf.md) · [SSRF](examples/ssrf.md) · [File uploads](examples/file-uploads.md) · [API security](examples/api-security.md) · [Error handling](examples/error-handling.md) · [Cryptography](examples/encryption.md) · [Secrets](examples/secrets-management.md) · [Database](examples/database.md) · [Security headers](examples/security-headers.md) · [CORS](examples/cors.md) · [Deployment](examples/deployment.md) · [Logging](examples/logging.md) · [Dependencies](examples/dependency-management.md)

</details>
<!-- nav:end -->

XSS gives an attacker the user's session inside the user's browser — every action the victim can perform, performed silently. It is prevented by **context-correct output encoding**, reinforced by **Content Security Policy**. Input filtering is supplementary and must never be the primary defence.

## Purpose

- Define which encoder belongs in which output context, since the wrong encoder is equivalent to none.
- Cover the three variants — stored, reflected, and DOM-based — including framework-specific sinks.
- Make CSP, `HttpOnly`, and content-type discipline the safety net behind encoding.

## Scope

Any response that renders untrusted data: HTML pages, templates, JSON consumed by a browser, exports, PDFs, emails, and client-side rendering.

- **Related:** [INPUT-VALIDATION.md](INPUT-VALIDATION.md) · [SECURITY-HEADERS.md](SECURITY-HEADERS.md) · [SESSION-MANAGEMENT.md](SESSION-MANAGEMENT.md) · [FILE-UPLOADS.md](FILE-UPLOADS.md)
- **Maps to:** OWASP A03:2021 Injection · CWE-79, CWE-80, CWE-83, CWE-116, CWE-1021

---

## Core requirements

**MUST**

- `XSS-001` Encode all untrusted data at the point of output, using an encoder appropriate to the destination context.
- `XSS-002` Use a template engine with contextual auto-escaping enabled by default.
- `XSS-003` Treat as untrusted: request data, database contents, third-party API responses, file contents, filenames, error messages, and any value not produced by the application's own code path.
- `XSS-004` Deploy a Content Security Policy that prohibits inline script and `eval`. See [SECURITY-HEADERS.md](SECURITY-HEADERS.md#content-security-policy).
- `XSS-005` Set `HttpOnly` on session cookies so that a successful XSS cannot exfiltrate the session identifier. See [SESSION-MANAGEMENT.md](SESSION-MANAGEMENT.md#cookie-attributes).
- `XSS-006` Set `X-Content-Type-Options: nosniff` and an explicit, correct `Content-Type` with charset on every response.
- `XSS-007` Sanitise user-supplied HTML with a maintained allow-list sanitiser, server-side, where rich text is a product requirement.
- `XSS-008` Serve user-uploaded content from a separate origin, or with `Content-Disposition: attachment` and a non-renderable content type. See [FILE-UPLOADS.md](FILE-UPLOADS.md#serving-files).

**MUST NOT**

- `XSS-009` Disable the template engine's auto-escaping globally.
- `XSS-010` Use raw/unescaped output directives (`{!! !!}`, `{{{ }}}`, `v-html`, `dangerouslySetInnerHTML`, `[innerHTML]`) with data that has not passed a server-side allow-list sanitiser.
- `XSS-011` Insert untrusted data into a `<script>` block, an event handler attribute, a `style` block, or a URL scheme position.
- `XSS-012` Rely on the legacy `X-XSS-Protection` header; it MUST be set to `0` or omitted.
- `XSS-013` Rely on input filtering or blocklists (`<script>`, `javascript:`) as the primary defence.

---

## Encoding by context

Encoding MUST match the context in which the value lands. The wrong encoder is equivalent to no encoder.

**MUST**

- `XSS-020` Apply the encoder that matches the destination context in the table below, and quote every HTML attribute so that an unquoted-attribute context never arises.

| Context | Example | Required encoding |
|---|---|---|
| HTML element body | `<p>DATA</p>` | HTML entity encode `& < > " '` |
| HTML attribute (quoted) | `<a title="DATA">` | HTML attribute encode; attribute MUST be quoted |
| HTML attribute (unquoted) | `<a title=DATA>` | **Prohibited.** Always quote attributes. |
| URL parameter | `<a href="/s?q=DATA">` | URL percent-encode the value, then HTML attribute encode |
| Full URL in `href`/`src` | `<a href="DATA">` | Validate scheme against allow list (`https`, `http`, `mailto`), then encode |
| JavaScript string literal | `var x = "DATA";` | **Avoid.** Serialise as JSON in a `<script type="application/json">` block and parse. |
| JavaScript in event handler | `onclick="f('DATA')"` | **Prohibited.** Attach listeners in code. |
| CSS value | `style="width: DATA"` | **Avoid.** Allow list of numeric values with units only. |
| JSON response body | `{"name":"DATA"}` | JSON encode; `Content-Type: application/json`; `nosniff` |
| HTML comment | `<!-- DATA -->` | **Prohibited.** |
| Tag name / attribute name | `<DATA>` / `<a DATA=…>` | **Prohibited.** |

---

## Stored XSS

**MUST**

- `XSS-030` Encode at output, not at storage. The storage layer MUST hold the original value.
- `XSS-031` Where HTML must be stored (rich text), sanitise server-side on write **and** encode/sanitise on read.
- `XSS-032` Re-sanitise stored HTML when the sanitiser's policy or version changes materially.
- `XSS-033` Encode data that reaches administrative interfaces, exports, PDF renderers, and email templates — these are frequently missed sinks and often carry higher privilege.

**MUST NOT**

- `XSS-034` Encode on write as the sole control — the same value may be rendered into HTML, JSON, CSV, and PDF contexts, each requiring different treatment.
- `XSS-035` Assume data already in the database is safe.

### CSV / spreadsheet injection

**MUST**

- `XSS-036` Prefix any exported cell value beginning with `=`, `+`, `-`, `@`, tab, or carriage return with a single quote, or quote the field and strip the leading character.
- `XSS-037` Serve exports with `Content-Type: text/csv` and `Content-Disposition: attachment`.

---

## Reflected XSS

**MUST**

- `XSS-050` Encode all request-derived values reflected into a response — including query parameters, path segments, headers, and the request URL itself.
- `XSS-051` Encode values reflected into error pages, search-result summaries, "not found" messages, and validation messages.
- `XSS-052` Return an explicit `Content-Type` with charset on every response, including error responses.
- `XSS-053` Validate and encode any value used to construct a redirect or a link. See [INJECTION.md](INJECTION.md#open-redirect).

---

## DOM-based XSS

**MUST**

- `XSS-070` Use safe DOM APIs: `textContent`, `setAttribute` with a validated attribute name, `classList`, and framework binding.
- `XSS-071` Validate the scheme of any URL assigned to `href`, `src`, `action`, `formaction`, or `data` against an allow list.
- `XSS-072` Validate the origin of every `postMessage` receiver, and specify an explicit `targetOrigin` when sending. `*` is prohibited for anything but public data.
- `XSS-073` Treat as sources: `location` (and all its properties), `document.referrer`, `document.cookie`, `window.name`, `postMessage` data, `localStorage`, `sessionStorage`, and any server data interpolated into script.
- `XSS-074` Adopt Trusted Types on Tier 1 applications, enforcing `require-trusted-types-for 'script'` via CSP.

**MUST NOT**

- `XSS-075` Assign untrusted data to `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `document.writeln`, `Range.createContextualFragment`, or `Element.setHTML` without a sanitiser.
- `XSS-076` Pass untrusted data to `eval`, `Function`, `setTimeout`/`setInterval` with a string argument, `execScript`, or dynamic `import()` with a user-controlled specifier.
- `XSS-077` Use `jQuery.html()`, `$(userInput)`, or equivalent selector-as-HTML constructions with untrusted data.
- `XSS-078` Assign a user-controlled value to `location`, `location.href`, or `window.open` without scheme validation.

### Framework-specific prohibitions

| Framework | Prohibited with untrusted data |
|---|---|
| React | `dangerouslySetInnerHTML`, `ref` callbacks writing HTML, user-controlled component types, `href` without scheme validation |
| Vue | `v-html`, dynamic `:is` from user input, `v-bind` of an entire user-controlled object |
| Angular | `bypassSecurityTrustHtml`/`…TrustUrl`/`…TrustScript`/`…TrustResourceUrl`, `[innerHTML]` with unsanitised data |
| Svelte | `{@html …}` |
| jQuery | `.html()`, `.append()` with HTML strings, `$(userInput)` |

---

## HTML sanitisation

Required where users legitimately supply formatted content.

**MUST**

- `XSS-090` Sanitise server-side. Client-side sanitisation alone is not a control.
- `XSS-091` Use a maintained, well-reviewed sanitiser (DOMPurify server-side, HTMLPurifier, `sanitize-html`, OWASP Java HTML Sanitizer). Custom sanitisers are prohibited.
- `XSS-092` Configure an explicit allow list of elements, attributes, and URL schemes.
- `XSS-093` Strip all event handler attributes, `<script>`, `<style>`, `<iframe>`, `<object>`, `<embed>`, `<form>`, `<base>`, `<link>`, `<meta>`, and SVG script content.
- `XSS-094` Restrict `href` and `src` to `https`, `http`, and `mailto`. `javascript:`, `data:`, `vbscript:`, and `file:` MUST be rejected.
- `XSS-095` Add `rel="noopener noreferrer"` and `target="_blank"` handling to user-supplied links.
- `XSS-096` Track sanitiser advisories and patch promptly; a sanitiser bypass is a Critical finding.

**MUST NOT**

- `XSS-097` Allow arbitrary `style` attributes or `<style>` blocks; they enable data exfiltration and UI redressing.
- `XSS-098` Sanitise with regular expressions.
- `XSS-099` Re-parse or transform the sanitised output afterwards — mutation after sanitisation reintroduces mXSS.

### Reference allow list

```
Elements:   p br strong em u s ul ol li blockquote code pre
            h1 h2 h3 h4 h5 h6 a img table thead tbody tr th td hr span
Attributes: a[href,title,rel,target] img[src,alt,title,width,height]
            span[class] td[colspan,rowspan] th[colspan,rowspan,scope]
Schemes:    https http mailto
Prohibited: all on* attributes, style, script, iframe, object, embed,
            form, base, link, meta, svg, math
```

---

## Content Security Policy

**MUST**

- `XSS-110` Deploy CSP on every HTML response.
- `XSS-111` Use nonce-based or hash-based script allow-listing. `'unsafe-inline'` for `script-src` is prohibited.
- `XSS-112` Set `object-src 'none'`, `base-uri 'none'`, and `frame-ancestors` explicitly.
- `XSS-113` Generate a fresh, CSPRNG nonce per response; nonces MUST NOT be reused or cached.
- `XSS-114` Deploy in `Content-Security-Policy-Report-Only` first, monitor violations, then enforce.
- `XSS-115` Collect and triage CSP violation reports.

**MUST NOT**

- `XSS-116` Use `'unsafe-inline'` or `'unsafe-eval'` in `script-src`.
- `XSS-117` Use a wildcard host or `data:` in `script-src`.
- `XSS-118` Cache a response containing a nonce.

Full directive specification: [SECURITY-HEADERS.md](SECURITY-HEADERS.md#content-security-policy).

---

## Framing and UI redressing

**CWE-1021**

**MUST**

- `XSS-130` Set `Content-Security-Policy: frame-ancestors 'none'` (or an explicit origin allow list) on every HTML response.
- `XSS-131` Set `X-Frame-Options: DENY` or `SAMEORIGIN` for legacy client compatibility.
- `XSS-132` Require an explicit, non-reversible confirmation step for destructive and financial actions.

**MUST NOT**

- `XSS-133` Rely on JavaScript frame-busting as the control.

---

## Verification

| Requirement | Method | Evidence |
|---|---|---|
| `XSS-001`, `XSS-002` | Manual review | Confirm auto-escaping enabled; enumerate every raw-output directive with justification |
| `XSS-010`, `XSS-075`–`XSS-078` | Automated | SAST/lint rules banning dangerous sinks; CI fails on new occurrences |
| `XSS-090`–`XSS-099` | Test | Sanitiser test suite with a stored XSS payload corpus, including mXSS vectors |
| `XSS-110`–`XSS-118` | Automated | Header assertion test; CSP evaluator in pipeline |
| `XSS-036` | Test | Export of a cell beginning with `=` is neutralised |
| `XSS-008` | Test | Uploaded `.html` is served as an attachment / from an isolated origin |
| All | Test | DAST XSS profile against staging on Tier 1 |

---

## Implementation notes

Worked examples for every requirement in this document — configuration, code, and the tests that prove them: **[examples/xss.md](examples/xss.md)**
