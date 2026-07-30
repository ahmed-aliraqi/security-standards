# Security Policy

<!-- nav:start -->
[Home](README.md) › Project › **Security policy**

<details>
<summary>All documents</summary>

<br>

**Foundations** — [Standard](SECURITY-STANDARD.md) · [Checklist](SECURITY-CHECKLIST.md) · [Lifecycle](SDLC.md) · [Code review](CODE-REVIEW.md) · [Release gate](PRODUCTION-READINESS.md) · [Compliance](COMPLIANCE.md) · [Glossary](GLOSSARY.md)

**Identity and access** — [Authentication](AUTHENTICATION.md) · [Authorization](AUTHORIZATION.md) · [Sessions](SESSION-MANAGEMENT.md) · [Passwords](PASSWORD-POLICY.md)

**Application security** — [Input validation](INPUT-VALIDATION.md) · [Injection](INJECTION.md) · [XSS](XSS.md) · [CSRF](CSRF.md) · [SSRF](SSRF.md) · [File uploads](FILE-UPLOADS.md) · [API security](API-SECURITY.md) · [Error handling](ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](ENCRYPTION.md) · [Secrets](SECRETS-MANAGEMENT.md) · [Database](DATABASE.md) · [Privacy](PRIVACY.md)

**Platform and operations** — [Security headers](SECURITY-HEADERS.md) · [CORS](CORS.md) · [Deployment](DEPLOYMENT.md) · [Logging](LOGGING.md) · [Monitoring](MONITORING.md) · [Incident response](INCIDENT-RESPONSE.md) · [Dependencies](DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](OWASP-TOP10.md) · [CWE mapping](CWE-MAPPING.md)

**Project** — [Contributing](CONTRIBUTING.md) · **Security policy**

**Examples** — [Authentication](examples/authentication.md) · [Authorization](examples/authorization.md) · [Sessions](examples/session-management.md) · [Passwords](examples/password-policy.md) · [Input validation](examples/input-validation.md) · [Injection](examples/injection.md) · [XSS](examples/xss.md) · [CSRF](examples/csrf.md) · [SSRF](examples/ssrf.md) · [File uploads](examples/file-uploads.md) · [API security](examples/api-security.md) · [Error handling](examples/error-handling.md) · [Cryptography](examples/encryption.md) · [Secrets](examples/secrets-management.md) · [Database](examples/database.md) · [Security headers](examples/security-headers.md) · [CORS](examples/cors.md) · [Deployment](examples/deployment.md) · [Logging](examples/logging.md) · [Dependencies](examples/dependency-management.md)

</details>
<!-- nav:end -->

## Reporting a vulnerability

If you find a security issue in **software that uses this standard**, report it to that project through its own security policy — not here.

If you find a problem in **this repository** — a requirement that is wrong, unsafe, or misleading, or an insecure code sample — please report it privately first:

- Use **GitHub private vulnerability reporting**: [https://github.com/ahmed-aliraqi/security-standards/security/advisories/new](https://github.com/ahmed-aliraqi/security-standards/security/advisories/new)
  (repository → *Security* tab → *Report a vulnerability*), or
- Contact the maintainer through the [ahmed-aliraqi/security-standards](https://github.com/ahmed-aliraqi/security-standards) profile.

Please do **not** open a public issue, discussion, or pull request for something that would put users of this guidance at risk until it has been fixed.

### What to include

- The document and requirement identifier affected.
- What is wrong, and what an implementer following it would end up with.
- A suggested correction, if you have one.
- References — specifications, advisories, research — supporting the correction.

### What to expect

| Stage | Timeframe |
|---|---|
| Acknowledgement | 3 business days |
| Initial assessment | 10 business days |
| Fix or documented decision | Depends on severity and scope |

We will credit you in the changelog unless you prefer otherwise.

---

## Scope

**In scope**

- Requirements that are technically incorrect or actively harmful.
- Code samples containing a vulnerability.
- Recommended algorithms, parameters, or defaults that are no longer safe.
- Guidance that conflicts with a current standard or advisory.

**Out of scope**

- Vulnerabilities in third-party tools or frameworks mentioned here — report those upstream.
- Disagreements about whether a requirement should be MUST or SHOULD (open an issue).
- Typos and broken links (open an [issue](https://github.com/ahmed-aliraqi/security-standards/issues) or a pull request).

---

## For projects adopting this standard

Publish your own security policy. At minimum it should state:

- **Where to report** — a monitored address or private reporting channel.
- **What is in scope** — which domains, systems, and versions.
- **Response expectations** — acknowledgement and update timelines.
- **Safe harbour** — that good-faith research will not result in legal action.
- **Disclosure approach** — coordinated disclosure with an agreed timeline.

A `SECURITY.md` in the repository root and a `/.well-known/security.txt` on production hosts ([RFC 9116](https://www.rfc-editor.org/rfc/rfc9116)) are the two places researchers look first.

```
# /.well-known/security.txt
Contact: mailto:security@example.com
Expires: 2027-01-01T00:00:00.000Z
Encryption: https://example.com/pgp-key.txt
Acknowledgments: https://example.com/security/thanks
Preferred-Languages: en
Policy: https://example.com/security/policy
```

Handling of a confirmed report is covered by [INCIDENT-RESPONSE.md](INCIDENT-RESPONSE.md).
