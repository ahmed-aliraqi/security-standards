# Contributing

<!-- nav:start -->
[Home](README.md) › Project › **Contributing**

<details>
<summary>All documents</summary>

<br>

**Foundations** — [Standard](SECURITY-STANDARD.md) · [Checklist](SECURITY-CHECKLIST.md) · [Lifecycle](SDLC.md) · [Code review](CODE-REVIEW.md) · [Release gate](PRODUCTION-READINESS.md) · [Compliance](COMPLIANCE.md) · [Glossary](GLOSSARY.md)

**Identity and access** — [Authentication](AUTHENTICATION.md) · [Authorization](AUTHORIZATION.md) · [Sessions](SESSION-MANAGEMENT.md) · [Passwords](PASSWORD-POLICY.md)

**Application security** — [Input validation](INPUT-VALIDATION.md) · [Injection](INJECTION.md) · [XSS](XSS.md) · [CSRF](CSRF.md) · [SSRF](SSRF.md) · [File uploads](FILE-UPLOADS.md) · [API security](API-SECURITY.md) · [Error handling](ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](ENCRYPTION.md) · [Secrets](SECRETS-MANAGEMENT.md) · [Database](DATABASE.md) · [Privacy](PRIVACY.md)

**Platform and operations** — [Security headers](SECURITY-HEADERS.md) · [CORS](CORS.md) · [Deployment](DEPLOYMENT.md) · [Logging](LOGGING.md) · [Monitoring](MONITORING.md) · [Incident response](INCIDENT-RESPONSE.md) · [Dependencies](DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](OWASP-TOP10.md) · [CWE mapping](CWE-MAPPING.md)

**Project** — **Contributing** · [Security policy](SECURITY.md)

**Examples** — [Authentication](examples/authentication.md) · [Authorization](examples/authorization.md) · [Sessions](examples/session-management.md) · [Passwords](examples/password-policy.md) · [Input validation](examples/input-validation.md) · [Injection](examples/injection.md) · [XSS](examples/xss.md) · [CSRF](examples/csrf.md) · [SSRF](examples/ssrf.md) · [File uploads](examples/file-uploads.md) · [API security](examples/api-security.md) · [Error handling](examples/error-handling.md) · [Cryptography](examples/encryption.md) · [Secrets](examples/secrets-management.md) · [Database](examples/database.md) · [Security headers](examples/security-headers.md) · [CORS](examples/cors.md) · [Deployment](examples/deployment.md) · [Logging](examples/logging.md) · [Dependencies](examples/dependency-management.md)

</details>
<!-- nav:end -->

Thanks for helping improve this standard. Security guidance ages quickly — algorithms weaken, defaults change, new attack classes appear — so corrections and updates are as valuable as new content.

## Purpose

- Explain how to propose changes and what makes them easy to accept.
- Document the writing conventions so documents stay consistent.
- Set expectations for changes to normative requirements.

## Scope

Everyone contributing to this repository.

---

## Getting set up

```bash
git clone https://github.com/ahmed-aliraqi/security-standards.git
cd security-standards
```

There is nothing to build — the repository is documentation. Before opening a pull request that changes links or requirement identifiers, run the two checks below.

**Links and anchors resolve**

```bash
python3 - <<'CHECK'
import re, pathlib, sys, urllib.parse

def anchors(text):
    found = set()
    for line in text.splitlines():
        m = re.match(r'#{1,6}\s+(.*)', line)
        if m:
            slug = re.sub(r'[`*_\[\]()]', '', m.group(1).strip().lower())
            found.add(re.sub(r'\s', '-', re.sub(r'[^\w\s-]', '', slug).strip()))
    return found

files = {p: p.read_text() for p in pathlib.Path('.').rglob('*.md') if '.git' not in p.parts}
amap, failures = {p: anchors(t) for p, t in files.items()}, []

for path, text in files.items():
    for _, target in re.findall(r'\[([^\]]*)\]\(([^)]+)\)', text):
        if target.startswith(('http://', 'https://', 'mailto:')):
            continue
        file_part, _, anchor = target.partition('#')
        if file_part:
            resolved = (path.parent / urllib.parse.unquote(file_part)).resolve()
            if not resolved.exists():
                failures.append(f'{path}: missing file -> {target}')
                continue
            key = pathlib.Path(resolved).relative_to(pathlib.Path('.').resolve())
        else:
            key = path
        if anchor and key in amap and anchor not in amap[key]:
            failures.append(f'{path}: missing anchor -> {target}')

print('\n'.join(sorted(set(failures))) or f'{len(files)} files, all links resolve')
sys.exit(1 if failures else 0)
CHECK
```

**Requirement identifiers are unique, and every cited identifier exists**

```bash
python3 - <<'CHECK'
import re, pathlib, sys
from collections import Counter

defined = Counter()
for path in pathlib.Path('.').glob('*.md'):
    if path.name == 'README.md':          # illustrative examples, not definitions
        continue
    text = path.read_text()
    for match in re.findall(r'^- `([A-Z]+-\d{3})`', text, re.M):
        defined[match] += 1
    for match in re.findall(r'^\| `(STD-\d{3})` \|', text, re.M):
        defined[match] += 1               # the principles are defined in a table

duplicates = sorted(r for r, c in defined.items() if c > 1)

cited = set()
for path in pathlib.Path('.').rglob('*.md'):
    if '.git' not in path.parts:
        cited.update(re.findall(r'`([A-Z]+-\d{3})`', path.read_text()))
unknown = sorted(c for c in cited if c not in defined)

print('duplicates:', duplicates or 'none')
print('cited but undefined:', unknown or 'none')
sys.exit(1 if duplicates or unknown else 0)
CHECK
```

Also run a secret scan if you have touched an example — the samples deliberately look like credentials, and they must stay obviously fake:

```bash
gitleaks detect --no-git --redact
```

## Ways to help

| Contribution | Notes |
|---|---|
| **Fix an error** | Outdated parameter, wrong default, broken link, incorrect code sample — open a PR directly |
| **Add an implementation example** | New stack (Python, Go, Rails, .NET) or a better example for an existing one |
| **Improve a verification table** | Turning a vague check into a concrete test is high-value work |
| **Add a missing requirement** | Open an issue first so we can agree on scope and identifier allocation |
| **Improve clarity** | Shorter, more precise wording is always welcome |
| **Report a problem in the standard** | An issue describing what is misleading and why |

Good first contributions are labelled [`good first issue`](https://github.com/ahmed-aliraqi/security-standards/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22).

---

## Before you start

- **Small fixes** — just open a [pull request](https://github.com/ahmed-aliraqi/security-standards/compare).
- **New requirements, or changes to existing ones** — open an [issue](https://github.com/ahmed-aliraqi/security-standards/issues/new/choose) first. Requirement identifiers are stable, so allocation and wording deserve discussion before the PR.
- **New documents** — open an issue. New top-level documents need a clear boundary against existing ones.

---

## Document structure

Every document follows the same shape:

```md
# Document Title

One short paragraph on why this matters — the concrete failure it prevents.

## Purpose

- Two to four bullets on what this document is for.

## Scope

What it applies to.

- **Related:** links to other documents
- **Maps to:** OWASP category · CWE identifiers

---

## Core requirements

**MUST**

- `ABC-001` ...

**MUST NOT**

- `ABC-010` ...

## <Topic sections>

...

## Verification

| Requirement | Method | Evidence |
|---|---|---|

## Implementation notes

Links to examples/
```

**Do not** add document metadata tables (owner, version, status, classification). Git history and releases cover that.

---

## Writing style

- **Be direct.** "Hash passwords with Argon2id" beats "it is recommended that passwords should be hashed".
- **Say why when it is not obvious.** One sentence of rationale prevents a lot of cargo-culting.
- **Prefer lists and tables to paragraphs.**
- **Show the wrong way and the right way** in code samples, labelled clearly.
- **No beginner explanations.** Assume a competent engineer who has not looked at this specific area recently.
- **No filler.** If a sentence does not change what someone does, delete it.
- **British or American spelling** — match the document you are editing.

### RFC 2119 keywords

Use MUST, MUST NOT, SHOULD, SHOULD NOT, MAY, REQUIRED as defined in [SECURITY-STANDARD.md](SECURITY-STANDARD.md#rfc-2119-keywords). Reserve them for normative statements; ordinary prose should not use them in bold.

Reach for MUST when a violation is exploitable or a compliance failure. Reach for SHOULD when the requirement is right in most cases but has legitimate exceptions. If you cannot decide, it is probably a SHOULD.

---

## Requirement identifiers

Format: `<DOMAIN>-<NNN>`, for example `AUTH-014`.

**Rules**

- Identifiers are permanent. Never reuse a retired one.
- Never renumber existing requirements — external references depend on them.
- Allocate new numbers in the gap at the end of the relevant block, in increments that leave room (existing documents number in tens for exactly this reason).
- One requirement per identifier. If a bullet contains "and" joining two independently testable things, split it.
- Deprecated requirements stay in the document, marked `**Deprecated in favour of `XXX-NNN`**`, rather than being deleted.

### Domain prefixes

| Prefix | Document |
|---|---|
| `STD` | SECURITY-STANDARD.md |
| `AUTH` | AUTHENTICATION.md |
| `AUTHZ` | AUTHORIZATION.md |
| `SESS` | SESSION-MANAGEMENT.md |
| `PWD` | PASSWORD-POLICY.md |
| `VAL` | INPUT-VALIDATION.md |
| `INJ` | INJECTION.md |
| `XSS` | XSS.md |
| `CSRF` | CSRF.md |
| `SSRF` | SSRF.md |
| `UPL` | FILE-UPLOADS.md |
| `API` | API-SECURITY.md |
| `CRY` | ENCRYPTION.md |
| `SECR` | SECRETS-MANAGEMENT.md |
| `DB` | DATABASE.md |
| `LOG` | LOGGING.md |
| `ERR` | ERROR-HANDLING.md |
| `HDR` | SECURITY-HEADERS.md |
| `CORS` | CORS.md |
| `DEP` | DEPLOYMENT.md |
| `MON` | MONITORING.md |
| `IR` | INCIDENT-RESPONSE.md |
| `DEPS` | DEPENDENCY-MANAGEMENT.md |
| `PRIV` | PRIVACY.md |
| `SDLC` | SDLC.md |
| `REV` | CODE-REVIEW.md |
| `PROD` | PRODUCTION-READINESS.md |
| `CMP` | COMPLIANCE.md |

---

## Adding a requirement

A new requirement needs all of this:

1. **A stable identifier** from the right domain block.
2. **One testable statement.** If you cannot describe how to verify it, it is guidance, not a requirement.
3. **A row in the Verification table** with a method and concrete evidence.
4. **Mappings** to OWASP and CWE where they apply, added to [OWASP-TOP10.md](OWASP-TOP10.md) and [CWE-MAPPING.md](CWE-MAPPING.md).
5. **A checklist line** in [SECURITY-CHECKLIST.md](SECURITY-CHECKLIST.md) if it belongs in the overview.
6. **A rationale in the pull request** — what real failure does this prevent?

Requirements that cannot be verified, or that restate an existing requirement in different words, will be declined.

---

## Code samples

- Must be correct and runnable in context — no pseudo-code passed off as real.
- Label prohibited and required patterns explicitly:

```php
// PROHIBITED — interpolated into SQL
DB::select("SELECT * FROM users WHERE id = {$id}");

// REQUIRED — parameter bound
DB::select('SELECT * FROM users WHERE id = ?', [$id]);
```

- Use current, supported versions of frameworks.
- No real credentials, keys, hostnames, or personal data — use `example.com` and obvious placeholders.
- Keep samples minimal: show the control, not a whole application.

---

## Pull requests

**Checklist**

```
[ ] Links resolve (relative paths, correct anchors)
[ ] Requirement identifiers unique and unreused
[ ] Verification row added for every new requirement
[ ] OWASP/CWE mappings updated where relevant
[ ] Checklist updated if the overview should mention it
[ ] Code samples tested
[ ] No document metadata tables added
[ ] Rationale explained in the description
```

**Title format**

```
docs(AUTH): clarify token expiry requirement
feat(examples): add Python/Django implementation examples
fix(CRY): correct Argon2id memory parameter
```

Changes to normative requirements need review by a maintainer, and usually a short discussion in the issue first. Changes to examples and prose can move faster.

---

## Anchors and links

Headings are unnumbered, so anchors are derived from the heading text: `## Multi-factor authentication` → `#multi-factor-authentication`. When you rename a heading, search the repository for links to its old anchor and update them.

Use relative links between documents (`[AUTHENTICATION.md](AUTHENTICATION.md)`), not absolute URLs.

---

## Reporting a security issue

Do not open a public issue for a vulnerability in software that uses this standard. Use [private reporting](https://github.com/ahmed-aliraqi/security-standards/security/advisories/new) — see [SECURITY.md](SECURITY.md).

Errors *in the standard itself* — a requirement that is wrong or unsafe — should be reported as a normal issue, clearly labelled, so it gets fixed in the open.

---

## Code of conduct

Be direct about technical problems and considerate about people. Review the work, not the author. Disagreement over a requirement should be settled with a threat model, a citation, or a proof of concept — not with volume.
