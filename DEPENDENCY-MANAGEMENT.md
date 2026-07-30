# Dependency and Supply Chain Security

<!-- nav:start -->
[Home](README.md) › Platform and operations › **Dependencies** · [Examples →](examples/dependency-management.md)

<details>
<summary>All documents</summary>

<br>

**Foundations** — [Standard](SECURITY-STANDARD.md) · [Checklist](SECURITY-CHECKLIST.md) · [Lifecycle](SDLC.md) · [Code review](CODE-REVIEW.md) · [Release gate](PRODUCTION-READINESS.md) · [Compliance](COMPLIANCE.md) · [Glossary](GLOSSARY.md)

**Identity and access** — [Authentication](AUTHENTICATION.md) · [Authorization](AUTHORIZATION.md) · [Sessions](SESSION-MANAGEMENT.md) · [Passwords](PASSWORD-POLICY.md)

**Application security** — [Input validation](INPUT-VALIDATION.md) · [Injection](INJECTION.md) · [XSS](XSS.md) · [CSRF](CSRF.md) · [SSRF](SSRF.md) · [File uploads](FILE-UPLOADS.md) · [API security](API-SECURITY.md) · [Error handling](ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](ENCRYPTION.md) · [Secrets](SECRETS-MANAGEMENT.md) · [Database](DATABASE.md) · [Privacy](PRIVACY.md)

**Platform and operations** — [Security headers](SECURITY-HEADERS.md) · [CORS](CORS.md) · [Deployment](DEPLOYMENT.md) · [Logging](LOGGING.md) · [Monitoring](MONITORING.md) · [Incident response](INCIDENT-RESPONSE.md) · **Dependencies**

**Reference** — [OWASP Top 10](OWASP-TOP10.md) · [CWE mapping](CWE-MAPPING.md)

**Project** — [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

**Examples** — [Authentication](examples/authentication.md) · [Authorization](examples/authorization.md) · [Sessions](examples/session-management.md) · [Passwords](examples/password-policy.md) · [Input validation](examples/input-validation.md) · [Injection](examples/injection.md) · [XSS](examples/xss.md) · [CSRF](examples/csrf.md) · [SSRF](examples/ssrf.md) · [File uploads](examples/file-uploads.md) · [API security](examples/api-security.md) · [Error handling](examples/error-handling.md) · [Cryptography](examples/encryption.md) · [Secrets](examples/secrets-management.md) · [Database](examples/database.md) · [Security headers](examples/security-headers.md) · [CORS](examples/cors.md) · [Deployment](examples/deployment.md) · [Logging](examples/logging.md) · [Dependencies](examples/dependency-management.md)

</details>
<!-- nav:end -->

Most of the code you ship is code you did not write. Dependencies bring vulnerabilities you inherit, maintainers you have never met, and build steps that run with your credentials. Managing them is not a chore that happens after a CVE lands — it is a continuous control.

## Purpose

- Keep an accurate picture of what the project actually depends on.
- Find and fix vulnerable dependencies within defined timeframes.
- Protect the build and release path from tampering.

## Scope

Application dependencies, transitive dependencies, base images, build tools, CI actions and plugins, and the pipeline that assembles them.

- **Related:** [DEPLOYMENT.md](DEPLOYMENT.md) · [SECRETS-MANAGEMENT.md](SECRETS-MANAGEMENT.md) · [SDLC.md](SDLC.md) · [CODE-REVIEW.md](CODE-REVIEW.md)
- **Maps to:** OWASP A06:2021 Vulnerable and Outdated Components, A08:2021 Software and Data Integrity Failures · CWE-1104, CWE-1035, CWE-494, CWE-829

---

## Core requirements

**MUST**

- `DEPS-001` Commit a lockfile and install from it in every environment, including CI.
- `DEPS-002` Run a dependency vulnerability audit on every build, blocking on Critical and High findings.
- `DEPS-003` Run static analysis (SAST) on every pull request.
- `DEPS-004` Run secret scanning on every push and pull request.
- `DEPS-005` Scan container images for vulnerabilities before publishing.
- `DEPS-006` Generate and retain an SBOM for every release artefact.
- `DEPS-007` Patch vulnerable dependencies within the severity SLAs in [SECURITY-STANDARD.md](SECURITY-STANDARD.md#severity).
- `DEPS-008` Automate dependency update proposals.
- `DEPS-009` Review new dependencies before adding them.
- `DEPS-010` Pin CI actions, plugins, and build tools to an immutable reference.
- `DEPS-011` Remove unused dependencies.

**MUST NOT**

- `DEPS-012` Install unpinned or floating versions in a production build.
- `DEPS-013` Disable or bypass a security gate to unblock a release.
- `DEPS-014` Add a dependency that is unmaintained, unlicensed for the use, or has no meaningful provenance.
- `DEPS-015` Fetch build-time resources from an unauthenticated or unverified source.
- `DEPS-016` Vendor a modified copy of a dependency without recording the change and a plan to upstream or replace it.

---

## Pipeline gates

The minimum set. Every one of these MUST fail the build, not merely warn.

| Gate | Runs on | Blocks on |
|---|---|---|
| Dependency audit (SCA) | Every build | Critical, High |
| Static analysis (SAST) | Every pull request | New Critical, High |
| Secret scanning | Every push and PR | Any detection |
| Container image scan | Every image build | Critical, High |
| Infrastructure-as-code scan | Every change to IaC | Critical, High |
| License check | Every build | Disallowed licenses |
| SBOM generation | Every release | Generation failure |
| DAST | Nightly against staging (Tier 1) | New Critical, High |

**MUST**

- `DEPS-030` Fail closed — a scanner that errors blocks the build rather than passing it.
- `DEPS-031` Record findings and their disposition so suppressions are visible.
- `DEPS-032` Require a documented, expiring justification for any suppression.
- `DEPS-033` Review suppressions at least quarterly.

Reference workflow: [examples/dependency-management.md](examples/dependency-management.md).

---

## Tooling by ecosystem

| Ecosystem | Audit | SAST | Notes |
|---|---|---|---|
| PHP / Composer | `composer audit`, Roave Security Advisories | Psalm (taint analysis), PHPStan, Semgrep | Commit `composer.lock`; `composer install` in CI, never `update` |
| Node.js / npm | `npm audit`, `pnpm audit`, Socket, Snyk | Semgrep, ESLint security plugins, CodeQL | Commit the lockfile; `npm ci`; consider `--ignore-scripts` |
| Python | `pip-audit`, `safety` | Bandit, Semgrep, CodeQL | Pin with hashes in `requirements.txt` or use Poetry/uv locks |
| Go | `govulncheck` | `gosec`, `staticcheck`, CodeQL | `go.sum` verifies integrity |
| Java | OWASP Dependency-Check, `mvn versions` | SpotBugs + FindSecBugs, Semgrep, CodeQL | Pin plugin versions too |
| Ruby | `bundler-audit` | Brakeman, Semgrep | Commit `Gemfile.lock` |
| Rust | `cargo audit`, `cargo deny` | Clippy, Semgrep | `Cargo.lock` for binaries |
| Containers | Trivy, Grype, Docker Scout | Hadolint, Checkov | Scan base image and final image |
| IaC | Checkov, tfsec, KICS | — | Run on Terraform, CloudFormation, Kubernetes manifests |

Tool choice is flexible; coverage is not. Each column MUST be covered by something.

---

## Adding a dependency

Ask these before adding anything:

- **Is it needed?** Can the standard library or existing dependencies do this?
- **Is it maintained?** Recent releases, responsive issues, more than one maintainer.
- **How big is the transitive tree?** Every added edge is added risk.
- **What is its security history?** Past advisories and how quickly they were fixed.
- **Does the license fit?** Check against the allowed list.
- **What does it do at install time?** Post-install scripts run with your credentials.
- **What permissions does it need at runtime?** Network, filesystem, child processes.

**MUST**

- `DEPS-050` Review a new dependency as part of the pull request that adds it.
- `DEPS-051` Prefer a well-maintained dependency over a thin one-function package with an unknown maintainer.
- `DEPS-052` Verify the package name carefully — typosquats target exactly this moment.
- `DEPS-053` Check for a known-good version rather than defaulting to `latest`.

**MUST NOT**

- `DEPS-054` Add a dependency with no releases in the last 12 months to a Tier 1 project without a maintenance plan.
- `DEPS-055` Add a dependency solely to avoid writing a handful of lines.

---

## Updating

**MUST**

- `DEPS-070` Enable automated update proposals (Dependabot, Renovate) with grouped, scheduled pull requests.
- `DEPS-071` Treat security updates as higher priority than feature updates.
- `DEPS-072` Run the full test suite on every update before merging.
- `DEPS-073` Review the changelog for behavioural changes with security relevance.
- `DEPS-074` Keep the dependency tree current enough that a security patch is a small upgrade, not a migration project.
- `DEPS-075` Track and remediate dependencies that are end-of-life.

```yaml
# .github/dependabot.yml
version: 2
updates:
  - package-ecosystem: "npm"
    directory: "/"
    schedule: { interval: "weekly" }
    open-pull-requests-limit: 10
    groups:
      production-dependencies:
        dependency-type: "production"
        update-types: ["minor", "patch"]
  - package-ecosystem: "composer"
    directory: "/"
    schedule: { interval: "weekly" }
  - package-ecosystem: "docker"
    directory: "/"
    schedule: { interval: "weekly" }
  - package-ecosystem: "github-actions"
    directory: "/"
    schedule: { interval: "weekly" }
```

---

## Vulnerability triage

Not every reported vulnerability is exploitable in your context, but "we don't think it applies" needs to be a recorded decision, not a shrug.

**MUST**

- `DEPS-090` Triage every Critical and High finding within 2 business days.
- `DEPS-091` Determine reachability — is the vulnerable code path used?
- `DEPS-092` Apply the fix, or a documented mitigation, within the SLA.
- `DEPS-093` Record accepted risk with a rationale, an owner, and an expiry.
- `DEPS-094` Re-triage accepted findings on expiry.
- `DEPS-095` Treat a vulnerability with a public exploit as at least High regardless of its base score.

| Severity | Triage | Remediate |
|---|---|---|
| Critical | 24 hours | 24 hours |
| High | 2 business days | 7 days |
| Medium | 5 business days | 30 days |
| Low | Next cycle | 90 days |

---

## Supply chain integrity

**MUST**

- `DEPS-110` Verify package integrity — lockfile hashes, checksums, or signatures.
- `DEPS-111` Pin CI actions and plugins by commit SHA, not by tag.
- `DEPS-112` Restrict which registries and sources builds may fetch from.
- `DEPS-113` Sign release artefacts and container images, and verify signatures at deployment.
- `DEPS-114` Generate build provenance (SLSA attestation) for release artefacts.
- `DEPS-115` Isolate build runners; treat build output as untrusted until scanned.
- `DEPS-116` Disable or sandbox install scripts where the ecosystem allows it.
- `DEPS-117` Ensure internal package names cannot be shadowed by a public registry (dependency confusion) — reserve names or scope them.

**MUST NOT**

- `DEPS-118` Fetch build resources over plaintext HTTP, or `curl | sh` from an unverified source.
- `DEPS-119` Grant a build job broader credentials than the build actually requires.

```yaml
# Pin by SHA — a tag can be moved, a SHA cannot
- uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
```

---

## SBOM

**MUST**

- `DEPS-140` Generate an SBOM (CycloneDX or SPDX) for every release artefact.
- `DEPS-141` Include direct and transitive dependencies with versions and licenses.
- `DEPS-142` Store SBOMs with the artefact and retain them for the artefact's supported life.
- `DEPS-143` Be able to answer "are we affected by this new CVE?" from SBOMs, without inspecting each service by hand.

---

## Licenses

**MUST**

- `DEPS-160` Maintain an allowed license list and enforce it in the pipeline.
- `DEPS-161` Review any dependency whose license is unknown, missing, or ambiguous.
- `DEPS-162` Comply with attribution requirements for distributed software.

| Category | Typical handling |
|---|---|
| Permissive (MIT, BSD, Apache-2.0, ISC) | Allowed |
| Weak copyleft (LGPL, MPL, EPL) | Allowed with review |
| Strong copyleft (GPL, AGPL) | Requires deliberate decision |
| Unknown / no license | Prohibited |

---

## Verification

| Requirement | Method | Evidence |
|---|---|---|
| `DEPS-001`, `DEPS-012` | Automated | Build fails if the lockfile is missing or out of sync |
| `DEPS-002`–`DEPS-005` | Automated | Gates present and blocking in the pipeline configuration |
| `DEPS-004` | Automated | Planted test secret fails the build |
| `DEPS-007`, `DEPS-090`–`DEPS-095` | Documented | Open findings report with ages against SLA |
| `DEPS-010`, `DEPS-111` | Automated | Lint that fails on unpinned actions |
| `DEPS-006`, `DEPS-140`–`DEPS-143` | Automated | SBOM artefact attached to every release |
| `DEPS-113`, `DEPS-114` | Automated | Signature verification at deployment |

---

## Implementation notes

Worked examples for every requirement in this document — configuration, code, and the tests that prove them: **[examples/dependency-management.md](examples/dependency-management.md)**
