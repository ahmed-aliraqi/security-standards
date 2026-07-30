# Dependency Management — Examples

<!-- nav:start -->
[Home](../README.md) › Examples › **Dependencies** · [Standard →](../DEPENDENCY-MANAGEMENT.md)

<details>
<summary>All documents</summary>

<br>

**Examples** — [Authentication](authentication.md) · [Authorization](authorization.md) · [Sessions](session-management.md) · [Passwords](password-policy.md) · [Input validation](input-validation.md) · [Injection](injection.md) · [XSS](xss.md) · [CSRF](csrf.md) · [SSRF](ssrf.md) · [File uploads](file-uploads.md) · [API security](api-security.md) · [Error handling](error-handling.md) · [Cryptography](encryption.md) · [Secrets](secrets-management.md) · [Database](database.md) · [Security headers](security-headers.md) · [CORS](cors.md) · [Deployment](deployment.md) · [Logging](logging.md) · **Dependencies**

**Foundations** — [Standard](../SECURITY-STANDARD.md) · [Checklist](../SECURITY-CHECKLIST.md) · [Lifecycle](../SDLC.md) · [Code review](../CODE-REVIEW.md) · [Release gate](../PRODUCTION-READINESS.md) · [Compliance](../COMPLIANCE.md) · [Glossary](../GLOSSARY.md)

**Identity and access** — [Authentication](../AUTHENTICATION.md) · [Authorization](../AUTHORIZATION.md) · [Sessions](../SESSION-MANAGEMENT.md) · [Passwords](../PASSWORD-POLICY.md)

**Application security** — [Input validation](../INPUT-VALIDATION.md) · [Injection](../INJECTION.md) · [XSS](../XSS.md) · [CSRF](../CSRF.md) · [SSRF](../SSRF.md) · [File uploads](../FILE-UPLOADS.md) · [API security](../API-SECURITY.md) · [Error handling](../ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](../ENCRYPTION.md) · [Secrets](../SECRETS-MANAGEMENT.md) · [Database](../DATABASE.md) · [Privacy](../PRIVACY.md)

**Platform and operations** — [Security headers](../SECURITY-HEADERS.md) · [CORS](../CORS.md) · [Deployment](../DEPLOYMENT.md) · [Logging](../LOGGING.md) · [Monitoring](../MONITORING.md) · [Incident response](../INCIDENT-RESPONSE.md) · [Dependencies](../DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](../OWASP-TOP10.md) · [CWE mapping](../CWE-MAPPING.md)

**Project** — [Contributing](../CONTRIBUTING.md) · [Security policy](../SECURITY.md)

</details>
<!-- nav:end -->

Implementation patterns for [DEPENDENCY-MANAGEMENT.md](../DEPENDENCY-MANAGEMENT.md): the pipeline gates, the update automation, and the settings that keep the pipeline itself trustworthy. Examples use GitHub Actions; the gates are the same anywhere.

---

## Security workflow

```yaml
# .github/workflows/security.yml
name: Security

on:
  push:
    branches: [main]
  pull_request:
  schedule:
    - cron: '0 3 * * 1'          # weekly, to catch newly published advisories

permissions:
  contents: read                 # DEP-173 — least privilege by default

concurrency:
  group: security-${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: true

jobs:
  dependencies:
    name: Dependency audit
    runs-on: ubuntu-latest
    steps:
      # DEPS-111 — pinned by commit SHA; a tag can be moved
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with: { persist-credentials: false }

      - uses: shivammathur/setup-php@e6f75134d35752277f093989e72e140eaa222f35 # v2.31.1
        with: { php-version: '8.3', coverage: none }

      - run: composer install --no-interaction --prefer-dist --no-progress   # DEPS-001
      - run: composer audit --no-interaction --abandoned=report              # DEPS-002, blocking

  sast:
    name: Static analysis
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with: { persist-credentials: false }

      - uses: github/codeql-action/init@4f3212b61783c3c68e8309a0f18a699764811cda # v3.27.1
        with: { languages: php, queries: security-extended }

      - uses: github/codeql-action/analyze@4f3212b61783c3c68e8309a0f18a699764811cda # v3.27.1

      - name: Semgrep
        run: |
          pipx install semgrep
          semgrep --config p/security-audit --config p/owasp-top-ten \
                  --config p/php --error --severity ERROR .

      - name: Psalm taint analysis
        run: vendor/bin/psalm --taint-analysis --report=psalm.sarif

  secrets:
    name: Secret scanning
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          fetch-depth: 0                        # SECR-112 — full history
          persist-credentials: false

      - uses: gitleaks/gitleaks-action@83373cf2f8c4db6e24b41c1a9b086bb9619e9cd3 # v2.3.7
        env:
          GITLEAKS_ENABLE_UPLOAD_ARTIFACT: false

  iac:
    name: Infrastructure scan
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with: { persist-credentials: false }

      - uses: bridgecrewio/checkov-action@38a95e98d734de90b74687a0fc94cfb4dcc9c169 # v12
        with:
          directory: infrastructure/
          soft_fail: false                      # DEPS-030
          framework: terraform,dockerfile,github_actions

      - run: docker run --rm -i hadolint/hadolint:latest-alpine < Dockerfile

  licenses:
    name: License check
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with: { persist-credentials: false }
      - uses: shivammathur/setup-php@e6f75134d35752277f093989e72e140eaa222f35 # v2.31.1
        with: { php-version: '8.3' }
      - run: composer install --no-interaction --prefer-dist --no-progress

      - name: Reject disallowed licenses
        run: |
          composer licenses --format=json \
            | jq -r '.dependencies | to_entries[] | select(
                (.value.license[0] // "UNKNOWN")
                | test("MIT|BSD|Apache-2.0|ISC|LGPL|MPL") | not
              ) | "\(.key): \(.value.license[0] // "UNKNOWN")"' \
            | tee disallowed.txt
          [ ! -s disallowed.txt ]                # DEPS-160

  security-tests:
    name: Security tests
    runs-on: ubuntu-latest
    services:
      postgres:
        image: postgres:16-alpine
        env: { POSTGRES_PASSWORD: postgres, POSTGRES_DB: testing }
        options: >-
          --health-cmd pg_isready --health-interval 10s
          --health-timeout 5s --health-retries 5
        ports: ['5432:5432']
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with: { persist-credentials: false }
      - uses: shivammathur/setup-php@e6f75134d35752277f093989e72e140eaa222f35 # v2.31.1
        with: { php-version: '8.3', coverage: xdebug }
      - run: composer install --no-interaction --prefer-dist --no-progress

      # The negative tests from every Verification table
      - run: php artisan test --testsuite=Security
```

---

## Release: build, scan, sign, deploy

```yaml
# .github/workflows/release.yml
name: Release

on:
  push:
    tags: ['v*']

permissions:
  contents: read

jobs:
  build:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      packages: write
      id-token: write            # DEP-173 — OIDC, no stored registry credentials
      attestations: write
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with: { persist-credentials: false }

      - uses: docker/setup-buildx-action@c47758b77c9736f4b2ef4073d4d51994fabfe349 # v3.7.1

      - uses: docker/login-action@9780b0c442fbb1117ed29e0efdff1e18412f7567 # v3.3.0
        with:
          registry: ghcr.io
          username: ${{ github.actor }}
          password: ${{ secrets.GITHUB_TOKEN }}

      - id: build
        uses: docker/build-push-action@4f58ea79222b3b9dc2c8bbdd6debcef730109a75 # v6.9.0
        with:
          context: .
          push: true
          tags: ghcr.io/${{ github.repository }}:${{ github.ref_name }}
          provenance: true                       # DEPS-114
          sbom: true                             # DEPS-140
          cache-from: type=gha
          cache-to: type=gha,mode=max

      - uses: aquasecurity/trivy-action@18f2510ee396bbf400402947b394f2dd8c87dbb0 # v0.29.0
        with:
          image-ref: ghcr.io/${{ github.repository }}:${{ github.ref_name }}
          severity: 'CRITICAL,HIGH'
          exit-code: '1'                         # DEP-127
          ignore-unfixed: true

      - uses: sigstore/cosign-installer@dc72c7d5c4d10cd6bcb8cf6e3fd625a9e5e537da # v3.7.0
      - run: cosign sign --yes ghcr.io/${{ github.repository }}@${{ steps.build.outputs.digest }}

      - uses: actions/attest-build-provenance@1c608d11d69870c2092266b3f9a6f3abbf17002c # v1.4.3
        with:
          subject-name: ghcr.io/${{ github.repository }}
          subject-digest: ${{ steps.build.outputs.digest }}
          push-to-registry: true

  deploy:
    needs: build
    runs-on: ubuntu-latest
    environment: production      # DEP-174 — approval required
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: aws-actions/configure-aws-credentials@e3dd6a429d7300a6a4c196c26e071d42e0343502 # v4.0.2
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy-app
          aws-region: eu-west-1

      - name: Verify the signature before deploying
        run: |
          cosign verify \
            --certificate-identity-regexp "https://github.com/${{ github.repository }}/.*" \
            --certificate-oidc-issuer https://token.actions.githubusercontent.com \
            ghcr.io/${{ github.repository }}:${{ github.ref_name }}    # DEP-128

      - run: ./scripts/deploy.sh ${{ github.ref_name }}
```

---

## DAST

```yaml
# .github/workflows/dast.yml
name: DAST

on:
  schedule: [{ cron: '0 2 * * *' }]
  workflow_dispatch:

permissions:
  contents: read

jobs:
  zap:
    runs-on: ubuntu-latest
    permissions: { contents: read, issues: write }
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with: { persist-credentials: false }

      - uses: zaproxy/action-full-scan@75ee1686750ab1511a73b26b77a2aedd295053ed # v0.10.0
        with:
          target: https://staging.example.com
          rules_file_name: .zap/rules.tsv
          cmd_options: '-a -j'
          fail_action: true                      # SDLC-081
```

Only scan environments you own, holding no real personal data (`PRIV-013`).

---

## Workflow hardening

```yaml
# PROHIBITED — DEP-179, script injection into the runner
- run: echo "Reviewing ${{ github.event.pull_request.title }}"

# REQUIRED — the value stays a value
- env:
    PR_TITLE: ${{ github.event.pull_request.title }}
  run: echo "Reviewing $PR_TITLE"
```

Untrusted contexts include `github.event.issue.title`, `github.event.comment.body`, `github.event.pull_request.*`, and `github.head_ref`.

```yaml
# PROHIBITED — DEP-178, secrets exposed to forked code
on: pull_request_target
jobs:
  build:
    steps:
      - uses: actions/checkout@v4
        with: { ref: ${{ github.event.pull_request.head.sha }} }

# SAFE — no secrets, fork code runs isolated
on: pull_request
```

```yaml
# Mask any derived secret before it can reach the log (SECR-009)
- run: |
    TOKEN=$(aws secretsmanager get-secret-value --secret-id deploy/token --query SecretString --output text)
    echo "::add-mask::$TOKEN"
    ./scripts/deploy.sh
```

---

## Automated updates

```yaml
# .github/dependabot.yml — DEPS-070
version: 2
updates:
  - package-ecosystem: composer
    directory: /
    schedule: { interval: weekly }
    open-pull-requests-limit: 10
    groups:
      production:
        dependency-type: production
        update-types: [minor, patch]
      development:
        dependency-type: development

  - package-ecosystem: docker
    directory: /
    schedule: { interval: weekly }

  - package-ecosystem: github-actions        # keeps the pinned SHAs current
    directory: /
    schedule: { interval: weekly }
```

---

## Triage

```php
// app/Console/Commands/ReportVulnerabilityAges.php — DEPS-090 to DEPS-095
public function handle(): int
{
    $slas = ['critical' => 1, 'high' => 7, 'medium' => 30, 'low' => 90];

    $breaching = Vulnerability::query()
        ->whereNull('resolved_at')
        ->get()
        ->filter(fn ($v) => $v->confirmed_at->diffInDays(now()) > $slas[$v->severity]);

    foreach ($breaching as $finding) {
        Log::channel('security')->warning('vulnerability.sla_breached', [
            'event'     => 'vulnerability.sla_breached',
            'advisory'  => $finding->advisory_id,
            'package'   => $finding->package,
            'severity'  => $finding->severity,
            'age_days'  => $finding->confirmed_at->diffInDays(now()),
            'owner'     => $finding->owner_id,
        ]);
    }

    $this->table(['Advisory', 'Package', 'Severity', 'Age'], $breaching->map(fn ($f) => [
        $f->advisory_id, $f->package, $f->severity, $f->confirmed_at->diffForHumans(),
    ]));

    return $breaching->isEmpty() ? self::SUCCESS : self::FAILURE;
}
```

Suppressions expire, and expiry is enforced (`DEPS-032`, `DEPS-033`):

```yaml
# .trivyignore.yaml
vulnerabilities:
  - id: CVE-2026-12345
    statement: >-
      Reachability confirmed absent: the vulnerable XML parser path is never called.
      Upstream fix expected in v3.2. Owner: @maintainer.
    expired_at: 2026-10-28          # re-triaged automatically on this date
```

---

## Repository settings

Not files, but part of the gate (`DEP-170`, `DEP-180`):

```
Branch protection — default branch
[ ] Require a pull request before merging
[ ] Require 1 approval (2 via CODEOWNERS on security-sensitive paths)
[ ] Dismiss stale approvals on new commits
[ ] Require review from Code Owners
[ ] Required checks: dependencies, sast, secrets, iac, licenses, security-tests
[ ] Require branches to be up to date before merging
[ ] Require conversation resolution
[ ] Require signed commits
[ ] Block force pushes and deletions
[ ] Include administrators

Repository security
[ ] Secret scanning with push protection
[ ] Dependabot alerts and security updates
[ ] Private vulnerability reporting
[ ] Actions limited to verified creators or a pinned allow list
[ ] Default GITHUB_TOKEN permissions: read-only
[ ] Production environment with required reviewers
```

```
# .github/CODEOWNERS — REV-002
*                       @org/maintainers
/app/Http/Middleware/   @org/security
/app/Policies/          @org/security
/config/auth.php        @org/security
/config/session.php     @org/security
/config/cors.php        @org/security
/infrastructure/        @org/platform
/.github/workflows/     @org/platform @org/security
```

---

## Verification

```bash
# Required checks present and blocking (DEPS-002 to DEPS-005)
gh api repos/:owner/:repo/branches/main/protection | jq '.required_status_checks.contexts'

# Every action pinned by SHA (DEPS-111)
grep -rn 'uses:' .github/workflows/ | grep -vE '@[0-9a-f]{40}' \
  && { echo 'UNPINNED ACTIONS'; exit 1; } || echo ok

# Token permissions default to read-only
gh api repos/:owner/:repo/actions/permissions/workflow | jq '.default_workflow_permissions'

# Lockfile is in sync (DEPS-001)
composer validate --strict --no-check-publish

# A planted secret fails the build (DEPS-004)
git checkout -b test/secret-scan

# Generate the probe at run time. Never commit a literal that matches a detector
# pattern — it blocks your own pushes and desensitises reviewers.
printf 'AWS_SECRET_ACCESS_KEY=AKIA%s\n' "$(LC_ALL=C tr -dc 'A-Z0-9' </dev/urandom | head -c 16)" > probe.txt

git add probe.txt && git commit -m 'test: secret scanning gate' && git push origin HEAD
# Expect push protection to block, or the secrets job to fail. Delete the branch afterwards.
```

Related: [DEPLOYMENT.md](../DEPLOYMENT.md) · [SECRETS-MANAGEMENT.md](../SECRETS-MANAGEMENT.md) · [CODE-REVIEW.md](../CODE-REVIEW.md)
