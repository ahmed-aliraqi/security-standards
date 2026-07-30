# Deployment and Infrastructure Security

<!-- nav:start -->
[Home](README.md) › Platform and operations › **Deployment** · [Examples →](examples/deployment.md)

<details>
<summary>All documents</summary>

<br>

**Foundations** — [Standard](SECURITY-STANDARD.md) · [Checklist](SECURITY-CHECKLIST.md) · [Lifecycle](SDLC.md) · [Code review](CODE-REVIEW.md) · [Release gate](PRODUCTION-READINESS.md) · [Compliance](COMPLIANCE.md) · [Glossary](GLOSSARY.md)

**Identity and access** — [Authentication](AUTHENTICATION.md) · [Authorization](AUTHORIZATION.md) · [Sessions](SESSION-MANAGEMENT.md) · [Passwords](PASSWORD-POLICY.md)

**Application security** — [Input validation](INPUT-VALIDATION.md) · [Injection](INJECTION.md) · [XSS](XSS.md) · [CSRF](CSRF.md) · [SSRF](SSRF.md) · [File uploads](FILE-UPLOADS.md) · [API security](API-SECURITY.md) · [Error handling](ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](ENCRYPTION.md) · [Secrets](SECRETS-MANAGEMENT.md) · [Database](DATABASE.md) · [Privacy](PRIVACY.md)

**Platform and operations** — [Security headers](SECURITY-HEADERS.md) · [CORS](CORS.md) · **Deployment** · [Logging](LOGGING.md) · [Monitoring](MONITORING.md) · [Incident response](INCIDENT-RESPONSE.md) · [Dependencies](DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](OWASP-TOP10.md) · [CWE mapping](CWE-MAPPING.md)

**Project** — [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

**Examples** — [Authentication](examples/authentication.md) · [Authorization](examples/authorization.md) · [Sessions](examples/session-management.md) · [Passwords](examples/password-policy.md) · [Input validation](examples/input-validation.md) · [Injection](examples/injection.md) · [XSS](examples/xss.md) · [CSRF](examples/csrf.md) · [SSRF](examples/ssrf.md) · [File uploads](examples/file-uploads.md) · [API security](examples/api-security.md) · [Error handling](examples/error-handling.md) · [Cryptography](examples/encryption.md) · [Secrets](examples/secrets-management.md) · [Database](examples/database.md) · [Security headers](examples/security-headers.md) · [CORS](examples/cors.md) · [Deployment](examples/deployment.md) · [Logging](examples/logging.md) · [Dependencies](examples/dependency-management.md)

</details>
<!-- nav:end -->

Application code is only as safe as the machine it runs on. Most production incidents that begin outside the application begin somewhere predictable: an exposed management port, an unpatched base image, a container running as root, or a backup nobody ever restored.

## Purpose

- Define the hardening baseline for hosts, containers, and networks.
- Keep the deployment pipeline itself trustworthy.
- Make patching, backups, and recovery routine rather than heroic.

## Scope

Production and pre-production infrastructure: servers, containers, orchestrators, reverse proxies, networks, and the pipelines that deploy to them.

- **Related:** [SECRETS-MANAGEMENT.md](SECRETS-MANAGEMENT.md) · [MONITORING.md](MONITORING.md) · [DEPENDENCY-MANAGEMENT.md](DEPENDENCY-MANAGEMENT.md) · [DATABASE.md](DATABASE.md)
- **Maps to:** OWASP A05:2021, A06:2021, A08:2021 · CWE-16, CWE-250, CWE-1188, CWE-276, CWE-494

---

## Core requirements

**MUST**

- `DEP-001` Define infrastructure as code, in version control, reviewed like application code.
- `DEP-002` Build immutable artefacts; deploy by replacement, never by editing a running host.
- `DEP-003` Run every application process as an unprivileged, non-root identity.
- `DEP-004` Expose only the ports the service requires.
- `DEP-005` Terminate TLS at a reverse proxy or load balancer with an approved configuration.
- `DEP-006` Inject secrets at runtime from a secret store. See [SECRETS-MANAGEMENT.md](SECRETS-MANAGEMENT.md).
- `DEP-007` Apply Critical and High security patches within the SLAs in [SECURITY-STANDARD.md](SECURITY-STANDARD.md#severity).
- `DEP-008` Keep tested, encrypted, access-controlled backups.
- `DEP-009` Ship logs and metrics off-host in near real time.
- `DEP-010` Separate environments — production, staging, development — by account, network, and credentials.
- `DEP-011` Require a security gate in the pipeline before any production deployment.
- `DEP-012` Maintain a documented rollback procedure and verify it works.

**MUST NOT**

- `DEP-013` Deploy manually to production, or apply configuration changes outside version control.
- `DEP-014` Expose management interfaces — SSH, database ports, orchestrator APIs, admin consoles — to the internet.
- `DEP-015` Run containers as root, privileged, or with host namespaces shared.
- `DEP-016` Use production data in non-production environments without irreversible anonymisation.
- `DEP-017` Grant standing production write access to individuals.
- `DEP-018` Deploy an artefact that skipped or failed a security gate.

---

## Host hardening

**MUST**

- `DEP-030` Start from a minimal, maintained base image or distribution.
- `DEP-031` Remove unused packages, services, and compilers.
- `DEP-032` Enable automatic security updates, or patch on a defined schedule with monitoring for drift.
- `DEP-033` Enable a host firewall with a default-deny inbound policy.
- `DEP-034` Enable and keep enforcing mandatory access control (SELinux, AppArmor) where the platform provides it.
- `DEP-035` Disable unused kernel modules and filesystems.
- `DEP-036` Mount `/tmp`, `/var/tmp`, and upload directories `noexec,nosuid,nodev`.
- `DEP-037` Synchronise time via NTP.
- `DEP-038` Forward system and audit logs (auditd or equivalent) off-host.
- `DEP-039` Disable core dumps for services handling secrets.

**MUST NOT**

- `DEP-040` Leave default accounts, sample content, or vendor credentials in place.
- `DEP-041` Run a service as root when a service account will do.

---

## SSH

**MUST**

- `DEP-060` Authenticate with keys or certificates only; disable password authentication.
- `DEP-061` Disable direct root login (`PermitRootLogin no`).
- `DEP-062` Restrict SSH to a bastion, VPN, or identity-aware proxy — never open to the internet.
- `DEP-063` Use per-person keys, or short-lived SSH certificates; shared keys are prohibited.
- `DEP-064` Log all sessions and forward the logs off-host.
- `DEP-065` Set idle and login grace timeouts.
- `DEP-066` Rotate or revoke keys on role change and departure.
- `DEP-067` Prefer session-recorded, audited access (SSM Session Manager, Teleport, IAP) over raw SSH.

```
# /etc/ssh/sshd_config
Protocol 2
PermitRootLogin no
PasswordAuthentication no
ChallengeResponseAuthentication no
PubkeyAuthentication yes
PermitEmptyPasswords no
X11Forwarding no
AllowAgentForwarding no
AllowTcpForwarding no
MaxAuthTries 3
LoginGraceTime 30
ClientAliveInterval 300
ClientAliveCountMax 2
AllowGroups ssh-users
KexAlgorithms curve25519-sha256@libssh.org,diffie-hellman-group-exchange-sha256
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
```

---

## Network controls

**MUST**

- `DEP-080` Default-deny inbound; allow only required ports from required sources.
- `DEP-081` Segment networks: public load balancers, private application subnets, isolated data subnets.
- `DEP-082` Place databases, caches, queues, and internal services in private subnets with no route from the internet.
- `DEP-083` Restrict egress to an allow list of destinations, especially for services that fetch user-supplied URLs. See [SSRF.md](SSRF.md#network-layer-controls).
- `DEP-084` Require authentication between internal services; network position MUST NOT imply trust.
- `DEP-085` Log denied connections and alert on unusual egress.
- `DEP-086` Protect internet-facing endpoints against volumetric attack (provider DDoS protection, rate limits at the edge).

**SHOULD**

- `DEP-087` Deploy a web application firewall in front of Tier 1 applications, tuned and monitored rather than left in default mode.
- `DEP-088` Use mutual TLS or a service mesh for internal traffic.

### Reverse proxy

**MUST**

- `DEP-100` Terminate TLS with an approved configuration and add the required security headers. See [SECURITY-HEADERS.md](SECURITY-HEADERS.md).
- `DEP-101` Enforce request size limits, timeouts, and connection limits at the proxy.
- `DEP-102` Strip and re-set `X-Forwarded-*` headers rather than passing client-supplied values through.
- `DEP-103` Configure the application to trust proxy headers only from known proxy addresses.
- `DEP-104` Hide upstream error pages and version identifiers.
- `DEP-105` Normalise request paths at the proxy to prevent smuggling and traversal via encoded segments.

Configuration: [examples/deployment.md](examples/deployment.md).

---

## Containers

**MUST**

- `DEP-120` Build from minimal, pinned base images (digest, not floating tag).
- `DEP-121` Use multi-stage builds; final images contain no build tools, source, or package manager caches.
- `DEP-122` Run as a non-root user with a fixed UID.
- `DEP-123` Set a read-only root filesystem, with explicit writable mounts.
- `DEP-124` Drop all Linux capabilities and add back only what is required.
- `DEP-125` Set `no-new-privileges`.
- `DEP-126` Apply CPU and memory limits.
- `DEP-127` Scan images for vulnerabilities in the pipeline and block on Critical/High findings.
- `DEP-128` Sign images and verify signatures at deployment.
- `DEP-129` Generate and retain an SBOM per image.
- `DEP-130` Rebuild and redeploy images on base image security updates.

**MUST NOT**

- `DEP-131` Run privileged containers, or share the host PID, IPC, or network namespaces.
- `DEP-132` Mount the Docker socket into a container.
- `DEP-133` Include secrets in image layers, build arguments, or environment defaults.
- `DEP-134` Use `latest` or other mutable tags in production.
- `DEP-135` Ship a shell or package manager in a production image where the runtime does not need it.

Configuration: [examples/deployment.md](examples/deployment.md).

---

## Cloud instance metadata

**MUST**

- `DEP-150` Require session-oriented metadata access (IMDSv2) or disable the metadata service where unused.
- `DEP-151` Set the metadata hop limit to 1 so containers cannot reach it through the host.
- `DEP-152` Block metadata endpoint addresses from application containers.
- `DEP-153` Scope instance and workload roles to the minimum permissions required.
- `DEP-154` Alert on metadata credential use from an unexpected source.

See [SSRF.md](SSRF.md#cloud-metadata-endpoints).

---

## Pipeline security

**MUST**

- `DEP-170` Require review and passing checks before merge to a deployable branch.
- `DEP-171` Run SAST, dependency audit, secret scanning, and container scanning as blocking gates.
- `DEP-172` Pin actions, plugins, and build tools by digest or exact version.
- `DEP-173` Use short-lived, scoped credentials (OIDC federation) instead of long-lived deployment keys.
- `DEP-174` Restrict who can deploy to production, and require approval for protected environments.
- `DEP-175` Produce build provenance and sign artefacts.
- `DEP-176` Log every deployment: who, what, when, which commit.
- `DEP-177` Isolate build runners; treat build output as untrusted until scanned.

**MUST NOT**

- `DEP-178` Expose production secrets to pull-request builds from forks.
- `DEP-179` Allow a workflow to be triggered by untrusted input with access to secrets.
- `DEP-180` Permit force-push or history rewriting on deployable branches.

Configuration: [examples/dependency-management.md](examples/dependency-management.md).

---

## Environment separation

**MUST**

- `DEP-200` Use separate accounts, projects, or subscriptions per environment.
- `DEP-201` Use separate credentials, keys, and secret stores per environment.
- `DEP-202` Prevent network paths between production and non-production.
- `DEP-203` Protect non-production environments with authentication and network restriction — they are frequently the softer route in.
- `DEP-204` Exclude non-production hostnames from search engine indexing, and do not rely on that as a control.

**MUST NOT**

- `DEP-205` Point a non-production environment at production data stores, queues, or third-party production accounts.

---

## Patching

**MUST**

- `DEP-220` Maintain an inventory of hosts, images, and their versions.
- `DEP-221` Subscribe to security advisories for the operating system, runtime, and major dependencies.
- `DEP-222` Patch within severity SLAs, measured from advisory publication.
- `DEP-223` Automate patching for base images and rebuild dependent images.
- `DEP-224` Track and report unpatched Critical and High findings.
- `DEP-225` Replace end-of-life operating systems and runtimes before support ends.

---

## Backup and recovery

**MUST**

- `DEP-240` Back up on a schedule meeting the documented RPO.
- `DEP-241` Encrypt backups at rest and in transit.
- `DEP-242` Store backups in a separate account or region from production.
- `DEP-243` Restrict backup access to a dedicated role, separate from production access.
- `DEP-244` Make at least one copy immutable (object lock) so ransomware and insider deletion cannot reach it.
- `DEP-245` Test a full restore at least quarterly and record the measured RTO.
- `DEP-246` Alert on backup failure and on backups that have not run.
- `DEP-247` Document the recovery procedure so someone unfamiliar with the system can execute it.

**MUST NOT**

- `DEP-248` Treat replication as backup — it propagates deletion and corruption.
- `DEP-249` Store backups only in the same account and region as production.

---

## Availability and resilience

**MUST**

- `DEP-260` Define timeouts, retries, and circuit breakers for every dependency. See [ERROR-HANDLING.md](ERROR-HANDLING.md#retries-timeouts-and-degradation).
- `DEP-261` Apply rate limits and concurrency limits at the edge.
- `DEP-262` Configure health checks that fail on genuine unavailability, not merely on process liveness.
- `DEP-263` Ensure graceful shutdown drains connections and finishes in-flight work.

**SHOULD**

- `DEP-264` Deploy across more than one availability zone for Tier 1 systems.
- `DEP-265` Test failover at least annually.

---

## Decommissioning

**MUST**

- `DEP-280` Revoke credentials, keys, and certificates issued to a decommissioned system.
- `DEP-281` Remove DNS records, and check for dangling records pointing at reclaimable resources (subdomain takeover).
- `DEP-282` Securely delete data, and confirm deletion in backups per the retention schedule.
- `DEP-283` Remove firewall rules, IAM roles, and integrations that referenced the system.
- `DEP-284` Archive logs and audit records for their remaining retention period.

---

## Verification

| Requirement | Method | Evidence |
|---|---|---|
| `DEP-001`, `DEP-013` | Automated | Drift detection between infrastructure code and live state |
| `DEP-003`, `DEP-015`, `DEP-120`–`DEP-135` | Automated | Container policy check in pipeline and at admission |
| `DEP-014`, `DEP-080`–`DEP-083` | Automated | External port scan; egress policy test |
| `DEP-060`–`DEP-067` | Automated | Configuration scan of `sshd_config` |
| `DEP-127`–`DEP-129` | Automated | Image scan and SBOM artefact attached to the build |
| `DEP-150`–`DEP-152` | Test | Metadata endpoint unreachable from an application container |
| `DEP-240`–`DEP-247` | Documented | Restore test notes with measured RTO |
| `DEP-170`–`DEP-180` | Automated | Branch protection and required checks configuration |

---

## Implementation notes

Worked examples for every requirement in this document — configuration, code, and the tests that prove them: **[examples/deployment.md](examples/deployment.md)**
