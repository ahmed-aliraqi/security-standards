# Deployment — Examples

<!-- nav:start -->
[Home](../README.md) › Examples › **Deployment** · [Standard →](../DEPLOYMENT.md)

<details>
<summary>All documents</summary>

<br>

**Examples** — [Authentication](authentication.md) · [Authorization](authorization.md) · [Sessions](session-management.md) · [Passwords](password-policy.md) · [Input validation](input-validation.md) · [Injection](injection.md) · [XSS](xss.md) · [CSRF](csrf.md) · [SSRF](ssrf.md) · [File uploads](file-uploads.md) · [API security](api-security.md) · [Error handling](error-handling.md) · [Cryptography](encryption.md) · [Secrets](secrets-management.md) · [Database](database.md) · [Security headers](security-headers.md) · [CORS](cors.md) · **Deployment** · [Logging](logging.md) · [Dependencies](dependency-management.md)

**Foundations** — [Standard](../SECURITY-STANDARD.md) · [Checklist](../SECURITY-CHECKLIST.md) · [Lifecycle](../SDLC.md) · [Code review](../CODE-REVIEW.md) · [Release gate](../PRODUCTION-READINESS.md) · [Compliance](../COMPLIANCE.md) · [Glossary](../GLOSSARY.md)

**Identity and access** — [Authentication](../AUTHENTICATION.md) · [Authorization](../AUTHORIZATION.md) · [Sessions](../SESSION-MANAGEMENT.md) · [Passwords](../PASSWORD-POLICY.md)

**Application security** — [Input validation](../INPUT-VALIDATION.md) · [Injection](../INJECTION.md) · [XSS](../XSS.md) · [CSRF](../CSRF.md) · [SSRF](../SSRF.md) · [File uploads](../FILE-UPLOADS.md) · [API security](../API-SECURITY.md) · [Error handling](../ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](../ENCRYPTION.md) · [Secrets](../SECRETS-MANAGEMENT.md) · [Database](../DATABASE.md) · [Privacy](../PRIVACY.md)

**Platform and operations** — [Security headers](../SECURITY-HEADERS.md) · [CORS](../CORS.md) · [Deployment](../DEPLOYMENT.md) · [Logging](../LOGGING.md) · [Monitoring](../MONITORING.md) · [Incident response](../INCIDENT-RESPONSE.md) · [Dependencies](../DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](../OWASP-TOP10.md) · [CWE mapping](../CWE-MAPPING.md)

**Project** — [Contributing](../CONTRIBUTING.md) · [Security policy](../SECURITY.md)

</details>
<!-- nav:end -->

Implementation patterns for [DEPLOYMENT.md](../DEPLOYMENT.md): container images, runtime settings, reverse proxy, and host hardening.

---

## Image build

```dockerfile
# syntax=docker/dockerfile:1.7

# DEP-120 — pin by digest, not a floating tag
FROM php:8.3-fpm-alpine@sha256:1e1b3f2f4dc0d9b3c9e0b6c0d1a2b3c4d5e6f70819a2b3c4d5e6f7089a1b2c3d AS base

# ---------------------------------------------------------------- build stage
FROM base AS build

RUN apk add --no-cache --virtual .build-deps $PHPIZE_DEPS icu-dev libzip-dev oniguruma-dev \
    && docker-php-ext-install -j"$(nproc)" intl zip pdo_pgsql opcache bcmath \
    && apk del .build-deps

COPY --from=composer:2@sha256:0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9 \
     /usr/bin/composer /usr/bin/composer

WORKDIR /build

COPY composer.json composer.lock ./
RUN composer install --no-dev --no-scripts --no-autoloader \
        --prefer-dist --no-interaction --no-progress          # DEPS-001, DEPS-116

COPY . .
RUN composer dump-autoload --optimize --classmap-authoritative \
    && composer audit --no-interaction                        # DEPS-002 — blocking

# -------------------------------------------------------------- runtime stage
FROM base AS runtime

# DEP-122 — non-root with a fixed UID
RUN addgroup -g 10001 -S app \
    && adduser  -u 10001 -S app -G app -h /var/www -s /sbin/nologin

RUN apk add --no-cache icu-libs libzip libpq && rm -rf /var/cache/apk/* /tmp/*

# DEP-135 — no shell, no package manager in the final image
RUN rm -f /bin/ash /bin/sh /sbin/apk /usr/bin/wget || true

WORKDIR /var/www

COPY --from=build --chown=app:app /build /var/www
COPY docker/php.ini      /usr/local/etc/php/conf.d/99-app.ini
COPY docker/php-fpm.conf /usr/local/etc/php-fpm.d/zz-app.conf

# UPL-146 — application code is not writable by the process that serves it
RUN chown -R root:root /var/www \
    && chown -R app:app /var/www/storage /var/www/bootstrap/cache \
    && chmod -R 0555 /var/www \
    && chmod -R 0755 /var/www/storage /var/www/bootstrap/cache

USER app:app
EXPOSE 9000

HEALTHCHECK --interval=30s --timeout=3s --start-period=20s --retries=3 \
    CMD ["php", "-r", "exit(@fsockopen('127.0.0.1', 9000) ? 0 : 1);"]

ENTRYPOINT ["php-fpm"]
CMD ["--nodaemonize"]
```

```dockerignore
.git
.github
.env
.env.*
!.env.example
node_modules
vendor
tests
storage/logs
*.pem
*.key
docker-compose*.yml
```

### Build-time secrets

```dockerfile
# PROHIBITED — DEP-133, ARG values persist in image history
ARG COMPOSER_AUTH
RUN echo "$COMPOSER_AUTH" > auth.json

# REQUIRED — BuildKit mount, never written to a layer
RUN --mount=type=secret,id=composer_auth,target=/root/.composer/auth.json \
    composer install --no-dev --prefer-dist
```

```bash
docker build --secret id=composer_auth,src=./auth.json -t app:$(git rev-parse --short HEAD) .
```

---

## Runtime configuration

```ini
; docker/php.ini — ERR-011, ERR-070
expose_php             = Off
display_errors         = Off
display_startup_errors = Off
log_errors             = On
error_log              = /proc/self/fd/2
error_reporting        = E_ALL & ~E_DEPRECATED

memory_limit           = 256M
max_execution_time     = 30
max_input_time         = 30
max_input_vars         = 1000            ; VAL-111

; UPL-002, UPL-030 — aligned with the proxy and the application
file_uploads           = On
upload_max_filesize    = 10M
post_max_size          = 11M
max_file_uploads       = 10
upload_tmp_dir         = /tmp/uploads

; INJ-010 — remove what the application never calls
disable_functions      = exec,passthru,shell_exec,system,proc_open,popen,pcntl_exec,dl

; SSRF-003 — no remote includes or stream wrappers
allow_url_fopen        = Off
allow_url_include      = Off

; SESS-002, SESS-020 to SESS-044
session.cookie_secure          = On
session.cookie_httponly        = On
session.cookie_samesite        = Lax
session.use_strict_mode        = On
session.use_only_cookies       = On
session.sid_length             = 48
session.sid_bits_per_character = 6

; VAL-036 — bound regular expression work
pcre.backtrack_limit   = 100000
pcre.jit               = 1

opcache.enable              = 1
opcache.validate_timestamps = 0
opcache.memory_consumption  = 192
```

---

## Compose

```yaml
services:
  app:
    build: { context: ., target: runtime }
    image: registry.example.com/app:${APP_VERSION:?set APP_VERSION}   # DEP-134
    restart: unless-stopped

    # DEP-123 to DEP-125
    read_only: true
    user: "10001:10001"
    cap_drop: ["ALL"]
    security_opt:
      - no-new-privileges:true
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=64m                          # DEP-036

    volumes:
      - app-storage:/var/www/storage

    deploy:
      resources:
        limits: { cpus: "1.0", memory: 512M, pids: 256 }              # DEP-126

    environment:
      APP_ENV: production
      APP_DEBUG: "false"                                              # ERR-031

    secrets: [app_key, db_password]                                   # SECR-002
    networks: [frontend, backend]

    healthcheck:
      test: ["CMD", "php", "-r", "exit(@fsockopen('127.0.0.1', 9000) ? 0 : 1);"]
      interval: 30s
      timeout: 3s
      retries: 3

    logging:
      driver: json-file
      options: { max-size: "10m", max-file: "3" }

  web:
    image: nginx:1.27-alpine@sha256:2a3b4c5d6e7f80912a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091
    restart: unless-stopped
    read_only: true
    cap_drop: ["ALL"]
    cap_add: ["NET_BIND_SERVICE"]                                     # DEP-124
    security_opt: [no-new-privileges:true]
    ports: ["443:443"]
    tmpfs:
      - /var/cache/nginx:rw,noexec,nosuid,size=32m
      - /var/run:rw,noexec,nosuid,size=8m
    volumes:
      - ./docker/nginx:/etc/nginx/conf.d:ro
      - certs:/etc/letsencrypt:ro
    networks: [frontend]
    depends_on: [app]

  db:
    image: postgres:16-alpine@sha256:3b4c5d6e7f80912a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f80912a
    restart: unless-stopped
    security_opt: [no-new-privileges:true]
    environment:
      POSTGRES_DB: app
      POSTGRES_USER: app
      POSTGRES_PASSWORD_FILE: /run/secrets/db_password
    secrets: [db_password]
    volumes: [db-data:/var/lib/postgresql/data]
    networks: [backend]                                               # DB-001, no published port

secrets:
  app_key:     { external: true }
  db_password: { external: true }

volumes: { app-storage: , db-data: , certs: }

networks:
  frontend:
  backend:
    internal: true                                                    # DEP-082
```

**Never:**

```yaml
# DEP-131, DEP-132 — each of these is equivalent to giving away the host
privileged: true
network_mode: host
pid: host
volumes:
  - /var/run/docker.sock:/var/run/docker.sock
```

---

## TLS

```nginx
# /etc/nginx/conf.d/tls.conf — CRY-060 to CRY-067
ssl_protocols             TLSv1.2 TLSv1.3;
ssl_prefer_server_ciphers off;
ssl_ciphers               ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256;
ssl_ecdh_curve            X25519:prime256v1:secp384r1;

ssl_session_cache         shared:SSL:10m;
ssl_session_timeout       1d;
ssl_session_tickets       off;               # CRY-069

ssl_stapling              on;
ssl_stapling_verify       on;
ssl_trusted_certificate   /etc/letsencrypt/live/example.com/chain.pem;
resolver                  1.1.1.1 8.8.8.8 valid=300s;
resolver_timeout          5s;

ssl_dhparam               /etc/nginx/dhparam.pem;   # openssl dhparam -out dhparam.pem 4096
```

---

## Reverse proxy

```nginx
# /etc/nginx/nginx.conf — http block
server_tokens off;                              # ERR-070

client_body_timeout    10s;
client_header_timeout  10s;
send_timeout           30s;
keepalive_timeout      65s;

client_max_body_size        1m;                 # VAL-110
client_body_buffer_size     16k;
client_header_buffer_size   4k;
large_client_header_buffers 4 8k;               # VAL-111

log_format json escape=json '{'
    '"time":"$time_iso8601","correlation_id":"$request_id",'
    '"remote_addr":"$remote_addr","method":"$request_method","uri":"$uri",'
    '"status":$status,"bytes":$body_bytes_sent,"request_time":$request_time,'
    '"user_agent":"$http_user_agent"'
'}';

access_log /var/log/nginx/access.log json;      # LOG-001
error_log  /var/log/nginx/error.log warn;
```

```nginx
server {
    listen 443 ssl;
    http2  on;
    server_name example.com;

    ssl_certificate     /etc/letsencrypt/live/example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;

    root  /var/www/app/public;
    index index.php;

    include /etc/nginx/conf.d/headers.conf;

    # DEP-102 — set forwarding headers here; never pass client values through
    proxy_set_header Host              $host;
    proxy_set_header X-Real-IP         $remote_addr;
    proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Request-Id      $request_id;

    location / {
        try_files $uri $uri/ /index.php?$query_string;
    }

    location ~ \.php$ {
        include        fastcgi_params;
        fastcgi_pass   app:9000;
        fastcgi_param  SCRIPT_FILENAME $document_root$fastcgi_script_name;
        fastcgi_param  HTTP_X_REQUEST_ID $request_id;

        try_files $uri =404;                     # only execute files that exist
        fastcgi_read_timeout 30s;
        fastcgi_hide_header X-Powered-By;
    }

    autoindex off;
}
```

```php
// config/trustedproxy — DEP-103, trust the proxy's headers only from the proxy
->withMiddleware(function (Middleware $middleware) {
    $middleware->trustProxies(
        at: explode(',', env('TRUSTED_PROXIES', '10.0.0.0/8')),
        headers: Request::HEADER_X_FORWARDED_FOR
               | Request::HEADER_X_FORWARDED_HOST
               | Request::HEADER_X_FORWARDED_PORT
               | Request::HEADER_X_FORWARDED_PROTO,
    );
})
```

---

## Rate limiting at the edge

```nginx
# http block
limit_req_zone  $binary_remote_addr zone=general:20m rate=60r/m;
limit_req_zone  $binary_remote_addr zone=login:10m   rate=5r/m;
limit_req_zone  $binary_remote_addr zone=api:20m     rate=300r/m;
limit_conn_zone $binary_remote_addr zone=conn:10m;

limit_req_status  429;
limit_conn_status 429;
```

```nginx
location / {
    limit_req  zone=general burst=20 nodelay;
    limit_conn conn 20;
    try_files $uri $uri/ /index.php?$query_string;
}

location = /login {
    limit_req zone=login burst=3 nodelay;        # AUTH-006
    try_files $uri /index.php?$query_string;
}

location /api/ {
    limit_req zone=api burst=50 nodelay;
    try_files $uri /index.php?$query_string;
}
```

Behind a CDN, key on the real client address:

```nginx
set_real_ip_from 10.0.0.0/8;
set_real_ip_from 173.245.48.0/20;        # CDN range
real_ip_header   X-Forwarded-For;
real_ip_recursive on;
```

Edge limits are coarse protection; the application still enforces its own (`API-200`).

---

## Upload directories

```nginx
# UPL-200 — nothing under the upload path executes
location ^~ /uploads/ {
    location ~ \.(php|phtml|phar|pl|py|jsp|asp|aspx|cgi|sh)$ { deny all; return 404; }

    add_header X-Content-Type-Options  "nosniff" always;
    add_header Content-Disposition     "attachment" always;
    add_header Content-Security-Policy "default-src 'none'; sandbox" always;
    add_header Cache-Control           "private, no-store" always;

    autoindex off;
}

# Preferred: files live outside the document root and Nginx serves them only
# after the application has authorised the request (UPL-006, UPL-180)
location /protected/ {
    internal;
    alias /var/lib/app/uploads/;
    add_header X-Content-Type-Options  "nosniff" always;
    add_header Content-Security-Policy "default-src 'none'; sandbox" always;
}
```

The matching `X-Accel-Redirect` controller is in [examples/file-uploads.md](file-uploads.md).

---

## Error pages and information disclosure

```nginx
error_page 400 401 403 404 /errors/4xx.html;
error_page 500 502 503 504 /errors/5xx.html;

location ^~ /errors/ { internal; root /var/www/app/public; }

# ERR-073 — dotfiles, VCS metadata, configuration, and backups
location ~ /\.(?!well-known)                               { deny all; return 404; }
location ~ /(\.git|\.env|composer\.(json|lock)|package-lock\.json) { deny all; return 404; }
location ~ \.(sql|bak|backup|swp|old|orig|log|ini|conf|ya?ml)$     { deny all; return 404; }

# ERR-074 — development tooling
location ~ ^/(telescope|horizon|_profiler|_debugbar|phpinfo\.php|adminer\.php|phpmyadmin) {
    deny all; return 404;
}

location = /nginx_status {
    stub_status;
    allow 10.0.0.0/8;
    deny  all;
}
```

---

## Host hardening

```
# /etc/ssh/sshd_config — DEP-060 to DEP-066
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

```bash
# DEP-033, DEP-036 — firewall and mount options
ufw default deny incoming
ufw default allow outgoing
ufw allow from 10.0.0.0/8 to any port 22 proto tcp
ufw allow 443/tcp
ufw enable

# /etc/fstab
tmpfs /tmp     tmpfs rw,noexec,nosuid,nodev,size=512m 0 0
tmpfs /var/tmp tmpfs rw,noexec,nosuid,nodev,size=256m 0 0
```

```hcl
# DEP-150, DEP-151 — metadata service hardening
resource "aws_instance" "app" {
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"     # IMDSv2
    http_put_response_hop_limit = 1
  }
}
```

```bash
# DEP-152 — containers cannot reach the metadata endpoint
iptables -I DOCKER-USER -d 169.254.169.254 -j DROP
iptables -I DOCKER-USER -d fd00:ec2::254   -j DROP
```

---

## Backups

```bash
#!/usr/bin/env bash
# DEP-240 to DEP-246
set -euo pipefail

TIMESTAMP=$(date -u +%Y%m%dT%H%M%SZ)
ARCHIVE="/tmp/appdb-${TIMESTAMP}.dump"

pg_dump --format=custom --compress=9 --no-owner --no-acl "$DATABASE_URL" > "$ARCHIVE"

aws s3 cp "$ARCHIVE" "s3://${BACKUP_BUCKET}/postgres/appdb-${TIMESTAMP}.dump" \
  --sse aws:kms --sse-kms-key-id "$BACKUP_KMS_KEY" \
  --expected-bucket-owner "$BACKUP_ACCOUNT_ID"        # DEP-242, separate account

shred -u "$ARCHIVE"
curl -fsS --retry 3 "$HEARTBEAT_URL" > /dev/null      # DEP-246 — silence is a failure
```

```hcl
# DEP-244 — one immutable copy survives ransomware and insider deletion
resource "aws_s3_bucket_object_lock_configuration" "backups" {
  bucket = aws_s3_bucket.backups.id
  rule { default_retention { mode = "COMPLIANCE", days = 30 } }
}
```

The quarterly restore test is in [examples/database.md](database.md#backups) (`DEP-245`).

---

## Scanning and signing

```bash
# DEP-127 — blocking image scan
trivy image --severity CRITICAL,HIGH --exit-code 1 --ignore-unfixed registry.example.com/app:$VERSION

hadolint Dockerfile                                            # Dockerfile lint
syft registry.example.com/app:$VERSION -o cyclonedx-json > sbom.json    # DEP-129

# DEP-128 — sign on build, verify on deploy
cosign sign   --key awskms:///alias/container-signing registry.example.com/app:$VERSION
cosign verify --key awskms:///alias/container-signing registry.example.com/app:$VERSION
```

---

## Verification

```bash
# Non-root (DEP-122)
docker run --rm app:latest id                          # expect uid=10001

# No shell (DEP-135)
docker run --rm app:latest /bin/sh -c 'echo hi'        # expect failure

# Read-only root filesystem (DEP-123)
docker run --rm --read-only app:latest touch /probe    # expect read-only file system

# Capabilities and privilege (DEP-124, DEP-131)
docker inspect app | jq '.[0].HostConfig | {CapDrop, Privileged, NetworkMode, PidMode}'

# No credentials in layers (DEP-133)
docker history --no-trunc app:latest | grep -iE 'password|secret|token|key' || echo clean

# Metadata unreachable (DEP-152)
docker run --rm app:latest sh -c 'wget -qO- --timeout=2 http://169.254.169.254/ || echo blocked'

# Ports and TLS (DEP-014, CRY-060)
nmap -Pn -p- example.com
testssl.sh --severity HIGH https://example.com

# Blocked paths (ERR-073, ERR-074)
for p in /.env /.git/config /telescope /phpinfo.php /uploads/probe.php; do
  echo -n "$p -> "; curl -s -o /dev/null -w '%{http_code}\n' "https://example.com$p"
done

nginx -t && systemctl reload nginx
```

Related: [SSRF.md](../SSRF.md) · [SECRETS-MANAGEMENT.md](../SECRETS-MANAGEMENT.md) · [examples/dependency-management.md](dependency-management.md)
