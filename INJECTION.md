# Injection

<!-- nav:start -->
[Home](README.md) › Application security › **Injection** · [Examples →](examples/injection.md)

<details>
<summary>All documents</summary>

<br>

**Foundations** — [Standard](SECURITY-STANDARD.md) · [Checklist](SECURITY-CHECKLIST.md) · [Lifecycle](SDLC.md) · [Code review](CODE-REVIEW.md) · [Release gate](PRODUCTION-READINESS.md) · [Compliance](COMPLIANCE.md) · [Glossary](GLOSSARY.md)

**Identity and access** — [Authentication](AUTHENTICATION.md) · [Authorization](AUTHORIZATION.md) · [Sessions](SESSION-MANAGEMENT.md) · [Passwords](PASSWORD-POLICY.md)

**Application security** — [Input validation](INPUT-VALIDATION.md) · **Injection** · [XSS](XSS.md) · [CSRF](CSRF.md) · [SSRF](SSRF.md) · [File uploads](FILE-UPLOADS.md) · [API security](API-SECURITY.md) · [Error handling](ERROR-HANDLING.md)

**Data and cryptography** — [Cryptography](ENCRYPTION.md) · [Secrets](SECRETS-MANAGEMENT.md) · [Database](DATABASE.md) · [Privacy](PRIVACY.md)

**Platform and operations** — [Security headers](SECURITY-HEADERS.md) · [CORS](CORS.md) · [Deployment](DEPLOYMENT.md) · [Logging](LOGGING.md) · [Monitoring](MONITORING.md) · [Incident response](INCIDENT-RESPONSE.md) · [Dependencies](DEPENDENCY-MANAGEMENT.md)

**Reference** — [OWASP Top 10](OWASP-TOP10.md) · [CWE mapping](CWE-MAPPING.md)

**Project** — [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

**Examples** — [Authentication](examples/authentication.md) · [Authorization](examples/authorization.md) · [Sessions](examples/session-management.md) · [Passwords](examples/password-policy.md) · [Input validation](examples/input-validation.md) · [Injection](examples/injection.md) · [XSS](examples/xss.md) · [CSRF](examples/csrf.md) · [SSRF](examples/ssrf.md) · [File uploads](examples/file-uploads.md) · [API security](examples/api-security.md) · [Error handling](examples/error-handling.md) · [Cryptography](examples/encryption.md) · [Secrets](examples/secrets-management.md) · [Database](examples/database.md) · [Security headers](examples/security-headers.md) · [CORS](examples/cors.md) · [Deployment](examples/deployment.md) · [Logging](examples/logging.md) · [Dependencies](examples/dependency-management.md)

</details>
<!-- nav:end -->

Injection happens when untrusted data is interpreted as instructions by a downstream interpreter — a database, a shell, a directory server, a template engine. The only reliable defence is **structural separation of code and data**. Validation and escaping help, but they are secondary.

## Purpose

- Establish parameterisation as the default for every interpreter the project touches.
- Cover the interpreters teams forget: NoSQL query documents, shells, LDAP, XPath, templates, headers, and logs.
- Give reviewers concrete prohibited/required patterns rather than general advice.

## Scope

Every place application data reaches an interpreter: SQL and NoSQL queries, OS commands, LDAP and XPath expressions, template rendering, expression languages, HTTP headers, log records, and redirects.

- **Related:** [INPUT-VALIDATION.md](INPUT-VALIDATION.md) · [DATABASE.md](DATABASE.md) · [XSS.md](XSS.md) · [SSRF.md](SSRF.md)
- **Maps to:** OWASP A03:2021 Injection · CWE-89, CWE-943, CWE-78, CWE-77, CWE-90, CWE-643, CWE-1336, CWE-93, CWE-117, CWE-611

---

## Core requirements

**MUST**

- `INJ-001` Use a parameterised interface for every interpreter: SQL, NoSQL query languages, OS shells, LDAP, XPath, XQuery, template engines, expression languages, and message selectors.
- `INJ-002` Where an interpreter offers no parameterisation, use a maintained library that performs context-correct escaping — never hand-written escaping.
- `INJ-003` Where neither parameterisation nor a library exists, restrict the value to a server-side allow list of literal permitted values.
- `INJ-004` Validate all input per [INPUT-VALIDATION.md](INPUT-VALIDATION.md) as defence in depth.
- `INJ-005` Apply least privilege to every interpreter's execution context, so that a successful injection has bounded impact. See [DATABASE.md](DATABASE.md#privileges).
- `INJ-006` Log and alert on interpreter errors that indicate injection attempts (syntax errors, type errors on user-controlled paths).

**MUST NOT**

- `INJ-007` Construct any interpreted statement by concatenating, interpolating, or formatting untrusted input.
- `INJ-008` Rely on input escaping or filtering as the primary defence.
- `INJ-009` Disable, weaken, or bypass a framework's built-in protections.
- `INJ-010` Pass untrusted input to `eval`, `exec`, dynamic code compilation, or dynamic function/class name resolution.

---

## SQL injection

**CWE-89 · OWASP A03:2021**

**MUST**

- `INJ-020` Use prepared statements with bound parameters, or a query builder / ORM that parameterises by default.
- `INJ-021` Bind every user-influenced value, including values inside `IN` clauses, `LIKE` patterns, and `LIMIT`/`OFFSET`.
- `INJ-022` Map identifiers that cannot be bound — table names, column names, sort direction — through a server-side allow list to fixed literals.
- `INJ-023` Escape `LIKE` wildcards (`%`, `_`, and the escape character itself) in user-supplied patterns, and declare an `ESCAPE` clause.
- `INJ-024` Set the database session to the least-privileged user for the operation.
- `INJ-025` Use a strict SQL mode that rejects silent truncation and invalid values.

**MUST NOT**

- `INJ-026` Concatenate any user input into SQL, including in `ORDER BY`, `WHERE` fragments, raw expressions, or dynamic search filters.
- `INJ-027` Use string interpolation inside "raw" ORM escape hatches with untrusted values.
- `INJ-028` Grant the application database user `FILE`, `SUPER`, `PROCESS`, or the ability to create functions, execute shell commands, or read the filesystem.
- `INJ-029` Return raw database error text to a client. See [ERROR-HANDLING.md](ERROR-HANDLING.md).

### Patterns

```sql
-- PROHIBITED
SELECT * FROM users WHERE email = '<user input>';

-- REQUIRED
SELECT * FROM users WHERE email = ?;
```

```php
// PROHIBITED — Laravel
User::whereRaw("email = '{$request->email}'")->get();
DB::select("SELECT * FROM users ORDER BY {$request->sort}");

// REQUIRED
User::where('email', $request->email)->get();

$sortable = ['name' => 'name', 'created' => 'created_at'];
$column   = $sortable[$request->sort] ?? 'created_at';
$direction = $request->dir === 'asc' ? 'asc' : 'desc';
User::orderBy($column, $direction)->get();

// LIKE with escaped wildcards
$term = addcslashes($request->q, '%_\\');
User::where('name', 'like', "%{$term}%")->get();
```

### Stored procedures

**MUST**

- `INJ-030` Parameterise inside stored procedures as well. A stored procedure that builds dynamic SQL from its parameters is vulnerable.
- `INJ-031` Review every use of `EXECUTE`, `sp_executesql`, `EXECUTE IMMEDIATE`, or `PREPARE`/`EXECUTE` inside database code.

---

## NoSQL injection

**CWE-943**

**MUST**

- `INJ-040` Enforce the expected primitive type of every query value before it reaches the driver. A field expected to be a string MUST NOT be permitted to arrive as an object or array.
- `INJ-041` Reject query documents whose keys begin with an operator prefix (`$` in MongoDB) when built from user input.
- `INJ-042` Use the driver's typed query API with explicit operators rather than passing user-supplied documents.
- `INJ-043` Validate request bodies against a closed schema before constructing a query.

**MUST NOT**

- `INJ-044` Pass a request body, query string object, or any nested user-controlled structure directly into a query filter.
- `INJ-045` Use `$where`, `mapReduce`, `$function`, `$accumulator`, or server-side JavaScript evaluation with user input. Server-side JavaScript SHOULD be disabled at the database.

```php
// PROHIBITED — a body of {"email":"a@b.c","password":{"$ne":null}} authenticates any user
$user = $collection->findOne([
    'email'    => $request->input('email'),
    'password' => $request->input('password'),
]);

// REQUIRED — primitive types enforced before the value reaches the driver
$email = (string) $request->input('email');
$user  = $collection->findOne(['email' => $email]);

if (! $user || ! Hash::check((string) $request->input('password'), $user['password_hash'])) {
    return $this->deny();
}
```

---

## OS command injection

**CWE-78, CWE-77**

**MUST**

- `INJ-060` Prefer a native library over invoking an external process.
- `INJ-061` Where a process MUST be invoked, use an API that takes the executable and an argument array, bypassing the shell entirely.
- `INJ-062` Use an absolute path to the executable, or a controlled `PATH`.
- `INJ-063` Restrict user influence to argument *values*, validated against an allow list.
- `INJ-064` Set an explicit timeout, bounded output size, and a minimal environment for every child process.
- `INJ-065` Run child processes as an unprivileged identity, and in a restricted working directory.

**MUST NOT**

- `INJ-066` Invoke a shell with an interpolated command string (`system`, `exec`, `shell_exec`, `passthru`, `popen`, `child_process.exec`, `os.system`, backticks).
- `INJ-067` Allow user input to determine the executable, its flags, or its argument *names*.
- `INJ-068` Assume that escaping (`escapeshellarg`, quoting) is sufficient — it is platform-specific and error-prone. Use argument arrays.

```php
// PROHIBITED
shell_exec("convert {$file} -resize 100x100 {$out}");

// REQUIRED
$process = new Symfony\Component\Process\Process(
    ['/usr/bin/convert', $file, '-resize', '100x100', $out]
);
$process->setTimeout(10);
$process->mustRun();
```

Note: pass `--` before user-controlled values where the executable supports it, so a value beginning with `-` cannot become a flag:

```php
$process = new Symfony\Component\Process\Process(
    ['/usr/bin/git', 'clone', '--', $url],
    cwd: $workDir,
    env: [],                      // INJ-064: minimal environment
    timeout: 30,
);
$process->mustRun();
```

---

## LDAP injection

**CWE-90**

**MUST**

- `INJ-080` Escape all user input placed in an LDAP filter using the library's filter-escaping function, per RFC 4515.
- `INJ-081` Escape distinguished-name components separately using DN escaping rules, per RFC 4514.
- `INJ-082` Restrict the search base and scope to the minimum required.
- `INJ-083` Bind with a least-privileged service account for search operations.
- `INJ-084` Validate that user input matches the expected attribute format before use.

**MUST NOT**

- `INJ-085` Concatenate raw input into a filter string.
- `INJ-086` Allow user input to control the filter's logical structure, attribute names, or search base.

```
# PROHIBITED — input "*)(uid=*" returns all entries
(&(objectClass=user)(uid=<input>))

# REQUIRED — input escaped: \2a\29\28uid\3d\2a
(&(objectClass=user)(uid=<escaped input>))
```

---

## XPath and XQuery injection

**CWE-643**

**MUST**

- `INJ-100` Use variable binding (`XPathVariableResolver`, parameterised XQuery) for all user input.
- `INJ-101` Where binding is unavailable, restrict input to a strict allow list.
- `INJ-102` Disable external entity resolution and DTD processing in the XML parser. See [SSRF.md](SSRF.md#xml-external-entities-xxe).

**MUST NOT**

- `INJ-103` Build XPath expressions by string concatenation.
- `INJ-104` Use XML documents as an authentication or authorization store where a database is available.

---

## Template injection

**CWE-1336**

**MUST**

- `INJ-120` Treat templates as code. Templates MUST come from version control, never from user input or a database record.
- `INJ-121` Pass user data to templates exclusively as *context variables*, never as template *source*.
- `INJ-122` Use a sandboxed or logic-less engine where users may supply templates as a product feature, with a documented allow list of accessible objects and filters.
- `INJ-123` Ensure the engine's automatic contextual escaping is enabled.

**MUST NOT**

- `INJ-124` Compile, render, or `include` a template whose source is influenced by user input.
- `INJ-125` Expose the application object graph, environment, filesystem, or process control to a user-supplied template.
- `INJ-126` Disable auto-escaping globally.

```python
# PROHIBITED — server-side template injection
Template("Hello " + request.args['name']).render()

# REQUIRED
render_template("hello.html", name=request.args['name'])
```

---

## Expression language and query DSL injection

**MUST**

- `INJ-140` Prohibit user input from reaching expression evaluators (SpEL, OGNL, MVEL, JEXL, JSONPath, JMESPath) that permit method invocation.
- `INJ-141` Where a user-facing filter language is a product requirement, implement a purpose-built parser producing a typed AST, evaluated against an allow list of fields and operators — never a general-purpose evaluator.
- `INJ-142` Bound evaluation time, recursion depth, and result size.

**MUST NOT**

- `INJ-143` Translate a user-supplied filter or search DSL directly into a backend query string.

---

## Header, log, and protocol injection

**CWE-93, CWE-117**

**MUST**

- `INJ-160` Strip or reject CR (`\r`), LF (`\n`), and null bytes in any value written to an HTTP header, email header, or log record.
- `INJ-161` Use the framework's header API; it MUST reject control characters rather than emitting them.
- `INJ-162` Encode untrusted values written to logs, and prefer structured logging where the value is a discrete field rather than part of a message string. See [LOGGING.md](LOGGING.md#log-injection).
- `INJ-163` Validate email addresses and header values before use in mail construction, and use a maintained mail library.
- `INJ-164` Validate redirect targets against an allow list of paths or origins. See [Open redirect](#open-redirect).

**MUST NOT**

- `INJ-165` Place unvalidated user input in `Location`, `Set-Cookie`, `Content-Disposition`, or any other response header.

---

## Open redirect

**CWE-601**

**MUST**

- `INJ-180` Validate every redirect target server-side against an allow list of paths or registered origins.
- `INJ-181` Prefer relative paths, rejecting values beginning with `//`, `\\`, or containing a scheme.
- `INJ-182` Apply the same control to OAuth `redirect_uri` (exact match, including path), post-login/logout redirects, and "return to" parameters.

**MUST NOT**

- `INJ-183` Redirect to a client-supplied absolute URL without allow-list validation.
- `INJ-184` Use partial matching (`startsWith`, `contains`) for redirect validation.

---

## Verification

| Requirement | Method | Evidence |
|---|---|---|
| `INJ-020`–`INJ-029` | Automated + Test | SAST rule prohibiting raw SQL with interpolation; injection payload tests on every search/filter/sort parameter |
| `INJ-040`–`INJ-045` | Test | Operator-object payloads (`{"$ne":null}`) rejected with `422` |
| `INJ-060`–`INJ-068` | Automated | SAST rule prohibiting shell-invoking APIs |
| `INJ-080`–`INJ-086` | Manual review | Confirm filter and DN escaping at every LDAP call site |
| `INJ-120`–`INJ-126` | Automated | SAST rule prohibiting dynamic template construction |
| `INJ-160`–`INJ-165` | Test | CRLF payloads in redirect, filename, and log-reaching fields |
| `INJ-180`–`INJ-184` | Test | External and protocol-relative redirect targets rejected |
| All | Test | DAST injection profile against staging on Tier 1 |

---

## Implementation notes

Worked examples for every requirement in this document — configuration, code, and the tests that prove them: **[examples/injection.md](examples/injection.md)**
