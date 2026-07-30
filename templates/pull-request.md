# Pull Request Template

> Paste this into your pull request description, or drop it into your project as
> `.github/PULL_REQUEST_TEMPLATE.md` if you want it applied automatically.
>
> Reviewers work from [CODE-REVIEW.md](../CODE-REVIEW.md).

---

## What does this change?

<!-- One or two sentences. If it changes what someone can do, say who and what. -->

## Why?

<!-- Link the issue, and give the context a reviewer needs. -->

---

## Security review

Reviewers use [CODE-REVIEW.md](../CODE-REVIEW.md). Help them by answering these first.

**Does this change touch any of the following?**

```
[ ] Authentication, sessions, or password handling
[ ] Authorization, roles, permissions, or tenancy
[ ] User input handling, validation, or serialisation
[ ] Database queries or migrations
[ ] File uploads, downloads, or storage
[ ] Outbound requests to URLs influenced by user input
[ ] Cryptography, secrets, keys, or tokens
[ ] Security headers, CORS, or CSP
[ ] Infrastructure, deployment, or pipeline configuration
[ ] Dependencies (added, removed, or upgraded)
[ ] None of the above
```

If everything is unchecked, skip to *Testing*.

**For each area checked, confirm:**

```
[ ] Authorization is enforced server-side, at the point of resource access
[ ] Queries are scoped to the principal — no fetch-then-check
[ ] Input is validated server-side against an allow list, with explicit bounds
[ ] No string interpolation into SQL, shells, templates, headers, or logs
[ ] Output is encoded for its context; no new raw-output directives
[ ] State-changing routes are CSRF-protected; no new exclusions
[ ] No secrets, keys, or credentials in the diff
[ ] Errors are generic; no stack traces, internals, or enumeration signals
[ ] Security-relevant events are logged; prohibited fields are not
[ ] Controls fail closed when their dependency fails
```

**Point reviewers at the important lines:**

<!--
Authorization check:  app/Policies/InvoicePolicy.php:24
Validation:           app/Http/Requests/UpdateInvoiceRequest.php:12
Negative tests:       tests/Feature/Security/InvoiceAccessTest.php
-->

**Anything you were unsure about?**

<!-- The most useful sentence in this template. Say it here rather than hoping nobody asks. -->

---

## Testing

```
[ ] Negative tests included (unauthenticated, under-privileged, cross-owner, cross-tenant)
[ ] Invalid, oversized, and malformed input rejected
[ ] Tests run against production-like configuration
[ ] Manual verification steps described below
```

<!-- How to verify this by hand, if that is needed. -->

## Requirements

<!-- Cite requirement identifiers this change implements or affects, e.g. AUTH-005, AUTHZ-040. -->

## Exceptions

```
[ ] This change deviates from a MUST requirement — exception filed: EXC-____
[ ] No deviations
```

## Deployment notes

<!-- Migrations, configuration or secret changes, feature flags, rollback plan, ordering constraints. -->

```
[ ] No configuration or secret changes required
[ ] Configuration changes documented above
[ ] Rollback path verified
```
