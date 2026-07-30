# Security Exception — `EXC-YYYY-NNN`

> Use this when a MUST requirement genuinely cannot be met. An exception makes the gap visible, owned, and time-bound — it is not a way to close a finding.
>
> Process: [COMPLIANCE.md](../COMPLIANCE.md#exceptions)

| | |
|---|---|
| Exception ID | `EXC-2026-001` |
| Requirement | `AUTH-081` |
| System / component | |
| Requested by | |
| Date requested | |
| Severity of the requirement | Critical / High / Medium / Low |
| Expiry | `<90 days for Critical/High, 180 days otherwise>` |
| Status | Requested / Approved / Rejected / Expired / Closed |

---

## Requirement

> Quote the requirement verbatim, with its identifier and a link to the document.

`AUTH-081` — Enforce MFA for all administrative, privileged, and support-impersonation accounts on all tiers. — [AUTHENTICATION.md](../AUTHENTICATION.md)

## Why it cannot be met

Describe the actual constraint — a platform limitation, a third-party dependency, a protocol the vendor has not implemented. Cost and schedule pressure are reasons to plan the work, not reasons for an exception; say so plainly if that is the situation.

## Scope

What exactly is exempt, and what is not. Keep it narrow: one requirement, one system, one environment.

| | |
|---|---|
| Systems in scope | |
| Environments | |
| Accounts / data affected | |
| Systems explicitly **not** in scope | |

## Risk

| | |
|---|---|
| What becomes possible | |
| Who could exploit it | |
| Likelihood | |
| Impact if exploited | |
| Residual risk after compensating controls | Low / Medium / High / Critical |

## Compensating controls

What reduces the risk while the exception is open. These must be real, implemented, and verifiable — not intentions.

| Control | Implemented | Verified by |
|---|---|---|
| | Yes / No | |

## Remediation plan

| Step | Owner | Target date |
|---|---|---|
| | | |

**Committed remediation date:** `<date>`

If remediation depends on someone else — a vendor release, a platform feature — name it and say what happens if it slips.

## Monitoring

How would we notice if this gap were being exploited?

| Signal | Where it is monitored | Alerts to |
|---|---|---|
| | | |

---

## Decision

| | |
|---|---|
| Reviewed by | *(someone other than the requester — `CMP-028`)* |
| Decision | Approved / Approved with conditions / Rejected |
| Conditions | |
| Approved on | |
| Expires on | |

## Review history

| Date | Reviewer | Outcome | Notes |
|---|---|---|---|
| | | Renewed / Remediated / Expired | |

On expiry the exception is either remediated or re-argued from scratch. Repeated renewal without progress is a signal to escalate, not to keep renewing (`CMP-029`).

---

## Reference in code

Link the exception where the deviation lives, so the next person to read the code finds it (`CMP-026`):

```php
// EXC-2026-001: MFA not enforced on the legacy admin portal.
// Compensating controls: IP allow list, session recording, quarterly access review.
// Expires 2026-10-28. Owner: @maintainer.
```
