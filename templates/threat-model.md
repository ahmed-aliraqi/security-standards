# Threat Model — `<system or feature name>`

> Copy this file into your project (for example `docs/security/threat-model.md`), fill it in before implementation, and revisit it whenever a trust boundary, authentication model, data sensitivity level, or external integration changes.
>
> Guidance: [SECURITY-STANDARD.md](../SECURITY-STANDARD.md) · [SDLC.md](../SDLC.md)

| | |
|---|---|
| System / feature | |
| Author | |
| Reviewers | |
| Date | |
| Tier | Tier 1 / 2 / 3 — see [project tiers](../SECURITY-STANDARD.md#project-tiers) |
| Status | Draft / Reviewed / Superseded |

---

## 1. What are we building?

A few sentences on what this does and who uses it. Enough context that a reviewer who has not seen the design can follow the rest.

### Components

| Component | Description | Technology | Owner |
|---|---|---|---|
| | | | |

### Data

| Data | Sensitivity | Where it is stored | Retention |
|---|---|---|---|
| | Restricted / Confidential / Internal / Public | | |

Sensitivity definitions: [data sensitivity levels](../SECURITY-STANDARD.md#data-sensitivity-levels).

### Actors

| Actor | Type | Authentication | What they can do |
|---|---|---|---|
| End user | Human | | |
| Administrator | Human | | |
| Service account | Machine | | |
| Anonymous | Human | None | |

### Trust boundaries

List every point where data crosses from a less-trusted context into a more-trusted one. Each boundary needs validation on the trusted side (`STD-010`).

| # | Boundary | Crosses from → to | What crosses it |
|---|---|---|---|
| 1 | Browser → API | Untrusted → application | Request bodies, headers, cookies |
| 2 | | | |

### Data flow

```mermaid
flowchart LR
    U[User] -->|HTTPS| E[Edge / proxy]
    E --> A[Application]
    A --> D[(Database)]
    A --> S[Object storage]
    A -->|outbound| T[Third-party API]

    subgraph Trusted network
        A
        D
        S
    end
```

Replace with the real flow. Mark trust boundaries explicitly.

---

## 2. What can go wrong?

Work through STRIDE per component or per data flow. Delete rows that genuinely do not apply, and say why rather than deleting silently.

| # | Threat | Category | Component | Impact | Likelihood | Risk |
|---|---|---|---|---|---|---|
| T1 | | Spoofing | | | | |
| T2 | | Tampering | | | | |
| T3 | | Repudiation | | | | |
| T4 | | Information disclosure | | | | |
| T5 | | Denial of service | | | | |
| T6 | | Elevation of privilege | | | | |

**Prompts by category**

- **Spoofing** — Can someone act as another user or service? Are machine identities distinct and revocable?
- **Tampering** — Can data be modified in transit, at rest, or through mass assignment? Are client-supplied values trusted anywhere they should not be?
- **Repudiation** — Can an action be denied? Is the audit record sufficient to reconstruct it?
- **Information disclosure** — What leaks through responses, errors, logs, timing, exports, or caches?
- **Denial of service** — What is unbounded: payload size, query cost, concurrency, retries, storage?
- **Elevation of privilege** — Where does an authorization check happen too late, in the wrong layer, or not at all?

**Also consider**

- Object-level access: can a user reach another user's or tenant's record by changing an identifier?
- Business logic abuse: quantity, price, discount, state transitions, race conditions.
- What happens when a dependency fails — does the control fail closed?

---

## 3. What are we doing about it?

| # | Threat | Control | Requirement | Status | Owner |
|---|---|---|---|---|---|
| T1 | | | `AUTH-005` | Implemented / Planned / Accepted | |

Every threat resolves to one of:

- **Mitigated** — a control exists; cite the requirement identifier and where it is implemented.
- **Transferred** — handled by a provider; note which and under what agreement.
- **Accepted** — the residual risk is tolerated; record it below.
- **Eliminated** — the feature or data was removed.

### Accepted risks

| # | Threat | Rationale | Accepted by | Review date |
|---|---|---|---|---|
| | | | | |

Anything that deviates from a MUST requirement also needs an entry in the exception register — see [templates/security-exception.md](security-exception.md).

---

## 4. Did we do a good job?

### Verification

| Control | How it is verified | Evidence |
|---|---|---|
| | Test / Automated / Manual review / Documented | |

### Checklist

```
[ ] Every trust boundary has server-side validation
[ ] Every protected resource has cross-owner and cross-tenant tests
[ ] Authentication and session requirements reviewed against AUTHENTICATION.md
[ ] Injection sinks enumerated and parameterised
[ ] Outbound requests reviewed against SSRF.md
[ ] Secrets, keys, and their rotation identified
[ ] Logging covers the required events; prohibited fields excluded
[ ] Detections and alerts defined for the abuse cases above
[ ] Data retention and deletion paths designed, not deferred
[ ] Failure modes reviewed: does each control fail closed?
```

### Open questions

| Question | Owner | Needed by |
|---|---|---|
| | | |

---

## 5. Review

| Reviewer | Role | Date | Outcome |
|---|---|---|---|
| | | | Approved / Changes requested |

**Next review:** `<date, or the change that would trigger one>`
