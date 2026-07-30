# Postmortem — `INC-YYYY-NNN`

> Blameless: the subject is the system and the conditions, never a person. Everyone involved acted reasonably given what they knew at the time — if an action looks wrong in hindsight, the interesting question is what made it look right in the moment.
>
> Process: [INCIDENT-RESPONSE.md](../INCIDENT-RESPONSE.md#phase-5--postmortem)

| | |
|---|---|
| Incident | `INC-2026-001` |
| Severity | SEV1 / SEV2 / SEV3 / SEV4 |
| Date of incident | |
| Date of postmortem | |
| Facilitator | |
| Participants | |
| Incident record | [templates/incident-report.md](incident-report.md) |

---

## Summary

Three or four sentences: what happened, what the impact was, how it was resolved. Someone with no context should be able to read this alone and understand the incident.

## Impact

| | |
|---|---|
| Duration | |
| Users affected | |
| Data affected | |
| Availability | |
| Financial | |
| Regulatory notification | Required / Not required — and why |

## Timeline

The condensed version, with the moments that mattered.

| Time (UTC) | Event |
|---|---|
| | Root cause introduced |
| | First exploitation |
| | Detection |
| | Declaration |
| | Containment |
| | Recovery |
| | Resolution |

| Metric | Value |
|---|---|
| Time to detect (from first activity) | |
| Time to declare (from detection) | |
| Time to contain (from declaration) | |
| Time to recover | |

---

## What happened

The narrative. Enough technical detail that a reader outside the team can follow the causal chain.

## Root cause

The condition that made this possible — not the trigger, and not the person who pushed the button.

Keep asking "and what allowed that?" until you reach something worth changing:

```
Customer data was exposed
  ← an unauthenticated endpoint returned records
    ← the route was added without an auth middleware
      ← nothing in review or CI checks that new routes are authenticated
        ← route coverage was never part of the test suite   ← actionable
```

## Contributing factors

Conditions that made the incident more likely, more severe, or slower to resolve.

| Factor | How it contributed |
|---|---|
| | |

## Why it was not caught earlier

Walk each layer that should have caught it and say why it did not.

| Layer | Should have caught it? | Why it did not |
|---|---|---|
| Design / threat model | | |
| Code review | | |
| Automated tests | | |
| Pipeline gates | | |
| Monitoring and alerting | | |

---

## What went well

Genuinely — the parts of the response that worked are worth protecting from future changes.

- 

## What was difficult

Missing logs, unclear ownership, absent runbooks, access nobody had, tooling that fought back.

- 

## Where we got lucky

Things that limited the damage by chance rather than by design. These are the highest-value items to convert into controls.

- 

---

## Action items

Specific, owned, dated. "Improve monitoring" is not an action item; "add an alert on authentication failures above 100/minute across distinct accounts, routed to on-call" is.

| # | Action | Type | Owner | Due | Priority | Status |
|---|---|---|---|---|---|---|
| 1 | | Prevent | | | P1 | Open |
| 2 | | Detect | | | P2 | Open |
| 3 | | Respond | | | P2 | Open |

**Types:** *Prevent* (stops recurrence) · *Detect* (finds it faster next time) · *Respond* (makes the response better) · *Mitigate* (reduces blast radius).

At least one **Prevent** and one **Detect** item is expected. If the only actions are process reminders or training, the analysis has probably not reached a systemic cause.

## Requirements affected

Did this expose a gap in the standard itself?

| Requirement | Gap | Change proposed |
|---|---|---|
| | | |

Changes to the standard go through [CONTRIBUTING.md](../CONTRIBUTING.md).

---

## Lessons for other teams

What should someone working on an unrelated system take from this?

- 

## Follow-up

| | |
|---|---|
| Action items tracked in | |
| Review of open items scheduled for | |
| Postmortem shared with | |
