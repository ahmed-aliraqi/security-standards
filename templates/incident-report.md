# Incident — `INC-YYYY-NNN`

> Open this at declaration and keep it updated as the incident runs. It is the record of what was known and done, and when — not a polished narrative. The narrative comes later, in the [postmortem](postmortem.md).
>
> Process: [INCIDENT-RESPONSE.md](../INCIDENT-RESPONSE.md)

| | |
|---|---|
| Incident ID | `INC-2026-001` |
| Severity | SEV1 / SEV2 / SEV3 / SEV4 |
| Status | Investigating / Contained / Recovering / Resolved |
| Declared at | `<UTC>` |
| Resolved at | `<UTC>` |
| Incident commander | |
| Technical lead | |
| Communications lead | |
| Scribe | |
| Channel | |

---

## Summary

One paragraph, updated as understanding changes. What happened, what is affected, what is being done.

## Impact

| | |
|---|---|
| Systems affected | |
| Users affected | |
| Data affected | |
| Data confirmed accessed or exfiltrated | |
| Service availability | |
| Duration of exposure | |

## Timeline

All times UTC. Add entries as they happen, not afterwards.

| Time | Actor | Event |
|---|---|---|
| | | First anomalous activity (from evidence, filled in during investigation) |
| | | Detection — how we found out |
| | | Incident declared, commander named |
| | | Containment action |
| | | |

## What we know

Facts only. Move items here once confirmed by evidence.

- 

## What we do not know

Open questions driving the investigation.

- 

## Hypotheses

Working theories, each with what would confirm or refute it. Mark them clearly so nobody mistakes one for a fact.

| Hypothesis | Confirms if | Refutes if | Status |
|---|---|---|---|
| | | | Open / Confirmed / Refuted |

---

## Containment

| Action | Taken at | By | Result |
|---|---|---|---|
| Credentials revoked | | | |
| Sessions terminated | | | |
| Host isolated | | | |
| Endpoint disabled | | | |
| Attacker infrastructure blocked | | | |

Evidence preserved **before** remediation (`IR-071`):

| Artefact | Location | Hash | Captured at | By |
|---|---|---|---|---|
| | | | | |

## Investigation

| | |
|---|---|
| Initial access vector | |
| Dwell time | |
| Actions taken by the attacker | |
| Lateral movement | |
| Persistence found | |
| Data accessed | |
| Data exfiltrated | |

### Indicators

| Type | Value | Notes |
|---|---|---|
| IP | | |
| User agent | | |
| Account | | |
| File hash | | |
| Domain | | |

## Eradication and recovery

```
[ ] Vulnerability fixed and verified
[ ] All attacker access removed (accounts, keys, tasks, webhooks, OAuth grants)
[ ] Affected systems rebuilt from known-good images
[ ] Every potentially exposed credential rotated
[ ] Restored from a backup predating the compromise, integrity verified
[ ] Enhanced monitoring in place
[ ] Service confirmed healthy
[ ] Recovery verified before closing
```

## Communications

| Time | Audience | Channel | Message summary | Sent by |
|---|---|---|---|---|
| | | | | |

### Notification obligations

| Obligation | Applies | Deadline | Status |
|---|---|---|---|
| Supervisory authority (GDPR Art. 33, 72 hours) | Yes / No / TBD | | |
| Affected individuals (GDPR Art. 34) | | | |
| Customers under contract | | | |
| Payment brands / acquirer | | | |
| Cyber insurance | | | |

Decision and reasoning, either way, recorded here — including when notification was judged unnecessary (`PRIV-191`).

## Costs and effort

| | |
|---|---|
| Responder hours | |
| Downtime | |
| Direct costs | |

---

## Follow-up

Full analysis belongs in the postmortem. Track immediate actions here so nothing is lost between the two.

| Action | Owner | Due | Status |
|---|---|---|---|
| | | | |

**Postmortem scheduled for:** `<date — within 5 business days for SEV1 and SEV2>`
