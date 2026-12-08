# Tabletop summary — 2026-11-24 alert flood

**SIMULATION — TABLETOP, not a real incident.** Generated from the checked-in
[`summary.json`](summary.json); the full narrative is
[`docs/TABLETOP_2026-12-08.md`](../../../docs/TABLETOP_2026-12-08.md).

| Field | Value |
| :-- | :-- |
| Scenario | `TT-2026-11-24-ALERT-FLOOD` |
| Snapshot | `lab-2026-11-24` |
| Raw alerts / episodes / tickets | 151 / 24 / 24 |
| SLA breaches (MTTA / MTTR / total) | 22 / 5 / 27 |
| Inject count | 7 |
| Participants | Role labels only |
| Queue clear (modelled) | 2026-11-24T13:50:10Z |

## Inject timeline

| Offset | Inject | Key decision |
| :-- | :-- | :-- |
| T+0 | C1 burst, unauthorized Modbus write, process safety violation | Open campaign tickets, escalate critical, preserve evidence |
| T+5 | 24 tickets, two criticals, one analyst | Declare queue surge; gateway-block C1/C3; no PLC stop |
| T+15 | S7 download matched to an approved change window | Annotate and verify; keep the C3 campaign open |
| T+30 | Detection producer stopped; queue blind | Preserve logs, restart, replay the gap; do not trust silence |
| T+60 | Process stable; detection replay continues | Continue operation under safety conditions |
| T+2h | Producer healthy; replay complete | Record notify/no-notify decision; restore only from baseline |
| T+12h | Queue clears; 24/24 resolved in the model | Close exercise; return to service only after sign-off |

The two picture-changing injects are the S7 download matched to an approved
change window and the confirmed detection-producer stop. In both cases the
incident commander treats the new fact as a scope change, not as a reason to
close the ticket: the change record is verified against the exact event and the
golden baseline, and the blind queue triggers evidence preservation and replay
before the producer is trusted again.

## Decisions

| Decision | Exercise choice | Deciding roles | Safety sign-off |
| :-- | :-- | :-- | :-- |
| Continue operation vs shutdown | Continue under conditions; reopen on divergence | Asset owner, plant operator, safety reviewer | Required |
| Block at gateway vs stop PLC | Gateway block; no PLC stop | Incident commander, OT engineer | Informing block; required for PLC action |
| Preserve evidence vs restore | Preserve first, restore on a copy | Incident commander, OT engineer, SOC analyst | Required for logic restore |
| Notify regulator vs not | No report in the lab; notify in a plant if confirmed and legal assessment says so | Asset owner, legal counsel | Required |

## Findings

- **Queue under-staffing:** 24 tickets exceed one analyst's SLA capacity; 27 breaches.
- **Runbook gaps:** no gap-replay owner, no explicit annotate-don't-suppress step, implicit handoffs.
- **Missing plant/host telemetry:** no physical process, SIS, historian, host/EWS feed or PLC diagnostic export.
- **Need for a second reviewer:** critical/high closure has no independent check.
- **What would be different in a plant:** 24/7 rota, named authorities, certified SIS, legal clock, change board and evidence custody.

## Actions

| ID | Action | Owner role | Due |
| :-- | :-- | :-- | --: |
| A1 | Add surge analyst, second reviewer and a queue-surge trigger; re-run the model with two analysts | SOC lead | 30 days |
| A2 | Patch runbooks for gap replay, annotate-don't-suppress and handoffs | Detection engineer + incident commander | 30 days |
| A3 | Add telemetry-gap register, host/EWS telemetry and PLC diagnostic export | OT engineer + asset owner | 60 days |
| A4 | Require an independent reviewer for critical/high closure and containment | SOC lead + asset owner | 30 days |
| A5 | Map role labels to named people, deputies and contact routes; run a plant tabletop | Asset owner | 90 days |
| A6 | Add producer heartbeat, dead-man switch and gap-replay tooling | Detection engineer + OT engineer | 60 days |
| A7 | Add a hashed evidence manifest and access log | OT engineer | 30 days |
| A8 | Add a regulatory-decision template with jurisdiction and clock fields | Legal counsel + asset owner | 60 days |

## What this does not prove

No real plant, no regulator, no named people, no observed analyst timestamps and
no actual containment. The queue is a deterministic model over a committed lab
snapshot. See the full "what this does not prove" section in the tabletop
document.
