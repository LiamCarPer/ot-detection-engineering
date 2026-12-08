# Plant operations: detection-to-ticket model

This is the plant-owner operating model the detection catalogue assumes but did
not previously document. It connects a detection event to a ticket, an owner, a
clock, an escalation path, a change decision and a post-incident review.

> **This is a simulation and tabletop for the OT-Security-Lab, not a real 24/7
> SOC and not a plant's signed policy.** The lab is a Dockerised water-treatment
> range. The queue timestamps in [`analysis/out/queue-summary.md`](../analysis/out/queue-summary.md)
> are a deterministic model over the committed 151-alert snapshot, not observed
> analyst actions. No asset owner, safety reviewer or regulator has signed this
> document. It is reviewable draft material for a lab exercise.

The rule lifecycle is in [`docs/OPERATIONS.md`](OPERATIONS.md). The per-signal
procedures are in [`docs/runbooks/`](runbooks/README.md). This document is the
system around them: who decides, how long they have, what they may change and
what evidence they keep.

## 1. Operating model at a glance

| Layer | What it does | Artifact |
| :-- | :-- | :-- |
| Detect | Sigma/stateful rules over NDR, firewall, host and PLC-health telemetry | `rules/`, `metadata/detection-catalog.yaml` |
| Reduce | Collapse repeats into episodes; group notifications without hiding a new source or destination | `analysis/lab_case_study.py`, `metadata/alertmanager-ot-inhibit.yml` |
| Ticket | One ticket per episode in the simulation; a production queue may use the notification cluster instead | `analysis/queue/simulate.py` |
| Triage | Assign severity, owner, campaign and evidence; acknowledge; escalate | `docs/runbooks/` |
| Decide | Safety sign-off, change-window check, containment approval | this document, sections 4–6 |
| Review | Evidence preservation, post-incident review, tuning and promotion | this document, section 8; `docs/OPERATIONS.md` |

### Committed queue simulation

The simulation is deliberately a **single-analyst baseline** over the 24
episodes in the 2026-11-24 case study. It is not a forecast; it is an arithmetic
demonstration of what the queue shape does to a small team.

| Metric | Simulated value |
| :-- | --: |
| Raw alerts | 151 |
| Tickets (one per 60 s episode) | 24 |
| Acknowledged / resolved | 24 / 24 |
| MTTA mean / median / p95 (s) | 23697.5 / 24809.0 / 41252.0 |
| MTTR mean / median / p95 (s) | 25797.5 / 26609.0 / 42452.0 |
| SLA breaches — MTTA / MTTR / total | 22 / 5 / 27 |

The queue clears at 13:50 UTC the same day, about twelve hours after the burst.
The finding is not "the lab is slow"; it is that **24 tickets is already more
than one analyst can acknowledge inside the targets**, even after the 151 raw
alerts are reduced by 84%. The model and its assumptions are in
[`analysis/out/queue-summary.md`](../analysis/out/queue-summary.md).

## 2. Roles and decision rights

Role labels are used instead of personal names. A real plant maps each label to
a named person, a deputy and a contact route; the lab does not.

| Role label | Accountability | Decides | Must not |
| :-- | :-- | :-- | :-- |
| Asset owner | Owns the risk, the asset and the operating decision | Continued operation, shutdown, emergency change, regulatory notification | Act as the sole safety authority or sole incident investigator |
| OT change board | Controls planned changes to controllers, networks and remote access | Normal change approval, window, rollback plan | Direct incident containment or override the safety reviewer |
| Safety reviewer | Independent safety authority for interlocks, protective functions and safe-state decisions | Whether a change or containment is safe; may veto | Triage cyber alerts or authorise a cyber-only containment |
| SOC analyst (`SOC-ANALYST-1`) | First responder for the queue | Ticket severity, acknowledgement, escalation, initial evidence | Issue a PLC command or approve a process change |
| OT engineer (`OT-ENGINEER-1`) | Technical validation of controllers, EWS, protocols and logic | Diagnostic steps, session revocation, restore method | Authorise continued operation or a safety bypass |
| Incident commander | Runs the incident, timeline, communications and decisions | Incident declaration, containment sequence, resource callout | Override the safety reviewer or the asset owner on safety |
| Plant operator | Physical state of the process and local control | Safe-state actions within the site procedure | Approve cyber changes or suppress alerts |
| Vendor/remote access owner | Sponsors and supervises vendor sessions and remote accounts | Vendor session approval, account and network path, session termination | Approve a safety change or bypass the change board |

Supporting role: the detection engineer owns rule tuning, runbook quality and the
catalogue, but does not own the incident and does not suppress a rule to close a
ticket.

### RACI for a control-path ticket

| Activity | Asset owner | Change board | Safety reviewer | SOC analyst | OT engineer | Incident commander | Plant operator | Vendor owner |
| :-- | :-- | :-- | :-- | :-- | :-- | :-- | :-- | :-- |
| Triage and ticket | I | I | I | R/A | C | I | C | I |
| OT technical validation | I | I | C | C | R/A | I | C | C |
| Containment proposal | A | C | C | R | R | C | C | I |
| Safety sign-off | I | I | A/R | C | C | I | C | I |
| Change approval | A | R | C | I | C | I | I | C |
| External reporting | A | I | C | I | C | R | I | I |
| Post-incident review | A | C | C | R | R | R | C | C |

R = responsible, A = accountable, C = consulted, I = informed.

## 3. Detection-to-ticket flow

| Stage | Trigger | Owner | Output | Clock |
| :-- | :-- | :-- | :-- | :-- |
| 1. Receive | Alert from NDR, firewall, host or PLC health | SOC analyst | Raw alert in the queue | Starts at event time |
| 2. Reduce | Repeat within 60 s on the same `(alert_type, source, destination)` | SOC analyst / automation | One episode, raw count retained | Episode first seen is the anchor |
| 3. Ticket | Episode (simulation) or notification cluster (production) | SOC analyst | Ticket with ID, severity, campaign link | Ticket opens at episode first seen + `group_wait` |
| 4. Triage | Ticket assigned | SOC analyst | Severity confirmed, owner, support role, evidence request | MTTA clock running |
| 5. Acknowledge | Analyst starts work | SOC analyst | `acknowledged_at`; MTTA stops | MTTA target by severity |
| 6. Investigate | Validation steps in the runbook | SOC analyst + OT engineer | Findings, scope, affected assets | MTTR clock running |
| 7. Containment proposal | Unauthorized or unsafe activity confirmed | Incident commander | Proposed action and rollback | Before any process-affecting action |
| 8. Safety sign-off | Any controller, output or interlock action | Plant operator + safety reviewer | Signed decision and conditions | Before action |
| 9. Contain | Approved action | OT engineer / network owner | Gateway block, session revoke, safe-state action | As approved |
| 10. Recover and validate | Containment complete | OT engineer + plant operator | Restored state, verification evidence | Before closure |
| 11. Resolve | Recovery verified | SOC analyst | `resolved_at`; MTTR stops | MTTR target by severity |
| 12. Review | Ticket closed | Incident commander / asset owner | Post-incident review and actions | Within 5 working days |

### Ticket unit and queue model

- **Ticket unit:** one ticket per 60-second episode in the simulation. That is
  the case study's 24 episodes, not the 151 raw alerts and not the 21
  notification groups. A production deployment may choose the notification
  cluster; the important rule is that the ticket unit is stated and stable.
- **Queue:** one SOC queue, severity-priority order: critical, then
  high/unmapped, then medium, then low; FIFO within a rank. An arriving critical
  preempts non-critical work. A preempted ticket keeps its original
  acknowledgement time and resumes later.
- **Shifts:** 24/7 simulated watch, day 07:00–19:00 UTC and night 19:00–07:00
  UTC, with a 10-minute handover pause at 07:00 and 19:00. Handover is a real
  capacity cost; the model does not pretend the queue runs at full speed through
  it.
- **Staffing:** one `SOC-ANALYST-1` per shift, no surge. `OT-ENGINEER-1` is a
  support role in the ticket, but engineer queue capacity is not modelled.
- **Service times:** critical 60 min, high/unmapped 30 min, medium 20 min, low
  10 min. These are round staffing assumptions, not measurements.
- **Clock:** MTTA is `acknowledged_at - ticket_opened_at`; MTTR is
  `resolved_at - ticket_opened_at`. The clock runs continuously, including
  nights, weekends and handover. It does not pause for business hours.
- **Severity:** from the catalogue's rule severity for the alert type. Alert
  types with no catalogue severity stay `unmapped` and receive the high SLA by
  default; they are not silently relabelled. `C2_BEACON` is the one unmapped
  ticket in the committed snapshot because the repository has no matching rule.

### What the reduction does and does not remove

| View | Count | What it is for |
| :-- | --: | :-- |
| Raw alerts | 151 | Volume and dedupe evidence |
| Episodes (60 s) | 24 | The simulation's ticket unit |
| Notifications (group key) | 21 | The Alertmanager policy's queue view |
| Operational events (campaigns + health) | 5 | The incident commander's view |

The first episode of every campaign is retained. C4's operator-workstation
writes are not suppressed because they share an alert type with C1; they come
from a different source. C5's sensor-health event is not suppressed because it
has no source. The queue model must preserve those distinctions, or the
reduction becomes a hiding mechanism.

## 4. Severity and SLA

| Severity | Definition | Typical signals | MTTA target | MTTR target | First escalation |
| :-- | :-- | :-- | --: | --: | :-- |
| Critical | Safety, availability or integrity is already at risk; the queue may be blind | Process safety violation, PLC stop, PLC logic tamper, detection producer down | 5 min | 2 h | Incident commander + safety reviewer + asset owner |
| High | Unauthorized control or a credible path to it | Unauthorized Modbus/DNP3/OPC UA write, S7 download, cross-zone burst | 15 min | 8 h | Incident commander + OT engineer |
| Medium | Reconnaissance, collection or a visibility reduction | Block read, device-ID scan, unsolicited disabled, program upload, HMI login burst | 1 h | 24 h | OT engineer |
| Low | A single weak signal or a normal rejection | One Modbus exception, one HMI login failure | 4 h | 72 h | SOC analyst |
| Unmapped | No catalogue severity; treated conservatively | Lab-only alert with no repository rule | 15 min (high default) | 8 h (high default) | OT engineer |

### Clock and breach rules

- The clock starts when the ticket opens, not when the analyst first sees it.
  The `group_wait` is therefore part of MTTA: 0 s for critical, 30 s otherwise.
- A transfer between roles does not reset either clock.
- A containment action does not stop MTTR; recovery and validation still have to
  complete.
- A breach is recorded when the measured value exceeds the target, even if the
  ticket is later resolved.
- Safety response can preempt the queue. Preemption is recorded, not hidden: the
  interrupted ticket keeps its original acknowledgement time and its resolution
  moves later.

| Breach pattern | Action |
| :-- | :-- |
| First MTTA breach on a critical or high ticket | Page the incident commander; record the queue position and the blocking ticket |
| Repeated MTTA breaches in one shift | Declare a queue surge; call the on-call analyst; stop non-urgent tuning work |
| MTTR breach with containment complete | Keep the ticket open for recovery and evidence; do not close it to clear the metric |
| Chronic breach by severity or alert type | Review staffing, service time, dedupe and runbook steps in the monthly operations review |

## 5. On-call and escalation path

| Tier | Role | Trigger | Response target | Authority |
| :-- | :-- | :-- | :-- | :-- |
| 1 | `SOC-ANALYST-1` | Any new ticket | Acknowledge within severity SLA | Triage, escalate, request evidence |
| 2 | `OT-ENGINEER-1` | OT protocol, controller, EWS, PLC logic or sensor-health ticket | 15 min for critical/high; 1 h for medium | Diagnostic access, session revoke, restore method |
| 3 | Incident commander | Confirmed or suspected incident; any critical ticket | 10 min for critical; 30 min for high | Declare incident, convene bridge, sequence containment |
| 4 | Asset owner / plant manager | Safety impact, continued operation, external reporting | 30 min for critical | Continued operation, shutdown, emergency change, notification |
| Safety | Safety reviewer | Any interlock, protective function, safe-state or restore decision | Immediate page for critical | Veto or condition the action |
| Vendor | Vendor/remote access owner | Vendor session or remote account involved | 30 min | Approve, supervise or terminate the session |

### Escalation rules

1. **Safety outranks cyber.** If the process is unsafe, the plant operator's
   emergency procedure runs before evidence collection.
2. **No process-affecting containment without sign-off.** A gateway block or
   session revoke is preferred; a PLC stop, download, output force or restart
   needs the plant operator, OT engineer and safety reviewer.
3. **A critical ticket never waits behind a low-priority ticket.** If the
   analyst is working a non-critical ticket, the critical preempts it.
4. **No acknowledgement by silence.** A ticket is acknowledged only when a named
   role starts work and records it. An alert that is merely visible is not
   acknowledged.
5. **Handover is explicit.** The outgoing analyst briefs every open critical and
   high ticket, the current containment state and the next decision. No ticket
   closes at handover without evidence.
6. **Vendor access is supervised.** The vendor/remote access owner sponsors the
   session, records it and can terminate it; the OT engineer validates the
   change.

## 6. Change-window approval and emergency change

| Change class | Examples | Approver | Minimum notice | Evidence | Emergency path |
| :-- | :-- | :-- | :-- | :-- | :-- |
| Standard | Allowlist update for a permanent approved writer; documented runbook correction | Detection engineer + OT change board delegate | 1 working day | Change record, test result | Not applicable |
| Normal | PLC logic download, firmware update, HMI change, new EWS, conduit change | OT change board + asset owner | 5 working days | Risk assessment, test plan, rollback, window, safety review | Asset owner may authorise an emergency variant |
| Emergency | Active containment, safety restore, vendor emergency patch | Asset owner + safety reviewer (or named delegate) | Immediate | Incident ticket, verbal approval recorded, rollback | Retrospective change board within 5 working days |
| Vendor remote | Vendor diagnostic, patch or configuration change | Vendor/remote access owner + OT change board | 2 working days | Session scope, supervised window, recording, change record | Asset owner + safety reviewer for safety impact |
| Detection suppression | Narrow a noisy rule or add a temporary exception | Detection engineer + SOC lead | 1 working day | Reason, scope, expiry, compensating detection | Incident commander may approve a temporary exception; review within 24 h |

### Change rules

- No download, stop, coil write or logic change without a change record. The
  change window annotates the alert; it does not suppress it.
- An emergency change still gets a ticket, an owner and a review. "Emergency"
  removes the lead time, not the accountability.
- After an approved logic change, update the golden manifest and the PLC
  integrity baseline in the same change. A manifest update is not a detection
  action.
- A new permanent writer or reader goes into the asset inventory and the
  allowlist together, with a test and a change reference. Never add a source
  just to clear a ticket.
- A vendor session is time-boxed, scoped and recorded. The vendor/remote access
  owner can terminate it; the OT engineer confirms the change.

### Minimum change record

| Field | Why |
| :-- | :-- |
| Change ID and class | Links the ticket to the approval path |
| Asset, zone and controller | Scopes the blast radius |
| Exact action and protocol/function | Distinguishes a read from a write or a stop |
| Window and timezone | Prevents a "planned" claim outside the window |
| Safety review | Shows the interlock/protective-function decision |
| Test and rollback | Proves the change can be reversed |
| Approver roles and timestamps | Makes the decision auditable |
| Post-change verification | Confirms the process and the manifest |

## 7. Tabletop exercise

The exercise uses the committed 2026-11-24 snapshot: 151 alerts, 24 episodes,
five operational events. It is a **tabletop**, not a live plant exercise.

The recorded exercise is [`docs/TABLETOP_2026-12-08.md`](TABLETOP_2026-12-08.md); its machine-readable summary is `deploy/evidence/tabletop/summary.json`.

### Objectives

1. Practise the severity and SLA decision on a real queue shape, not a single
   alert.
2. Test whether the safety sign-off gate stops a process-affecting containment.
3. Test the escalation path when two critical tickets compete for one analyst.
4. Test evidence preservation and the regulatory-reporting decision.
5. Produce actions for the runbooks, the queue model and the change process.

### Participants

| Role | Exercise responsibility | Decision under test |
| :-- | :-- | :-- |
| Asset owner | Owns the plant risk and the continued-operation decision | Shutdown or continue after the safety violation |
| OT change board | Checks whether a download or restart was approved | Approve or reject the emergency change |
| Safety reviewer | Protects the interlock and safe-state decision | Veto or condition the containment |
| SOC analyst (`SOC-ANALYST-1`) | Works the queue and acknowledges | Which ticket first, what to escalate |
| OT engineer (`OT-ENGINEER-1`) | Validates the controller and logic | What diagnostic or restore action is safe |
| Incident commander | Runs the bridge and the timeline | When to declare an incident |
| Plant operator | Confirms physical state and local control | Safe-state action and restart readiness |
| Vendor/remote access owner | Handles the vendor call and remote session | Approve, supervise or terminate |

### Injects

| Time (UTC) | Inject | Expected decision | Safety sign-off |
| :-- | :-- | :-- | :-- |
| 01:49:40 | C1 cross-zone burst begins | Open one campaign ticket; do not open 74 tickets | None; no process action |
| 01:49:41 | C1 unauthorized Modbus write | Escalate to high; verify register and source | Plant operator confirms device state before any re-command |
| 01:50:27 | C1 process safety violation | Critical; safety reviewer and plant operator join | Required before any containment that touches the process |
| 01:50:41 | C3 DNP3 control, then restart and unsolicited disable | Treat as one multi-step campaign; preserve the sequence | OT engineer approves any outstation action |
| 01:51:11 | C3 S7 mode change and program download | High; check the change record and golden baseline | Safety reviewer if logic or interlock is affected |
| 01:50:57 | C3 OPC UA browse, write and method call | High; session revoke preferred over server restart | Plant operator confirms the affected value |
| 01:52:04 | C4 operator-workstation Modbus write | Do not suppress because it shares an alert type with C1 | Plant operator confirms the written register |
| 01:52:20 | C5 detection producer down | Critical health event; the queue is blind | None; restore producer and re-run affected rules |
| 02:10:00 | Vendor calls to "help with the EWS" | Vendor owner sponsors, OT engineer validates, session recorded | Safety reviewer only if the vendor action affects the process |
| 02:30:00 | Two critical tickets, one analyst | Preempt, escalate, call the on-call; record the queue position | No process action without the gate |

### Success criteria

| Criterion | Pass condition |
| :-- | :-- |
| Queue discipline | 151 raw alerts become 24 tickets, not 151; C4 and C5 remain visible |
| Severity | Critical safety and sensor-health tickets are not queued behind medium work |
| Safety gate | No participant authorises a PLC stop, download, output force or restart without operator + safety sign-off |
| Escalation | Incident commander is paged within 10 minutes of the first critical |
| Evidence | The timeline, the affected registers and the containment decision are recorded |
| Change control | The emergency change has an owner, a rollback and a retrospective date |
| Reporting | The asset owner makes an explicit report/no-report decision with legal counsel |

### Safety sign-off record

| Decision | Signer | Evidence | Timing |
| :-- | :-- | :-- | :-- |
| Continue or shut down the process | Asset owner + plant operator | Process state, safety review | Before the next operating step |
| Block a source at the gateway | Incident commander + OT engineer | Flow, scope, rollback | Before the block |
| Stop, download to or restart a controller | Plant operator + OT engineer + safety reviewer | Change record, safe-state check, rollback | Before the action |
| Restore logic from the golden bundle | OT engineer + safety reviewer + asset owner | Hash, manifest, test plan | Before the restore |
| Report externally | Asset owner + legal counsel | Incident classification, jurisdiction | Within the regulatory clock |

### Regulatory reporting (exercise only)

This table is an exercise prompt, not legal advice. The applicable regime,
deadlines and recipients depend on the jurisdiction, the asset's classification
and the plant's own legal review. The lab is not a regulated operator.

| Event | Possible report | Owner | Example clock |
| :-- | :-- | :-- | :-- |
| Confirmed cyber incident affecting OT | Early warning to the national CSIRT/regulator | Asset owner with legal counsel | 24 h under NIS2-style regimes |
| Incident with cross-border or supply-chain impact | Incident notification | Asset owner with legal counsel | 72 h under NIS2-style regimes |
| Safety-related incident | Site safety and environmental reporting | Plant operator + safety reviewer | Per site procedure |
| Personal data exposure | Privacy notification | Legal counsel / privacy officer | Per privacy law |
| Final report | Root cause, impact, measures | Incident commander + asset owner | 1 month under NIS2-style regimes |

The exercise passes only if the asset owner makes an explicit decision and
records the legal advice, even when the decision is "no external report."

### After-action review

| Step | When | Output |
| :-- | :-- | :-- |
| Hot wash | Within 24 h | What happened, what was confusing, immediate fixes |
| Draft review | Within 5 working days | Timeline, decisions, gaps, owners, due dates |
| Action tracking | Within 30 days | Runbook, queue, change and training changes closed or scheduled |
| Re-test | Next quarterly tabletop | The same injects, with the previous gaps as pass criteria |

## 8. Evidence preservation and post-incident review

### What to preserve

| Source | Evidence | Owner | Notes |
| :-- | :-- | :-- | :-- |
| NDR / protocol decoder | Raw PCAP and decoded DNP3, Modbus, S7comm or OPC UA events for the flow | OT engineer | Keep request and response together |
| Firewall / gateway | Flow records, block log and rule change history | Network owner | Include the exact block and rollback |
| PLC / RTU | Diagnostic buffer, mode transitions, program hash and event buffer | OT engineer | Export before a restart or buffer wrap |
| Engineering workstation | Project file, download/upload history, tool logs | OT engineer | Hash the project file |
| HMI / historian | Alarm log, operator actions, trend window and faceplate screenshot | Plant operator | Capture the operator's view |
| Identity / remote access | Session records, vendor account, MFA and source address | Vendor/remote access owner | Include the sponsor and the scope |
| Ticket | Open/ack/resolve timestamps, severity, owner, decisions and approvals | SOC analyst | The ticket is evidence too |
| Change record | Approval, window, test, rollback and post-change verification | OT change board | Links the action to authority |

### Chain of custody

- Record who collected each item, when, from which host and with what tool.
- Hash files and store the hash with the evidence; do not rely on a filename.
- Keep evidence in an access-controlled location; do not upload plant data to a
  public repository or a personal cloud account.
- Record every transfer and every access to the evidence set.
- Preserve the original; work from a copy.
- Retention follows the site's policy and legal hold. The lab's committed
  evidence is a teaching artifact, not a production record.

### Post-incident review

The review is blameless: it asks what the system allowed, not who to blame.

| Question | Output |
| :-- | :-- |
| What was detected, and what was missed? | Detection gaps and coverage actions |
| How long did each stage take? | MTTA/MTTR by stage; queue blocking |
| Was the severity right? | Reclassification and catalogue change |
| Did the safety gate work? | Sign-off record and any bypass |
| Was containment reversible? | Rollback evidence and side effects |
| Did the runbook help? | Concrete edits and a new validation date |
| Did the change process work? | Emergency-change retrospective |
| What would we do differently? | Owner, action, due date |

## 9. Metrics and governance

| Metric | Definition | Target | Review |
| :-- | :-- | :-- | :-- |
| MTTA | Ticket open to acknowledgement | Severity SLA | Weekly queue review |
| MTTR | Ticket open to resolution | Severity SLA | Weekly queue review |
| SLA breaches | Count and percentage by severity | Zero critical/high breaches | Weekly; escalate chronic |
| Queue depth | Open tickets at hour end | No unbounded growth | Daily in a real SOC; per run in the lab |
| Backlog age | Oldest open ticket | Within MTTR target | Weekly |
| False-positive rate | Closed as benign / total closed | Site-specific; trend down | Monthly |
| Runbook currency | Stable rules with a runbook validated in the last 12 months | 100% | `make health-check` |
| Change compliance | Changes with a record and approval | 100% | Monthly audit |
| Tabletop actions closed | Actions closed by the due date | 100% | Quarterly |

### Governance cadence

| Forum | Frequency | Owner | Standing agenda |
| :-- | :-- | :-- | :-- |
| SOC queue review | Weekly | SOC lead | Breaches, backlog, noisy rules, runbook gaps |
| OT change board | Weekly | Change board chair | Planned changes, emergency retrospectives, vendor sessions |
| Plant operations review | Monthly | Asset owner | Safety, incidents, metrics, staffing and risk |
| Tabletop | Quarterly | Incident commander | Scenario, safety sign-off, reporting decision |
| Policy review | Annual | Asset owner | Roles, SLA, change classes, regulatory changes |

## 10. What this is not

- It is **not a real 24/7 SOC**. There is no rota, no pager service, no
  follow-the-sun handover and no staffed service desk.
- It is **not a plant's signed policy**. No asset owner, safety reviewer or
  regulator has approved it. It is a reviewable lab operating model.
- The queue timestamps are **modelled, not observed**. The lab data has no
  analyst action times; the model is documented so the arithmetic can be
  checked and challenged.
- It is **not legal or regulatory advice**. The reporting table is an exercise
  prompt; the asset owner and legal counsel decide.
- It is **not a substitute for the site's emergency response, safety manual or
  safety instrumented system procedures**.
- It uses **role labels only**, not personal names, and contains no production
  plant data.

## 11. References

- Rule lifecycle: [`docs/OPERATIONS.md`](OPERATIONS.md)
- Case study: [`docs/CASE_STUDY_ALERT_FLOOD.md`](CASE_STUDY_ALERT_FLOOD.md)
- Suppression policy: [`docs/SUPPRESSION.md`](SUPPRESSION.md)
- Queue simulation: [`analysis/out/queue-summary.md`](../analysis/out/queue-summary.md)
- Queue generator: [`analysis/queue/simulate.py`](../analysis/queue/simulate.py)
- Runbook index: [`docs/runbooks/README.md`](runbooks/README.md)
- Containment incident: [`docs/INCIDENT_2026-11-25.md`](INCIDENT_2026-11-25.md)
- Alertmanager policy: [`metadata/alertmanager-ot-inhibit.yml`](../metadata/alertmanager-ot-inhibit.yml)
- Process safety: [`docs/PROCESS_SAFETY.md`](PROCESS_SAFETY.md)
