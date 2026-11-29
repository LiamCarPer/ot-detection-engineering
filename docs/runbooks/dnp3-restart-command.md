# Runbook: DNP3 Cold Or Warm Restart Command

| Field | Value |
| :-- | :-- |
| Rule | `ot_dnp3_restart_command` |
| Technique | T0816 — Device Restart/Shutdown |
| Severity | high |
| Data source | `ot_ndr/dnp3` |
| Catalogue | `metadata/detection-catalog.yaml` |
| Status | experimental |

**Signal:** a DNP3 Cold Restart (function code 13) or Warm Restart (function
code 14) request was seen on the wire.

## What it means

A restart is not a normal poll. A cold restart reinitializes the outstation; a
warm restart restarts its application. Either can drop outputs to a safe state,
clear unsolicited-event buffers, interrupt telemetry and leave the operator
looking at stale data. It is also a useful precursor to a control operation:
restart the device, then issue the command while the operator is recovering.

The rule does not filter by master, so an approved master can trigger it during
maintenance. The change record, not the source address alone, decides whether
this is planned.

## First 5 minutes

1. Read `link_source`, `link_destination`, `function_code`, `function_name` and,
   when present, `src_ip`.
2. Identify the outstation and the physical points it controls. Ask the plant
   operator whether any RTU, gateway or controller restarted.
3. Check the approved-master list and the change calendar for a restart at that
   outstation in that window.
4. Correlate with `ot_dnp3_unauthorized_control` and
   `ot_dnp3_unsolicited_disabled`. The 2026-11-24 C3 chain did control, restart
   and disable-unsolicited within four seconds.
5. Check whether the outstation is still reporting events and whether the HMI
   shows a data gap, frozen values or a communications alarm.

## Validate before escalating

- Confirm this is a request, not an outstation response.
- Distinguish a cold restart from a warm restart; the recovery differs.
- Check whether a watchdog or power event caused an automatic restart. An
  outstation that restarts itself is a maintenance issue, not necessarily an
  attack.
- Check the DNP3 event buffer and the master's session log for the last command
  before the restart.
- A restart followed by a control operation is a control-path incident, not a
  device-health ticket.

## Containment and escalation

1. **Do not power-cycle the outstation.** A second restart can extend the outage
   and lose the event buffer.
2. Block the source master at the gateway; leave the outstation running.
3. Ask operations to verify the physical output state and the communications
   path before any restoration.
4. Preserve the outstation event buffer before it wraps. If unsolicited reporting
   was also disabled, follow `dnp3-unsolicited-disabled.md` in parallel.
5. Escalate to the incident commander if the restart was unauthorized or the
   outstation did not recover.

## False positives and tuning

- A planned restart during a maintenance window or firmware update.
- Commissioning of a new outstation.
- An outstation that restarts itself after a watchdog or power event.
- Do not suppress the rule for a master. Require a change record and keep the
  restart plus follow-on control sequence visible.

## Safety sign-off

- **Plant operator:** confirms the physical state of the affected RTU/outstation
  and whether the process is still under control.
- **OT engineer:** approves any restart, re-enable or configuration restore.
- **Safety reviewer:** required if the outstation participates in an interlock,
  a safety instrumented function or a protective trip.
- No operator, including the SOC, may restart a controller solely to clear an
  alert.

## Evidence preservation

Preserve the decoded DNP3 request and response, the link addresses, the
outstation event buffer, the master session log, the gateway block log and the
operator's screen at the time of the alert. Record the ticket timestamps and the
name of the person who authorised any restart.

## Close out

- Record the master, outstation, restart type, physical result and change
  reference.
- If unauthorized, treat the outstation and the master as compromised until the
  configuration and event history are reviewed.
- If authorised, attach the change record and update the maintenance log.

## Related rules

- `ot_dnp3_unauthorized_control` — the control operation that may precede or
  follow the restart.
- `ot_dnp3_unsolicited_disabled` — the visibility-reduction follow-on.
- `ot_dnp3_request_from_unapproved_master` — the transport-identity counterpart.
- `stateful_dnp3_select_operate` — an operate without a matching select.

## References

- Rule: [`rules/sigma/ot/ot_dnp3_restart_command.yml`](../../rules/sigma/ot/ot_dnp3_restart_command.yml)
- ATT&CK for ICS: [T0816](https://attack.mitre.org/techniques/T0816/)
- Case study: [`docs/CASE_STUDY_ALERT_FLOOD.md`](../CASE_STUDY_ALERT_FLOOD.md)
- Operating model: [`docs/PLANT_OPERATIONS.md`](../PLANT_OPERATIONS.md)

## Last validated

2026-11-29 — tabletop review against the 2026-11-24 lab snapshot; not a live
plant validation.
