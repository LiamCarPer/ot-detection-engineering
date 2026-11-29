# Runbook: DNP3 Unsolicited Responses Disabled

| Field | Value |
| :-- | :-- |
| Rule | `ot_dnp3_unsolicited_disabled` |
| Technique | T0878 — Alarm Suppression |
| Severity | medium |
| Data source | `ot_ndr/dnp3` |
| Catalogue | `metadata/detection-catalog.yaml` |
| Status | experimental |

**Signal:** a DNP3 Disable Unsolicited (function code 21) request was sent to an
outstation.

## What it means

DNP3 outstations report changes without waiting to be polled through unsolicited
responses. Disabling them does not stop the process; it stops the operator from
hearing about it. The next control operation can then change a valve or setpoint
without a corresponding event reaching the HMI.

The function is legitimate in some maintenance procedures. The question is not
"was the function valid?" but "who disabled reporting, for which outstation, and
what changed while it was off?"

## First 5 minutes

1. Read `link_source`, `link_destination`, `function_name` and, when present,
   `src_ip`.
2. Identify the master and the outstation; check both against the approved
   master set.
3. Check the change calendar for a planned unsolicited-disable procedure.
4. Correlate with `ot_dnp3_restart_command` and
   `ot_dnp3_unauthorized_control`. A disable that follows a restart is a
   visibility-reduction sequence.
5. Ask the operator whether event reporting, alarms or HMI updates stopped after
   the change.

## Validate before escalating

- Confirm this is a request, not a response.
- Some masters deliberately run polled-only. Check the master configuration and
  the site's DNP3 profile before calling it malicious.
- Check the outstation's event buffer: were events queued but not delivered, or
  was reporting deliberately disabled?
- Compare the alert time with a configuration change, firmware update or
  commissioning activity.
- A disable from an unapproved master, or one paired with a control operation,
  is a high-severity incident even though the rule is medium.

## Containment and escalation

1. Do not restart the outstation to "reset" reporting.
2. Block the source master at the gateway.
3. Ask operations to use an alternate telemetry path or local indication until
   unsolicited reporting is restored.
4. Re-enable unsolicited reporting only with the controls engineer and the
   master owner; record the configuration before and after.
5. Escalate to the incident commander if reporting was disabled by an
   unauthorized master or if a control operation occurred in the gap.

## False positives and tuning

- A planned maintenance procedure that temporarily disables unsolicited
  reporting.
- Commissioning of a new outstation.
- A master configured for polled-only operation.
- Do not suppress all FC21 events. Require a change record and alert on the
  combination of disable, restart and control.

## Safety sign-off

- **Plant operator:** confirms whether any alarm, event or process change was
  missed during the reporting gap.
- **OT engineer:** approves re-enabling unsolicited reporting and any master
  configuration change.
- **Safety reviewer:** required if the outstation carries safety-related points
  or if the reporting gap overlaps a protective action.

## Evidence preservation

Preserve the DNP3 request, the master and outstation configuration, the event
buffer, the HMI alarm log and the operator's note about missing updates. Record
the exact interval during which unsolicited reporting was disabled.

## Close out

- Record the master, outstation, function, duration and who authorised the
  change.
- If unauthorized, review the master host and rotate its credentials; do not
  describe a DNP3 credential rotation that does not exist.
- If authorised, attach the maintenance record and confirm reporting was
  restored.

## Related rules

- `ot_dnp3_restart_command` — the disruptive step that often accompanies it.
- `ot_dnp3_unauthorized_control` — the control operation the disable may hide.
- `ot_dnp3_request_from_unapproved_master` — the transport-identity counterpart.

## References

- Rule: [`rules/sigma/ot/ot_dnp3_unsolicited_disabled.yml`](../../rules/sigma/ot/ot_dnp3_unsolicited_disabled.yml)
- ATT&CK for ICS: [T0878](https://attack.mitre.org/techniques/T0878/)
- Case study: [`docs/CASE_STUDY_ALERT_FLOOD.md`](../CASE_STUDY_ALERT_FLOOD.md)
- Operating model: [`docs/PLANT_OPERATIONS.md`](../PLANT_OPERATIONS.md)

## Last validated

2026-11-29 — tabletop review against the 2026-11-24 lab snapshot; not a live
plant validation.
