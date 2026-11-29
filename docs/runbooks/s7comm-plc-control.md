# Runbook: S7comm PLC Control Or Stop

| Field | Value |
| :-- | :-- |
| Rule | `ot_s7comm_change_operating_mode` |
| Technique | T0858 — Change Operating Mode |
| Severity | high |
| Data source | `ot_ndr/s7comm` |
| Catalogue | `metadata/detection-catalog.yaml` |
| Status | experimental |

**Signal:** an S7comm PLC Control (function code 40) or PLC Stop (function code
41) request was sent to a Siemens controller.

## What it means

PLC Control and PLC Stop change the controller's operating mode and stop the
running program. Unlike a setpoint write, this is a direct availability and
safety event: pumps stop, valves hold their last position and the process may
move outside its safe envelope without a single Modbus or OPC UA write.

A planned stop during maintenance is normal. An unplanned stop, or a stop from a
host that is not the engineering workstation, is a disruptive attack.

## First 5 minutes

1. Read `function_code`, `function_name`, `rosctr`, `src_ip` and `dst_ip`.
2. Identify the controller and the engineering workstation. Check the source
   against the approved EWS list.
3. Check the change calendar for a stop, firmware update or commissioning step.
4. Ask the operator whether the PLC is in RUN or STOP and whether equipment has
   stopped unexpectedly.
5. Correlate with `ot_s7comm_program_download` and
   `ot_s7comm_program_upload`. A download followed by a mode change is a
   logic-change incident.

## Validate before escalating

- Confirm this is a request, not a response.
- Read the PLC diagnostic buffer and the mode-transition log.
- Check whether a safety procedure or a physical emergency stop explains the
  state. A physical E-stop is not this alert; a network stop is.
- Check whether the controller is still in RUN but the program is halted, or
  whether the CPU has gone to STOP.
- Check the source host for scheduled tasks or engineering tools that could
  issue the request.

## Containment and escalation

1. **Do not power off the PLC.** A sudden loss of logic can cause water hammer,
   a spill or a mechanical failure.
2. Block the source at the gateway; leave the controller powered.
3. Ask operations to confirm the physical state of the affected equipment and to
   follow the site's restart procedure.
4. Restore RUN mode only with the controls engineer and the plant operator
   present. Preserve the diagnostic buffer before any restart.
5. Escalate to the incident commander and safety reviewer for an unauthorized
   stop or a stop that affected a protective function.

## False positives and tuning

- A planned controller stop during maintenance or a firmware update.
- Commissioning of a new controller.
- A vendor support session with an approved change record.
- Do not suppress the rule for an EWS. Require a change record; a compromised
  EWS must still alert.

## Safety sign-off

- **Plant operator:** confirms equipment state and whether the process is safe
  to restart.
- **OT engineer:** approves the mode change and the restart sequence.
- **Safety reviewer:** required before restarting a controller that participates
  in an interlock or a safety instrumented function.
- The SOC never issues a RUN command to clear the alert.

## Evidence preservation

Preserve the decoded S7comm request and response, the PLC diagnostic buffer, the
mode-transition timestamps, the operator's screen and the gateway block log. If
the controller stopped, record the last process values before the stop.

## Close out

- Record the controller, source, function, resulting mode and change reference.
- If unauthorized, treat the controller as compromised until the program and
  configuration are verified against the golden baseline.
- If authorised, attach the change record and update the maintenance log.

## Related rules

- `ot_s7comm_program_download` — the logic change that may precede the stop.
- `ot_s7comm_program_upload` — the collection step that may precede a change.
- `ot_plc_logic_tampered` — the integrity signal after a change.
- `ot_dnp3_restart_command` — the DNP3 equivalent of a disruptive restart.

## References

- Rule: [`rules/sigma/ot/ot_s7comm_change_operating_mode.yml`](../../rules/sigma/ot/ot_s7comm_change_operating_mode.yml)
- ATT&CK for ICS: [T0858](https://attack.mitre.org/techniques/T0858/)
- Case study: [`docs/CASE_STUDY_ALERT_FLOOD.md`](../CASE_STUDY_ALERT_FLOOD.md)
- Operating model: [`docs/PLANT_OPERATIONS.md`](../PLANT_OPERATIONS.md)

## Last validated

2026-11-29 — tabletop review against the 2026-11-24 lab snapshot; not a live
plant validation.
