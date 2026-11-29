# Runbook: Modbus Coil Write

| Field | Value |
| :-- | :-- |
| Rule | `ot_modbus_coil_write` |
| Technique | T1692.001 — Unauthorized Command Message |
| Severity | high |
| Data source | `ot_ndr/modbus` |
| Catalogue | `metadata/detection-catalog.yaml` |
| Status | experimental |

**Signal:** a Modbus coil write (FC5 Write Single Coil or FC15 Write Multiple
Coils) came from a host that is not an approved control writer.

## What it means

Coils are the discrete outputs behind pumps, valves, contactors and interlock
signals. A coil write is a physical command, not a setpoint change. The
holding-register rules do not see it, so a write can start equipment without
appearing in the register-write queue at all.

A single coil write from an unexpected host is either a compromised machine or
an unauthorized engineering action. The coil map and the process state decide
the severity.

## First 5 minutes

1. Read `src_ip`, `dst_ip`, `function_code`, `register`, `quantity` and the
   `coils` values.
2. Map the coil address to the physical device. Use the site's coil map, not the
   raw address alone.
3. Check the source against the approved writer list; the rule's lab list is
   `172.22.0.10`, and a newly commissioned EWS is a legitimate explanation only
   once the change is confirmed.
4. Check the change calendar for a coil test, commissioning step or maintenance
   pulse.
5. Ask the operator whether the pump, valve or contactor changed state.

## Validate before escalating

- Confirm this is a request, not a response.
- Distinguish a momentary pulse from a latched output. A pulse can start a pump
  and return the coil to zero; the physical effect remains.
- Check the HMI event log and the PLC output map.
- Correlate with `ot_modbus_unauthorized_write`, `ot_process_safety_violation`
  and `ot_modbus_block_read`.
- A coil write to a safety output or an interlock bypass is critical.

## Containment and escalation

1. **Do not power off the PLC.** Dropping outputs can leave a valve or pump in
   an unsafe position.
2. Block the source at the gateway; leave the controller running.
3. Ask operations to verify the physical state of the affected device and to
   place it in a safe state using the site procedure.
4. If the coil is a safety or interlock output, escalate to the safety reviewer
   and incident commander immediately.
5. Preserve the Modbus transaction and the operator's screen before any
   restoration.

## False positives and tuning

- A commissioning or maintenance tool that legitimately pulses an output.
- A newly commissioned engineering workstation not yet on the writer list.
- A test harness using a documented coil address during a planned window.
- Do not suppress by alert type or source. Add a permanent writer only with a
  change record; a compromised writer must still alert.

## Safety sign-off

- **Plant operator:** confirms the device state before and after any re-command.
- **OT engineer:** approves a coil re-command or output restoration.
- **Safety reviewer:** required for any coil tied to an interlock, protective
  trip or safety instrumented function.

## Evidence preservation

Preserve the decoded FC5/FC15 request, the coil address and value, the PLC output
map, the HMI event log, the gateway block log and the operator's screen. Record
the physical device state at the time of the alert.

## Close out

- Record the source, coil, value, physical result and authorisation.
- If unauthorized, review the source host and rotate its host credentials.
- If authorised, attach the change record and update the coil/writer inventory.

## Related rules

- `ot_modbus_unauthorized_write` — the holding-register write path.
- `ot_process_safety_violation` — the physical consequence.
- `ot_modbus_block_read` — the enumeration that may precede the write.
- `ot_modbus_parameter_write` — a write to the safety parameter band.

## References

- Rule: [`rules/sigma/ot/ot_modbus_coil_write.yml`](../../rules/sigma/ot/ot_modbus_coil_write.yml)
- ATT&CK for ICS: [T1692.001](https://attack.mitre.org/techniques/T1692/001/)
- Process safety: [`docs/PROCESS_SAFETY.md`](../PROCESS_SAFETY.md)
- Operating model: [`docs/PLANT_OPERATIONS.md`](../PLANT_OPERATIONS.md)

## Last validated

2026-11-29 — tabletop review against the 2026-11-24 lab snapshot; not a live
plant validation.
