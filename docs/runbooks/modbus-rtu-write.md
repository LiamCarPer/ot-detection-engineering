# Runbook: Modbus RTU Write From An Unapproved Source

| Field | Value |
| :-- | :-- |
| Rule | `ot_modbus_rtu_write` |
| Technique | T1692.001 — Command Message |
| Severity | high |
| Data source | `ot_ndr/modbus_rtu` |
| Catalogue | `metadata/detection-catalog.yaml` |
| Status | experimental |

**Signal:** a CRC-valid Modbus RTU write (function code 5, 6, 15 or 16) came
from a source that is not the approved RTU writer.

## Why it matters

A Modbus RTU write changes a coil, a register or a setpoint on a serial device.
RTU has no source address of its own, so the rule depends on the transport
endpoint or the gateway's attribution of the serial master. A write from an
unexpected source is either a compromised host or an unauthorized engineering
change.

This rule is for RTU frames carried in TCP/PCAP or gateway captures. A
serial-only deployment needs a gateway that supplies `src_ip`; without that
attribution the stateful unattributed-source rule owns the frame. Only frames
with a valid RTU CRC are treated as a write, so a corrupted frame does not
produce a containment action.

## First 5 minutes

1. Read `src_ip`, `dst_ip`, `function_code`, `function_name`, `unit_id`,
   `register`, `quantity`, `value` and `crc_valid`.
2. Identify the serial gateway or capture point and confirm what `src_ip`
   represents. A gateway that aggregates several masters under one address
   weakens the attribution.
3. Map the register or coil to the physical device and check the approved writer
   list; the lab list is `172.22.0.10`.
4. Check the change calendar for a write to that RTU unit in that window.
5. Correlate with the Modbus/TCP rules and with `ot_process_safety_violation`. A
   write to a safety parameter is more urgent than the protocol alert alone.

## Validate before escalating

- Confirm this is a request, not a response, and that `crc_valid` is true.
- Confirm the source is not a NAT, jump host or gateway that hides the real
  writer.
- Confirm the `unit_id` and register map to the expected serial device.
- Check the raw frame and CRC independently if the capture is available.
- If `src_ip` is missing, do not force this rule to match; the stateful
  unattributed-source rule owns that case.

## Containment and escalation

1. Do not power off the RTU or the PLC behind the gateway.
2. Block the source at the gateway; leave the controller running.
3. Ask plant operations to verify the physical state of the affected valve,
   pump, coil or setpoint.
4. If the write changed a safety parameter or an interlock, follow the
   process-safety escalation immediately.
5. Preserve the raw RTU frame, the CRC result and the gateway attribution before
   any restoration.

## False positives and tuning

- A newly commissioned RTU gateway or engineering workstation not yet on the
  writer allowlist.
- A gateway that attributes several serial masters to one transport address.
- A maintenance tool using a documented unit and register during a planned
  window.
- Tune the writer allowlist per site, not per alert. Never add a source only to
  clear a ticket.

## Safety sign-off

- **Plant operator:** confirms the physical state of the affected RTU device
  before and after any re-command.
- **OT engineer:** approves any gateway block, register restoration or serial
  configuration change.
- **Safety reviewer:** required if the register or coil is tied to an interlock,
  a protective trip or a safety instrumented function.

## Evidence preservation

Preserve the raw RTU frame, the CRC value and result, the gateway's source
attribution, the unit/register map, the HMI or engineering-tool screen, the
gateway block log and any process-safety event. Record whether the source was a
transport endpoint or a gateway-derived attribution.

## Close out

- Record the source, unit, register or coil, old value, new value and
  authorization.
- If unauthorized, review the source host and rotate its **host** credentials;
  RTU itself has no authentication to rotate.
- If authorized, attach the change record and update the writer or gateway
  inventory only if the source is permanent.

## Related rules

- `stateful_unattributed_source` — an RTU write with no transport identity.
- `ot_modbus_unauthorized_write` — the Modbus/TCP holding-register write path.
- `ot_modbus_coil_write` — the coil path on Modbus/TCP.
- `ot_modbus_parameter_write` — a write to the safety parameter band.
- `ot_process_safety_violation` — the physical consequence.

## References

- Rule: [`rules/sigma/ot/ot_modbus_rtu_write.yml`](../../rules/sigma/ot/ot_modbus_rtu_write.yml)
- ATT&CK for ICS: [T1692.001](https://attack.mitre.org/techniques/T1692/001/)
- Protocol limits: [`docs/PROTOCOL_COVERAGE.md`](../PROTOCOL_COVERAGE.md)
- Telemetry contract: [`docs/TELEMETRY.md`](../TELEMETRY.md)
- Operating model: [`docs/PLANT_OPERATIONS.md`](../PLANT_OPERATIONS.md)

## Last validated

2026-12-08 — rule and fixture review; not a live serial-bus validation.
