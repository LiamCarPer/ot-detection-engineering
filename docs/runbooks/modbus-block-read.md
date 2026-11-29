# Runbook: Modbus Block Read

| Field | Value |
| :-- | :-- |
| Rule | `ot_modbus_block_read` |
| Technique | T0802 — Automated Collection |
| Severity | medium |
| Data source | `ot_ndr/modbus` |
| Catalogue | `metadata/detection-catalog.yaml` |
| Status | experimental |

**Signal:** one Modbus read request (FC1, 2, 3 or 4) covered a contiguous block
of 16 or more coils or registers from a host that is not an approved reader.

## What it means

A polling HMI reads a handful of tags per request. A block read of 16 or more is
how a collector, an asset inventory tool or an enumerator harvests a slice of
the process image in one request. It is the shape a starting-address count
misses: one large read is not the same as many small polls.

On its own this is collection, not control. It becomes urgent when the same
source also writes, calls a method or downloads logic.

## First 5 minutes

1. Read `src_ip`, `dst_ip`, `function_code`, `register`, `register_end` and
   `quantity`.
2. Identify the reader. Check the approved reader list; the rule's lab list is
   `172.22.0.10` and `172.22.0.20`.
3. Check whether the source is a historian, a collector, an inventory tool or a
   newly commissioned workstation.
4. Compare the requested block with the site's normal poll block. A historian
   reading a full table once is different from an unknown host walking the map.
5. Correlate with `ot_modbus_register_enumeration`,
   `ot_modbus_device_identification_scan` and
   `ot_modbus_unauthorized_write`.

## Validate before escalating

- Confirm this is a request, not a response.
- Check the source's role in the asset inventory and its normal read profile.
- Check whether the block read is followed by a write, a method call or a
  connection to another controller.
- A single block read from a known historian is a tuning candidate, not an
  incident.
- A block read from an unknown host that also scans ports or device IDs is
  reconnaissance.

## Containment and escalation

1. Do not restart the PLC or the historian.
2. If the source is unauthorized, block it at the gateway and preserve the
   session.
3. Ask operations whether the read could have exposed process values or
   configuration data.
4. If the source also wrote or downloaded, escalate to the relevant control
   runbook and the incident commander.
5. Do not add the source to the reader list just to clear the ticket.

## False positives and tuning

- A historian or asset-inventory collector not yet on the reader allowlist.
- A commissioning tool reading a full block during a maintenance window.
- A changed poll size after a firmware or HMI upgrade.
- Tune the quantity and the reader list per site. Keep the single large request
  and the many-small-request enumeration as separate signals.

## Safety sign-off

- **Plant operator:** confirms that no control action or process change
  accompanied the read.
- **OT engineer:** approves any source block and confirms the reader's role.
- **Safety reviewer:** required only if the read exposed safety logic or if the
  source also attempted a control action.

## Evidence preservation

Preserve the decoded read request, the register range, the quantity, the source
host and the session. If the source later wrote or downloaded, preserve that
sequence as one evidence set.

## Close out

- Record the reader, register range, quantity and business reason.
- If unauthorized, review the source host and rotate its credentials.
- If authorised, attach the inventory or change record and update the reader
  list only if the role is permanent.

## Related rules

- `ot_modbus_register_enumeration` — many small reads from one host.
- `ot_modbus_device_identification_scan` — vendor and firmware discovery.
- `ot_modbus_unauthorized_write` — the write that may follow collection.
- `ot_modbus_process_state_read` — reads of process-state registers.

## References

- Rule: [`rules/sigma/ot/ot_modbus_block_read.yml`](../../rules/sigma/ot/ot_modbus_block_read.yml)
- ATT&CK for ICS: [T0802](https://attack.mitre.org/techniques/T0802/)
- Process safety: [`docs/PROCESS_SAFETY.md`](../PROCESS_SAFETY.md)
- Operating model: [`docs/PLANT_OPERATIONS.md`](../PLANT_OPERATIONS.md)

## Last validated

2026-11-29 — tabletop review against the 2026-11-24 lab snapshot; not a live
plant validation.
