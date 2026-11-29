# Runbook: Modbus Device Identification Scan

| Field | Value |
| :-- | :-- |
| Rule | `ot_modbus_device_identification_scan` |
| Technique | T0888 — Remote System Information Discovery |
| Severity | medium |
| Data source | `ot_ndr/modbus` |
| Catalogue | `metadata/detection-catalog.yaml` |
| Status | experimental (stable-promotion candidate) |

**Signal:** a Modbus device-identification request was sent: function code 43
(Read Device Identification) or function code 17 (Report Server ID).

## What it means

These functions ask a device to describe itself: vendor, product, model,
firmware and, depending on the device, a revision string. Steady-state polling
rarely needs them, so a device-identification request is a high-signal event
even at low volume. It is a common first step in OT reconnaissance: map the
devices, identify the firmware, then choose an exploit or a control path.

A single request from an approved inventory tool is normal. A sweep across many
unit IDs or destinations is enumeration.

## First 5 minutes

1. Read `src_ip`, `dst_ip`, `function_code` and `unit_id`.
2. Identify the requester. Is it an approved asset-inventory, discovery or
   commissioning tool?
3. Count how many destinations and unit IDs the source touched in the last five
   minutes. One device is a query; a range is a sweep.
4. Check the change calendar for commissioning, inventory or vendor support.
5. Correlate with `ot_modbus_block_read`,
   `ot_modbus_register_enumeration`, `ot_firewall_control_port_scan` and any
   later `ot_modbus_unauthorized_write`.

## Validate before escalating

- Confirm this is a request, not a response.
- Check whether the source is the site's documented inventory host.
- Check whether the same source also browsed other protocols or attempted a
  write.
- A device-identification request from an unknown host that is followed by a
  read or write is reconnaissance for a control operation.
- Confirm the unit ID and destination map to a real device in the inventory.

## Containment and escalation

1. Do not restart the PLC or the network device.
2. If the source is unauthorized, block it at the gateway and preserve the
   session.
3. Ask operations whether an inventory or commissioning activity is in progress.
4. If the source also wrote, downloaded or called a method, escalate to the
   relevant control runbook and the incident commander.
5. Do not add the source to the reader/inventory list just to clear the ticket.

## False positives and tuning

- Authorized asset inventory or network discovery tooling.
- Commissioning of a new PLC during a planned maintenance window.
- A vendor diagnostic tool with a documented support record.
- Tune the approved inventory hosts per site. Keep the single-device query and
  the multi-device sweep as separate signals.

## Safety sign-off

- **Plant operator:** confirms that no control action or process change
  accompanied the scan.
- **OT engineer:** approves any source block and confirms the inventory tool's
  role.
- **Safety reviewer:** required only if the scan is followed by a control
  action or exposes safety-related device configuration.

## Evidence preservation

Preserve the decoded FC17/FC43 request and response, the returned vendor/product
strings, the destination and unit-ID list, and the source host's session. If the
scan is followed by a write, keep the sequence together.

## Close out

- Record the requester, destination range, unit IDs and business reason.
- If unauthorized, review the source host and rotate its credentials.
- If authorised, attach the inventory/change record and update the approved
  discovery list only if the role is permanent.

## Related rules

- `ot_modbus_block_read` — a large read that may accompany the scan.
- `ot_modbus_register_enumeration` — many distinct register reads.
- `ot_firewall_control_port_scan` — probing multiple control ports.
- `ot_modbus_unauthorized_write` — the control action that may follow
  reconnaissance.

## References

- Rule: [`rules/sigma/ot/ot_modbus_device_identification_scan.yml`](../../rules/sigma/ot/ot_modbus_device_identification_scan.yml)
- ATT&CK for ICS: [T0888](https://attack.mitre.org/techniques/T0888/)
- Case study: [`docs/CASE_STUDY_ALERT_FLOOD.md`](../CASE_STUDY_ALERT_FLOOD.md)
- Operating model: [`docs/PLANT_OPERATIONS.md`](../PLANT_OPERATIONS.md)

## Last validated

2026-11-29 — tabletop review against the 2026-11-24 lab snapshot; not a live
plant validation.
