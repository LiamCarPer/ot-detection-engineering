# Runbook: Suspicious Modbus Client From An Endpoint

| Field | Value |
| :-- | :-- |
| Rule | `ot_host_suspicious_modbus_client` |
| Technique | T0846 — Remote System Discovery |
| Severity | high |
| Data source | `ot_host/sysmon` |
| Catalogue | `metadata/detection-catalog.yaml` |
| Status | experimental |

**Signal:** a process whose image ends in `poll_plc.exe`, `modbus_scan.exe` or
`memdump.exe` initiated an outbound TCP connection to destination port 502.

## Why it matters

A legitimate HMI or historian process has a stable image name and a known
install path. A download-directory binary opening Modbus is a compromised
workstation or an unauthorized tool. The alert is a tool-name heuristic, not a
hash or signature verdict; pair it with the image path, process tree and the
network evidence before deciding intent. The committed fixture is synthetic and
the deployment has no live EDR, so treat the host signal as a lead.

The connection may be the first step of a control path: discover a PLC, read
registers, then write. A host alert without a Modbus write is still worth
review, but a host alert followed by an unauthorized write is an incident.

## First 5 minutes

1. Read `hostname`, `user`, `image`, `dst_ip` and `dst_port`.
2. Identify the host's role. An engineering workstation or HMI is expected to
   speak Modbus; a finance or general IT endpoint is not.
3. Inspect the image path, hash, signer, parent process and command line if the
   endpoint telemetry exposes them.
4. Check whether the same host appears in `ot_modbus_unauthorized_write`,
   `ot_modbus_coil_write`, `ot_modbus_parameter_write` or
   `ot_modbus_register_enumeration`.
5. Check the change calendar and the penetration-test schedule.

## Validate before escalating

- Confirm Sysmon `event_id: 3` with `initiated: "true"`; an inbound connection is
  not a client event.
- Confirm the destination port is 502 and the destination is an OT controller,
  not a random internet host.
- Confirm the image name is not a legitimate OT engineering tool deployed by IT
  under the same name.
- Check the file origin and signature. A binary in `Downloads` or `Temp` is more
  suspicious than one under `Program Files`.
- Correlate the host timestamp with the Modbus transaction timestamp; a mismatch
  may mean the alert is stale or the flow was not the one recorded.

## Containment and escalation

1. Do not power off the PLC or the RTU. Isolate the endpoint, not the process.
2. Disable the host's network access through EDR or the switch, or block it at
   the gateway, when the endpoint owner authorizes it.
3. Ask plant operations to verify the physical state of any controller the host
   reached.
4. If a write occurred, follow the matching Modbus runbook and the process-safety
   procedure in parallel.
5. Escalate to the incident commander for an unauthorized tool, a write, or a
   host that also holds credentials to the HMI or engineering tools.

## False positives and tuning

- A legitimate OT engineering tool deployed by IT under one of these names.
- A penetration test or commissioning script using a known tool name.
- A diagnostic utility that opens Modbus but only reads.
- Tune by image hash, signer and install path, not by adding a broad name
  exclusion. A renamed malicious binary should still alert.

## Safety sign-off

- **Plant operator:** confirms the physical state of the controller the host
  reached.
- **OT engineer:** approves endpoint isolation, a gateway block or any
  controller-side change.
- **Safety reviewer:** required if the host reached a safety controller or a
  write changed a safety parameter.

## Evidence preservation

Preserve the Sysmon event, the process image and hash, the parent process and
command line, the user, the network flow, the EDR timeline and the matching
Modbus transaction from the NDR. If the host is isolated, capture volatile
process and network state first when the endpoint procedure allows it.

## Close out

- Record the host, user, image, destination, whether a write occurred and the
  authorization.
- If unauthorized, review the host for persistence and credential access, and
  rotate the credentials it could reach.
- If authorized, attach the change or test record and update the tool inventory.
- Do not add a permanent name exclusion; add a hash or signer exception only with
  a change record.

## Related rules

- `ot_modbus_unauthorized_write` — a write from the same host.
- `ot_modbus_coil_write` — a coil command from the same host.
- `ot_modbus_parameter_write` — a write to the safety parameter band.
- `ot_modbus_register_enumeration` — the discovery that may precede a write.
- `stateful_unattributed_source` — a write whose source could not be attributed.
- `ot_hmi_login_failure` — a possible credential path to the same workstation.

## References

- Rule: [`rules/sigma/ot/ot_host_suspicious_modbus_client.yml`](../../rules/sigma/ot/ot_host_suspicious_modbus_client.yml)
- ATT&CK for ICS: [T0846](https://attack.mitre.org/techniques/T0846/)
- Telemetry contract: [`docs/TELEMETRY.md`](../TELEMETRY.md)
- Operating model: [`docs/PLANT_OPERATIONS.md`](../PLANT_OPERATIONS.md)
- Process safety: [`docs/PROCESS_SAFETY.md`](../PROCESS_SAFETY.md)

## Last validated

2026-12-08 — rule and fixture review against the synthetic host sample; not a
live endpoint validation.
