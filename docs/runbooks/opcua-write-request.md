# Runbook: OPC UA Write Request

| Field | Value |
| :-- | :-- |
| Rule | `ot_opcua_write_request` |
| Technique | T1692.001 — Unauthorized Command Message |
| Severity | high |
| Data source | `ot_ndr/opcua` |
| Catalogue | `metadata/detection-catalog.yaml` |
| Status | experimental |

**Signal:** an OPC UA `WriteRequest` came from a client that is not on the
approved OPC UA client list.

## What it means

An OPC UA write changes a node value: a setpoint, a command word, a controller
mode or a value the control system acts on. The protocol can carry strong
authentication, but a misconfigured server, a stolen session or a client on the
wrong network can still write. The rule sees only plaintext (`None`/`Sign`)
channels; `SignAndEncrypt` traffic is invisible to the network sensor.

The source address is a clue, not an identity. The session certificate and the
server audit log are the stronger evidence.

## First 5 minutes

1. Read `src_ip`, `secure_channel_id`, `request_id`, `service_id` and the
   server's node identifier if the decoder exposes it.
2. Identify the client and the OPC UA server. Check the client against the
   approved list in the rule (`172.22.0.10`, `172.23.0.4`) and the site
   inventory.
3. Check the change calendar for a setpoint change on that server.
4. Correlate with `ot_opcua_browse_request` and `ot_opcua_method_call`. Browse,
   write and call in one session is a control-path sequence, not three unrelated
   alerts.
5. Ask the operator whether the affected value changed on the HMI.

## Validate before escalating

- Confirm this is a request, not a response.
- Confirm the client is not a NAT or jump host that hides the real writer.
- Check the OPC UA session identity, certificate and application URI; an IP
  allowlist alone is weak.
- Check the server audit log for the write result and the old/new value.
- If the channel is `SignAndEncrypt`, the network rule cannot see it; use the
  server audit log and do not mark the absence of an alert as absence of a
  write.

## Containment and escalation

1. Do not restart the OPC UA server; restarting can drop the session evidence
   and interrupt the HMI.
2. Block the client at the gateway or revoke its session/certificate.
3. Ask operations to verify the physical state of the affected tag, valve,
   pump or setpoint.
4. If the write changed a safety parameter or a control output, run the
   process-safety and relevant control runbook in parallel.
5. Escalate to the incident commander if the write was unauthorized or the
   server has no audit trail.

## False positives and tuning

- An authorised OPC UA client performing a planned setpoint change.
- A new HMI, historian or engineering tool not yet added to the client list.
- A client whose address changed during a network migration.
- Tune the client list per site, not per alert. Never add a source to clear a
  ticket; require a change record and a certificate identity.

## Safety sign-off

- **Plant operator:** confirms the physical value and whether the process moved.
- **OT engineer:** approves any session revocation, client block or value
  restoration.
- **Safety reviewer:** required if the node is in a safety band or the write
  could defeat an interlock.

## Evidence preservation

Preserve the decoded `WriteRequest`, the secure-channel and session identifiers,
the server audit record, the old and new node values, the gateway block log and
the operator's screen. If the session is encrypted, export the server audit log
before it rotates.

## Close out

- Record the client, server, node, old value, new value and authorisation.
- If unauthorized, review the client host and rotate its OPC UA credentials or
  certificate.
- If authorised, attach the change record and update the client inventory only
  if the client is permanent.

## Related rules

- `ot_opcua_browse_request` — the discovery step that may precede the write.
- `ot_opcua_method_call` — execution through the OPC UA API.
- `ot_opcua_node_enumeration` — the windowed browse view.
- `ot_modbus_unauthorized_write` — the equivalent write path on Modbus.

## References

- Rule: [`rules/sigma/ot/ot_opcua_write_request.yml`](../../rules/sigma/ot/ot_opcua_write_request.yml)
- ATT&CK for ICS: [T1692.001](https://attack.mitre.org/techniques/T1692/001/)
- Telemetry limits: [`docs/TELEMETRY.md`](../TELEMETRY.md)
- Operating model: [`docs/PLANT_OPERATIONS.md`](../PLANT_OPERATIONS.md)

## Last validated

2026-11-29 — tabletop review against the 2026-11-24 lab snapshot; not a live
plant validation.
