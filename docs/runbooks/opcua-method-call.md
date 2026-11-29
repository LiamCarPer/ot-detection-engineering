# Runbook: OPC UA Method Call

| Field | Value |
| :-- | :-- |
| Rule | `ot_opcua_method_call` |
| Technique | T0871 — Execution through API |
| Severity | high |
| Data source | `ot_ndr/opcua` |
| Catalogue | `metadata/detection-catalog.yaml` |
| Status | experimental |

**Signal:** an OPC UA `CallRequest` came from a client that is not on the
approved OPC UA client list.

## What it means

A method call invokes behaviour on the OPC UA server, not just a data write. A
vendor method may start or stop a routine, change a configuration, reset a
device or run a diagnostic sequence. That makes it an execution path: the
server's method catalogue is effectively a remote API, and a call from an
unexpected client is more serious than a single tag write.

The rule sees only plaintext (`None`/`Sign`) channels. A `SignAndEncrypt`
session is not visible to the network sensor.

## First 5 minutes

1. Read `src_ip`, `secure_channel_id`, `request_id`, `service_id` and the
   method/node identifier if the decoder exposes it.
2. Identify the client, the server and the method. Check the method against the
   site's approved-method list, not only the client allowlist.
3. Check the change calendar and the vendor support record for a planned
   diagnostic or configuration call.
4. Correlate with `ot_opcua_browse_request` and `ot_opcua_write_request`. Browse
   → call → write is a sequence; treat it as one incident.
5. Ask the operator whether the server, PLC or process changed state.

## Validate before escalating

- Confirm this is a request, not a response.
- Check the call result in the server audit log; a failed call is still an
  attempt and still evidence.
- Identify the method's effect from the vendor documentation. Do not guess from
  the method name alone.
- Check the session certificate and user identity.
- If the channel is encrypted, use the server audit log; a network rule cannot
  see the call.

## Containment and escalation

1. Do not restart the OPC UA server; it can interrupt the HMI and erase session
   state.
2. Block the client at the gateway or revoke its session/certificate.
3. If the method changed a controller mode or a safety parameter, run the
   process-safety and S7comm control runbooks in parallel.
4. Preserve the server audit log and the method arguments before any restart.
5. Escalate to the incident commander for any unauthorized call that changed
   state.

## False positives and tuning

- An authorised HMI or engineering tool invoking a legitimate method.
- A vendor diagnostic session during a support window.
- Commissioning of a new OPC UA server or client.
- Do not suppress by method name alone. Require a documented method inventory
  and a change record.

## Safety sign-off

- **Plant operator:** confirms the physical state and any unexpected equipment
  action.
- **OT engineer:** approves session revocation and any method rollback.
- **Safety reviewer:** required if the method can change an interlock, a
  protective trip or a safety-related configuration.

## Evidence preservation

Preserve the decoded `CallRequest`, the method and object identifiers, the
arguments, the call result, the session certificate, the server audit log and
the operator's screen. Record the vendor support reference if the call was
planned.

## Close out

- Record the client, server, method, arguments, result and authorisation.
- If unauthorized, review the client host and rotate its certificate or
  credentials.
- If authorised, attach the change or vendor record and add the method to the
  approved inventory only if it is permanent.

## Related rules

- `ot_opcua_write_request` — the value change that may accompany the call.
- `ot_opcua_browse_request` — the discovery step that may precede it.
- `ot_opcua_node_enumeration` — the windowed browse view.
- `ot_s7comm_program_download` — a different execution path on a Siemens
  controller.

## References

- Rule: [`rules/sigma/ot/ot_opcua_method_call.yml`](../../rules/sigma/ot/ot_opcua_method_call.yml)
- ATT&CK for ICS: [T0871](https://attack.mitre.org/techniques/T0871/)
- Telemetry limits: [`docs/TELEMETRY.md`](../TELEMETRY.md)
- Operating model: [`docs/PLANT_OPERATIONS.md`](../PLANT_OPERATIONS.md)

## Last validated

2026-11-29 — tabletop review against the 2026-11-24 lab snapshot; not a live
plant validation.
