# Runbook: OPC UA Secure Channel From An Unapproved Client

| Field | Value |
| :-- | :-- |
| Rule | `ot_opcua_unapproved_secure_channel` |
| Technique | T0886 — Remote Services |
| Severity | high |
| Data source | `ot_ndr/opcua` |
| Catalogue | `metadata/detection-catalog.yaml` |
| Status | experimental |

**Signal:** an OPC UA OpenSecureChannel (OPN) request with a security policy URI
came from a client that is not on the approved connector list.

## Why it matters

An OPN opens the secure channel before any service request. It carries the
security policy URI and the channel identifier, so the rule sees the connection
metadata even when the channel uses `SignAndEncrypt`. It does not decrypt the
service body, and a plaintext channel is not required. The rule is about who
opened the channel and with which policy, not about the services that follow.

The connector allowlist is not the write allowlist. The engineering client at
`172.23.0.20` may connect, but a write from it still alerts under
`ot_opcua_write_request`. Treat this alert as a connection-identity finding and
pivot to the service rules and the server audit log.

## First 5 minutes

1. Read `src_ip`, `dst_ip`, `message_type`, `secure_channel_id`,
   `security_policy_uri` and `request_id`.
2. Identify the client and the OPC UA server, and check the client against the
   approved connector list (`172.22.0.10`, `172.23.0.4`, `172.23.0.20`) and the
   site inventory.
3. Check the change calendar for a new client, gateway, historian or certificate
   rotation.
4. Check the server audit log for the channel result, the application URI and,
   if exposed, the certificate identity.
5. Correlate with `ot_opcua_write_request`, `ot_opcua_browse_request` and
   `ot_opcua_method_call`. A channel followed by browse, write or call is a
   control-path sequence.

## Validate before escalating

- Confirm this is an OPN, not a MSG carrying a service request.
- Confirm `security_policy_uri` is present; an OPN without it is not this rule.
- Confirm the client is not a NAT, jump host or gateway that hides the real
  connector.
- Check the certificate and application URI, not just the IP address; an IP
  allowlist alone is weak.
- If the channel is `SignAndEncrypt`, the service body is invisible. Use the
  server audit log and do not mark the absence of a service alert as absence of
  activity.

## Containment and escalation

1. Do not restart the OPC UA server; restarting can drop the channel evidence
   and interrupt the HMI.
2. Block the client at the gateway or revoke its session or certificate.
3. Ask operations to verify the physical state of the affected server and any
   tags it exposes.
4. If the client is unapproved, uses an unexpected policy or opened a channel
   immediately before a write, escalate to the incident commander.
5. If the policy is `None` on a server that should require signing or
   encryption, treat it as a server-configuration incident in parallel.

## False positives and tuning

- A new OPC UA client, historian, MES connector or gateway not yet added to the
  connector allowlist.
- A client address or certificate change during a planned migration.
- A vendor tool that opens a channel for commissioning.
- Tune the connector list per site with a change record and a certificate
  identity. Do not suppress the channel rule to clear a write alert.

## Safety sign-off

- **Plant operator:** confirms the affected server is still serving the HMI and
  the process is under control.
- **OT engineer:** approves any session revocation, client block or certificate
  change.
- **Safety reviewer:** required if the server exposes a safety tag or the channel
  change could defeat an interlock.

## Evidence preservation

Preserve the decoded OPN, the security policy URI, the secure-channel and
request identifiers, the certificate or application URI if exposed, the server
audit record, the gateway block log and the operator's screen. If the channel is
encrypted, export the server audit log before it rotates.

## Close out

- Record the client, server, policy, certificate identity and authorization.
- If unauthorized, review the client host and rotate or revoke its OPC UA
  certificate or session.
- If authorized, attach the change record and update the connector inventory.

## Related rules

- `ot_opcua_write_request` — the write path that may follow the channel.
- `ot_opcua_browse_request` — address-space discovery on the channel.
- `ot_opcua_method_call` — execution through the OPC UA API.
- `ot_opcua_node_enumeration` — the windowed browse view.
- Native Suricata `9000008` / `9000009` — the OPN and HEL header counterparts.

## References

- Rule: [`rules/sigma/ot/ot_opcua_unapproved_secure_channel.yml`](../../rules/sigma/ot/ot_opcua_unapproved_secure_channel.yml)
- ATT&CK for ICS: [T0886](https://attack.mitre.org/techniques/T0886/)
- Protocol limits: [`docs/PROTOCOL_COVERAGE.md`](../PROTOCOL_COVERAGE.md)
- Telemetry contract: [`docs/TELEMETRY.md`](../TELEMETRY.md)
- Operating model: [`docs/PLANT_OPERATIONS.md`](../PLANT_OPERATIONS.md)

## Last validated

2026-12-08 — rule and fixture review; not a live plant validation.
