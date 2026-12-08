# Runbook: DNP3 Secure Authentication Aggressive Mode Request

| Field | Value |
| :-- | :-- |
| Rule | `ot_dnp3_sav5_aggressive_mode` |
| Technique | T1692.001 — Command Message |
| Severity | medium |
| Data source | `ot_ndr/dnp3` |
| Catalogue | `metadata/detection-catalog.yaml` |
| Status | experimental |

**Signal:** a DNP3 Authenticate Request (function code 32) carried a Secure
Authentication v5 Aggressive Mode Request object (group 120, variation 3).

## Why it matters

Aggressive mode starts an SAv5 key change or session-key negotiation without a
prior challenge. On a planned key rotation it is routine. From an unexpected
master it is a credential or key-management action against the outstation, and
it may be an attempt to enroll a rogue master or take over the authentication
state before a control operation.

This rule is metadata, not proof. The decoder exposes the first object group and
variation only; it does not hold session keys, verify the MAC or prove that a
later command was authenticated. Do not describe an alert as a forged or
authenticated DNP3 command.

## First 5 minutes

1. Read `link_source`, `link_destination`, `function_code`, `function_name`,
   `object_group`, `object_variation` and, when present, `src_ip`.
2. Check the link source and the transport source against the approved master
   set. A rogue master can reuse an approved link address, so check both.
3. Check the change calendar for an SAv5 key change, master enrollment or vendor
   maintenance at that outstation.
4. Identify the outstation and whether it holds a safety or interlock function.
5. Look for follow-on `ot_dnp3_unauthorized_control`,
   `ot_dnp3_restart_command` and `ot_dnp3_unsolicited_disabled` events from the
   same master.

## Validate before escalating

- Confirm this is a request, not an Authenticate Response (function code 33).
- Confirm the object is group 120, variation 3, not a challenge or reply object.
- Confirm the outstation's own SAv5 audit or key-change log agrees with the
  capture. The network rule cannot validate the MAC.
- Treat an aggressive-mode request followed by a control operation as a
  control-path incident, not two unrelated protocol alerts.
- Do not mark the event benign solely because a key change is due; confirm who
  requested it and whether the outstation accepted it.

## Containment and escalation

1. Do not power-cycle or reflash the outstation.
2. Block the source at the gateway; leave the outstation running.
3. Ask operations to verify the physical state and communications path.
4. If the key change was not authorized, follow the site's SAv5 key-rotation and
   master-revocation procedure with the vendor or OT engineer. Do not disable
   secure authentication to clear the alert.
5. Escalate to the incident commander if an unapproved master changed the
   authentication state or a control/restart event followed.

## False positives and tuning

- A planned SAv5 key change, master enrollment or certificate rotation.
- A vendor commissioning tool that exercises aggressive mode.
- A newly commissioned master that is not yet in the approved set.
- Tune the master allowlist per site and keep the change record, not a permanent
  suppression, as the control.

## Safety sign-off

- **Plant operator:** confirms the outstation is still reporting and the
  physical process is under control.
- **OT engineer:** approves any master block, key rotation or authentication
  configuration change.
- **Safety reviewer:** required if the outstation participates in an interlock,
  a safety instrumented function or a protective trip.

## Evidence preservation

Preserve the decoded Authenticate Request, the raw DNP3 capture, the link and
transport addresses, the object group/variation, the outstation SAv5 audit log,
the master session log, the gateway block log and the operator's screen. Record
the change reference if the key change was planned.

## Close out

- Record the master, outstation, key-change result and authorization.
- If unauthorized, treat the master and outstation authentication state as
  compromised until the keys and configuration are reviewed.
- If authorized, attach the change record and update the master inventory.

## Related rules

- `ot_dnp3_unauthorized_control` — the control operation this may precede.
- `ot_dnp3_request_from_unapproved_master` — the transport-identity counterpart.
- `ot_dnp3_unattributed_control` — a control frame with no link identity.
- `ot_dnp3_restart_command` — a disruptive follow-on.
- `ot_dnp3_unsolicited_disabled` — a visibility-reduction follow-on.

## References

- Rule: [`rules/sigma/ot/ot_dnp3_sav5_aggressive_mode.yml`](../../rules/sigma/ot/ot_dnp3_sav5_aggressive_mode.yml)
- ATT&CK for ICS: [T1692.001](https://attack.mitre.org/techniques/T1692/001/)
- Protocol limits: [`docs/PROTOCOL_COVERAGE.md`](../PROTOCOL_COVERAGE.md)
- Telemetry contract: [`docs/TELEMETRY.md`](../TELEMETRY.md)
- Operating model: [`docs/PLANT_OPERATIONS.md`](../PLANT_OPERATIONS.md)

## Last validated

2026-12-08 — rule and fixture review; not a live plant validation.
