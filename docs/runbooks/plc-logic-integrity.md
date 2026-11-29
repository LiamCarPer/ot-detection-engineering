# Runbook: PLC Logic Integrity Verification Failed

| Field | Value |
| :-- | :-- |
| Rule | `ot_plc_logic_tampered` |
| Technique | T0889 — Modify Program |
| Severity | critical |
| Data source | `ot_plc/diagnostics` |
| Catalogue | `metadata/detection-catalog.yaml` |
| Status | health signal (experimental) |

**Signal:** a deployed PLC program's hash no longer matches the golden manifest
(`event_type: logic_tampered`).

## What it means

This is not a network alert. It is the controller's own integrity check saying
that the running logic differs from the approved baseline. A logic change can
survive a reboot, bypass an interlock and leave no network event at the next
poll. The program hash is often the only evidence that the controller is no
longer running the logic the plant approved.

A planned deployment also changes the hash. The change record and the manifest
version decide whether this is a deployment that has not been recorded yet or an
unauthorized modification.

## First 5 minutes

1. Read `plc`, `status` and `description`. Confirm which controller and which
   program block failed.
2. Compare the running hash with the golden manifest and the last approved
   project version.
3. Check the change calendar for a download, firmware update or logic change on
   that controller.
4. Correlate with `ot_s7comm_program_download`,
   `ot_s7comm_change_operating_mode` and `ot_opcua_method_call`.
5. Ask the operator whether the process behaviour changed, an interlock failed
   or a controller restarted.

## Validate before escalating

- Confirm the manifest is current. A deployment completed before the manifest
  was updated is a process failure, not necessarily an attack.
- Check whether the mismatch is a full program change or a single block.
- Check the PLC diagnostic buffer, the engineering tool's project history and
  the download session.
- Confirm the hash algorithm and the manifest version; a stale manifest can
  produce a false integrity failure.
- If the change is unauthorized, treat the controller as compromised until the
  logic and configuration are verified.

## Containment and escalation

1. **Do not power off the PLC.** A logic change may have altered how the
   controller handles a safe state.
2. Stop further downloads and block the engineering source at the gateway.
3. Ask operations to confirm the physical process state and whether any
   protective function is impaired.
4. Restore from the verified bundle only with the controls engineer, the plant
   operator and the safety reviewer present.
5. Escalate to the incident commander immediately. This is a critical,
   plant-wide integrity event, not a detection-engineering ticket.

## False positives and tuning

- A planned program deployment completed before the manifest was updated.
- A vendor firmware or program update outside the change window.
- A manifest that is stale or covers the wrong controller/program version.
- Do not auto-update the manifest from the controller. The manifest update is a
  change-control action, not a detection action.

## Safety sign-off

- **Plant operator:** confirms the process state and any change in equipment
  behaviour.
- **OT engineer:** verifies the program hash, the project version and the
  restore path.
- **Safety reviewer:** required before any restore or continued operation if the
  changed logic touches an interlock, a protective trip or a safety instrumented
  function.
- **Asset owner:** informed immediately; authorises continued operation or
  shutdown.

## Evidence preservation

Preserve the running program hash, the golden manifest, the PLC diagnostic
buffer, the engineering project file, the download session and the change
record. Hash the evidence and store it outside the controller. Record who
accessed the controller and when.

## Close out

- Record the controller, block, expected hash, observed hash, change reference
  and restoration decision.
- If unauthorized, complete a post-incident review and treat the engineering
  workstation as compromised.
- If authorised, update the manifest only after the change is approved and the
  process is stable.

## Related rules

- `ot_s7comm_program_download` — the download that changes the logic.
- `ot_s7comm_change_operating_mode` — a stop or mode change after the download.
- `ot_s7comm_program_upload` — the collection step that may precede it.
- `stateful_process_safety_envelope` — the physical consequence of a logic
  change.

## References

- Rule: [`rules/sigma/ot/ot_plc_logic_tampered.yml`](../../rules/sigma/ot/ot_plc_logic_tampered.yml)
- ATT&CK for ICS: [T0889](https://attack.mitre.org/techniques/T0889/)
- Process safety: [`docs/PROCESS_SAFETY.md`](../PROCESS_SAFETY.md)
- Operating model: [`docs/PLANT_OPERATIONS.md`](../PLANT_OPERATIONS.md)

## Last validated

2026-11-29 — tabletop review against the 2026-11-24 lab snapshot; not a live
plant validation.
