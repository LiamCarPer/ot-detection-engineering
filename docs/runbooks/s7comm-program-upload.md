# Runbook: S7comm Program Upload

| Field | Value |
| :-- | :-- |
| Rule | `ot_s7comm_program_upload` |
| Technique | T0845 — Program Upload |
| Severity | medium |
| Data source | `ot_ndr/s7comm` |
| Catalogue | `metadata/detection-catalog.yaml` |
| Status | experimental |

**Signal:** a program block upload (Start Upload, Upload or End Upload; function
codes 29, 30, 31) was requested from a Siemens controller.

## What it means

An upload reads logic out of the controller. A backup tool does this on a
schedule; an attacker does it to learn the process, find interlocks and prepare a
targeted download. The same function can also exfiltrate the PLC program.

The direction matters. An upload is collection; a download is a change. The
combination, upload followed by download, is the pattern to escalate.

## First 5 minutes

1. Read `pdu_reference`, `function_code`, `function_name`, `src_ip` and
   `dst_ip`.
2. Identify the engineering workstation, backup server or vendor tool making the
   request.
3. Check the approved backup schedule and the change calendar.
4. Measure the volume: a full backup reads many blocks; a targeted read of a few
   blocks is more suspicious.
5. Correlate with `ot_s7comm_program_download` and
   `ot_s7comm_change_operating_mode`.

## Validate before escalating

- Confirm this is a request, not a response.
- Check whether the source is a known backup or engineering host.
- Check whether the upload is followed by a download, a mode change or an
  outbound transfer from the same host.
- A single block read by a diagnostic tool is lower risk than a full program
  read by an unknown host.
- Confirm the controller's diagnostic buffer and the engineering tool's project
  history.

## Containment and escalation

1. Do not stop the controller or the engineering workstation unless the
   controller is being changed.
2. If the source is unauthorized, block it at the gateway and preserve the
   session.
3. If the upload is followed by a download, treat it as a logic-change incident
   and follow `s7comm-program-download.md`.
4. Ask operations whether the controller program or behaviour changed.
5. Escalate to the incident commander if program data left the control zone.

## False positives and tuning

- A scheduled backup or an engineering tool reading blocks during maintenance.
- Commissioning or a vendor support session with an approved change record.
- A project sync tool that reads the program on connect.
- Do not suppress all uploads. Baseline the backup hosts and alert on new
  sources, unusual block counts and upload-then-download sequences.

## Safety sign-off

- **Plant operator:** confirms that no controller change or process upset
  occurred.
- **OT engineer:** approves any block or session block and confirms the backup
  schedule.
- **Safety reviewer:** required if the uploaded program contains safety logic or
  if a subsequent download is planned.

## Evidence preservation

Preserve the decoded upload session, the PDU references, the block list, the
source host and the destination of any copied project file. Record whether the
data left the control zone.

## Close out

- Record the source, controller, blocks read and the business reason.
- If unauthorized, review the source host and rotate its credentials; treat the
  program as potentially disclosed.
- If authorised, attach the backup or change record and update the baseline.

## Related rules

- `ot_s7comm_program_download` — the change that may follow.
- `ot_s7comm_change_operating_mode` — a stop or mode change after the upload.
- `ot_plc_logic_tampered` — the integrity signal after a change.
- `ot_flow_large_transfer` — a large transfer that may carry the program out.

## References

- Rule: [`rules/sigma/ot/ot_s7comm_program_upload.yml`](../../rules/sigma/ot/ot_s7comm_program_upload.yml)
- ATT&CK for ICS: [T0845](https://attack.mitre.org/techniques/T0845/)
- Case study: [`docs/CASE_STUDY_ALERT_FLOOD.md`](../CASE_STUDY_ALERT_FLOOD.md)
- Operating model: [`docs/PLANT_OPERATIONS.md`](../PLANT_OPERATIONS.md)

## Last validated

2026-11-29 — tabletop review against the 2026-11-24 lab snapshot; not a live
plant validation.
