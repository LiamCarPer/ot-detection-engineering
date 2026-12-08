# Runbooks

Operational runbooks for the detections and health signals in this repository.
Every stable rule must have one; `tools/detection_health.py` refuses a stable
rule without a runbook. Experimental runbooks are written ahead of promotion so
the triage path is reviewable before the rule is depended on.

The plant-side operating model — roles, ticket flow, SLA, on-call, change
windows, tabletop and evidence handling — is
[`docs/PLANT_OPERATIONS.md`](../PLANT_OPERATIONS.md). The runbooks are the
per-signal procedure; that document is the system around them.

## Detections

| Runbook | Rule | Technique | Severity | Rule status |
| :-- | :-- | :-- | :-- | :-- |
| [Cross-zone violation](cross-zone-violation.md) | `ot_firewall_cross_zone_violation` | T0886 | high | stable |
| [Modbus unauthorized write](modbus-unauthorized-write.md) | `ot_modbus_unauthorized_write` | T1692.001 | high | stable |
| [Process safety violation](process-safety-violation.md) | `ot_process_safety_violation` | T0831 | critical | stable |
| [DNP3 unauthorized control](dnp3-unauthorized-control.md) | `ot_dnp3_unauthorized_control` | T1692.001 | high | stable |
| [S7comm program download](s7comm-program-download.md) | `ot_s7comm_program_download` | T0843 | high | stable |
| [OPC UA address-space browse](opcua-browse-request.md) | `ot_opcua_browse_request` | T0888 | medium | stable |
| [DNP3 restart command](dnp3-restart-command.md) | `ot_dnp3_restart_command` | T0816 | high | stable |
| [DNP3 unsolicited disabled](dnp3-unsolicited-disabled.md) | `ot_dnp3_unsolicited_disabled` | T0878 | medium | stable |
| [OPC UA write request](opcua-write-request.md) | `ot_opcua_write_request` | T1692.001 | high | stable |
| [OPC UA method call](opcua-method-call.md) | `ot_opcua_method_call` | T0871 | high | stable |
| [S7comm PLC control or stop](s7comm-plc-control.md) | `ot_s7comm_change_operating_mode` | T0858 | high | stable |
| [S7comm program upload](s7comm-program-upload.md) | `ot_s7comm_program_upload` | T0845 | medium | stable |
| [Modbus coil write](modbus-coil-write.md) | `ot_modbus_coil_write` | T1692.001 | high | stable |
| [Modbus block read](modbus-block-read.md) | `ot_modbus_block_read` | T0802 | medium | stable |
| [Modbus exception response](modbus-exception-response.md) | `ot_modbus_exception_response` | T0815 | low | experimental |
| [Modbus device identification scan](modbus-device-identification.md) | `ot_modbus_device_identification_scan` | T0888 | medium | stable |
| [DNP3 SAv5 aggressive mode](dnp3-sav5-aggressive-mode.md) | `ot_dnp3_sav5_aggressive_mode` | T1692.001 | medium | experimental |
| [Modbus RTU write](modbus-rtu-write.md) | `ot_modbus_rtu_write` | T1692.001 | high | experimental |
| [OPC UA unapproved secure channel](opcua-unapproved-secure-channel.md) | `ot_opcua_unapproved_secure_channel` | T0886 | high | experimental |

## Host and authentication

| Runbook | Rule | Technique | Severity | Rule status |
| :-- | :-- | :-- | :-- | :-- |
| [HMI login failure and burst](hmi-login-failure.md) | `ot_hmi_login_failure`, `ot_hmi_login_failure_burst` | T0859 | low / medium | experimental |
| [Suspicious Modbus client from an endpoint](host-suspicious-modbus-client.md) | `ot_host_suspicious_modbus_client` | T0846 | high | experimental |

## Health signals

These are not adversary protocol events. They report that a detection producer
or the controller's own logic integrity has failed, so the queue is blind or the
running program is not the approved one.

| Runbook | Rule | Technique | Severity | Signal type |
| :-- | :-- | :-- | :-- | :-- |
| [Detection service stopped](detection-service-down.md) | `ot_detection_service_down` | T0881 | critical | health signal (experimental) |
| [PLC logic integrity verification failed](plc-logic-integrity.md) | `ot_plc_logic_tampered` | T0889 | critical | health signal (experimental) |

## Shape

Each runbook follows the same shape: what the alert means, first five minutes,
validation, OT-safe containment and escalation, false positives and tuning,
safety sign-off, evidence preservation, close-out, related rules and the last
validation date.

A runbook is not a promotion. The catalogue's `status` field remains the source
of truth; adding a runbook only makes the rule reviewable.
