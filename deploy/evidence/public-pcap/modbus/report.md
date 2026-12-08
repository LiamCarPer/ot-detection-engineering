# Public PCAP portability check: modbus

Source: https://github.com/automayt/ICS-pcap  
Attribution: automayt ICS-pcap collection (MODBUS/Modbus/Modbus.pcap); capture from the public ICS-pcap corpus  
Capture: `/tmp/opencode/phase3/modbus.pcap`  
SHA-256: `9e055a2d15a8e447be131002137341ae5f8f8b91b64576cd2fdbd854e141373e`  
Size: 8,337 bytes  
Packets: 102  
Duration: 23.109 s  
Window: 2008-10-09T08:45:53.927963+00:00 to 2008-10-09T08:46:17.037227+00:00

## Ground truth

**UNLABELED** — unlabeled: the capture has packet data but no per-packet or per-event ground-truth labels and no attack annotations.

Public lab/conference traffic, not plant data. This is not a lab capture and not a plant capture. The lab asset inventory, approved-writer allowlists and behaviour baseline do not transfer here.

Committed sample: `deploy/evidence/public-pcap/modbus-public.pcap` (102 packets, 8,337 bytes) — identical to the analyzed capture.

## Protocol hierarchy

| Protocol | Depth | Frames | Bytes |
| :-- | --: | --: | --: |
| `eth` | 0 | 102 | 6,681 |
| `ip` | 1 | 102 | 6,681 |
| `tcp` | 2 | 102 | 6,681 |
| `mbtcp` | 3 | 102 | 6,681 |
| `modbus` | 4 | 102 | 6,681 |

## Rule-family results

| Family | Rule firings | Input |
| :-- | :-- | :-- |
| Sigma single-event | 51 / 103 events | 10 / 37 rules |
| Sigma correlation | 0 fired | 3 / 7 rules |
| Committed baseline (domain shift) | 102 events | yes |
| Lab-trained baseline | 0 / 82 test events | yes |
| Conduit | 0 events | no firewall events |
| Stateful | 1 fired | 8 / 11 rules |
| Native Suricata | 0 alerts | protocols present |

## Input coverage

| Service | Events |
| :-- | --: |
| ot_ndr/modbus | 102 |
| ot_flow/flow | 1 |

Sigma single-event: **10 / 37** rules had events from their own logsource.

Not exercised (zero events from their logsource, so a zero is not a measurement):
- `rules/sigma/ot/ot_detection_service_down.yml`
- `rules/sigma/ot/ot_dnp3_request_from_unapproved_master.yml`
- `rules/sigma/ot/ot_dnp3_restart_command.yml`
- `rules/sigma/ot/ot_dnp3_sav5_aggressive_mode.yml`
- `rules/sigma/ot/ot_dnp3_unattributed_control.yml`
- `rules/sigma/ot/ot_dnp3_unauthorized_control.yml`
- `rules/sigma/ot/ot_dnp3_unsolicited_disabled.yml`
- `rules/sigma/ot/ot_firewall_control_zone_egress.yml`
- `rules/sigma/ot/ot_firewall_cross_zone_violation.yml`
- `rules/sigma/ot/ot_firewall_enterprise_control_service.yml`
- `rules/sigma/ot/ot_hmi_login_failure.yml`
- `rules/sigma/ot/ot_host_suspicious_modbus_client.yml`
- `rules/sigma/ot/ot_modbus_rtu_write.yml`
- `rules/sigma/ot/ot_opcua_browse_request.yml`
- `rules/sigma/ot/ot_opcua_method_call.yml`
- `rules/sigma/ot/ot_opcua_unapproved_secure_channel.yml`
- `rules/sigma/ot/ot_opcua_unattributed_command.yml`
- `rules/sigma/ot/ot_opcua_write_request.yml`
- `rules/sigma/ot/ot_plc_logic_tampered.yml`
- `rules/sigma/ot/ot_process_safety_violation.yml`
- `rules/sigma/ot/ot_s7comm_change_operating_mode.yml`
- `rules/sigma/ot/ot_s7comm_program_download.yml`
- `rules/sigma/ot/ot_s7comm_program_upload.yml`
- `rules/sigma/ot/ot_s7comm_unattributed_command.yml`
- `rules/sigma/ot/ot_snmp_config_change.yml`
- `rules/sigma/ot/ot_snmp_device_restart.yml`
- `rules/sigma/ot/ot_snmp_interface_down.yml`

## Rule firings with any match

- `rules/sigma/ot/ot_modbus_process_state_read.yml`: 51
- `New OT Communication Pair`: 102
- `New OT Source Asset Not In The Behaviour Baseline`: 102

## Why the Modbus rules fired

`ot_modbus_process_state_read.yml` fired on 51 of 103 normalized events. The rule selects process reads from sources outside its approved-reader allowlist; the public source is not one of the lab's HMI/collector addresses, so every read request in the poll loop matches.

The stateful rule(s) `Command From A Source Absent From The Asset Inventory` also fired because the public source addresses are not in the lab asset inventory.

The approved-reader/writer allowlists and the asset inventory are lab-specific and do not transfer to a public capture. That is the portability observation, not a false-positive rate: the capture has no labels, so there is nothing to score the firings against.


## Interpretation

These are **rule firings on unlabeled data**, not false positives. There is no ground-truth label set, so this run cannot produce a false-positive rate. It tests whether the parsers accept the capture, whether the rules fire deterministically, and which rules depend on lab-specific inventories, allowlists or baselines.

## Limitations

- The capture is public lab/conference traffic, not plant data.
- There are no per-packet attack labels, so no false-positive rate.
- Suricata has no S7comm application-layer parser; the native S7 rules are content matches and Zeek contributes flows, not S7 semantics.
- The offline replay includes container startup and reads from disk; it does not measure sustained live EPS.
