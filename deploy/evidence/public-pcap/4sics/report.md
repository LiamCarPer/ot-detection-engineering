# Public PCAP portability check: 4sics

Source: https://www.netresec.com/?page=PCAP4SICS  
Attribution: 4SICS Geek Lounge 2015 (now CS3Sthlm), captured and shared by Netresec  
Capture: `/tmp/opencode/phase3/4sics-151020.pcap`  
SHA-256: `8c6ee02dc26b1b5298a7c9b4dc83cc779bd2a3219d5c5cbc51e3d4d325763bc2`  
Size: 25,711,082 bytes  
Packets: 246,137  
Duration: 25197.673 s  
Window: 2015-10-20T15:10:34.524710+00:00 to 2015-10-20T22:10:32.197760+00:00

## Ground truth

**UNLABELED** — unlabeled: the capture has packet data but no per-packet or per-event ground-truth labels and no attack annotations.

Public lab/conference traffic, not plant data. This is not a lab capture and not a plant capture. The lab asset inventory, approved-writer allowlists and behaviour baseline do not transfer here.

Committed sample: `deploy/evidence/public-pcap/4sics-sample.pcap` (50,000 packets, 5,568,136 bytes) — first 50,000 packets of the analyzed capture (editcap -c 50000).

## Protocol hierarchy

| Protocol | Depth | Frames | Bytes |
| :-- | --: | --: | --: |
| `eth` | 0 | 246,137 | 21,772,866 |
| `ip` | 1 | 239,267 | 21,350,446 |
| `udp` | 2 | 27,587 | 2,005,778 |
| `dns` | 3 | 27,546 | 2,003,078 |
| `ntp` | 3 | 4 | 360 |
| `data` | 3 | 32 | 1,920 |
| `openvpn` | 3 | 5 | 420 |
| `icmp` | 2 | 2,740 | 267,169 |
| `dns` | 3 | 2,731 | 266,137 |
| `ntp` | 3 | 4 | 472 |
| `openvpn` | 3 | 5 | 560 |
| `tcp` | 2 | 208,940 | 19,077,499 |
| `tpkt` | 3 | 47,464 | 6,097,123 |
| `cotp` | 4 | 47,463 | 6,097,047 |
| `s7comm` | 5 | 47,463 | 6,097,047 |
| `_ws.malformed` | 4 | 1 | 76 |
| `data` | 3 | 22,699 | 1,361,940 |
| `loop` | 1 | 2,481 | 148,860 |
| `data` | 2 | 2,481 | 148,860 |
| `arp` | 1 | 4,389 | 273,560 |

## Rule-family results

| Family | Rule firings | Input |
| :-- | :-- | :-- |
| Sigma single-event | 7,130 / 12,444 events | 2 / 37 rules |
| Sigma correlation | 0 fired | 0 / 7 rules |
| Committed baseline (domain shift) | 0 events | no NDR events |
| Lab-trained baseline | 0 / 7,215 test events | yes |
| Conduit | 0 events | no firewall events |
| Stateful | 0 fired | 0 / 11 rules |
| Native Suricata | 0 alerts | protocols present |

## Input coverage

| Service | Events |
| :-- | --: |
| ot_flow/flow | 12,444 |

Sigma single-event: **2 / 37** rules had events from their own logsource.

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
- `rules/sigma/ot/ot_modbus_block_read.yml`
- `rules/sigma/ot/ot_modbus_coil_write.yml`
- `rules/sigma/ot/ot_modbus_device_identification_scan.yml`
- `rules/sigma/ot/ot_modbus_exception_response.yml`
- `rules/sigma/ot/ot_modbus_parameter_write.yml`
- `rules/sigma/ot/ot_modbus_process_state_read.yml`
- `rules/sigma/ot/ot_modbus_rtu_write.yml`
- `rules/sigma/ot/ot_modbus_unattributed_write.yml`
- `rules/sigma/ot/ot_modbus_unauthorized_write.yml`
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

- `rules/sigma/ot/ot_flow_industrial_service_reset.yml`: 7,130

## Why the flow rule fired

`ot_flow_industrial_service_reset.yml` fired on 7,130 of 12,444 normalized flow events. The public conference lab has ordinary TCP resets and refused reconnects, which is the behaviour the rule selects. It is a rule firing on unlabeled traffic, not a false positive.


## Interpretation

These are **rule firings on unlabeled data**, not false positives. There is no ground-truth label set, so this run cannot produce a false-positive rate. It tests whether the parsers accept the capture, whether the rules fire deterministically, and which rules depend on lab-specific inventories, allowlists or baselines.

## Suricata offline replay

Replayed 246,137 packets through the repository rules in 6.025 s of wall clock (including container startup), producing 0 alerts. This is an offline PCAP replay, not a live 5-10k EPS sensor result.

## Limitations

- The capture is public lab/conference traffic, not plant data.
- There are no per-packet attack labels, so no false-positive rate.
- Suricata has no S7comm application-layer parser; the native S7 rules are content matches and Zeek contributes flows, not S7 semantics.
- The offline replay includes container startup and reads from disk; it does not measure sustained live EPS.
