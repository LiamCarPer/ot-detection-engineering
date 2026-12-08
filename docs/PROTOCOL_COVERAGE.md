# Protocol coverage and visibility limits

A protocol is not "covered" because a parser exists. In this repository a
protocol claim needs four things:

1. a decoder or sensor that emits a normalized event;
2. a committed example or capture that exercises the decoder;
3. a rule with a positive and a negative fixture; and
4. a named visibility limit.

This page is the boundary between what the repository can see and what it
cannot. It is deliberately less flattering than a protocol logo wall.

| Protocol | Decoder / sensor | Detection content | Evidence | Named limit |
| :-- | :-- | :-- | :-- | :-- |
| Modbus/TCP | `tools/modbus-dpi` (MBAP + PDU) | Writer, coil, block-read, enumeration, exception, device-ID and parameter-band rules | Decoder examples, collector samples, 25 h lab capture, live lab | Application-layer only; no serial framing in this path |
| Modbus RTU | `tools/modbus-rtu-dpi` (new) | RTU write rule; unattributed-source stateful rule for a frame with no transport identity | Decoder examples and fixtures; no live serial bus | CRC-valid frames only; a serial-only deployment needs a gateway that supplies `src_ip`; no live RTU device in the lab |
| DNP3 (serial/TCP) | `tools/dnp3-dpi` (link, transport, first application object) | Control, restart, unsolicited, select/operate and SAv5 aggressive-mode rules | Decoder examples, collector samples, 25 h capture, live lab | First object header only; no MAC validation or cryptographic authentication; SAv5 is authentication, not encryption |
| OPC UA | `tools/opcua-dpi` (TCP message, secure conversation, service NodeId) | Browse, write, method-call, enumeration and unapproved secure-channel rules | Decoder examples, collector samples, 25 h capture, live lab | Service bodies are visible only on `None`/`Sign`; `SignAndEncrypt` exposes OPN policy/certificate metadata but no service body; no decryption |
| S7comm classic | `tools/s7comm-dpi` (TPKT/COTP/S7) | Download, upload, PLC control/stop and unattributed-command rules | Decoder examples, collector samples, 25 h capture, live lab | Classic S7comm only; no S7comm Plus session or payload decoding |
| S7comm Plus | none | none | none | Explicitly out of scope: the handshake and encrypted session are not decoded; no rule is claimed |
| PROFINET | none | none | none | Explicitly out of scope: no DCP/RT fixture or plant capture; a rule without a fixture would be a logo, not a detection |
| EtherNet/IP | none | none | none | Explicitly out of scope: no CIP/ENIP fixture or plant capture |
| IEC 61850 | none | none | none | Explicitly out of scope: no MMS/GOOSE/SV fixture or plant capture |
| SNMP | collector `snmp` adapter | Config change, restart and interface-down rules | Collector samples; heartbeat input in the 0.5 h window | Trap event types are not positively exercised; the 0.5 h window has heartbeat input only |
| Sysmon-like host | collector `sysmon` adapter | Suspicious Modbus client rule | Collector sample; no live EDR | Synthetic sample, not a live endpoint; no process-tree or file telemetry |
| HMI auth | collector `nginx_access` adapter | Login-failure and burst rules | Collector sample; lab reverse-proxy stream | The HMI does not log authentication itself; the DMZ proxy is the sensor; no live auth window is committed |

## Why some protocols are scoped out

S7comm Plus, PROFINET, EtherNet/IP and IEC 61850 are common in plants, but this
lab does not generate them and the repository has no real capture. A parser
written against a guessed frame layout would produce a confident-looking event
that has never matched a real device. That is worse than an explicit gap. The
next honest step is a licensed public capture or a plant-owned PCAP, not another
synthetic fixture invented from a protocol diagram.

## Claim boundary

- **Modbus RTU** is decoder- and fixture-proven, not live-proven. Do not describe
  it as deployed on a serial network.
- **DNP3 SAv5** is object-level visibility only. The repository does not validate
  the MAC, does not hold session keys and does not claim to detect a forged
  authenticated command.
- **Encrypted OPC UA** is metadata visibility only. A `SignAndEncrypt` channel
  exposes the OPN security policy and certificate fields; the service body is
  opaque.
- **S7comm Plus, PROFINET, EtherNet/IP and IEC 61850** have no rule and no
  evidence. They are named so a reader does not mistake silence for coverage.
