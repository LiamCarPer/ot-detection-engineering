# Host and identity telemetry

The 25-hour network capture has no host or authentication events. That is a
capture limit, not a statement that the repository has no contract for them.
This page separates the two.

## Contracts

| Contract | Producer | Fields | Rule |
| :-- | :-- | :-- | :-- |
| `ot_host/sysmon` | collector `sysmon` adapter; lab `edr_sysmon_sample.json` | `hostname`, `event_id`, `image`, `user`, `dst_ip`, `dst_port`, `initiated`, `proto` | Suspicious Modbus client |
| `ot_auth/hmi` | collector `nginx_access` adapter; lab reverse-proxy access log | `event_type`, `src_ip`, `request`, `status`, `location` | HMI login failure and burst |

The adapters keep only fields a detection needs and never invent a missing
value. The contracts are in [`docs/TELEMETRY.md`](TELEMETRY.md); the collector
proof is in `deploy/evidence/collector/summary.json`.

## What is proven

- The collector converts the committed Sysmon sample into `ot_host/sysmon` and
  fires `Suspicious Modbus Client Initiated From An Endpoint`.
- The collector converts the committed nginx access sample into `ot_auth/hmi`
  and fires `HMI Login Failure`.
- The lab has an HMI login monitor and a reverse-proxy access stream; the sample
  is representative of that stream.

## What is not proven

- There is **no live EDR on the HMI, EWS or operator workstation**. The Sysmon
  sample is synthetic, and no live host window is committed.
- There is **no live authentication window** in the 25-hour or 0.5-hour
  captures. The HMI login rule is fixture- and collector-proven, not
  live-proven.
- There is no process-tree, file, registry or Windows event-log coverage beyond
  the one network-connection shape.

## What would close it

A short lab window with the reverse proxy receiving failed and successful logins,
and a host producer emitting the same Sysmon shape from a real endpoint, would
turn both rules into live-exercised content. Until then they stay experimental
and the gap is named here rather than hidden in a coverage count.
