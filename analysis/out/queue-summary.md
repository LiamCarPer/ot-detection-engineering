# Simulated SOC queue — 2026-11-24 lab snapshot

**SIMULATION — deterministic model over the committed 151-alert snapshot; timestamps are modelled, not observed.**

This is a deterministic model over the committed 151-alert snapshot. It creates one ticket per 60-second episode (the case study's 24 episodes), then applies the staffing, shift, priority and service-time rules below. The timestamps are **not observed**; the lab data contains no analyst action times.

## At a glance

| Metric | Value |
| :--- | ---: |
| Raw alerts | 151 |
| Case-study episodes | 24 |
| Tickets | 24 |
| Acknowledged | 24 |
| Resolved | 24 |
| MTTA mean / median / p95 (s) | 23697.5 / 24809.0 / 41252.0 |
| MTTR mean / median / p95 (s) | 25797.5 / 26609.0 / 42452.0 |
| SLA breaches — MTTA / MTTR / total | 22 / 5 / 27 |
| First ticket opened | 2026-11-24T01:50:10.394101Z |
| Last ticket resolved | 2026-11-24T13:50:10.394101Z |

## Severity and SLA

| Severity | Tickets | MTTA target (s) | MTTR target (s) | MTTA breaches | MTTR breaches |
| :-- | --: | --: | --: | --: | --: |
| critical | 2 | 300 | 7200 | 1 | 0 |
| high | 15 | 900 | 28800 | 14 | 4 |
| medium | 5 | 3600 | 86400 | 5 | 0 |
| low | 1 | 14400 | 259200 | 1 | 0 |
| unmapped | 1 | 900 | 28800 | 1 | 1 |

`unmapped` is an alert type with no repository rule or catalogue severity; it is treated as high for SLA purposes and is not silently relabelled.

## Queue depth by hour (UTC)

| Hour | Opened | Acknowledged | Resolved | Open at hour end |
| :-- | --: | --: | --: | --: |
| 2026-11-24T01:00:00Z | 24 | 2 | 0 | 24 |
| 2026-11-24T02:00:00Z | 0 | 1 | 1 | 23 |
| 2026-11-24T03:00:00Z | 0 | 0 | 1 | 22 |
| 2026-11-24T04:00:00Z | 0 | 2 | 2 | 20 |
| 2026-11-24T05:00:00Z | 0 | 2 | 2 | 18 |
| 2026-11-24T06:00:00Z | 0 | 2 | 2 | 16 |
| 2026-11-24T07:00:00Z | 0 | 1 | 1 | 15 |
| 2026-11-24T08:00:00Z | 0 | 2 | 2 | 13 |
| 2026-11-24T09:00:00Z | 0 | 2 | 2 | 11 |
| 2026-11-24T10:00:00Z | 0 | 2 | 2 | 9 |
| 2026-11-24T11:00:00Z | 0 | 2 | 2 | 7 |
| 2026-11-24T12:00:00Z | 0 | 3 | 3 | 4 |
| 2026-11-24T13:00:00Z | 0 | 3 | 4 | 0 |

## Ticket detail

| Ticket | Opened | Acknowledged | Resolved | Severity | Alert type | Campaign | MTTA (s) | MTTR (s) |
| :-- | :-- | :-- | :-- | :-- | :-- | :-- | --: | --: |
| T01 | 2026-11-24T01:50:10.394101Z | 2026-11-24T01:50:10.394101Z | 2026-11-24T04:20:10.394101Z | high | CROSS_ZONE_VIOLATION | C1 | 0 | 9000 |
| T02 | 2026-11-24T01:50:11.404932Z | 2026-11-24T04:20:10.394101Z | 2026-11-24T04:50:10.394101Z | high | UNAUTHORIZED_MODBUS_WRITE | C1 | 8999 | 10799 |
| T03 | 2026-11-24T01:50:14.444118Z | 2026-11-24T04:50:10.394101Z | 2026-11-24T05:20:10.394101Z | high | OT_BRUTE_FORCE_SCAN | C1 | 10796 | 12596 |
| T04 | 2026-11-24T01:50:40.880959Z | 2026-11-24T05:20:10.394101Z | 2026-11-24T05:50:10.394101Z | high | CROSS_ZONE_VIOLATION | C1 | 12570 | 14370 |
| T05 | 2026-11-24T01:50:42.889898Z | 2026-11-24T05:50:10.394101Z | 2026-11-24T06:20:10.394101Z | high | CROSS_ZONE_VIOLATION | C1 | 14368 | 16168 |
| T06 | 2026-11-24T01:50:47.625049Z | 2026-11-24T13:40:10.394101Z | 2026-11-24T13:50:10.394101Z | low | HMI_LOGIN_FAILURE | C2 | 42563 | 43163 |
| T07 | 2026-11-24T01:50:27.575600Z | 2026-11-24T01:50:27.575600Z | 2026-11-24T02:50:27.575600Z | critical | PROCESS_SAFETY_VIOLATION | C1 | 0 | 3600 |
| T08 | 2026-11-24T01:51:11.378892Z | 2026-11-24T06:20:10.394101Z | 2026-11-24T06:50:10.394101Z | high | DNP3_UNAUTHORIZED_CONTROL | C3 | 16139 | 17939 |
| T09 | 2026-11-24T01:51:12.584431Z | 2026-11-24T06:50:10.394101Z | 2026-11-24T07:30:10.394101Z | high | DNP3_RESTART_COMMAND | C3 | 17938 | 20338 |
| T10 | 2026-11-24T01:51:12.988830Z | 2026-11-24T12:00:10.394101Z | 2026-11-24T12:20:10.394101Z | medium | DNP3_UNSOLICITED_DISABLED | C3 | 36537 | 37737 |
| T11 | 2026-11-24T01:51:27.803968Z | 2026-11-24T12:20:10.394101Z | 2026-11-24T12:40:10.394101Z | medium | OPCUA_BROWSE_REQUEST | C3 | 37723 | 38923 |
| T12 | 2026-11-24T01:51:27.822950Z | 2026-11-24T07:30:10.394101Z | 2026-11-24T08:00:10.394101Z | high | OPCUA_WRITE_REQUEST | C3 | 20323 | 22123 |
| T13 | 2026-11-24T01:51:27.834092Z | 2026-11-24T08:00:10.394101Z | 2026-11-24T08:30:10.394101Z | high | OPCUA_METHOD_CALL | C3 | 22123 | 23923 |
| T14 | 2026-11-24T01:51:41.043643Z | 2026-11-24T12:40:10.394101Z | 2026-11-24T13:00:10.394101Z | medium | OT_PORT_SCAN | C3 | 38909 | 40109 |
| T15 | 2026-11-24T01:51:41.066176Z | 2026-11-24T08:30:10.394101Z | 2026-11-24T09:00:10.394101Z | high | S7COMM_CHANGE_OPERATING_MODE | C3 | 23909 | 25709 |
| T16 | 2026-11-24T01:51:41.083005Z | 2026-11-24T09:00:10.394101Z | 2026-11-24T09:30:10.394101Z | high | S7COMM_PROGRAM_DOWNLOAD | C3 | 25709 | 27509 |
| T17 | 2026-11-24T01:51:42.535198Z | 2026-11-24T13:00:10.394101Z | 2026-11-24T13:20:10.394101Z | medium | S7COMM_PROGRAM_UPLOAD | C3 | 40108 | 41308 |
| T18 | 2026-11-24T01:52:15.442705Z | 2026-11-24T09:30:10.394101Z | 2026-11-24T10:00:10.394101Z | unmapped | C2_BEACON | C3 | 27475 | 29275 |
| T19 | 2026-11-24T01:52:34.963890Z | 2026-11-24T10:00:10.394101Z | 2026-11-24T10:30:10.394101Z | high | UNAUTHORIZED_MODBUS_WRITE | C4 | 29255 | 31055 |
| T20 | 2026-11-24T01:52:38.150157Z | 2026-11-24T10:30:10.394101Z | 2026-11-24T11:00:10.394101Z | high | CROSS_ZONE_VIOLATION | C1 | 31052 | 32852 |
| T21 | 2026-11-24T01:52:38.150808Z | 2026-11-24T11:00:10.394101Z | 2026-11-24T11:30:10.394101Z | high | CROSS_ZONE_VIOLATION | C1 | 32852 | 34652 |
| T22 | 2026-11-24T01:52:38.151301Z | 2026-11-24T11:30:10.394101Z | 2026-11-24T12:00:10.394101Z | high | CROSS_ZONE_VIOLATION | C1 | 34652 | 36452 |
| T23 | 2026-11-24T01:52:38.153852Z | 2026-11-24T13:20:10.394101Z | 2026-11-24T13:40:10.394101Z | medium | OT_PORT_SCAN | C1 | 41252 | 42452 |
| T24 | 2026-11-24T01:52:20.686022Z | 2026-11-24T02:50:27.575600Z | 2026-11-24T03:50:27.575600Z | critical | DETECTION_SERVICE_DOWN | C5 | 3487 | 7087 |

## Model assumptions

- One ticket per 60-second episode, matching analysis/out/summary.json; notification grouping is not the ticket unit.
- Ticket open is the episode first seen plus the Alertmanager group_wait: 0 s for critical, 30 s otherwise.
- One SOC-ANALYST-1 works the queue; OT-ENGINEER-1 is a named support role, but engineer queue capacity is not modelled.
- Critical preempts non-critical work; a preempted ticket keeps its original acknowledgement time and resumes later.
- Service times are fixed per severity and are not measured: critical 60 min, high/unmapped 30 min, medium 20 min, low 10 min.
- Severity is the catalogue's rule severity for the alert type. HMI_LOGIN_FAILURE, OT_BRUTE_FORCE_SCAN, OT_PORT_SCAN and DETECTION_SERVICE_DOWN use explicit catalogue aliases; C2_BEACON has no repository rule and stays unmapped, with the high SLA applied.
- MTTA is acknowledged_at minus ticket_opened_at. MTTR is resolved_at minus ticket_opened_at. Times are UTC and rounded to the nearest second.

## What this does not prove

- It does not observe analyst actions: the lab has no acknowledgement or resolution timestamps.
- It is not a forecast of a real SOC, a plant's staffing level, or a 24/7 service.
- It does not model parallel OT engineering, vendor support, incident command or shift fatigue.
- It does not score detection quality, only queue arithmetic over a fixed snapshot.

## Reproduce

```bash
make queue
make queue-check
```

`make queue-check` fails if `analysis/queue/queue.jsonl`, `analysis/out/queue-summary.json` or this file differs from a fresh run.
