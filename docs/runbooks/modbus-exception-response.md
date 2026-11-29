# Runbook: Modbus Exception Response

| Field | Value |
| :-- | :-- |
| Rule | `ot_modbus_exception_response` |
| Technique | T0815 — Denial of View |
| Severity | low |
| Data source | `ot_ndr/modbus` |
| Catalogue | `metadata/detection-catalog.yaml` |
| Status | experimental |

**Signal:** a Modbus response carried an exception code, meaning the controller
answered but rejected the request.

## What it means

One exception is a normal answer to an invalid or unsupported request. A
sustained stream of exceptions toward an operator interface is different: the
HMI can no longer read the process state it renders, so the operator is looking
at stale or blank values while the plant is still running. That is a
denial-of-view condition, not a controller failure.

This rule is deliberately low severity on its own. The correlated
`ot_modbus_exception_flood` rule is the high-severity signal.

## First 5 minutes

1. Read `src_ip`, `dst_ip`, `function_code` and `exception_code`.
2. Confirm the direction is response; an exception in a request is a different
   event.
3. Count exceptions per source/destination in the last five minutes. One is
   noise; a sustained rate is the signal.
4. Identify the requester. Is it the HMI, a historian, a scan tool or an unknown
   host?
5. Ask the operator whether the HMI is showing stale values, communications
   alarms or missing tags.

## Validate before escalating

- Check whether the requester polls an unsupported register or function.
- Check controller startup: a PLC rejecting requests while it initialises is a
  transient condition.
- Compare the exception rate with the baseline for that HMI/PLC pair.
- Correlate with `ot_modbus_exception_flood`,
  `ot_modbus_register_enumeration` and `ot_modbus_block_read`. A scan produces
  exceptions; a flood produces a blind
  HMI.
- Confirm the exception is not a symptom of packet loss or a duplicated
  transaction.

## Containment and escalation

1. Do not restart the controller or the HMI to clear the exception.
2. If the exceptions come from an unauthorized host, block it at the gateway.
3. If the HMI has lost process visibility, ask operations to use local
   indication or a backup HMI and follow the site's loss-of-view procedure.
4. Escalate to the incident commander if the HMI cannot display safety-critical
   data.
5. Preserve the request/response pairs and the HMI alarm log.

## False positives and tuning

- A client polling an unsupported register or function.
- A controller rejecting requests while it is starting up.
- A misconfigured HMI or historian after a register-map change.
- Tune the flood rule on rate and ratio, not on a single exception. Do not
  suppress the constituent event so broadly that the flood has nothing to
  count.

## Safety sign-off

- **Plant operator:** confirms whether the HMI view is trustworthy and whether
  local indication is available.
- **OT engineer:** approves any requester block or HMI failover.
- **Safety reviewer:** required if the lost view covers safety-critical
  indications or a protective action.

## Evidence preservation

Preserve the decoded exception responses, the matching requests, the exception
codes, the HMI alarm log and a screenshot of the affected faceplate. Record the
start and end of the loss of view.

## Close out

- Record the requester, controller, exception code, rate and operational impact.
- If the cause is a scan, follow the unauthorized-write or block-read runbook as
  appropriate.
- If the cause is a misconfiguration, fix the register map and re-baseline.

## Related rules

- `ot_modbus_exception_flood` — the correlated high-severity signal.
- `ot_modbus_register_enumeration` — many small reads that may trigger
  exceptions.
- `ot_modbus_block_read` — a large read that may trigger exceptions.
- `ot_modbus_unauthorized_write` — a write that may accompany the flood.

## References

- Rule: [`rules/sigma/ot/ot_modbus_exception_response.yml`](../../rules/sigma/ot/ot_modbus_exception_response.yml)
- ATT&CK for ICS: [T0815](https://attack.mitre.org/techniques/T0815/)
- Suppression model: [`docs/SUPPRESSION.md`](../SUPPRESSION.md)
- Operating model: [`docs/PLANT_OPERATIONS.md`](../PLANT_OPERATIONS.md)

## Last validated

2026-11-29 — tabletop review against the 2026-11-24 lab snapshot; not a live
plant validation.
