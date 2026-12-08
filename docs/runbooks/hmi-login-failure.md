# Runbook: HMI Login Failure And Burst

| Field | Value |
| :-- | :-- |
| Rule | `ot_hmi_login_failure` (base) and `ot_hmi_login_failure_burst` (correlation) |
| Technique | T0859 — Valid Accounts (coverage annotation; see below) |
| Severity | low (base) / medium (burst) |
| Data source | `ot_auth/hmi` |
| Catalogue | `metadata/detection-catalog.yaml` |
| Status | experimental |

**Signal:** a failed HMI login at the DMZ reverse proxy, or three or more failed
logins from one source inside five minutes. The base event exists so the burst
can be correlated without relying on the proxy's own threshold.

## Why it matters

A single failure is routine. A burst from one source is a credential attack or a
broken client retry loop. The HMI itself does not log authentication; the DMZ
reverse proxy is the sensor, so the alert describes what the proxy saw, not a
confirmed account compromise.

The T0859 tag is a coverage annotation, not a claim that valid accounts were
used. ATT&CK for ICS has no dedicated authentication brute-force technique;
Valid Accounts is the closest technique this sequence precedes. If the
enterprise matrix is in use, T1110 is the more precise tag. See
[`docs/ATTACK_MAPPING.md`](../ATTACK_MAPPING.md).

## First 5 minutes

1. Read `src_ip`, `request` and `status`, and for the burst the failure count
   and the five-minute window.
2. Identify the source: an operator workstation, a VPN address, a shared NAT, a
   jump host or something outside the expected enterprise range.
3. Check for a `login_success` from the same source after the failures. A
   success after a burst is a credential event, not just noise.
4. Check whether the same source hit other services or other accounts.
5. Ask the operator whether they mistyped a password or whether a browser or
   password manager is retrying.

## Validate before escalating

- Confirm the base event is `event_type: login_failure`; a success is not a
  failure.
- Confirm the proxy status code and request path, and check the proxy access log
  for retries hidden by the correlation window.
- Distinguish two failures from the burst threshold, and distinguish one failure
  each from several sources from one source failing repeatedly.
- Check whether a scanner or synthetic monitor is the source before treating the
  burst as malicious.
- Check the account state; a locked-out operator is an availability issue even
  when the login attempts were benign.

## Containment and escalation

1. A single failure does not page; record it and watch for the burst.
2. A burst escalates to the authentication owner and the incident commander if
   the source is unexpected.
3. Block the source at the proxy or the enterprise firewall when it is
   malicious; do not block an operator's only workstation without operations'
   agreement.
4. Do not lock or disable an operator account solely to clear a ticket. If the
   account is compromised, follow the site's identity procedure.
5. If a login succeeded after the burst, treat the account and the HMI session
   as suspect and check for follow-on protocol writes.

## False positives and tuning

- A user mistyping a password, or a browser retrying an expired session.
- A password manager or SSO retry loop.
- A vulnerability scanner or synthetic availability check using a dummy login.
- A shared NAT address that makes several users look like one source.
- Tune the source inventory and the burst threshold per site, not the alert
  itself.

## Safety sign-off

- **Plant operator:** confirms the HMI is still available and the operator can
  log in.
- **OT engineer:** approves a proxy block, session revocation or account change.
- **Safety reviewer:** required if the HMI session controls a safety-critical
  function and the account change could remove operator visibility.

## Evidence preservation

Preserve the proxy access log, the event timestamp, `src_ip`, `request`,
`status`, user agent and any forwarded identity header, plus the matching
`login_success` or account-lockout record. The HMI has no native authentication
log in this deployment, so the proxy record is the primary evidence. Preserve it
before any log rotation or account change.

## Close out

- Record the source, account, failure count, window and whether a login
  succeeded.
- If the source was malicious, block it and review the host.
- If the account was compromised, rotate the credential and review the HMI
  session for writes or configuration changes.
- If the burst was benign, attach the explanation and adjust the source
  inventory only with a change record.

## Related rules

- `ot_hmi_login_failure_burst` — the correlation over the base event.
- `ot_hmi_login_failure` — the constituent single failure.
- `ot_cross_zone_violation` — an unexpected source already crossing a zone.
- `ot_host_suspicious_modbus_client` — a host-side tool after a successful
  login.
- `ot_opcua_unapproved_secure_channel` — an unapproved client on the control
  path.

## References

- Base rule: [`rules/sigma/ot/ot_hmi_login_failure.yml`](../../rules/sigma/ot/ot_hmi_login_failure.yml)
- Burst rule: [`rules/sigma/ot/ot_hmi_login_failure_burst.yml`](../../rules/sigma/ot/ot_hmi_login_failure_burst.yml)
- ATT&CK for ICS: [T0859](https://attack.mitre.org/techniques/T0859/)
- Enterprise brute force: [T1110](https://attack.mitre.org/techniques/T1110/)
- ATT&CK mapping note: [`docs/ATTACK_MAPPING.md`](../ATTACK_MAPPING.md)
- Operating model: [`docs/PLANT_OPERATIONS.md`](../PLANT_OPERATIONS.md)

## Last validated

2026-12-08 — rule and fixture review; not a live authentication-window
validation.
