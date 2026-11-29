# Stateful detections

Eleven detections need more than a single event or a simple count. They live in
`rules/stateful/` and are evaluated by `tools/otde/stateful.py`:

| Rule | What it needs | Technique |
| :-- | :-- | :-- |
| Process Value Drift From Learned Baseline | Mean/std per asset and consecutive samples | T0831 |
| Engineering Change Outside Approved Window | `metadata/change-calendar.yaml` | T0843 |
| New Protocol Service Or Function On A Known Asset | Per-asset service/function profile | T0846 |
| DNP3 Select Then Operate Pair | Two application functions in one window | T1692.001 |
| Process Safety Envelope | Estimated level and valve state | T0831 |
| Modbus Enumeration Then Write Leading To A Safety Violation | Ordered read/write/process chain and a `logical_asset` | T0846, T0888, T1692.001 |
| OPC UA Browse Then Write Then Method Call | Ordered OPC UA service chain | T0846, T1692.001, T0871 |
| S7comm Upload Then Download Then Operating Mode Change | Ordered S7 function chain | T0843, T0845 |
| DNP3 Restart Then Disable Unsolicited Responses | Ordered DNP3 link-pair chain | T0816, T0878 |
| Command From A Source Absent From The Asset Inventory | `metadata/assets.yaml` | T1692.001 |
| Service Used By An Asset Role That Is Not Authorized For It | Inventory, allowlists and calendar | T0843, T1692.001 |

The family is separate from Sigma because the conditions are not expressible as
`value_count` or `event_count`. Forcing them into a correlation rule would make
the rule look portable while the evaluator silently did something else.

## 1. Process value drift

**Rule:** `rules/stateful/stateful_process_value_drift.yml`

The baseline (`baseline/process-values.json`) records the mean and population
standard deviation of `tank_level_pct` per asset, built from the benign corpus.
The detection fires when a value is at least **3 standard deviations** from the
mean for **3 consecutive samples**.

Why consecutive: a single high reading is a sensor spike; a sustained shift is a
setpoint change, a stuck sensor or a process leaving its envelope.

**Failure modes**

- A real process upset can look exactly like this. The rule is a signal, not a
  substitute for operations.
- A sensor calibration change moves the reading without moving the process.
- A slow drift that stays inside the envelope is out of scope.
- The baseline is from the generated benign corpus, not a plant. It is a
  modelled envelope, not a field baseline.

**Tuning:** `z_threshold`, `consecutive`, `direction`, and the baseline file.
Change them with process engineering, not to clear a ticket.

## 2. Engineering change outside an approved window

**Rule:** `rules/stateful/stateful_engineering_change_window.yml`

`metadata/change-calendar.yaml` is policy as code. A write (Modbus FC 6/16,
S7comm 26/27/28) is approved only when a window matches its source, destination,
service and time. Anything else fires.

OPC UA has no function code, so its windows scope the approved operation with
`scope.opcua_services` and the rule treats a request whose `opcua_service` is in
`opcua_services` as a write. A window listing `WriteRequest` does not approve a
`CallRequest`.

This is the detection-engineering counterpart to a change ticket: it does not
try to infer intent from the write, it checks the write against the window the
plant already agreed to.

**Failure modes**

- An emergency change that was not recorded in the calendar.
- A time-zone mistake in the calendar.
- A new engineering workstation not yet named in a window.
- A calendar with no windows will flag every write; that is intentional.

**Tuning:** add a window for an approved change; do not suppress the rule. The
calendar is schema-validated and reviewed like code.

## 3. New protocol service or function on a known asset

**Rule:** `rules/stateful/stateful_asset_protocol_baseline.yml`

`baseline/asset-behaviour.json` records, per destination asset, the services and
function codes seen in benign Suricata samples. A known asset that receives a
new service or a new function code fires.

This is deliberately **per asset**, not per service: a function code that is
normal on one PLC can be new on another. An unknown asset is a different
detection (`rules/baseline/baseline_new_source_asset.yml`).

**Failure modes**

- A firmware or logic update adds a legitimate service.
- A maintenance tool uses a function code outside the baseline period.
- A newly commissioned asset is not in the baseline yet.
- The baseline is built from the small committed benign samples, not a plant.

**Tuning:** regenerate the baseline after an approved protocol change, and review
the diff.

## 4. DNP3 select then operate

**Rule:** `rules/stateful/stateful_dnp3_select_operate.yml`

A DNP3 Select followed by an Operate against the same outstation inside the
declared window is the normal two-step control sequence. The rule pairs the two
functions, so a stray Select or a bare Operate is judged differently from a
complete control operation.

## 5. Process safety envelope

**Rule:** `rules/stateful/stateful_process_safety_envelope.yml`

The mass-balance estimator emits `process_update` samples with the estimated
level, the reported level and the inlet valve state. The rule fires when the
estimate is outside the envelope while the inlet is open, independently of the
PLC's reported level.

## 6. Ordered protocol chains

**Rules:**

- `rules/stateful/stateful_modbus_enumeration_write_safety.yml`
- `rules/stateful/stateful_opcua_browse_write_method.yml`
- `rules/stateful/stateful_s7_upload_download_mode.yml`
- `rules/stateful/stateful_dnp3_restart_unsolicited.yml`

These use the `sequence` evaluator. Each step is a set of field matches. Step one
may aggregate several events (`count`, and `distinct` on a field such as
`register`) so an enumeration phase can be a step. Later steps must start at or
after the previous matched event and the whole chain must fit in
`window_seconds`. Steps share the fields named in `join` (`src_ip`/`dst_ip` for
IP protocols, `link_source`/`link_destination` for DNP3), so a browse from one
client and a write from another do not pair.

The Modbus chain ends with an `asset_join`: the destination IP is resolved
through `metadata/assets.yaml` to a `logical_asset`, and the process
`process_safety_violation` must name that asset. The inventory deliberately names
`plc_intake` and `plc_treatment`; an asset with no `logical_asset` never fires
the chain, because inferring a name from an address would be a guess.

Each rule is a chain, not a signature: every event in it is individually valid.
The chain says the sequence crossed a line, not that any one step did.

**Failure modes**

- A scheduled maintenance procedure can perform the same steps in order.
- A decoder that drops `function_code`, `opcua_service` or a DNP3 link field
  breaks the chain; the evaluator does not approximate a missing field.
- A slow campaign that exceeds the window is out of scope.
- An in-scope event without a timestamp fails loudly; ordering is not guessed.
- Enumeration split across several sources does not complete step one, because
  the join requires one identity.
- The Modbus chain needs a `logical_asset` for the destination. An unknown or
  unnamed asset is left to the unattributed-source rule.

**Tuning:** `window_seconds`, the step matches, the `count`/`distinct` threshold
and the join fields. Change them with the process and network owners, not to
clear a single ticket.

## 7. Unattributed command source

**Rule:** `rules/stateful/stateful_unattributed_source.yml`

A control-protocol request on Modbus, DNP3, OPC UA or S7comm whose `src_ip` is
missing, or is not an address in `metadata/assets.yaml`, fires. This is the
explicit unknown-identity detection. The single-event rules that filter
`src_ip|exists: true` are fail-open when a decoder drops the address; the Sigma
companions in `rules/sigma/ot/` make that edge explicit for writes and commands,
and this rule covers the wider protocol set.

It is deliberately separate from role scope. An unknown source has no role to
check, so this rule owns identity and role scope owns authorization for known
assets. The evaluator returns a boolean finding, so a duplicate event from the
same unknown source does not create a second distinct result.

**Failure modes**

- A newly commissioned asset that is not in the inventory yet.
- A decoder that drops `src_ip` on some messages.
- A vendor laptop connected temporarily for maintenance.
- The inventory is only as current as the last review; a stale inventory makes a
  known host look unattributed.

**Tuning:** keep the inventory current. Do not add an IP literal to a rule to
silence the finding; add the asset, or correct the decoder.

## 8. Asset role scope

**Rule:** `rules/stateful/stateful_role_scope.yml`

For a request from a known inventory asset, the allowed services for its role are
the union of the `services` field on every asset with that role and the
`services` field on every allowlist entry bound to that role. If the event's
service is outside that set, the rule fires unless the event falls inside a
matching approved change window.

**This is asset-role context, not an allowlist.** It does not ask whether a
source appears on a protocol allowlist, and it does not replace the
allowlist-generated Sigma and Suricata filters. It answers a different question:
is this role supposed to speak this protocol at all? A known HMI using S7comm is
the case it exists for; the HMI is an approved Modbus writer and still not an S7
client. An unknown source is not this rule's job.

**Failure modes**

- A role narrower than the asset's real duties.
- A new protocol enabled on an asset before the inventory is updated.
- An emergency change that was not recorded in the calendar.
- An event outside its role's services with no timestamp fails loudly rather
  than being silently treated as approved.
- The inventory capability list is a model of the plant, not a live discovery
  result.

**Tuning:** correct the role or the `services` list, or record the change. The
allowlist `services` field is authorization; the inventory `services` field is
capability. Both are reviewed policy.

## Evidence and reproduction

```bash
python tools/stateful_check.py          # prove every window, rebuild baselines
python tools/stateful_check.py --check  # fail if the committed evidence is stale
make stateful-check                     # the CI gate
```

The evidence is committed at `deploy/evidence/stateful/summary.json`. It records
the eleven rules, 68 labeled windows, the three change windows, and whether both
baselines are current.

## What this proves and does not

- **Proves:** each rule fires on a labeled positive and stays silent on its
  negatives; the baselines are reproducible from committed benign data; the
  calendar validates; each ordered chain is proven in order, including a
  near-miss for the wrong endpoint, the wrong logical asset and the wrong window.
- **Does not prove:** production accuracy, a real process baseline, that the
  calendar matches the plant's change-management system, or that the inventory
  is complete.
- **Coverage:** the techniques are already covered by other rules, so the raw
  ATT&CK count does not move. This is a depth release, not a coverage one.
