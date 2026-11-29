# Detection lifecycle

Every detection follows the same path. Nothing is merged that has not passed the
automated checks, and every number in the report is derived from the rules
themselves.

```
author ─▶ validate ─▶ test ─▶ convert/bundle ─▶ emulate ─▶ measure ─▶ operate
```

## 1. Author

### A log-based detection (Sigma)

Create `rules/sigma/ot/<name>.yml`. Required metadata is enforced in CI: UUID,
title, description, author, date, level, logsource, false positives, and at
least one ATT&CK for ICS technique tag.

```yaml
title: Example Detection
id: 00000000-0000-0000-0000-000000000000
status: experimental
description: What this detects and why it matters.
references:
  - https://attack.mitre.org/techniques/T0000/
author: Liam Carvajal
date: 2026-09-13
logsource:
  product: ot_ndr
  service: modbus
detection:
  selection:
    function_code: 6
  condition: selection
fields:
  - src_ip
  - dst_ip
falsepositives:
  - Documented benign cause.
level: high
tags:
  - attack.t0000
```

Add a sidecar `rules/sigma/ot/<name>.test.yaml` with at least one positive and
one negative case:

```yaml
cases:
  - name: unauthorized write
    expect: match
    event:
      function_code: 6
      src_ip: 172.24.0.10
  - name: authorized write
    expect: no_match
    event:
      function_code: 6
      src_ip: 172.21.0.20
```

The event fields must match the telemetry contract in
[TELEMETRY.md](TELEMETRY.md).

### A correlation detection (Sigma)

A detection that needs more than one event — a fan-out, a burst, a drift —
is a correlation rule. It has no detection block and no logsource: it names the
rules it correlates and how.

```yaml
title: Modbus Control Asset Enumeration
id: 7c4e1b2a-6d3f-4a58-9e21-0b5c8f7a2d10
correlation:
  generate: true          # keep the referenced rule's own alert as well
  type: value_count
  rules:
    - db9f2530-dbb5-4aa7-8bcf-b5e59ea1c9db   # referenced by id; a title only resolves if the rule declares `name`
  group-by:
    - src_ip
  timespan: 5m
  condition:
    field: dst_ip         # the field to count distinct values of
    gte: 3
tags:
  - attack.t0846
```

`generate: true` matters: without it pySigma suppresses the output of every rule
the correlation references, which would silently remove an existing alert. A test
asserts that every rule either has an artifact for a target or is recorded as
unsupported, so that cannot happen quietly.

The sidecar uses `windows` rather than `cases`, because a correlation is
evaluated over a sequence and a window:

```yaml
windows:
  - name: one host reads three distinct assets inside the window
    expect: match
    events:
      - { timestamp: "2026-05-01T10:27:07Z", direction: request, function_code: 3,
          src_ip: 172.24.0.10, dst_ip: 172.21.0.10 }
      - { timestamp: "2026-05-01T10:27:14Z", direction: request, function_code: 3,
          src_ip: 172.24.0.10, dst_ip: 172.21.0.11 }
      - { timestamp: "2026-05-01T10:27:21Z", direction: request, function_code: 3,
          src_ip: 172.24.0.10, dst_ip: 172.21.0.12 }
  - name: one host polling a single asset repeatedly
    expect: no_match
    events: [ ... ]
```

At least one positive and one negative window are required, and the negative ones
carry the weight: a high-rate poll of one asset, a fan-out spread beyond the
window, and an approved reader the referenced rule filters out. `value_count`
and `event_count` are implemented by the offline evaluator
(`tools/otde/correlation.py`); any other correlation type raises rather than
returning a result the test never exercised.

### A stateful detection

A detection whose condition needs consecutive samples, a calendar join or a
per-asset profile lives in `rules/stateful/`. It declares a `stateful:` block
with its type, baseline or calendar, and a `windows` sidecar with labeled event
sequences:

```yaml
stateful:
  type: value_drift
  baseline: baseline/process-values.json
  field: tank_level_pct
  z_threshold: 3.0
  consecutive: 3
```

`python tools/stateful_check.py` rebuilds the baselines, evaluates every
window and writes `deploy/evidence/stateful/summary.json`. The design notes
are in [`docs/STATE_DETECTIONS.md`](STATE_DETECTIONS.md).

### A behaviour-baseline detection

A detection whose condition is "this was never normal" — a new asset, a new
communication pair, a new protocol function code — is a behaviour-baseline rule.
It has no Sigma `detection` block and no logsource; it names the deviation, and
the condition is the committed baseline.

```yaml
title: New OT Communication Pair
id: 00000000-0000-0000-0000-000000000000
status: experimental
description: A source and destination that have never talked in the baseline.
references:
  - https://attack.mitre.org/techniques/T0846/
author: Liam Carvajal
date: 2026-09-22
baseline:
  type: new_pair          # new_asset | new_pair | new_function_code
  # new_asset also takes `field: src_ip`; any type takes `service: modbus` to scope it
level: medium
tags:
  - attack.t0846
```

The baseline itself lives at `baseline/ot-behaviour.json` and is built from
benign telemetry with `python baseline/build.py --source suricata --input
'collector/samples/suricata/*_benign.eve.json'`. Build it from benign traffic
only — a baseline that has seen the attack will not flag it — and regenerate it
when the network legitimately changes, as part of the change.

The sidecar uses the same `cases` shape as a Sigma rule (a single event and
whether the rule fires), because a deviation is decided per event against the
baseline:

```yaml
cases:
  - name: an enterprise host initiates a new conversation with a PLC
    expect: match
    event: { src_ip: 172.24.0.10, dst_ip: 172.21.0.10, service: modbus, function_code: 6 }
  - name: the HMI talks to its PLC, a known pair
    expect: no_match
    event: { src_ip: 172.21.0.20, dst_ip: 172.21.0.10, service: modbus, function_code: 6 }
```

`make baseline` rebuilds the baseline (proving the committed artifact is
current) and evaluates every behaviour rule against the committed telemetry
samples, so a stale baseline or a rule that stops firing fails CI.

### A conduit detection

A detection whose condition is the intended segmentation — traffic across a zone
boundary with no declared conduit, or on a service the conduit does not permit —
is a conduit rule. It has no Sigma `detection` block; it names the deviation, and
the condition is `metadata/ot-conduit-policy.yaml`.

```yaml
title: Flow Through An Undeclared Zone Conduit
id: 00000000-0000-0000-0000-000000000000
status: experimental
description: A cross-zone flow for which no conduit is declared.
references:
  - https://attack.mitre.org/techniques/T0886/
author: Liam Carvajal
date: 2026-09-22
conduit:
  type: undeclared_path      # undeclared_path | undeclared_service
level: high
tags:
  - attack.t0886
```

The policy declares the Purdue zones (with their address ranges) and the conduits
between them:

```yaml
zones:
  - { name: control, purdue: "1", cidr: 172.21.0.0/24 }
  - { name: field, purdue: "0", cidr: 172.31.0.0/24 }
conduits:
  - { from: control, to: field, ports: [20000] }
```

Keep the zones in step with the network: traffic with an endpoint that is in no
zone is out of scope, so an unzoned asset is invisible to these rules until it is
zoned. The sidecar uses the same `cases` shape as a Sigma rule:

```yaml
cases:
  - name: an enterprise host reaches a control-zone PLC
    expect: match
    event: { src_ip: 172.24.0.10, dst_ip: 172.21.0.10, dst_port: 502 }
  - name: the HMI reaches an outstation over the declared conduit
    expect: no_match
    event: { src_ip: 172.21.0.20, dst_ip: 172.31.0.10, dst_port: 20000 }
```

`make conduit-check` evaluates every conduit rule against the committed
telemetry, asserts the firings, and records which declared conduits were observed
and which were not — the drift signal that a documented path is unused.

### A YARA file detection

A detection on the content of an artifact — a PLC project file, a firmware
image, a script on an engineering workstation — is a YARA rule. It has no
logsource and no events; it scans bytes.

```yara
rule OT_Siemens_Project_File_With_Embedded_PE
{
  meta:
    author = "Liam Carvajal"
    description = "A Siemens project file that carries an embedded executable."
    date = "2026-11-04"
    attack_ics = "T0873.001"
    reference = "https://attack.mitre.org/techniques/T0873/001/"
    level = "high"
  strings:
    $project = "SIMATIC" ascii wide nocase
    $mz = { 4D 5A }
    $pe = "PE\x00\x00"
  condition:
    $project and $mz and $pe
}
```

The sidecar names artifacts rather than events, and every rule needs a positive
and a near-miss negative:

```yaml
cases:
  - name: a Siemens project file carrying an embedded PE
    expect: match
    file: tests/yara/samples/malicious/siemens_project_with_pe.bin
  - name: a Siemens project file with no embedded binary
    expect: no_match
    file: tests/yara/samples/benign/siemens_project_clean.bin
```

The fixtures are **synthetic and inert**; real malware is never committed. The
engine is proven against the EICAR test string assembled in memory by
`tools/yara_check.py`. `make yara-check` compiles the rules, scans every fixture,
scans a protocol payload blob, and writes `deploy/evidence/yara/summary.json`.

### A protocol DPI detection (native Suricata)

Create or extend a file under `rules/native/suricata/`. Every rule needs `msg`,
`classtype`, `sid`, `rev`, and `metadata: attack_ics <technique>`. SIDs live in
the reserved `9000000-9000099` range and must be unique.

## 2. Validate

```bash
make validate          # sigma-cli parsing and best-practice checks
make lint              # ruff
make emulate-validate  # emulation plan consistency
```

`make validate` excludes sigma-cli's ATT&CK validator, which only knows
Enterprise ATT&CK; ICS tags are checked against the pinned catalog by the test
suite.

## 3. Test

```bash
make test
```

This runs the rule fixtures (single-event, correlation, behaviour-baseline and
conduit), metadata governance, native rule lint, coverage and metrics
consistency, and the emulation logic. A rule without a sidecar, without a
positive case, or with a tag that is not in the catalog fails.

`make check` also runs the offline proofs — `decoder-check`, `collector-check`,
`baseline-check` and `conduit-check` — so the events, the baseline and the
segmentation policy each stay aligned with the detections they feed.

## 4. Convert and bundle

```bash
make convert BACKEND=loki
make convert BACKEND=opensearch
make convert BACKEND=splunk    # Splunk SPL
make convert BACKEND=sentinel  # Microsoft Sentinel KQL
make convert-all               # all four target platforms
make deploy                    # installable bundle under deploy/
```

Generated queries land in `pipelines/out/` and the installable bundle under
`deploy/`, each with a manifest that links every artifact to the SHA-256 of the
rule revision that produced it. Output is deterministic, so a diff always
reflects a rule change.

## 5. Emulate

Map the new detection to an adversary action in
`purple/emulation/emulation-plan.yaml`:

```yaml
- id: my-step
  name: Adversary action
  technique: T0000
  description: What the adversary does.
  execute:
    command: docker exec ot_attacker python3 /attacker/<script>.py
  expectations:
    - signal: ALERT_TYPE_EMITTED_BY_THE_LAB
      technique: T0000
      rule: rules/sigma/ot/<name>.yml
```

Validate the plan, then run it against a live lab or replay a recorded run:

```bash
make emulate-validate
python purple/runner/run_emulation.py --execute --alerts /path/to/alerts.json
python purple/runner/run_emulation.py \
  --observations purple/emulation/lab-observations.json
```

The runner checks that the referenced rule actually carries the expected
technique, so a plan cannot claim coverage a rule does not provide.

## 6. Measure

```bash
make metrics
```

Produces `metrics/out/report.md` and `metrics/out/metrics.json`: coverage, rule
precision and recall from fixtures, per-rule precision, recall and
false-positive rate on the held-out set (with 95% Wilson intervals),
false-positive rate against the benign baseline, and emulation detection rate
and MTTD. The held-out set is never used to tune a rule; see
`metrics/heldout/README.md`.

Performance is measured separately:

```bash
make perf        # decoder throughput/p99 and offline replay
make perf-check  # validate the committed evidence structure
```

The numbers are hardware-specific; see `docs/PERFORMANCE.md`.

## 7. Operate

Every rule has an entry in `metadata/detection-catalog.yaml` with an owner,
severity, data source, expected volume, runbook and lifecycle status. A rule
without an entry, or a `stable` rule without a runbook and observed attack or benign volume,
fails `make health-check`.

The health report joins the catalogue to the lab analysis and flags stale
volume, missing owners, missing runbooks and rules that have never been
validated. It is generated, not hand-written:

```bash
make health
make health-check
```

The output is `deploy/evidence/health/report.md`. Runbooks live under
`docs/runbooks/`.

## Updating the ATT&CK catalog

```bash
curl -sSL -o /tmp/ics-attack.json \
  https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/ics-attack/ics-attack.json
python scripts/build_attack_catalog.py --stix /tmp/ics-attack.json
```

Review the diff: a technique that moved or was deprecated will surface as a
failing tag check, which is the point.

## Promotion to stable

`stable` is an operating claim, not a confidence label. A rule is promoted only
when all of the following are true:

1. **Owner and runbook.** A named operational owner and a runbook under
   `docs/runbooks/` with triage, false positives, containment, safety and
   evidence-preservation steps.
2. **Positive proof.** At least one positive test case and one near-miss
   negative case for the rule that ships.
3. **Observed attack volume.** An `expected_volume` block from a recorded
   attack replay, or an explicit decision that the rule is only validated
   against live benign input.
4. **Observed benign input.** A `benign_volume` block from a capture that
   contains the rule's logsource, with the number of alerts shown. A rule with
   no benign input is not stable; a zero that was never exercised is not proof.
5. **Recent validation.** `last_validated` is within the health window and the
   evidence that number refers to is committed.

The health report counts stable rules with attack volume and with benign input
separately, so a promotion cannot hide a missing half. A rule that has a
runbook but no benign capture stays experimental.

## Health signals

Some Sigma rules are operational controls, not adversary detections:
`ot_detection_service_down` reports a dead producer and
`ot_plc_logic_tampered` reports a PLC program hash mismatch. They are valuable,
but counting them as detections inflates coverage. The catalogue marks them
with `signal_class: health`; the health report counts them separately, and
their runbooks describe the health response rather than an intrusion
investigation. They can still be `critical` and still page, because a blind
sensor is a critical control failure.

## Review checklist

- [ ] Rule has complete metadata and a known ICS technique tag.
- [ ] Stable promotion has a runbook, positive proof, observed volume and benign input (or a written exception).
- [ ] Sidecar has at least one positive and one negative case.
- [ ] `make check` passes (including deployment-bundle drift).
- [ ] Backend conversion succeeds for every target.
- [ ] `make deploy` run so `deploy/` and its manifest match the rule.
- [ ] For a native rule, `make suricata-check` refreshed `deploy/evidence/`.
- [ ] For a Sigma rule, `make loki-check` refreshed `deploy/evidence/loki/`.
- [ ] Emulation plan updated if the technique is newly covered.
- [ ] Metrics regenerated and committed in the pull request description.
