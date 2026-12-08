# Public PCAP portability check

This page records what happens when the repository's detection stack is pointed
at **public, unlabeled OT captures**. It is a portability and parser test, not a
validation set: the captures have no per-packet or per-event ground truth, so
this run cannot produce a false-positive rate. Every match below is a **rule
firing on unlabeled traffic**, not a false positive.

The lab benign-capture report (`docs/BENIGN_CAPTURE.md`) measures the lab's own
traffic, where the asset inventory, approved-writer allowlists and behaviour
baseline are known. A public capture has none of that context. The interesting
question is which rules depend on that context, and whether the parsers accept
real traffic from someone else's network.

## Sources, attribution and license

| Capture | Source | Attribution |
| :-- | :-- | :-- |
| Modbus/TCP poll loop | <https://github.com/automayt/ICS-pcap> (`MODBUS/Modbus/Modbus.pcap`) | automayt ICS-pcap collection |
| 4SICS Geek Lounge, 20 Oct 2015 | <https://www.netresec.com/?page=PCAP4SICS> | 4SICS (now CS3Sthlm), captured and shared by Netresec |

The automayt collection credits the original contributors (including 4SICS and
Netresec) and does not declare a formal SPDX license in its README. The 4SICS
page asks users to credit CS3Sthlm and link back to the Netresec page when the
dataset is redistributed or used in training. Both captures are public
lab/conference traffic, **not plant data** and not a production network. The
repository commits only a bounded sample of each capture for reproducibility;
consult the source URLs for the upstream terms.

The committed samples are:

| Sample | Packets | Bytes | SHA-256 |
| :-- | --: | --: | :-- |
| `deploy/evidence/public-pcap/modbus-public.pcap` | 102 | 8,337 | `9e055a2d15a8e447be131002137341ae5f8f8b91b64576cd2fdbd854e141373e` |
| `deploy/evidence/public-pcap/4sics-sample.pcap` | 50,000 | 5,568,136 | `227eac2e1883206e1474cfcc3cd19b05dd22ef1ece7b9e0b2c458f107d4ba136` |

The 4SICS file is the first 50,000 packets produced by
`editcap -c 50000`; the full 25 MB capture stays external. The two committed
PCAPs total about 5.58 MB.

## Method

1. Record the capture SHA-256, byte count, packet count, duration and protocol
   hierarchy (`tshark -q -z io,phs`).
2. Run the existing `tools/benign_lab_check.py` analysis unchanged: Suricata
   with the repository rules, Zeek with `-C` and the Modbus/DNP3 analyzers, and
   `tshark -Y modbus` for register/quantity decoding. The derived evidence is
   written under `--out`; the lab evidence is never overwritten.
3. Record the ground truth as **unlabeled** and rename the family results to
   "rule firings". The lab inventory, allowlists and baseline are explicitly
   called out as non-transferable.
4. For `--scale`, replay the full capture through the same Suricata image
   reference and ruleset as `tools/suricata_check.py`, with
   `app-layer.protocols.modbus.enabled=yes`,
   `app-layer.protocols.dnp3.enabled=yes` and
   `stream.checksum-validation=no`. Time the wall clock around `docker run` and
   parse `stats.log` for `decoder.pkts`, `flow.mgr.rows_per_sec` and alerts.
5. Write a deterministic `summary.json` and `report.md`; `--check` recomputes
   the capture/sample metadata and fails on drift. No network access is needed
   at run time: the captures are local and the container images must already be
   present. `--scale` fails with a clear message when Docker or the image is
   missing.

## Results

| Capture | Packets | Normalized events | Sigma rule firings | Sigma rules with input | Native alerts |
| :-- | --: | --: | --: | --: | --: |
| Modbus/TCP (2008) | 102 | 103 | **51 / 103** | 10 / 37 | 0 |
| 4SICS S7comm (2015) | 246,137 | 12,444 | 7,130 / 12,444 | 2 / 37 | 0 |

### Modbus/TCP: 51 / 103 firings

The public Modbus capture is a 102-packet poll loop (8,337 bytes, 23.1 s). The
analysis normalizes 103 events: 102 Modbus messages plus one flow event.

- `rules/sigma/ot/ot_modbus_process_state_read.yml` fires on **51** of the 103
  normalized events. It selects process reads from sources outside its
  approved-reader allowlist; the public source is not one of the lab's
  HMI/collector addresses, so every read request in the poll loop matches.
- The stateful rule `Command From A Source Absent From The Asset Inventory`
  fires because the public source address is not in the lab asset inventory.
- The committed behaviour baseline also flags the public pair and source as new
  (102 events). That is a domain shift, not a false-positive rate.

The cause is structural: the approved-reader/writer allowlists and the asset
inventory are lab-specific. A public source cannot be in them. The 51/103
figure is therefore a **portability datum**: the rule still fires
deterministically and the parser still decodes the traffic, but the allowlist
state does not transfer.

### 4SICS: S7comm traffic and Suricata scale

The 4SICS capture is S7comm-heavy: the protocol hierarchy shows **47,463
S7comm frames** inside TPKT/COTP, plus DNS, ARP and discovery traffic. The
offline analysis normalizes 12,444 flow events (Zeek `conn.log`); `tshark` finds
no Modbus in this file, and the repository's offline path does not decode S7
semantics.

- `rules/sigma/ot/ot_flow_industrial_service_reset.yml` fires on **7,130** flow
  events. The conference lab has ordinary TCP resets and refused reconnects,
  which is the behaviour the rule selects. Again: a rule firing on unlabeled
  traffic, not a false positive.
- Native Suricata produced **0 alerts**. Its S7 rules are content matches
  (TPKT/COTP/S7 function-code offsets), because Suricata has no S7comm
  application-layer parser. Legitimate S7 traffic did not match the download,
  upload, stop or write signatures in this capture.

`--scale` replayed the full 246,137-packet capture through Suricata:

| Metric | Value |
| :-- | --: |
| Capture packets | 246,137 |
| `decoder.pkts` | 246,137 |
| `decoder.bytes` | 21,772,866 |
| Replay wall clock (including container startup) | 6.025 s |
| Replay packets/s (wall clock) | 40,849.9 |
| Suricata engine elapsed | 0.471 s |
| `flow.mgr.rows_per_sec` | 6,553 |
| Alerts | 0 |

This is an **offline PCAP replay**, not a live sensor. The wall-clock number is
bounded by container startup and disk read speed, and a single replayed file is
bursty. `flow.mgr.rows_per_sec` is Suricata's flow-table row accounting at the
end of the run, not event throughput. Do not read the 6,553 figure as a 5–10k
EPS capacity result; the repository's live-replay evidence is a separate
measurement.

## What this does and does not show

- **Does:** the parsers accept public traffic, the rules fire deterministically,
  and the rules that depend on lab-specific inventory/allowlist state can be
  identified by name.
- **Does not:** produce a false-positive rate. There is no label set to score
  against, so a firing is not a false positive and a clean file is not a true
  negative rate.
- **Does not:** represent a plant. This is public lab/conference traffic, not
  production process data.
- **Does not:** measure sustained live EPS. The scale record is an offline
  replay that includes container startup.

## Evidence and reproduce

Committed evidence:

- `deploy/evidence/public-pcap/summary.json` — aggregate index
- `deploy/evidence/public-pcap/report.md` — aggregate report
- `deploy/evidence/public-pcap/scale.json`, `scale.md` — 4SICS replay record
- `deploy/evidence/public-pcap/modbus/{summary.json,report.md}`
- `deploy/evidence/public-pcap/4sics/{summary.json,report.md,scale.json,scale.md}`
- `deploy/evidence/public-pcap/ATTRIBUTION.md`

Commands used (captures already downloaded under `/tmp/opencode/phase3`):

```bash
.venv/bin/python tools/public_pcap_check.py \
  --pcap /tmp/opencode/phase3/modbus.pcap \
  --source-url https://github.com/automayt/ICS-pcap \
  --attribution "automayt ICS-pcap collection (MODBUS/Modbus/Modbus.pcap); capture from the public ICS-pcap corpus" \
  --out deploy/evidence/public-pcap/modbus \
  --sample-dest deploy/evidence/public-pcap/modbus-public.pcap

.venv/bin/python tools/public_pcap_check.py \
  --pcap /tmp/opencode/phase3/4sics-151020.pcap \
  --source-url "https://www.netresec.com/?page=PCAP4SICS" \
  --attribution "4SICS Geek Lounge 2015 (now CS3Sthlm), captured and shared by Netresec" \
  --out deploy/evidence/public-pcap/4sics \
  --sample-dest deploy/evidence/public-pcap/4sics-sample.pcap \
  --sample-packets 50000 --scale --label 4sics

.venv/bin/python tools/public_pcap_check.py --aggregate deploy/evidence/public-pcap
```

Verify the committed metadata and samples without Docker:

```bash
.venv/bin/python tools/public_pcap_check.py --check --out deploy/evidence/public-pcap/modbus
.venv/bin/python tools/public_pcap_check.py --check --out deploy/evidence/public-pcap/4sics
.venv/bin/python tools/public_pcap_check.py --check --out deploy/evidence/public-pcap
env -u PYTHONPATH PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 .venv/bin/pytest -q tests/test_public_pcap.py
```

The analysis requires Docker with the Suricata and Zeek images used by the lab
benign run; `--scale` requires Docker with the `jasonish/suricata:latest` image
used by `tools/suricata_check.py`. `--check` uses `tshark` when it is available
to re-derive packet counts and the protocol hierarchy, and otherwise verifies
the SHA-256 digests and recorded shape.
