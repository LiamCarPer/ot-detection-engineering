# Public PCAP portability checks

These runs use public, **unlabeled** lab/conference captures. They are
portability and parser tests, **not** false-positive rates: there is no
ground-truth label set to score against. The lab asset inventory,
approved-writer allowlists and behaviour baseline do not transfer to a
public capture.

| Capture | Packets | Events | Sigma firings | Rules with input | Native alerts |
| :-- | --: | --: | --: | --: | --: |
| `4sics` | 246,137 | 12,444 | 7,130 | 2 / 37 | 0 |
| `modbus` | 102 | 103 | 51 | 10 / 37 | 0 |

## Modbus rule firings

The 2008 public Modbus poll loop produces **51 / 103** Sigma single-event
firings from `ot_modbus_process_state_read.yml`, plus the stateful rule
`Command From A Source Absent From The Asset Inventory`. The public
source is not in the lab asset inventory, so the inventory/allowlist
state does not transfer. This is the expected portability result, not a
false-positive rate.

## S7comm / Suricata scale

The 4SICS S7comm capture replayed 246,137 packets
through Suricata with 0 alerts.
`flow.mgr.rows_per_sec` was 6,553.

This is an **offline PCAP replay**, not a live 5-10k EPS sensor. The
observed wall clock, including container startup, is recorded in the
per-capture `scale.md` and `scale.json`.

## Evidence

- `4sics`: `4sics/summary.json`
- `modbus`: `modbus/summary.json`

The per-capture reports carry the protocol hierarchy, input coverage and
per-rule firings. `docs/PUBLIC_PCAP.md` explains the method and limits.
