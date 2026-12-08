# Suricata offline replay: 4sics

Capture: `/tmp/opencode/phase3/4sics-151020.pcap`  
SHA-256: `8c6ee02dc26b1b5298a7c9b4dc83cc779bd2a3219d5c5cbc51e3d4d325763bc2`  
Image: `jasonish/suricata:latest`  
Rules: `deploy/suricata/ot-detection.rules`

**Scope:** offline PCAP replay including container startup. This is not
a live sensor measurement and not a 5-10k EPS capacity claim.

| Metric | Value |
| :-- | --: |
| Packets in capture | 246,137 |
| `decoder.pkts` | 246,137 |
| `decoder.bytes` | 21,772,866 |
| Replay wall clock (incl. startup) | 6.025 s |
| Replay packets/s (wall clock) | 40,849.9 |
| Suricata engine elapsed | 0.471 s |
| `flow.mgr.rows_per_sec` | 6,553 |
| Alerts | 0 |

`flow.mgr.rows_per_sec` is flow-table row accounting at end of run, not
event throughput. The wall-clock rate is bounded by disk and container
startup; it is **not** a live 5-10k EPS sensor result.

## Alert signatures

- none

## Caveats

- A single replayed file is bursty: the host writes the whole PCAP through the container as fast as it can read it.
- Wall-clock time includes docker run and container startup.
- The result is a parser/throughput sanity check, not an operational EPS benchmark.
