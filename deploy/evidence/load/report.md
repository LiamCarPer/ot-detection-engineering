# Sustained matcher load

Source: `deploy/evidence/load/corpus.jsonl` (7497 distinct events)

| Target EPS | Processed | Dropped | Achieved EPS | p99 | Max queue |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 4000 | 20000 | 0 (0.000%) | 2383.17 | 3538370.209 µs | 8585 |
| 20000 | 24881 | 75119 (75.119%) | 2355.94 | 5036374.919 µs | 10000 |

The queue is bounded; a target the matcher cannot sustain shows drops,
not an unbounded queue. This is a single-process Python matcher, not a
production sensor or a pcap replay.
