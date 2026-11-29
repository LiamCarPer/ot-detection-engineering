# Sustained matcher load

Source: `deploy/evidence/load/corpus.jsonl` (7497 distinct events)

| Target EPS | Processed | Dropped | Achieved EPS | p99 | Max queue |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 4000 | 20000 | 0 (0.000%) | 2822.35 | 2239567.329 µs | 5869 |
| 20000 | 22344 | 77656 (77.656%) | 2814.07 | 3940184.722 µs | 10000 |

The queue is bounded; a target the matcher cannot sustain shows drops,
not an unbounded queue. This is a single-process Python matcher, not a
production sensor or a pcap replay.
