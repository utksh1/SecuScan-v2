# Issue #38 load test

Run against a disposable local SecuScan instance bound to `127.0.0.1:18192`.
The instance used a temporary database and a temporary copy of the
`port-scanner` manifest. The copy set `max_per_hour = 0` so the scanner's
normal 60-per-hour safety quota did not reject the benchmark, and set
`max_concurrent = 64`. The server task limit was 100 and SQLite pool size was
30. Every scan targeted `127.0.0.1` and probed one local port.

Command:

```sh
node scripts/load_test.mjs --server http://127.0.0.1:18192 \
  --concurrency 100 --tasks 100 --timeout-ms 180000 \
  --output result-100.json
```

Result on 2026-12-25:

| Tasks | Requested concurrency | Completed | Failed | Wall time | Throughput | p50 | p95 |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 100 | 100 | 100 | 0 | 1.24 s | 80.65/s | 609 ms | 726 ms |

The first run with the stock manifest completed 60 and rejected 40 at the
configured hourly quota. The harness now reports failure reasons so admission
limits are distinguishable from task loss or worker failures. The successful
run used a disposable manifest override; production safety quotas were not
changed.
