# Issue #37 report aggregation check

The API integration test `aggregate_report_over_50_tasks_finishes_within_30_seconds`
creates 50 completed scan tasks with three deterministic findings each, queues a
JSON aggregate report, and waits for the background job to finish. It measures
the request and rendering path from report queue through terminal status.

Observed on the local integration-test profile on 2026-12-25: the complete
50-task setup and report finished in 6.11 seconds. The report deduplicates the
repeated findings by their stable group/fingerprint identity. CI runs the same
bounded check against each PR.
