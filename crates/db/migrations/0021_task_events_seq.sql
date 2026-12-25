-- Issue #46: per-task monotonic sequence numbers for task_events gap detection.
ALTER TABLE task_events ADD COLUMN seq INTEGER;
