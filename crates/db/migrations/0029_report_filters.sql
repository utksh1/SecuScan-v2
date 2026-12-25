-- #37: preserve aggregate report filter/grouping choices for background jobs.
ALTER TABLE report_jobs ADD COLUMN filters_json TEXT NOT NULL DEFAULT '{}';
ALTER TABLE report_jobs ADD COLUMN group_by TEXT;
