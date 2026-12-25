-- #37: one report job may aggregate findings across several scans.
ALTER TABLE report_jobs ADD COLUMN task_ids_json TEXT NOT NULL DEFAULT '[]';
