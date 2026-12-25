-- #37: allow reports built from an explicit Findings-page selection.
ALTER TABLE report_jobs ADD COLUMN finding_ids_json TEXT NOT NULL DEFAULT '[]';
