-- Immutable actor-attributed history for analyst decisions.
CREATE TABLE IF NOT EXISTS finding_change_audit (
    id TEXT PRIMARY KEY NOT NULL,
    finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    actor_id TEXT NOT NULL,
    action TEXT NOT NULL,
    old_value_json TEXT NOT NULL,
    new_value_json TEXT NOT NULL,
    reason TEXT,
    changed_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_finding_change_audit_finding
    ON finding_change_audit(finding_id, changed_at, id);
