CREATE TABLE IF NOT EXISTS engagements (
    id TEXT PRIMARY KEY NOT NULL,
    workspace_id TEXT,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_engagements_workspace ON engagements(workspace_id, created_at);

CREATE TABLE IF NOT EXISTS engagement_tasks (
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    added_at TEXT NOT NULL,
    PRIMARY KEY (engagement_id, task_id)
);
CREATE INDEX IF NOT EXISTS idx_engagement_tasks_task ON engagement_tasks(task_id);

CREATE TABLE IF NOT EXISTS engagement_manual_findings (
    id TEXT PRIMARY KEY NOT NULL,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    remediation TEXT NOT NULL DEFAULT '',
    proof TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_engagement_manual_findings ON engagement_manual_findings(engagement_id, created_at);
