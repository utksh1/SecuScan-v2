//! Task events, settings, policy audit log, plugin states, dashboard.

use crate::models::{DashboardSummary, PolicyAuditRow, TaskEventRow};
use crate::{now, DbResult};
use secuscan_core::policy::PolicyAuditEntry;
use sqlx::SqlitePool;

// --- task events -----------------------------------------------------------

/// Hard cap on persisted events per task; shared between API manager and
/// out-of-process worker so retention is identical in both execution modes.
pub const MAX_PERSISTED_EVENTS_PER_TASK: usize = 10_000;

/// An event to persist: `level` is the event tag, `payload` the full JSON.
pub struct NewTaskEvent<'a> {
    pub task_id: &'a str,
    pub ts: &'a str,
    pub level: &'a str,
    pub payload_json: &'a str,
}

/// Sequenced event to persist (`seq` is 1-based per task; `None` for synthetic
/// cap markers or legacy rows).
pub struct NewTaskEventSeq<'a> {
    pub task_id: &'a str,
    pub ts: &'a str,
    pub level: &'a str,
    pub payload_json: &'a str,
    pub seq: Option<i64>,
}

pub async fn insert_events(pool: &SqlitePool, events: &[NewTaskEvent<'_>]) -> DbResult<()> {
    let mut tx = pool.begin().await?;
    for e in events {
        sqlx::query(
            "INSERT INTO task_events (task_id, ts, level, payload_json) VALUES (?1, ?2, ?3, ?4)",
        )
        .bind(e.task_id)
        .bind(e.ts)
        .bind(e.level)
        .bind(e.payload_json)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Insert a single sequenced task event and return its DB row id.
pub async fn insert_event_seq(pool: &SqlitePool, event: &NewTaskEventSeq<'_>) -> DbResult<i64> {
    let res = sqlx::query(
        "INSERT INTO task_events (task_id, ts, level, payload_json, seq) VALUES (?1, ?2, ?3, ?4, ?5)",
    )
    .bind(event.task_id)
    .bind(event.ts)
    .bind(event.level)
    .bind(event.payload_json)
    .bind(event.seq)
    .execute(pool)
    .await?;
    Ok(res.last_insert_rowid())
}

/// Insert a batch of sequenced task events in one transaction and return their
/// DB row ids in insertion order.
pub async fn insert_events_seq(
    pool: &SqlitePool,
    events: &[NewTaskEventSeq<'_>],
) -> DbResult<Vec<i64>> {
    if events.is_empty() {
        return Ok(Vec::new());
    }
    let mut tx = pool.begin().await?;
    let mut ids = Vec::with_capacity(events.len());
    for e in events {
        let res = sqlx::query(
            "INSERT INTO task_events (task_id, ts, level, payload_json, seq) VALUES (?1, ?2, ?3, ?4, ?5)",
        )
        .bind(e.task_id)
        .bind(e.ts)
        .bind(e.level)
        .bind(e.payload_json)
        .bind(e.seq)
        .execute(&mut *tx)
        .await?;
        ids.push(res.last_insert_rowid());
    }
    tx.commit().await?;
    Ok(ids)
}

pub async fn list_events(
    pool: &SqlitePool,
    task_id: &str,
    after_id: i64,
    limit: i64,
) -> DbResult<Vec<TaskEventRow>> {
    sqlx::query_as::<_, TaskEventRow>(
        "SELECT * FROM task_events WHERE task_id = ?1 AND id > ?2 ORDER BY id ASC LIMIT ?3",
    )
    .bind(task_id)
    .bind(after_id)
    .bind(limit.clamp(1, 2000))
    .fetch_all(pool)
    .await
    .map_err(Into::into)
}

/// Return the highest persisted sequence number at or before `max_id` for a task
/// (used by SSE `?after=` reconnects when replay returns 0 rows).
pub async fn last_persisted_seq_at_or_before(
    pool: &SqlitePool,
    task_id: &str,
    max_id: i64,
) -> DbResult<Option<i64>> {
    sqlx::query_scalar::<_, Option<i64>>(
        "SELECT seq FROM task_events WHERE task_id = ?1 AND id <= ?2 AND seq IS NOT NULL ORDER BY id DESC LIMIT 1",
    )
    .bind(task_id)
    .bind(max_id)
    .fetch_optional(pool)
    .await
    .map(|opt| opt.flatten())
    .map_err(Into::into)
}

pub async fn count_events(pool: &SqlitePool, task_id: &str) -> DbResult<i64> {
    sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM task_events WHERE task_id = ?1")
        .bind(task_id)
        .fetch_one(pool)
        .await
        .map_err(Into::into)
}

// --- settings (typed accessors) ---------------------------------------------

pub async fn get_setting_json(pool: &SqlitePool, key: &str) -> DbResult<Option<serde_json::Value>> {
    let row: Option<String> = sqlx::query_scalar("SELECT value_json FROM settings WHERE key = ?1")
        .bind(key)
        .fetch_optional(pool)
        .await?;
    match row {
        Some(s) => Ok(serde_json::from_str(&s).ok()),
        None => Ok(None),
    }
}

pub async fn set_setting_json(
    pool: &SqlitePool,
    key: &str,
    value: &serde_json::Value,
) -> DbResult<()> {
    sqlx::query(
        "INSERT INTO settings (key, value_json) VALUES (?1, ?2) \
         ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json",
    )
    .bind(key)
    .bind(value.to_string())
    .execute(pool)
    .await?;
    Ok(())
}

/// Stored network policy: `{"allow": [...], "deny": [...]}`.
pub async fn get_network_policy(
    pool: &SqlitePool,
) -> DbResult<secuscan_core::policy::NetworkPolicy> {
    let v = get_setting_json(pool, "network_policy").await?;
    Ok(
        serde_json::from_value(v.unwrap_or(serde_json::json!({"allow": [], "deny": []})))
            .unwrap_or_default(),
    )
}

pub async fn set_network_policy(
    pool: &SqlitePool,
    policy: &secuscan_core::policy::NetworkPolicy,
) -> DbResult<()> {
    set_setting_json(
        pool,
        "network_policy",
        &serde_json::json!({"allow": policy.allow, "deny": policy.deny}),
    )
    .await
}

/// Global consent requirement (default true).
pub async fn get_require_consent(pool: &SqlitePool) -> DbResult<bool> {
    let v = get_setting_json(pool, "require_consent").await?;
    Ok(v.and_then(|v| v.as_bool()).unwrap_or(true))
}

pub async fn set_require_consent(pool: &SqlitePool, require: bool) -> DbResult<()> {
    set_setting_json(pool, "require_consent", &serde_json::json!(require)).await
}

// --- policy audit log --------------------------------------------------------

pub async fn insert_policy_audit(pool: &SqlitePool, entry: &PolicyAuditEntry) -> DbResult<()> {
    sqlx::query(
        "INSERT INTO policy_audit (ts, user_id, plugin_id, target, verdict, layer, pattern, reason) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
    )
    .bind(&entry.ts)
    .bind(&entry.user)
    .bind(&entry.plugin_id)
    .bind(&entry.target)
    .bind(&entry.verdict)
    .bind(&entry.layer)
    .bind(&entry.pattern)
    .bind(&entry.reason)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn list_policy_audit(pool: &SqlitePool, limit: i64) -> DbResult<Vec<PolicyAuditRow>> {
    sqlx::query_as::<_, PolicyAuditRow>("SELECT * FROM policy_audit ORDER BY id DESC LIMIT ?1")
        .bind(limit.clamp(1, 500))
        .fetch_all(pool)
        .await
        .map_err(Into::into)
}

// --- plugin states -----------------------------------------------------------

pub async fn enabled_map(pool: &SqlitePool) -> DbResult<std::collections::HashMap<String, bool>> {
    let rows: Vec<(String, bool)> = sqlx::query_as("SELECT plugin_id, enabled FROM plugin_states")
        .fetch_all(pool)
        .await?;
    Ok(rows.into_iter().collect())
}

pub async fn set_plugin_enabled(pool: &SqlitePool, plugin_id: &str, enabled: bool) -> DbResult<()> {
    sqlx::query(
        "INSERT INTO plugin_states (plugin_id, enabled) VALUES (?1, ?2) \
         ON CONFLICT(plugin_id) DO UPDATE SET enabled = excluded.enabled",
    )
    .bind(plugin_id)
    .bind(enabled)
    .execute(pool)
    .await?;
    Ok(())
}

// --- dashboard ----------------------------------------------------------------

/// `user_id` scopes task/finding counters to one user (None = global).
/// `workspace` additionally scopes the counters to one workspace
/// (`WorkspaceScope::All` = no workspace filtering).
///
/// When both a user and a workspace id are present the user binds to `?1`
/// and the workspace to `?2`; with no user the workspace binds to `?1`.
/// The fragments below are chosen accordingly.
/// Sprint 4 (#34): worker fleet registry.
pub async fn register_worker(
    db: &SqlitePool,
    id: &str,
    name: &str,
    tags: &str,
    max_concurrent: i64,
) -> DbResult<()> {
    sqlx::query(
        "INSERT INTO workers (id, name, tags, max_concurrent, claimed_count, last_heartbeat, created_at) \
         VALUES (?1, ?2, ?3, ?4, 0, ?5, ?5) \
         ON CONFLICT(id) DO UPDATE SET name = ?2, tags = ?3, max_concurrent = ?4, last_heartbeat = ?5",
    )
    .bind(id)
    .bind(name)
    .bind(tags)
    .bind(max_concurrent)
    .bind(crate::now())
    .execute(db)
    .await?;
    Ok(())
}

pub async fn heartbeat_worker(db: &SqlitePool, id: &str) -> DbResult<()> {
    sqlx::query("UPDATE workers SET last_heartbeat = ?1 WHERE id = ?2")
        .bind(crate::now())
        .bind(id)
        .execute(db)
        .await?;
    Ok(())
}

pub async fn bump_worker_claims(db: &SqlitePool, id: &str, delta: i64) -> DbResult<()> {
    sqlx::query("UPDATE workers SET claimed_count = claimed_count + ?1 WHERE id = ?2")
        .bind(delta)
        .bind(id)
        .execute(db)
        .await?;
    Ok(())
}

pub async fn list_workers(db: &SqlitePool) -> DbResult<Vec<crate::models::WorkerRow>> {
    sqlx::query_as::<_, crate::models::WorkerRow>("SELECT * FROM workers ORDER BY created_at ASC")
        .fetch_all(db)
        .await
        .map_err(Into::into)
}

pub async fn prune_dead_workers(db: &SqlitePool, timeout_secs: i64) -> DbResult<u64> {
    let cutoff = (chrono::Utc::now() - chrono::Duration::seconds(timeout_secs))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    sqlx::query("DELETE FROM workers WHERE last_heartbeat < ?1")
        .bind(&cutoff)
        .execute(db)
        .await
        .map(|r| r.rows_affected())
        .map_err(Into::into)
}

pub async fn dashboard_summary(
    pool: &SqlitePool,
    user_id: Option<&str>,
    workspace: &super::workspaces::WorkspaceScope,
) -> DbResult<DashboardSummary> {
    let ws_id: Option<&str> = match workspace {
        super::workspaces::WorkspaceScope::Id(id) => Some(id.as_str()),
        _ => None,
    };
    // (tasks-table fragment, findings-join fragment)
    let (ws_tasks, ws_join) = match (workspace, user_id.is_some()) {
        (super::workspaces::WorkspaceScope::All, _) => ("", ""),
        (super::workspaces::WorkspaceScope::Id(_), true) => {
            (" AND workspace_id = ?2", " AND t.workspace_id = ?2")
        }
        (super::workspaces::WorkspaceScope::Id(_), false) => {
            (" AND workspace_id = ?1", " AND t.workspace_id = ?1")
        }
        (super::workspaces::WorkspaceScope::Personal, _) => {
            (" AND workspace_id IS NULL", " AND t.workspace_id IS NULL")
        }
    };

    // Workspace membership is checked inside the aggregate SQL so a
    // revoked private member cannot infer task/finding counts from charts.
    let vis_tasks = " AND (workspace_id IS NULL OR EXISTS (
        SELECT 1 FROM workspaces w WHERE w.id = workspace_id
        AND (w.access_mode = 'shared' OR w.created_by = ?1 OR EXISTS (
            SELECT 1 FROM workspace_members wm
            WHERE wm.workspace_id = w.id AND wm.user_id = ?1))))";
    let vis_findings = " AND (t.workspace_id IS NULL OR EXISTS (
        SELECT 1 FROM workspaces w WHERE w.id = t.workspace_id
        AND (w.access_mode = 'shared' OR w.created_by = ?1 OR EXISTS (
            SELECT 1 FROM workspace_members wm
            WHERE wm.workspace_id = w.id AND wm.user_id = ?1))))";

    // --- task-table counters (workspace column is unaliased) -------------
    let status_sql = match user_id {
        Some(_) => format!(
            "SELECT status, COUNT(*) FROM tasks WHERE user_id = ?1{ws_tasks}{vis_tasks} GROUP BY status"
        ),
        None => format!("SELECT status, COUNT(*) FROM tasks WHERE 1=1{ws_tasks} GROUP BY status"),
    };
    let counts: Vec<(String, i64)> = match (user_id, ws_id) {
        (Some(u), Some(w)) => sqlx::query_as(sqlx::AssertSqlSafe(status_sql.as_str()))
            .bind(u)
            .bind(w),
        (Some(u), None) => sqlx::query_as(sqlx::AssertSqlSafe(status_sql.as_str())).bind(u),
        (None, Some(w)) => sqlx::query_as(sqlx::AssertSqlSafe(status_sql.as_str())).bind(w),
        (None, None) => sqlx::query_as(sqlx::AssertSqlSafe(status_sql.as_str())),
    }
    .fetch_all(pool)
    .await?;

    let total_sql = match user_id {
        Some(_) => format!("SELECT COUNT(*) FROM tasks WHERE user_id = ?1{ws_tasks}{vis_tasks}"),
        None => format!("SELECT COUNT(*) FROM tasks WHERE 1=1{ws_tasks}"),
    };
    let tasks_total: i64 = match (user_id, ws_id) {
        (Some(u), Some(w)) => sqlx::query_scalar(sqlx::AssertSqlSafe(total_sql.as_str()))
            .bind(u)
            .bind(w),
        (Some(u), None) => sqlx::query_scalar(sqlx::AssertSqlSafe(total_sql.as_str())).bind(u),
        (None, Some(w)) => sqlx::query_scalar(sqlx::AssertSqlSafe(total_sql.as_str())).bind(w),
        (None, None) => sqlx::query_scalar(sqlx::AssertSqlSafe(total_sql.as_str())),
    }
    .fetch_one(pool)
    .await?;

    // --- findings counters (join tasks for user + workspace scoping) -----
    let sev_sql = match user_id {
        Some(_) => format!(
            "SELECT f.severity, COUNT(*) FROM findings f \
             JOIN tasks t ON t.id = f.task_id WHERE t.user_id = ?1{ws_join}{vis_findings} GROUP BY f.severity"
        ),
        None => format!(
            "SELECT f.severity, COUNT(*) FROM findings f \
             JOIN tasks t ON t.id = f.task_id WHERE 1=1{ws_join} GROUP BY f.severity"
        ),
    };
    let sev: Vec<(String, i64)> = match (user_id, ws_id) {
        (Some(u), Some(w)) => sqlx::query_as(sqlx::AssertSqlSafe(sev_sql.as_str()))
            .bind(u)
            .bind(w),
        (Some(u), None) => sqlx::query_as(sqlx::AssertSqlSafe(sev_sql.as_str())).bind(u),
        (None, Some(w)) => sqlx::query_as(sqlx::AssertSqlSafe(sev_sql.as_str())).bind(w),
        (None, None) => sqlx::query_as(sqlx::AssertSqlSafe(sev_sql.as_str())),
    }
    .fetch_all(pool)
    .await?;

    let new_sql = match user_id {
        Some(_) => format!(
            "SELECT COUNT(*) FROM findings f JOIN tasks t ON t.id = f.task_id \
             WHERE f.analyst_status = 'new' AND t.user_id = ?1{ws_join}{vis_findings}"
        ),
        None => format!(
            "SELECT COUNT(*) FROM findings f JOIN tasks t ON t.id = f.task_id \
             WHERE f.analyst_status = 'new'{ws_join}"
        ),
    };
    let new_findings: i64 = match (user_id, ws_id) {
        (Some(u), Some(w)) => sqlx::query_scalar(sqlx::AssertSqlSafe(new_sql.as_str()))
            .bind(u)
            .bind(w),
        (Some(u), None) => sqlx::query_scalar(sqlx::AssertSqlSafe(new_sql.as_str())).bind(u),
        (None, Some(w)) => sqlx::query_scalar(sqlx::AssertSqlSafe(new_sql.as_str())).bind(w),
        (None, None) => sqlx::query_scalar(sqlx::AssertSqlSafe(new_sql.as_str())),
    }
    .fetch_one(pool)
    .await?;

    let users_total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(pool)
        .await?;
    let workflows_total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM workflows")
        .fetch_one(pool)
        .await?;

    let mut s = DashboardSummary {
        tasks_total,
        users_total,
        workflows_total,
        findings_new: new_findings,
        ..Default::default()
    };
    for (status, n) in counts {
        match status.as_str() {
            "running" => s.tasks_running = n,
            "queued" => s.tasks_queued = n,
            "completed" => s.tasks_completed = n,
            "failed" => s.tasks_failed = n,
            "cancelled" => s.tasks_cancelled = n,
            _ => {}
        }
    }
    for (severity, n) in sev {
        match severity.as_str() {
            "critical" => s.findings_critical = n,
            "high" => s.findings_high = n,
            "medium" => s.findings_medium = n,
            "low" => s.findings_low = n,
            _ => s.findings_info = n,
        }
    }
    Ok(s)
}

/// Housekeeping: drop expired refresh tokens.
pub async fn cleanup_expired_tokens(pool: &SqlitePool) -> DbResult<u64> {
    super::users::delete_expired_refresh_tokens(pool).await
}

/// Current timestamp (RFC 3339).
pub fn now_ts() -> String {
    now()
}
