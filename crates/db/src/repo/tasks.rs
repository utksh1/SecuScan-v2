//! Tasks: lifecycle persistence.

use super::workspaces::WorkspaceScope;
use crate::models::TaskRow;
use crate::{new_id, now, DbError, DbResult};
use secuscan_core::models::TaskStatus;
use sqlx::SqlitePool;

/// Payload for creating a task row (status starts `queued`).
pub struct NewTask<'a> {
    pub user_id: &'a str,
    pub plugin_id: &'a str,
    pub plugin_name: &'a str,
    pub target: Option<&'a str>,
    pub inputs_json: &'a str,
    pub options_json: &'a str,
    pub workflow_run_id: Option<&'a str>,
    pub workspace_id: Option<&'a str>,
    /// Recurring schedule that auto-launched this task, if any.
    pub schedule_id: Option<&'a str>,
    /// Auth profile the executor injects (cookies/headers). Must be set at
    /// INSERT time: the executor (or a polling worker) may read the row
    /// immediately, so a follow-up UPDATE would race and be lost.
    pub auth_profile_id: Option<&'a str>,
    /// Per-scan OOB correlation marker (same INSERT-time requirement).
    pub oob_marker: Option<&'a str>,
    /// VPN profile that guaranteed this task's route, if any.
    pub vpn_profile_id: Option<&'a str>,
}

pub async fn create(pool: &SqlitePool, t: NewTask<'_>) -> DbResult<TaskRow> {
    let row = TaskRow {
        id: new_id(),
        user_id: t.user_id.to_string(),
        plugin_id: t.plugin_id.to_string(),
        plugin_name: t.plugin_name.to_string(),
        target: t.target.map(str::to_string),
        status: TaskStatus::Queued.label().to_string(),
        inputs_json: t.inputs_json.to_string(),
        options_json: t.options_json.to_string(),
        exit_code: None,
        error: None,
        stats_json: None,
        output: None,
        output_truncated: false,
        workflow_run_id: t.workflow_run_id.map(str::to_string),
        workspace_id: t.workspace_id.map(str::to_string),
        schedule_id: t.schedule_id.map(str::to_string),
        robot_run_id: None,
        auth_profile_id: t.auth_profile_id.map(str::to_string),
        oob_marker: t.oob_marker.map(str::to_string),
        status_detail: None,
        claimed_by: None,
        claimed_at: None,
        sniper_run_id: None,
        vpn_profile_id: t.vpn_profile_id.map(str::to_string),
        created_at: now(),
        started_at: None,
        finished_at: None,
    };
    sqlx::query(
        "INSERT INTO tasks (id, user_id, plugin_id, plugin_name, target, status, inputs_json, \
         options_json, output_truncated, workflow_run_id, workspace_id, schedule_id, created_at, \
         auth_profile_id, oob_marker, vpn_profile_id) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
    )
    .bind(&row.id)
    .bind(&row.user_id)
    .bind(&row.plugin_id)
    .bind(&row.plugin_name)
    .bind(&row.target)
    .bind(&row.status)
    .bind(&row.inputs_json)
    .bind(&row.options_json)
    .bind(&row.workflow_run_id)
    .bind(&row.workspace_id)
    .bind(&row.schedule_id)
    .bind(&row.created_at)
    .bind(&row.auth_profile_id)
    .bind(&row.oob_marker)
    .bind(&row.vpn_profile_id)
    .execute(pool)
    .await?;
    Ok(row)
}

pub async fn get(pool: &SqlitePool, id: &str) -> DbResult<TaskRow> {
    sqlx::query_as::<_, TaskRow>("SELECT * FROM tasks WHERE id = ?1")
        .bind(id)
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| DbError::NotFound(format!("task {id}")))
}

/// Full task row including raw output (used by detail endpoint).
pub async fn get_with_output(pool: &SqlitePool, id: &str) -> DbResult<TaskRow> {
    get(pool, id).await
}

#[derive(Debug, Default)]
pub struct TaskListFilters {
    pub user_id: Option<String>,
    pub status: Option<String>,
    pub plugin_id: Option<String>,
    pub workflow_run_id: Option<String>,
    pub search: Option<String>,
    pub workspace: WorkspaceScope,
    pub limit: i64,
    pub offset: i64,
}

/// List tasks without the heavy `output` column.
pub async fn list(pool: &SqlitePool, f: &TaskListFilters) -> DbResult<Vec<TaskRow>> {
    let limit = if f.limit <= 0 { 50 } else { f.limit.min(500) };
    let offset = f.offset.max(0);
    let mut n = 5usize; // ?1..?5 are bound above
    let (ws_clause, ws_bind) = f.workspace.clause("workspace_id", &mut n);
    n += 1;
    let p_lim = format!("?{n}");
    n += 1;
    let p_off = format!("?{n}");
    let sql = format!(
        "SELECT id, user_id, plugin_id, plugin_name, target, status, inputs_json, options_json, \
         exit_code, error, stats_json, NULL AS output, output_truncated, workflow_run_id, \
         workspace_id, schedule_id, robot_run_id, auth_profile_id, oob_marker, sniper_run_id, vpn_profile_id, created_at, started_at, finished_at, status_detail, claimed_by, claimed_at \
         FROM tasks \
         WHERE (?1 IS NULL
           OR (workspace_id IS NULL AND user_id = ?1)
           OR EXISTS (SELECT 1 FROM workspaces w WHERE w.id = workspace_id
             AND ((w.access_mode = 'shared' AND user_id = ?1)
               OR (w.access_mode = 'private'
                 AND (w.created_by = ?1 OR EXISTS (
                   SELECT 1 FROM workspace_members wm
                   WHERE wm.workspace_id = w.id AND wm.user_id = ?1)))))) \
           AND (?2 IS NULL OR status = ?2) \
           AND (?3 IS NULL OR plugin_id = ?3) \
           AND (?4 IS NULL OR workflow_run_id = ?4) \
           AND (?5 IS NULL OR target LIKE '%' || ?5 || '%' OR plugin_name LIKE '%' || ?5 || '%') \
           {ws_clause} \
         ORDER BY created_at DESC LIMIT {p_lim} OFFSET {p_off}"
    );
    let mut q = sqlx::query_as::<_, TaskRow>(sqlx::AssertSqlSafe(sql.as_str()))
        .bind(&f.user_id)
        .bind(&f.status)
        .bind(&f.plugin_id)
        .bind(&f.workflow_run_id)
        .bind(&f.search);
    // Bind order must match placeholder order: the workspace clause comes
    // before LIMIT/OFFSET in the SQL text.
    if let Some(id) = ws_bind {
        q = q.bind(id);
    }
    q = q.bind(limit).bind(offset);
    q.fetch_all(pool).await.map_err(Into::into)
}

pub async fn count(pool: &SqlitePool, f: &TaskListFilters) -> DbResult<i64> {
    let mut n = 5usize;
    let (ws_clause, ws_bind) = f.workspace.clause("workspace_id", &mut n);
    let sql = format!(
        "SELECT COUNT(*) FROM tasks \
         WHERE (?1 IS NULL
           OR (workspace_id IS NULL AND user_id = ?1)
           OR EXISTS (SELECT 1 FROM workspaces w WHERE w.id = workspace_id
             AND ((w.access_mode = 'shared' AND user_id = ?1)
               OR (w.access_mode = 'private'
                 AND (w.created_by = ?1 OR EXISTS (
                   SELECT 1 FROM workspace_members wm
                   WHERE wm.workspace_id = w.id AND wm.user_id = ?1)))))) \
           AND (?2 IS NULL OR status = ?2) \
           AND (?3 IS NULL OR plugin_id = ?3) \
           AND (?4 IS NULL OR workflow_run_id = ?4) \
           AND (?5 IS NULL OR target LIKE '%' || ?5 || '%' OR plugin_name LIKE '%' || ?5 || '%') \
           {ws_clause}"
    );
    let mut q = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(sql.as_str()))
        .bind(&f.user_id)
        .bind(&f.status)
        .bind(&f.plugin_id)
        .bind(&f.workflow_run_id)
        .bind(&f.search);
    if let Some(id) = ws_bind {
        q = q.bind(id);
    }
    q.fetch_one(pool).await.map_err(Into::into)
}

pub async fn mark_running(pool: &SqlitePool, id: &str) -> DbResult<()> {
    let res = sqlx::query("UPDATE tasks SET status = 'running', started_at = ?1 WHERE id = ?2")
        .bind(now())
        .bind(id)
        .execute(pool)
        .await?;
    if res.rows_affected() == 0 {
        return Err(DbError::NotFound(format!("task {id}")));
    }
    Ok(())
}

pub struct FinishTask<'a> {
    pub status: TaskStatus,
    pub exit_code: Option<i64>,
    pub error: Option<&'a str>,
    pub stats_json: &'a str,
    pub output: &'a str,
    pub output_truncated: bool,
    /// Sprint 2.2 (#25): precise terminal reason (timed_out | auth_failed |
    /// max_scan_time_reached | ...); None for plain outcomes.
    pub status_detail: Option<&'a str>,
}

/// Complete task outcome payload for atomic terminal status + findings/dedup
/// persistence inside a single `BEGIN IMMEDIATE` transaction.
pub struct TaskOutcome<'a> {
    pub finish: FinishTask<'a>,
    pub plugin_id: &'a str,
    pub plugin_version: Option<&'a str>,
    pub workspace_id: Option<&'a str>,
    pub target: Option<&'a str>,
    pub findings: &'a [secuscan_core::models::Finding],
}

async fn finish_row_tx(
    conn: &mut sqlx::SqliteConnection,
    id: &str,
    f: &FinishTask<'_>,
) -> DbResult<u64> {
    let res = sqlx::query(
        "UPDATE tasks SET status = ?1, exit_code = ?2, error = ?3, stats_json = ?4, \
         output = ?5, output_truncated = ?6, finished_at = ?7, status_detail = ?8 WHERE id = ?9",
    )
    .bind(f.status.label())
    .bind(f.exit_code)
    .bind(f.error)
    .bind(f.stats_json)
    .bind(f.output)
    .bind(f.output_truncated)
    .bind(now())
    .bind(f.status_detail)
    .bind(id)
    .execute(&mut *conn)
    .await?;
    Ok(res.rows_affected())
}

pub async fn finish(pool: &SqlitePool, id: &str, f: FinishTask<'_>) -> DbResult<()> {
    let mut conn = pool.acquire().await?;
    if finish_row_tx(&mut conn, id, &f).await? == 0 {
        return Err(DbError::NotFound(format!("task {id}")));
    }
    Ok(())
}

/// Atomically persist all findings (with FP memory, dedup grouping, and triage
/// inheritance) AND write the terminal task state inside one `BEGIN IMMEDIATE`
/// transaction. On error, rolls back so a task is never left `completed` with
/// missing findings.
pub async fn persist_task_outcome(
    pool: &SqlitePool,
    id: &str,
    outcome: TaskOutcome<'_>,
) -> DbResult<Vec<String>> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let rows = match finish_row_tx(&mut tx, id, &outcome.finish).await {
        Ok(r) => r,
        Err(e) => {
            let _ = tx.rollback().await;
            return Err(e);
        }
    };
    if rows == 0 {
        let _ = tx.rollback().await;
        return Err(DbError::NotFound(format!("task {id}")));
    }
    let ids = match super::findings::insert_with_dedup_tx(
        &mut tx,
        id,
        outcome.workspace_id,
        outcome.target,
        outcome.plugin_id,
        outcome.plugin_version,
        outcome.findings,
    )
    .await
    {
        Ok(ids) => ids,
        Err(e) => {
            let _ = tx.rollback().await;
            return Err(e);
        }
    };
    tx.commit().await?;
    Ok(ids)
}

/// Mark any queued/running rows as failed — called at server startup so
/// tasks orphaned by a restart do not stay "running" forever.
/// Sprint 4 (#34): atomically claim one unclaimed queued task for a worker.
/// The BEGIN IMMEDIATE transaction serializes claims across worker
/// processes sharing the SQLite file — two workers can never claim the same
/// task. Returns None when no claimable task exists.
pub async fn claim_next(pool: &SqlitePool, worker_id: &str) -> DbResult<Option<TaskRow>> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let row: Option<TaskRow> = sqlx::query_as::<_, TaskRow>(
        "SELECT * FROM tasks WHERE status = 'queued' AND claimed_by IS NULL \
         ORDER BY created_at ASC LIMIT 1",
    )
    .fetch_optional(&mut *tx)
    .await?;
    let Some(task) = row else {
        tx.commit().await?;
        return Ok(None);
    };
    sqlx::query("UPDATE tasks SET claimed_by = ?1, claimed_at = ?2 WHERE id = ?3")
        .bind(worker_id)
        .bind(now())
        .bind(&task.id)
        .execute(&mut *tx)
        .await?;
    // Re-read inside the transaction — reading on the pool before commit
    // would see the pre-claim snapshot.
    let updated: Option<TaskRow> =
        sqlx::query_as::<_, TaskRow>("SELECT * FROM tasks WHERE id = ?1")
            .bind(&task.id)
            .fetch_optional(&mut *tx)
            .await?;
    tx.commit().await?;
    Ok(updated)
}

/// Release a claim (worker decided not to run it, or crashed before start).
pub async fn release_claim(pool: &SqlitePool, id: &str, worker_id: &str) -> DbResult<()> {
    sqlx::query(
        "UPDATE tasks SET claimed_by = NULL, claimed_at = NULL \
         WHERE id = ?1 AND claimed_by = ?2 AND status = 'queued'",
    )
    .bind(id)
    .bind(worker_id)
    .execute(pool)
    .await?;
    Ok(())
}

/// Sprint 4 (#34): release claims held by workers whose heartbeat has
/// lapsed — their tasks become claimable again. Returns released task ids.
pub async fn release_stale_claims(
    pool: &SqlitePool,
    heartbeat_timeout_secs: i64,
) -> DbResult<Vec<String>> {
    let cutoff = (chrono::Utc::now() - chrono::Duration::seconds(heartbeat_timeout_secs))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    // A dead worker's claims are stale regardless of when the claim was
    // made — the worker can never finish them. The heartbeat is the signal.
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT t.id FROM tasks t JOIN workers w ON t.claimed_by = w.id \
         WHERE t.status = 'queued' AND w.last_heartbeat < ?1",
    )
    .bind(&cutoff)
    .fetch_all(pool)
    .await?;
    for id in &rows {
        sqlx::query("UPDATE tasks SET claimed_by = NULL, claimed_at = NULL WHERE id = ?1")
            .bind(id)
            .execute(pool)
            .await?;
    }
    Ok(rows)
}

/// Worker: move a task it holds from queued to running. Returns false when
/// the claim was released/reassigned or the task was cancelled meanwhile -
/// the caller must then NOT execute it (otherwise a reclaimed task runs on
/// two workers at once).
pub async fn mark_running_claimed(pool: &SqlitePool, id: &str, worker_id: &str) -> DbResult<bool> {
    let res = sqlx::query(
        "UPDATE tasks SET status = 'running', started_at = ?1 \
         WHERE id = ?2 AND claimed_by = ?3 AND status = 'queued'",
    )
    .bind(now())
    .bind(id)
    .bind(worker_id)
    .execute(pool)
    .await?;
    Ok(res.rows_affected() == 1)
}

async fn finish_claimed_row_tx(
    conn: &mut sqlx::SqliteConnection,
    id: &str,
    worker_id: &str,
    f: &FinishTask<'_>,
) -> DbResult<u64> {
    let res = sqlx::query(
        "UPDATE tasks SET \
           status = CASE WHEN status = 'cancelled' THEN 'cancelled' ELSE ?1 END, \
           exit_code = ?2, error = ?3, stats_json = ?4, output = ?5, \
           output_truncated = ?6, finished_at = ?7, status_detail = ?8 \
         WHERE id = ?9 AND claimed_by = ?10 AND status IN ('running', 'cancelled')",
    )
    .bind(f.status.label())
    .bind(f.exit_code)
    .bind(f.error)
    .bind(f.stats_json)
    .bind(f.output)
    .bind(f.output_truncated)
    .bind(now())
    .bind(f.status_detail)
    .bind(id)
    .bind(worker_id)
    .execute(&mut *conn)
    .await?;
    Ok(res.rows_affected())
}

/// Worker: write the terminal state of a task it holds. A task cancelled
/// through the API meanwhile is still finalized by its holder (so partial
/// output lands) but stays `cancelled`. Returns false when the caller no
/// longer holds the claim.
pub async fn finish_claimed(
    pool: &SqlitePool,
    id: &str,
    worker_id: &str,
    f: FinishTask<'_>,
) -> DbResult<bool> {
    let mut conn = pool.acquire().await?;
    Ok(finish_claimed_row_tx(&mut conn, id, worker_id, &f).await? == 1)
}

/// Worker: atomically persist terminal task state (keeping `'cancelled'` sticky
/// and verifying the worker still holds `claimed_by`) together with all
/// findings, FP memory, dedup groups, and inherited triage inside one
/// `BEGIN IMMEDIATE` transaction. If the claim was lost (`rows_affected == 0`),
/// rolls back and returns `Ok(false)` so orphaned findings are never committed.
pub async fn persist_claimed_task_outcome(
    pool: &SqlitePool,
    id: &str,
    worker_id: &str,
    outcome: TaskOutcome<'_>,
) -> DbResult<bool> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let rows = match finish_claimed_row_tx(&mut tx, id, worker_id, &outcome.finish).await {
        Ok(r) => r,
        Err(e) => {
            let _ = tx.rollback().await;
            return Err(e);
        }
    };
    if rows == 0 {
        tx.rollback().await?;
        return Ok(false);
    }
    if let Err(e) = super::findings::insert_with_dedup_tx(
        &mut tx,
        id,
        outcome.workspace_id,
        outcome.target,
        outcome.plugin_id,
        outcome.plugin_version,
        outcome.findings,
    )
    .await
    {
        let _ = tx.rollback().await;
        return Err(e);
    }
    tx.commit().await?;
    Ok(true)
}

/// Cancel a task that is not executing in this process (queued, or held by
/// an external worker, which observes the status change and stops).
/// Returns false when the task is already terminal.
pub async fn cancel_in_db(pool: &SqlitePool, id: &str) -> DbResult<bool> {
    let res = sqlx::query(
        "UPDATE tasks SET status = 'cancelled', status_detail = 'cancelled', finished_at = ?1 \
         WHERE id = ?2 AND status IN ('queued', 'running')",
    )
    .bind(now())
    .bind(id)
    .execute(pool)
    .await?;
    Ok(res.rows_affected() == 1)
}

/// Workers-mode counterpart of [`fail_orphans`]: queued tasks are waiting
/// for workers and tasks running on live workers are healthy - keep both.
/// Fail only `running` tasks with no live holder (heartbeat older than
/// `heartbeat_timeout_secs`, or no holder at all). Safe to call
/// periodically.
pub async fn fail_orphans_workers_mode(
    pool: &SqlitePool,
    reason: &str,
    heartbeat_timeout_secs: i64,
) -> DbResult<u64> {
    let cutoff = (chrono::Utc::now() - chrono::Duration::seconds(heartbeat_timeout_secs))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let res = sqlx::query(
        "UPDATE tasks SET status = 'failed', error = ?1, finished_at = ?2 \
         WHERE status = 'running' AND (claimed_by IS NULL OR claimed_by NOT IN \
           (SELECT id FROM workers WHERE last_heartbeat >= ?3))",
    )
    .bind(reason)
    .bind(now())
    .bind(&cutoff)
    .execute(pool)
    .await?;
    Ok(res.rows_affected())
}

pub async fn fail_orphans(pool: &SqlitePool, reason: &str) -> DbResult<u64> {
    let res = sqlx::query(
        "UPDATE tasks SET status = 'failed', error = ?1, finished_at = ?2 \
         WHERE status IN ('queued', 'running')",
    )
    .bind(reason)
    .bind(now())
    .execute(pool)
    .await?;
    Ok(res.rows_affected())
}

pub async fn delete(pool: &SqlitePool, id: &str) -> DbResult<bool> {
    let res = sqlx::query("DELETE FROM tasks WHERE id = ?1")
        .bind(id)
        .execute(pool)
        .await?;
    Ok(res.rows_affected() > 0)
}

/// Recent tasks for the dashboard (no output column).
pub async fn recent(
    pool: &SqlitePool,
    user_id: Option<&str>,
    limit: i64,
) -> DbResult<Vec<TaskRow>> {
    recent_scoped(pool, user_id, &WorkspaceScope::All, limit).await
}

/// Recent tasks with an additional workspace scope (dashboard).
pub async fn recent_scoped(
    pool: &SqlitePool,
    user_id: Option<&str>,
    workspace: &WorkspaceScope,
    limit: i64,
) -> DbResult<Vec<TaskRow>> {
    let mut n = 1usize; // ?1 = user_id
    let (ws_clause, ws_bind) = workspace.clause("workspace_id", &mut n);
    n += 1;
    let p_lim = format!("?{n}");
    let sql = format!(
        "SELECT id, user_id, plugin_id, plugin_name, target, status, inputs_json, options_json, \
         exit_code, error, stats_json, NULL AS output, output_truncated, workflow_run_id, \
         workspace_id, schedule_id, robot_run_id, auth_profile_id, oob_marker, sniper_run_id, vpn_profile_id, \
         created_at, started_at, finished_at, status_detail, claimed_by, claimed_at \
         FROM tasks WHERE (?1 IS NULL OR
           (user_id = ?1 AND (workspace_id IS NULL OR EXISTS (
             SELECT 1 FROM workspaces w WHERE w.id = workspace_id
               AND (w.access_mode = 'shared' OR w.created_by = ?1 OR EXISTS (
                 SELECT 1 FROM workspace_members wm
                 WHERE wm.workspace_id = w.id AND wm.user_id = ?1))
           )))) \
         {ws_clause} \
         ORDER BY created_at DESC LIMIT {p_lim}"
    );
    let mut q = sqlx::query_as::<_, TaskRow>(sqlx::AssertSqlSafe(sql.as_str())).bind(user_id);
    if let Some(id) = ws_bind {
        q = q.bind(id);
    }
    q = q.bind(limit.clamp(1, 50));
    q.fetch_all(pool).await.map_err(Into::into)
}

/// Live in-memory raw-output update for running tasks (so the UI can show
/// partial output before completion).
pub async fn update_output(
    pool: &SqlitePool,
    id: &str,
    output: &str,
    truncated: bool,
) -> DbResult<()> {
    sqlx::query("UPDATE tasks SET output = ?1, output_truncated = ?2 WHERE id = ?3")
        .bind(output)
        .bind(truncated)
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Automatic diff baseline: the latest *other* completed run of the same
/// plugin, target, and *workspace* as the reference task. The actor must
/// currently be authorized to see that workspace; Personal and legacy-shared
/// tasks additionally retain per-user visibility. NULL targets/workspaces
/// match via `IS`. Admins may inspect any baseline in the selected scope.
pub async fn find_previous_run(
    pool: &SqlitePool,
    user_id: Option<&str>,
    plugin_id: &str,
    target: Option<&str>,
    before_created_at: &str,
    exclude_id: &str,
    workspace_id: Option<&str>,
) -> DbResult<Option<TaskRow>> {
    sqlx::query_as::<_, TaskRow>(
        "SELECT id, user_id, plugin_id, plugin_name, target, status, inputs_json, options_json, \
         exit_code, error, stats_json, NULL AS output, output_truncated, workflow_run_id, \
         workspace_id, schedule_id, robot_run_id, auth_profile_id, oob_marker, sniper_run_id, vpn_profile_id, created_at, started_at, finished_at, status_detail, claimed_by, claimed_at \
         FROM tasks t \
         WHERE t.plugin_id = ?1 AND t.target IS ?2 AND t.status = 'completed' \
           AND t.id != ?3 AND t.created_at <= ?4 AND t.workspace_id IS ?6 \
           AND (?5 IS NULL OR
             (t.workspace_id IS NULL AND t.user_id = ?5)
             OR EXISTS (SELECT 1 FROM workspaces w WHERE w.id = t.workspace_id
               AND ((w.access_mode = 'shared' AND t.user_id = ?5)
                 OR (w.access_mode = 'private'
                   AND (w.created_by = ?5 OR EXISTS (
                     SELECT 1 FROM workspace_members wm
                     WHERE wm.workspace_id = w.id AND wm.user_id = ?5)))))) \
         ORDER BY t.created_at DESC LIMIT 1",
    )
    .bind(plugin_id)
    .bind(target)
    .bind(exclude_id)
    .bind(before_created_at)
    .bind(user_id)
    .bind(workspace_id)
    .fetch_optional(pool)
    .await
    .map_err(Into::into)
}

/// Run history for one schedule (newest first), without the output column.
pub async fn list_for_schedule(
    pool: &SqlitePool,
    schedule_id: &str,
    limit: i64,
) -> DbResult<Vec<TaskRow>> {
    sqlx::query_as::<_, TaskRow>(
        "SELECT id, user_id, plugin_id, plugin_name, target, status, inputs_json, options_json, \
         exit_code, error, stats_json, NULL AS output, output_truncated, workflow_run_id, \
         workspace_id, schedule_id, robot_run_id, auth_profile_id, oob_marker, sniper_run_id, vpn_profile_id, created_at, started_at, finished_at, status_detail, claimed_by, claimed_at \
         FROM tasks WHERE schedule_id = ?1 \
         ORDER BY created_at DESC LIMIT ?2",
    )
    .bind(schedule_id)
    .bind(limit.clamp(1, 200))
    .fetch_all(pool)
    .await
    .map_err(Into::into)
}

/// True while a task launched by this schedule is still queued or running
/// (the scheduler's overlap guard).
pub async fn schedule_has_active_task(pool: &SqlitePool, schedule_id: &str) -> DbResult<bool> {
    let (n,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM tasks \
         WHERE schedule_id = ?1 AND status IN ('queued', 'running')",
    )
    .bind(schedule_id)
    .fetch_one(pool)
    .await?;
    Ok(n > 0)
}
