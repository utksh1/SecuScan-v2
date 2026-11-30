//! Task orchestration: spawns executions, records events, fans out SSE.

use crate::config::Config;
use secuscan_core::manifest::PluginManifest;
use secuscan_core::models::TaskStatus;
use secuscan_db::models::TaskRow;
use secuscan_db::repo;
use secuscan_exec::events::{EventEnvelope, EventSink, TaskEvent};
use secuscan_exec::{execute_task, LimitVerdict, PluginLimiter};
use sqlx::SqlitePool;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{broadcast, mpsc, Mutex};
use tokio_util::sync::CancellationToken;

/// SSE broadcast frame (JSON-encoded `data:` payload with DB id for replay
/// cursoring).
#[derive(Debug, Clone)]
pub struct SseFrame {
    pub task_id: String,
    pub id: i64,
    pub ts: String,
    pub payload_json: String,
}

/// Everything needed to finalize a task, bundled to keep signatures small.
struct FinishOutcome<'a> {
    status: TaskStatus,
    exit_code: Option<i64>,
    error: Option<&'a str>,
    findings: &'a [secuscan_core::models::Finding],
    output: &'a str,
    output_truncated: bool,
    stats_json: String,
    /// Sprint 2.2 (#25): precise terminal reason; None for plain outcomes.
    status_detail: Option<&'a str>,
    /// Sprint 2.4 (#15): the producing plugin's manifest version, stamped
    /// onto every finding for defensible provenance.
    plugin_version: Option<&'a str>,
}

pub struct TaskManager {
    pub pool: SqlitePool,
    pub limiter: Arc<PluginLimiter>,
    pub config: Arc<Config>,
    events_tx: mpsc::Sender<EventEnvelope>,
    broadcast: broadcast::Sender<SseFrame>,
    running: Mutex<HashMap<String, CancellationToken>>,
    /// Global running-task cap.
    global: tokio::sync::Semaphore,
}

impl<'a> FinishOutcome<'a> {
    fn cancelled(reason: &'a str) -> Self {
        FinishOutcome {
            status: TaskStatus::Cancelled,
            exit_code: None,
            error: Some(reason),
            findings: &[],
            output: "",
            output_truncated: false,
            stats_json: String::new(),
            status_detail: Some("cancelled"),
            plugin_version: None,
        }
    }
}

impl TaskManager {
    /// Build the manager and spawn the event recorder task.
    pub fn start(pool: SqlitePool, config: Arc<Config>) -> Arc<Self> {
        let (events_tx, events_rx) = mpsc::channel::<EventEnvelope>(4096);
        let (broadcast, _) = broadcast::channel::<SseFrame>(1024);
        let mgr = TaskManager {
            pool: pool.clone(),
            limiter: Arc::new(PluginLimiter::new()),
            config: config.clone(),
            events_tx,
            broadcast: broadcast.clone(),
            running: Mutex::new(HashMap::new()),
            global: tokio::sync::Semaphore::new(config.max_concurrent_tasks.max(1)),
        };
        tokio::spawn(recorder(events_rx, pool, broadcast));
        Arc::new(mgr)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<SseFrame> {
        self.broadcast.subscribe()
    }

    pub async fn is_running(&self, task_id: &str) -> bool {
        self.running.lock().await.contains_key(task_id)
    }

    /// Request cancellation of a running (or queued) task.
    pub async fn cancel(&self, task_id: &str) -> bool {
        let running = self.running.lock().await;
        match running.get(task_id) {
            Some(token) => {
                token.cancel();
                true
            }
            None => false,
        }
    }

    /// Spawn execution for a task row that has passed validation.
    pub async fn spawn(
        self: &Arc<Self>,
        task: TaskRow,
        manifest: Arc<PluginManifest>,
        inputs: std::collections::BTreeMap<String, serde_json::Value>,
    ) {
        let mgr = Arc::clone(self);
        let task_id = task.id.clone();
        let cancel = CancellationToken::new();
        self.running
            .lock()
            .await
            .insert(task_id.clone(), cancel.clone());
        let sink = EventSink::new(
            uuid::Uuid::parse_str(&task_id).unwrap_or_else(|_| uuid::Uuid::new_v4()),
            self.events_tx.clone(),
        );
        // Sprint 4 (#34): in `workers` execution mode the API does NOT run
        // the task itself — a secuscan-worker process claims it from the
        // shared DB. The claim/release lifecycle (and the stale-claim
        // sweeper) keeps tasks from being lost when a worker dies.
        if self.config.exec_mode == "workers" {
            tracing::info!(
                "task {} queued for external workers (exec_mode=workers)",
                task_id
            );
            mgr.cleanup(&task_id).await;
            return;
        }
        // Clones for the panic supervisor (the body moves the originals).
        let guard_mgr = Arc::clone(&mgr);
        let guard_task = task.clone();
        let guard_id = task_id.clone();
        let guard_sink = sink.clone();
        let body = tokio::spawn(async move {
            let started = std::time::Instant::now();
            // Wait for the global slot and the plugin slot, cancellably.
            let _global_permit = tokio::select! {
                _ = cancel.cancelled() => {
                    mgr.finish_task(&task, FinishOutcome::cancelled("cancelled before start")).await;
                    mgr.cleanup(&task_id).await;
                    return;
                }
                permit = mgr.global.acquire() => permit.expect("global semaphore never closes"),
            };
            let verdict = tokio::select! {
                _ = cancel.cancelled() => {
                    mgr.finish_task(&task, FinishOutcome::cancelled("cancelled while queued")).await;
                    mgr.limiter.release_hourly(&manifest.plugin.id);
                    mgr.cleanup(&task_id).await;
                    return;
                }
                v = mgr.limiter.acquire(&manifest) => v,
            };
            let _permit = match verdict {
                LimitVerdict::Acquired(p) => p,
                LimitVerdict::Rejected { reason } => {
                    // NOTE: no release_hourly() here — a rejected acquire never
                    // reserved an hourly slot (the cap check failed first),
                    // so releasing would erode a *different* task's slot.
                    mgr.finish_task(
                        &task,
                        FinishOutcome {
                            status: TaskStatus::Failed,
                            error: Some(reason.as_str()),
                            findings: &[],
                            output: "",
                            output_truncated: false,
                            exit_code: None,
                            stats_json: String::new(),
                            status_detail: None,
                            plugin_version: None,
                        },
                    )
                    .await;
                    mgr.cleanup(&task_id).await;
                    return;
                }
            };

            let _ = repo::tasks::mark_running(&mgr.pool, &task.id).await;

            // Max-Parity Sprint 1.1 (1.4) — resolve the task's auth profile
            // into concrete request material BEFORE execution. A task that
            // explicitly attached a profile but can't be authenticated must
            // fail loudly: silently scanning unauthenticated would produce
            // misleading results (login-page findings on an authed app).
            let auth = match secuscan_exec::native::resolve_for_task(
                &mgr.pool,
                task.auth_profile_id.as_deref(),
                &sink,
            )
            .await
            {
                Ok(a) => a,
                Err(e) => {
                    let err = format!("auth profile resolution failed: {e}");
                    sink.emit(TaskEvent::Error(err.clone())).await;
                    mgr.finish_task(
                        &task,
                        FinishOutcome {
                            status: TaskStatus::Failed,
                            error: Some(err.as_str()),
                            findings: &[],
                            output: "",
                            output_truncated: false,
                            exit_code: None,
                            stats_json: String::new(),
                            status_detail: Some("auth_failed"),
                            plugin_version: None,
                        },
                    )
                    .await;
                    mgr.cleanup(&task_id).await;
                    return;
                }
            };

            // Max-Parity Sprint 1.2 (2.4) — arm OOB for this task when the
            // deployment has a public URL. Scanners embed the per-task marker
            // in blind payloads; hits echoing it are auto-correlated back to
            // this task by the /oob receiver and open findings.
            let oob = secuscan_exec::native::OobCtx {
                task_id: task.id.clone(),
                workspace_id: task.workspace_id.clone(),
                marker: task.oob_marker.clone(),
                public_url: mgr.config.public_url.clone(),
            };

            // Sprint 2.2 (#25): user-set per-scan soft cap (minutes ->
            // seconds) — ends Completed with partial findings.
            let max_scan_time_secs: Option<u64> =
                serde_json::from_str::<serde_json::Value>(&task.options_json)
                    .ok()
                    .and_then(|o| o.get("max_scan_time_minutes").and_then(|v| v.as_i64()))
                    .filter(|m| (1..=1440).contains(m))
                    .map(|m| (m * 60) as u64);

            let outcome = execute_task(
                &manifest,
                &inputs,
                &sink,
                cancel.clone(),
                auth,
                Some(oob),
                max_scan_time_secs,
            )
            .await;
            let outcome = secuscan_exec::with_duration(outcome, started);

            // Sprint 2.2 (#25): honest terminal detail — the runner's
            // "timed out" error maps to the timed_out detail.
            let plugin_version: Option<&str> = Some(manifest.plugin.version.as_str());
            let status_detail: Option<&str> = outcome
                .error
                .as_deref()
                .filter(|e| e.starts_with("timed out"))
                .map(|_| "timed_out");
            mgr.finish_task(
                &task,
                FinishOutcome {
                    status: outcome.status,
                    exit_code: outcome.exit_code.map(|c| c as i64),
                    error: outcome.error.as_deref(),
                    findings: &outcome.findings,
                    output: &outcome.output,
                    output_truncated: outcome.output_truncated,
                    stats_json: serde_json::json!({
                        "findings": outcome.findings.len(),
                        "duration_ms": outcome.duration_ms,
                        "tool_exit_nonzero": outcome.tool_exit_nonzero,
                    })
                    .to_string(),
                    status_detail,
                    plugin_version,
                },
            )
            .await;
            mgr.cleanup(&task_id).await;
        });
        // A panic anywhere in the body (scanner, parser, finish path) would
        // otherwise skip finish_task/cleanup: the row stays `running`
        // forever, the cancel token leaks, and live consoles never get a
        // `finished` frame. Supervise the handle and fail the task instead.
        tokio::spawn(recover_if_panicked(body, move |msg| async move {
            tracing::error!("task {} panicked: {msg}", guard_task.id);
            let err = format!("internal error: scanner crashed ({msg})");
            guard_mgr
                .finish_task(
                    &guard_task,
                    FinishOutcome {
                        status: TaskStatus::Failed,
                        error: Some(err.as_str()),
                        findings: &[],
                        output: "",
                        output_truncated: false,
                        exit_code: None,
                        stats_json: String::new(),
                        status_detail: Some("internal_error"),
                        plugin_version: None,
                    },
                )
                .await;
            guard_sink
                .emit(TaskEvent::Finished {
                    status: TaskStatus::Failed,
                    exit_code: None,
                })
                .await;
            guard_mgr.cleanup(&guard_id).await;
        }));
    }

    async fn finish_task(&self, task: &TaskRow, o: FinishOutcome<'_>) {
        // v3.0.0 — apply FP memory: auto-mark findings that were previously
        // marked false positive on the same (target_fingerprint, plugin_id, title).
        let findings_with_status: Vec<(secuscan_core::models::Finding, String)> = {
            let mut out = Vec::with_capacity(o.findings.len());
            for f in o.findings {
                let fp = secuscan_db::repo::finding_dedup::is_remembered_false_positive(
                    &self.pool,
                    task.workspace_id.as_deref(),
                    &task.plugin_id,
                    &f.title,
                    &secuscan_db::repo::finding_dedup::target_fingerprint(
                        f.url.as_deref(),
                        task.target.as_deref(),
                    ),
                )
                .await
                .ok()
                .flatten();
                let status = if fp.is_some() {
                    "false_positive"
                } else {
                    "new"
                };
                out.push((f.clone(), status.to_string()));
            }
            out
        };

        let inserted_ids = match repo::findings::insert_many_with_provenance(
            &self.pool,
            &task.id,
            &task.plugin_id,
            o.plugin_version,
            o.findings,
        )
        .await
        {
            Ok(ids) => ids,
            Err(e) => {
                tracing::error!("failed to persist findings for task {}: {e}", task.id);
                Vec::new()
            }
        };

        // v3.0.0 — apply dedup grouping + FP-memory status overrides.
        // Max-Parity Sprint 1.1 fix: rows are attached via the ids
        // `insert_many` returned (index-aligned with findings_with_status).
        // The previous `UPDATE … ORDER BY … LIMIT 1` form is not supported
        // by SQLite and silently never attached group_id — group
        // propagation was dead until the Sprint 1.1 triage wiring exposed it.
        for (idx, (f, status)) in findings_with_status.iter().enumerate() {
            let fp_target = secuscan_db::repo::finding_dedup::target_fingerprint(
                f.url.as_deref(),
                task.target.as_deref(),
            );
            // Find or create the dedup group.
            if let Ok(group) = secuscan_db::repo::finding_dedup::find_or_create_group(
                &self.pool,
                task.workspace_id.as_deref(),
                &task.plugin_id,
                &f.title,
                &fp_target,
            )
            .await
            {
                if let Some(row_id) = inserted_ids.get(idx) {
                    let _ = sqlx::query("UPDATE findings SET group_id = ? WHERE id = ?")
                        .bind(&group.id)
                        .bind(row_id)
                        .execute(&self.pool)
                        .await;
                    // Sprint 2.1 (#24): a regenerated finding inherits the
                    // group's analyst decisions (status/override/risk/
                    // verified) so overrides survive re-scans.
                    if status != "false_positive" {
                        let _ = secuscan_db::repo::findings::inherit_group_triage(
                            &self.pool, &group.id, row_id,
                        )
                        .await;
                    }
                    if status == "false_positive" {
                        let _ = sqlx::query(
                            "UPDATE findings SET analyst_status = 'false_positive' WHERE id = ?",
                        )
                        .bind(row_id)
                        .execute(&self.pool)
                        .await;
                    }
                }
            }
        }

        // v2.6.0 — auto-aggregate findings into the Attack Surface inventory.
        // Best-effort: errors are logged inside the aggregator.
        crate::attack_surface_aggregator::aggregate_for_task(
            &self.pool,
            task.workspace_id.as_deref(),
            &task.id,
            &task.plugin_id,
            o.findings,
        )
        .await;

        // Sprint 2.2 (#25) — auto-diff for scheduled runs: the killer
        // monitoring loop. A scheduled occurrence that completed diffs
        // itself against the previous completed run of the same
        // plugin+target; the summary feeds the "diff" notification trigger,
        // which fires only when something actually changed (new or
        // regressed findings). Computed BEFORE tasks::finish so this run can
        // never be picked as its own baseline.
        let mut diff_to_notify: Option<serde_json::Value> = None;
        if task.schedule_id.is_some() && o.status == TaskStatus::Completed {
            match crate::routes::diff::compute_scheduled_diff(&self.pool, task).await {
                Some((baseline, summary)) => {
                    let new_n = summary["new"].as_i64().unwrap_or(0);
                    let reg_n = summary["regressed"].as_i64().unwrap_or(0);
                    tracing::info!(
                        "scheduled run {} diff vs {}: {} new, {} fixed, {} regressed, {} improved",
                        task.id,
                        baseline.id,
                        new_n,
                        summary["fixed"].as_i64().unwrap_or(0),
                        reg_n,
                        summary["improved"].as_i64().unwrap_or(0),
                    );
                    if new_n > 0 || reg_n > 0 {
                        diff_to_notify = Some(summary);
                    }
                }
                None => {
                    tracing::info!(
                        "scheduled run {}: no baseline yet — this run becomes the baseline",
                        task.id
                    );
                }
            }
        }

        // Persist the terminal state FIRST. Notification triggers and the
        // completion callback must see the real outcome (they used to get
        // the spawn-time row, status "queued", so `scan_status` triggers
        // never matched), and slow webhooks must not delay finalization.
        if let Err(e) = repo::tasks::finish(
            &self.pool,
            &task.id,
            repo::tasks::FinishTask {
                status: o.status,
                exit_code: o.exit_code,
                error: o.error,
                stats_json: &o.stats_json,
                output: o.output,
                output_truncated: o.output_truncated,
                status_detail: o.status_detail,
            },
        )
        .await
        {
            tracing::error!("failed to finalize task {}: {e}", task.id);
        }

        // Outbound dispatch (diff rules, v3.0.0 notification rules, Sprint
        // 2.1 #24 completion callback) runs detached: each webhook can take
        // up to 15s, and this path still holds the task's scan slots.
        let pool = self.pool.clone();
        let task_id = task.id.clone();
        let findings = o.findings.to_vec();
        tokio::spawn(async move {
            let final_task = match repo::tasks::get(&pool, &task_id).await {
                Ok(t) => t,
                Err(e) => {
                    tracing::warn!("notification dispatch: reload task {task_id} failed: {e}");
                    return;
                }
            };
            if let Some(summary) = diff_to_notify {
                if let Err(e) =
                    crate::notifications_engine::fire_diff_rules(&pool, &final_task, &summary).await
                {
                    tracing::warn!("diff notification dispatch failed: {e}");
                }
            }
            if let Err(e) =
                crate::notifications_engine::fire_for_task(&pool, &final_task, &findings).await
            {
                tracing::warn!("notification dispatch for task {task_id} failed: {e}");
            }
            // Completion callback: configured at launch via `report_callback`;
            // same HMAC signing + SSRF guard as notification webhooks.
            let cb = serde_json::from_str::<serde_json::Value>(&final_task.options_json)
                .ok()
                .and_then(|opts| opts.get("report_callback").cloned())
                .filter(|v| !v.is_null());
            if let Some(cb) = cb {
                // Findings are persisted — send DB truth (incl. triage).
                let rows = secuscan_db::repo::findings::list_all_for_task(&pool, &task_id)
                    .await
                    .unwrap_or_default();
                if let Err(e) = crate::report_callback::deliver(&pool, &task_id, &cb, &rows).await {
                    tracing::warn!("report_callback for task {task_id} failed: {e}");
                }
            }
        });
    }

    async fn cleanup(&self, task_id: &str) {
        self.running.lock().await.remove(task_id);
    }
}

/// Hard cap on persisted events per task; beyond this, log lines are only
/// broadcast live (not stored) so a chatty tool cannot bloat the database.
const MAX_PERSISTED_EVENTS_PER_TASK: usize = 10_000;

/// Recorder: persists every envelope (subject to the per-task cap), then
/// broadcasts an SSE frame carrying the DB row id (so live subscribers and
/// DB replay can be de-duplicated). Events beyond the cap are broadcast
/// with a synthetic id above any DB id but never persisted.
async fn recorder(
    mut rx: mpsc::Receiver<EventEnvelope>,
    pool: SqlitePool,
    broadcast: broadcast::Sender<SseFrame>,
) {
    let mut persisted: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let mut synthetic_id: i64 = i64::MAX / 2;
    while let Some(env) = rx.recv().await {
        let payload_json = serde_json::to_string(&env.event).unwrap_or_else(|_| "{}".into());
        let level = event_level(&env.event);
        let task_key = env.task_id.to_string();

        // A finished event is always the last one for a task — drop the
        // counter so the map cannot grow without bound.
        if level == "finished" {
            persisted.remove(&task_key);
        }
        let count = persisted.entry(task_key.clone()).or_insert(0);
        if *count < MAX_PERSISTED_EVENTS_PER_TASK {
            let res = sqlx::query(
                "INSERT INTO task_events (task_id, ts, level, payload_json) VALUES (?1, ?2, ?3, ?4)",
            )
            .bind(&task_key)
            .bind(&env.ts)
            .bind(level)
            .bind(&payload_json)
            .execute(&pool)
            .await;
            *count += 1;
            match res {
                Ok(r) => {
                    let id = r.last_insert_rowid();
                    let _ = broadcast.send(SseFrame {
                        task_id: task_key,
                        id,
                        ts: env.ts,
                        payload_json,
                    });
                }
                Err(e) => {
                    tracing::error!("event persist failed: {e}");
                }
            }
        } else {
            // Cap reached: broadcast only, with a synthetic always-increasing
            // id so live dedup logic still works.
            synthetic_id += 1;
            let _ = broadcast.send(SseFrame {
                task_id: task_key,
                id: synthetic_id,
                ts: env.ts,
                payload_json,
            });
        }
    }
}

fn event_level(e: &TaskEvent) -> &'static str {
    match e {
        TaskEvent::Phase(_) => "phase",
        TaskEvent::LogLine { .. } => "log",
        TaskEvent::Info(_) => "info",
        TaskEvent::Warn(_) => "warn",
        TaskEvent::Error(_) => "error",
        TaskEvent::Progress { .. } => "progress",
        TaskEvent::Finished { .. } => "finished",
    }
}

/// Await `body`; if it panicked, run `recover` with the panic message.
/// (A cancelled/aborted body is not a panic and is left alone.)
async fn recover_if_panicked<F, Fut>(body: tokio::task::JoinHandle<()>, recover: F)
where
    F: FnOnce(String) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    if let Err(e) = body.await {
        if e.is_panic() {
            let payload = e.into_panic();
            let msg = payload
                .downcast_ref::<&str>()
                .map(|s| s.to_string())
                .or_else(|| payload.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "non-string panic payload".into());
            recover(msg).await;
        }
    }
}

#[cfg(test)]
mod panic_supervisor_tests {
    use super::recover_if_panicked;
    use std::sync::{Arc, Mutex};

    #[tokio::test]
    async fn recovers_with_message_when_body_panics() {
        let seen = Arc::new(Mutex::new(None::<String>));
        let s2 = Arc::clone(&seen);
        let body = tokio::spawn(async { panic!("byte index 7 is not a char boundary") });
        recover_if_panicked(body, move |m| async move {
            *s2.lock().unwrap() = Some(m);
        })
        .await;
        assert_eq!(
            seen.lock().unwrap().as_deref(),
            Some("byte index 7 is not a char boundary")
        );
    }

    #[tokio::test]
    async fn does_nothing_when_body_completes_or_is_aborted() {
        let called = Arc::new(Mutex::new(0));
        for abort in [false, true] {
            let c = Arc::clone(&called);
            let body = tokio::spawn(async {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            });
            if abort {
                body.abort();
            }
            recover_if_panicked(body, move |_| async move {
                *c.lock().unwrap() += 1;
            })
            .await;
        }
        assert_eq!(*called.lock().unwrap(), 0);
    }
}
