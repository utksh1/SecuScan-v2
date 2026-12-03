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
            enum ExecStep {
                Outcome(secuscan_exec::TaskOutcome),
                EarlyFail {
                    error: String,
                    detail: Option<&'static str>,
                },
                Cancelled {
                    reason: &'static str,
                    release_hourly: bool,
                },
            }

            // Acquire permits, execute the task, and release permits BEFORE
            // persistence/finalization so DB I/O never blocks queued scans.
            let step = 'exec: {
                let _global_permit = tokio::select! {
                    _ = cancel.cancelled() => {
                        break 'exec ExecStep::Cancelled {
                            reason: "cancelled before start",
                            release_hourly: false,
                        };
                    }
                    permit = mgr.global.acquire() => permit.expect("global semaphore never closes"),
                };
                let verdict = tokio::select! {
                    _ = cancel.cancelled() => {
                        break 'exec ExecStep::Cancelled {
                            reason: "cancelled while queued",
                            release_hourly: true,
                        };
                    }
                    v = mgr.limiter.acquire(&manifest) => v,
                };
                let _permit = match verdict {
                    LimitVerdict::Acquired(p) => p,
                    LimitVerdict::Rejected { reason } => {
                        // NOTE: no release_hourly() here — a rejected acquire never
                        // reserved an hourly slot (the cap check failed first),
                        // so releasing would erode a *different* task's slot.
                        break 'exec ExecStep::EarlyFail {
                            error: reason,
                            detail: None,
                        };
                    }
                };

                if let Err(e) = repo::tasks::mark_running(&mgr.pool, &task.id).await {
                    let err = format!("failed to mark task running: {e}");
                    tracing::error!("task {} mark_running failed: {e}", task.id);
                    sink.emit(TaskEvent::Error(err.clone())).await;
                    break 'exec ExecStep::EarlyFail {
                        error: err,
                        detail: Some("persistence_failed"),
                    };
                }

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
                        break 'exec ExecStep::EarlyFail {
                            error: err,
                            detail: Some("auth_failed"),
                        };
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
                ExecStep::Outcome(secuscan_exec::with_duration(outcome, started))
            };

            match step {
                ExecStep::Cancelled {
                    reason,
                    release_hourly,
                } => {
                    mgr.finish_task(&task, FinishOutcome::cancelled(reason))
                        .await;
                    if release_hourly {
                        mgr.limiter.release_hourly(&manifest.plugin.id);
                    }
                }
                ExecStep::EarlyFail { error, detail } => {
                    mgr.finish_task(
                        &task,
                        FinishOutcome {
                            status: TaskStatus::Failed,
                            error: Some(error.as_str()),
                            findings: &[],
                            output: "",
                            output_truncated: false,
                            exit_code: None,
                            stats_json: String::new(),
                            status_detail: detail,
                            plugin_version: None,
                        },
                    )
                    .await;
                }
                ExecStep::Outcome(outcome) => {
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
                }
            }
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
        let persist_res = repo::tasks::persist_task_outcome(
            &self.pool,
            &task.id,
            repo::tasks::TaskOutcome {
                finish: repo::tasks::FinishTask {
                    status: o.status,
                    exit_code: o.exit_code,
                    error: o.error,
                    stats_json: &o.stats_json,
                    output: o.output,
                    output_truncated: o.output_truncated,
                    status_detail: o.status_detail,
                },
                plugin_id: &task.plugin_id,
                plugin_version: o.plugin_version,
                workspace_id: task.workspace_id.as_deref(),
                target: task.target.as_deref(),
                findings: o.findings,
            },
        )
        .await;

        let persisted_ok = match persist_res {
            Ok(_) => true,
            Err(e) => {
                tracing::error!("failed to persist outcome for task {}: {e}", task.id);
                let persist_err = format!("failed to persist task outcome: {e}");
                if let Err(e2) = repo::tasks::finish(
                    &self.pool,
                    &task.id,
                    repo::tasks::FinishTask {
                        status: TaskStatus::Failed,
                        exit_code: o.exit_code,
                        error: Some(&persist_err),
                        stats_json: &o.stats_json,
                        output: o.output,
                        output_truncated: o.output_truncated,
                        status_detail: Some("persistence_failed"),
                    },
                )
                .await
                {
                    tracing::error!(
                        "failed to mark task {} failed after persistence error: {e2}",
                        task.id
                    );
                }
                false
            }
        };

        if persisted_ok {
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
        }

        let notify_findings = if persisted_ok {
            o.findings.to_vec()
        } else {
            Vec::new()
        };
        spawn_post_commit_effects(
            self.pool.clone(),
            task.id.clone(),
            notify_findings,
            persisted_ok,
        );
    }

    async fn cleanup(&self, task_id: &str) {
        self.running.lock().await.remove(task_id);
    }
}

/// Detached post-commit dispatch shared by `TaskManager` and `secuscan-worker`:
/// computes scheduled-run diffs, fires notification rules (`diff`,
/// `scan_status`, `vuln_found`), and delivers any configured `report_callback`.
pub fn spawn_post_commit_effects(
    pool: SqlitePool,
    task_id: String,
    findings: Vec<secuscan_core::models::Finding>,
    persisted_ok: bool,
) {
    tokio::spawn(async move {
        let final_task = match repo::tasks::get(&pool, &task_id).await {
            Ok(t) => t,
            Err(e) => {
                tracing::warn!("notification dispatch: reload task {task_id} failed: {e}");
                return;
            }
        };

        // Sprint 2.2 (#25) — auto-diff for scheduled runs against the previous
        // completed run of the same plugin+target. Computed post-commit so
        // `list_all_for_task` sees committed findings while `find_previous_run`
        // excludes `task_id` via `t.id != ?3`.
        if persisted_ok
            && final_task.schedule_id.is_some()
            && final_task.status == TaskStatus::Completed.label()
        {
            match crate::routes::diff::compute_scheduled_diff(&pool, &final_task).await {
                Some((baseline, summary)) => {
                    let new_n = summary["new"].as_i64().unwrap_or(0);
                    let reg_n = summary["regressed"].as_i64().unwrap_or(0);
                    tracing::info!(
                        "scheduled run {} diff vs {}: {} new, {} fixed, {} regressed, {} improved",
                        final_task.id,
                        baseline.id,
                        new_n,
                        summary["fixed"].as_i64().unwrap_or(0),
                        reg_n,
                        summary["improved"].as_i64().unwrap_or(0),
                    );
                    if new_n > 0 || reg_n > 0 {
                        if let Err(e) = crate::notifications_engine::fire_diff_rules(
                            &pool,
                            &final_task,
                            &summary,
                        )
                        .await
                        {
                            tracing::warn!("diff notification dispatch failed: {e}");
                        }
                    }
                }
                None => {
                    tracing::info!(
                        "scheduled run {}: no baseline yet — this run becomes the baseline",
                        final_task.id
                    );
                }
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
            let rows = secuscan_db::repo::findings::list_all_for_task(&pool, &task_id)
                .await
                .unwrap_or_default();
            if let Err(e) = crate::report_callback::deliver(&pool, &task_id, &cb, &rows).await {
                tracing::warn!("report_callback for task {task_id} failed: {e}");
            }
        }
    });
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

#[cfg(test)]
mod manager_tests {
    use super::*;
    use secuscan_core::models::{Finding, FindingKind, Severity};
    use secuscan_core::PluginRegistry;
    use std::collections::BTreeMap;

    fn test_config(dir: &std::path::Path, plugins_dir: &std::path::Path) -> Arc<Config> {
        Arc::new(Config {
            addr: "127.0.0.1:0".parse().unwrap(),
            db_url: format!("sqlite://{}/mgr.db?mode=rwc", dir.display()),
            jwt_secret: "test-secret".to_string(),
            plugins_dir: plugins_dir.to_path_buf(),
            frontend_dir: dir.join("frontend"),
            data_dir: dir.to_path_buf(),
            reports_dir: dir.join("reports"),
            admin_email: "mgr@test.local".to_string(),
            admin_password: Some("pass".to_string()),
            denied_capabilities: vec![],
            allow_register: false,
            cors_origin: None,
            cookie_secure: false,
            max_concurrent_tasks: 1,
            schedule_tick_secs: 30,
            ai_base_url: None,
            ai_api_key: None,
            enc_key: None,
            exec_mode: "local".to_string(),
            preflight_reachability: false,
            public_url: None,
            trust_proxy: false,
        })
    }

    #[tokio::test]
    async fn finish_task_marks_persistence_failed_on_finding_insert_error() {
        let dir = tempfile::tempdir().unwrap();
        let plugins_dir = tempfile::tempdir().unwrap();
        let config = test_config(dir.path(), plugins_dir.path());
        let pool = secuscan_db::open(&config.db_url).await.unwrap();
        let user = repo::users::create(&pool, "mgr@test.local", "Mgr", "h", "scanner")
            .await
            .unwrap();
        let task = repo::tasks::create(
            &pool,
            repo::tasks::NewTask {
                user_id: &user.id,
                plugin_id: "sevtest",
                plugin_name: "SevTest",
                target: Some("mgr.example.test"),
                inputs_json: "{}",
                options_json: "{}",
                workflow_run_id: None,
                workspace_id: None,
                schedule_id: None,
                auth_profile_id: None,
                oob_marker: None,
                vpn_profile_id: None,
            },
        )
        .await
        .unwrap();
        repo::tasks::mark_running(&pool, &task.id).await.unwrap();

        sqlx::query(
            "CREATE TRIGGER fail_mgr_findings_insert
             BEFORE INSERT ON findings
             FOR EACH ROW
             WHEN NEW.title = 'Abort finding'
             BEGIN
                 SELECT RAISE(ABORT, 'simulated insert failure');
             END;",
        )
        .execute(&pool)
        .await
        .unwrap();

        let mgr = TaskManager::start(pool.clone(), config);
        let f_ok = Finding::new(
            "Ok finding",
            "Test",
            Severity::Medium,
            FindingKind::Observation,
        );
        let f_abort = Finding::new(
            "Abort finding",
            "Test",
            Severity::High,
            FindingKind::ValidatedIssue,
        );
        let findings = [f_ok, f_abort];

        mgr.finish_task(
            &task,
            FinishOutcome {
                status: TaskStatus::Completed,
                exit_code: Some(0),
                error: None,
                findings: &findings,
                output: "partial log",
                output_truncated: false,
                stats_json: r#"{"findings":2}"#.to_string(),
                status_detail: None,
                plugin_version: Some("1.0.0"),
            },
        )
        .await;

        let done = repo::tasks::get(&pool, &task.id).await.unwrap();
        assert_eq!(done.status, "failed");
        assert_eq!(done.status_detail.as_deref(), Some("persistence_failed"));
        let err = done.error.as_deref().unwrap_or("");
        assert!(
            !err.is_empty() && err.contains("simulated insert failure"),
            "expected persistence failure message, got: {err:?}"
        );
        assert!(repo::findings::list_all_for_task(&pool, &task.id)
            .await
            .unwrap()
            .is_empty());
        let group_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM finding_groups")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(group_count, 0);
    }

    #[tokio::test]
    async fn spawn_handles_missing_task_at_mark_running_without_leaking_permits() {
        let dir = tempfile::tempdir().unwrap();
        let plugins_dir = tempfile::tempdir().unwrap();
        std::fs::write(
            plugins_dir.path().join("permit-echo.toml"),
            r#"
[plugin]
id = "permit-echo"
name = "Permit Echo"
version = "1.0.0"
description = "minimal plugin"
category = "test"

[engine]
type = "cli"
binary = "sh"
timeout_seconds = 10
output_format = "text"
argv = ["sh", "-c", "echo 'HELLO'"]

[[fields]]
id = "target"
label = "Target"
type = "string"
required = true

[parser]
type = "passthrough"

[safety]
level = "safe"
requires_consent = false
max_concurrent = 1
max_per_hour = 0
"#,
        )
        .unwrap();

        let config = test_config(dir.path(), plugins_dir.path());
        let pool = secuscan_db::open(&config.db_url).await.unwrap();
        let user = repo::users::create(&pool, "perm@test.local", "Perm", "h", "scanner")
            .await
            .unwrap();
        let registry = PluginRegistry::load_dir(plugins_dir.path());
        assert!(registry.issues().is_empty(), "{:?}", registry.issues());
        let manifest = Arc::new(registry.get("permit-echo").unwrap().clone());
        let mgr = TaskManager::start(pool.clone(), config);

        // Create t1 and delete it before spawn reaches mark_running.
        let t1 = repo::tasks::create(
            &pool,
            repo::tasks::NewTask {
                user_id: &user.id,
                plugin_id: "permit-echo",
                plugin_name: "Permit Echo",
                target: Some("perm.example.test"),
                inputs_json: r#"{"target":"perm.example.test"}"#,
                options_json: "{}",
                workflow_run_id: None,
                workspace_id: None,
                schedule_id: None,
                auth_profile_id: None,
                oob_marker: None,
                vpn_profile_id: None,
            },
        )
        .await
        .unwrap();
        sqlx::query("DELETE FROM tasks WHERE id = ?1")
            .bind(&t1.id)
            .execute(&pool)
            .await
            .unwrap();

        mgr.spawn(t1.clone(), Arc::clone(&manifest), BTreeMap::new())
            .await;

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while mgr.is_running(&t1.id).await || mgr.global.available_permits() == 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "spawn hung or leaked global permit for missing task"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(mgr.global.available_permits(), 1);
        assert!(!mgr.is_running(&t1.id).await);

        // Verify neither `self.global` nor `self.limiter` (max_concurrent=1) leaked a permit:
        // a second real task with the same plugin must acquire and complete immediately.
        let t2 = repo::tasks::create(
            &pool,
            repo::tasks::NewTask {
                user_id: &user.id,
                plugin_id: "permit-echo",
                plugin_name: "Permit Echo",
                target: Some("127.0.0.1"),
                inputs_json: r#"{"target":"127.0.0.1"}"#,
                options_json: "{}",
                workflow_run_id: None,
                workspace_id: None,
                schedule_id: None,
                auth_profile_id: None,
                oob_marker: None,
                vpn_profile_id: None,
            },
        )
        .await
        .unwrap();
        let mut inputs = BTreeMap::new();
        inputs.insert(
            "target".to_string(),
            serde_json::Value::String("127.0.0.1".to_string()),
        );
        mgr.spawn(t2.clone(), Arc::clone(&manifest), inputs).await;

        let deadline2 = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let row = repo::tasks::get(&pool, &t2.id).await.unwrap();
            if row.status == "completed" {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline2,
                "follow-up task blocked or failed (status={})",
                row.status
            );
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        }
        while mgr.is_running(&t2.id).await {
            assert!(std::time::Instant::now() < deadline2);
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(mgr.global.available_permits(), 1);
    }
}
