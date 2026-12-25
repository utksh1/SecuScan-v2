//! Task orchestration: spawns executions, records events, fans out SSE.

use crate::config::Config;
use crate::metrics::{is_sqlite_busy, Metrics};
use secuscan_core::manifest::PluginManifest;
use secuscan_core::models::{redact_secrets, TaskStatus};
use secuscan_db::models::TaskRow;
use secuscan_db::repo;
use secuscan_exec::events::{event_level, event_type_name, EventEnvelope, EventSink, TaskEvent};
use secuscan_exec::{execute_task, LimitVerdict, PluginLimiter};
use sqlx::SqlitePool;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{broadcast, mpsc, Mutex};
use tokio_util::sync::CancellationToken;

/// SSE broadcast frame carrying DB persistence status, per-task monotonic
/// sequence number, and optional DB row id (only set when `persisted == true`).
#[derive(Debug, Clone)]
pub struct SseFrame {
    pub task_id: String,
    pub db_id: Option<i64>,
    pub seq: u64,
    pub persisted: bool,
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
    pub metrics: Arc<Metrics>,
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
        Self::start_with_metrics(pool, config, Arc::new(Metrics::new()))
    }

    /// Build the manager with a caller-supplied [`Metrics`] registry.
    pub fn start_with_metrics(
        pool: SqlitePool,
        config: Arc<Config>,
        metrics: Arc<Metrics>,
    ) -> Arc<Self> {
        let (events_tx, events_rx) = mpsc::channel::<EventEnvelope>(4096);
        let (broadcast, _) = broadcast::channel::<SseFrame>(1024);
        let mgr = TaskManager {
            pool: pool.clone(),
            limiter: Arc::new(PluginLimiter::new()),
            config: config.clone(),
            metrics: Arc::clone(&metrics),
            events_tx,
            broadcast: broadcast.clone(),
            running: Mutex::new(HashMap::new()),
            global: tokio::sync::Semaphore::new(config.max_concurrent_tasks.max(1)),
        };
        tokio::spawn(recorder(events_rx, pool, broadcast, metrics));
        Arc::new(mgr)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<SseFrame> {
        self.broadcast.subscribe()
    }

    pub fn queue_depth(&self) -> usize {
        self.events_tx
            .max_capacity()
            .saturating_sub(self.events_tx.capacity())
    }

    pub fn queue_capacity(&self) -> usize {
        self.events_tx.max_capacity()
    }

    /// Build an [`EventSink`] wired to this manager's mpsc channel and metrics.
    pub fn event_sink(&self, task_id: &str) -> EventSink {
        let metrics_enq = Arc::clone(&self.metrics);
        let metrics_drop = Arc::clone(&self.metrics);
        EventSink::new(
            uuid::Uuid::parse_str(task_id).unwrap_or_else(|_| uuid::Uuid::new_v4()),
            self.events_tx.clone(),
        )
        .with_enqueue_hook(move || {
            metrics_enq.inc_events_enqueued();
        })
        .with_drop_hook(move |info| {
            metrics_drop.record_event_dropped(info.critical);
        })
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
        if self
            .running
            .lock()
            .await
            .insert(task_id.clone(), cancel.clone())
            .is_none()
        {
            self.metrics.inc_active_tasks();
        }
        let sink = self.event_sink(&task_id);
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
                    tracing::error!(
                        task_id = %task.id,
                        event_type = "error",
                        stage = "mark_running",
                        error = %redact_secrets(&e.to_string()),
                        "failed to mark task running"
                    );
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
                    mgr.finish_task(&task, FinishOutcome::cancelled(reason), started.elapsed())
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
                        started.elapsed(),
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
                        started.elapsed(),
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
            tracing::error!(
                task_id = %guard_task.id,
                event_type = "finished",
                stage = "panic_supervisor",
                error = %redact_secrets(&msg),
                "task panicked"
            );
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
                    std::time::Duration::ZERO,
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

    async fn finish_task(
        &self,
        task: &TaskRow,
        o: FinishOutcome<'_>,
        elapsed: std::time::Duration,
    ) {
        let db_started = std::time::Instant::now();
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
        let db_elapsed = db_started.elapsed();
        let busy = persist_res.as_ref().err().is_some_and(is_sqlite_busy);
        self.metrics.record_db_write(db_elapsed, busy);

        let persisted_ok = match persist_res {
            Ok(_) => true,
            Err(e) => {
                tracing::error!(
                    task_id = %task.id,
                    event_type = "finished",
                    stage = "finish_task",
                    error = %redact_secrets(&e.to_string()),
                    "failed to persist task outcome"
                );
                let persist_err = format!("failed to persist task outcome: {e}");
                let fallback_started = std::time::Instant::now();
                let fallback_res = repo::tasks::finish(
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
                .await;
                let fallback_busy = fallback_res.as_ref().err().is_some_and(is_sqlite_busy);
                self.metrics
                    .record_db_write(fallback_started.elapsed(), fallback_busy);
                if let Err(e2) = fallback_res {
                    tracing::error!(
                        task_id = %task.id,
                        event_type = "finished",
                        stage = "finish_task_fallback",
                        error = %redact_secrets(&e2.to_string()),
                        "failed to mark task failed after persistence error"
                    );
                }
                false
            }
        };

        let final_status = if persisted_ok {
            o.status
        } else {
            TaskStatus::Failed
        };
        self.metrics.record_task_finished(final_status, elapsed);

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
        if self.running.lock().await.remove(task_id).is_some() {
            self.metrics.dec_active_tasks();
        }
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

#[derive(Default)]
struct TaskPersistState {
    count: usize,
    truncated_emitted: bool,
}

/// Recorder: persists every envelope (subject to `MAX_PERSISTED_EVENTS_PER_TASK`,
/// reserving room for a `history_truncated` marker and the terminal `finished`
/// row), then broadcasts an SSE frame carrying DB persistence metadata + seq.
async fn recorder(
    rx: mpsc::Receiver<EventEnvelope>,
    pool: SqlitePool,
    broadcast: broadcast::Sender<SseFrame>,
    metrics: Arc<Metrics>,
) {
    recorder_with_cap(
        rx,
        pool,
        broadcast,
        metrics,
        repo::misc::MAX_PERSISTED_EVENTS_PER_TASK,
    )
    .await;
}

const RECORDER_MAX_BATCH: usize = 64;

struct PendingEvent {
    task_key: String,
    ts: String,
    level: &'static str,
    event_type: &'static str,
    payload_json: String,
    seq: u64,
}

async fn persist_single_event_with_fallback(
    item: PendingEvent,
    pool: &SqlitePool,
    broadcast: &broadcast::Sender<SseFrame>,
    metrics: &Metrics,
    persisted: &mut HashMap<String, TaskPersistState>,
) {
    let start = std::time::Instant::now();
    let res = repo::misc::insert_event_seq(
        pool,
        &repo::misc::NewTaskEventSeq {
            task_id: &item.task_key,
            ts: &item.ts,
            level: item.level,
            payload_json: &item.payload_json,
            seq: Some(item.seq as i64),
        },
    )
    .await;
    let elapsed = start.elapsed();
    match res {
        Ok(id) => {
            persisted.entry(item.task_key.clone()).or_default().count += 1;
            metrics.record_event_persisted(1, elapsed);
            let _ = broadcast.send(SseFrame {
                task_id: item.task_key,
                db_id: Some(id),
                seq: item.seq,
                persisted: true,
                ts: item.ts,
                payload_json: item.payload_json,
            });
        }
        Err(e) => {
            metrics.record_event_persist_error(is_sqlite_busy(&e), elapsed);
            tracing::error!(
                task_id = %item.task_key,
                seq = item.seq,
                event_type = item.event_type,
                stage = "persist",
                error = %redact_secrets(&e.to_string()),
                "failed to persist task event; broadcasting live-only"
            );
            let _ = broadcast.send(SseFrame {
                task_id: item.task_key,
                db_id: None,
                seq: item.seq,
                persisted: false,
                ts: item.ts,
                payload_json: item.payload_json,
            });
        }
    }
}

async fn flush_pending_events(
    pending: &mut Vec<PendingEvent>,
    pool: &SqlitePool,
    broadcast: &broadcast::Sender<SseFrame>,
    metrics: &Metrics,
    persisted: &mut HashMap<String, TaskPersistState>,
) {
    if pending.is_empty() {
        return;
    }
    let items = std::mem::take(pending);
    if items.len() == 1 {
        let item = items.into_iter().next().expect("len == 1");
        persist_single_event_with_fallback(item, pool, broadcast, metrics, persisted).await;
        return;
    }

    let start = std::time::Instant::now();
    let rows: Vec<repo::misc::NewTaskEventSeq<'_>> = items
        .iter()
        .map(|item| repo::misc::NewTaskEventSeq {
            task_id: &item.task_key,
            ts: &item.ts,
            level: item.level,
            payload_json: &item.payload_json,
            seq: Some(item.seq as i64),
        })
        .collect();
    let res = repo::misc::insert_events_seq(pool, &rows).await;
    let elapsed = start.elapsed();

    match res {
        Ok(ids) => {
            metrics.record_event_persisted(ids.len() as u64, elapsed);
            for (item, id) in items.into_iter().zip(ids) {
                persisted.entry(item.task_key.clone()).or_default().count += 1;
                let _ = broadcast.send(SseFrame {
                    task_id: item.task_key,
                    db_id: Some(id),
                    seq: item.seq,
                    persisted: true,
                    ts: item.ts,
                    payload_json: item.payload_json,
                });
            }
        }
        Err(e) if is_sqlite_busy(&e) => {
            metrics.record_event_persist_error(true, elapsed);
            let redacted = redact_secrets(&e.to_string());
            for item in items {
                tracing::error!(
                    task_id = %item.task_key,
                    seq = item.seq,
                    event_type = item.event_type,
                    stage = "persist",
                    error = %redacted,
                    "failed to persist task event batch; broadcasting live-only"
                );
                let _ = broadcast.send(SseFrame {
                    task_id: item.task_key,
                    db_id: None,
                    seq: item.seq,
                    persisted: false,
                    ts: item.ts,
                    payload_json: item.payload_json,
                });
            }
        }
        Err(_) => {
            // Non-busy batch failure (e.g., FK error on a deleted task): fall back
            // per-event so valid sibling tasks in the same batch still persist.
            for item in items {
                persist_single_event_with_fallback(item, pool, broadcast, metrics, persisted).await;
            }
        }
    }
}

async fn persist_finished_event(
    item: PendingEvent,
    pool: &SqlitePool,
    broadcast: &broadcast::Sender<SseFrame>,
    metrics: &Metrics,
) {
    let start = std::time::Instant::now();
    let res = repo::misc::insert_event_seq(
        pool,
        &repo::misc::NewTaskEventSeq {
            task_id: &item.task_key,
            ts: &item.ts,
            level: item.level,
            payload_json: &item.payload_json,
            seq: Some(item.seq as i64),
        },
    )
    .await;
    let elapsed = start.elapsed();
    match res {
        Ok(id) => {
            metrics.record_event_persisted(1, elapsed);
            let _ = broadcast.send(SseFrame {
                task_id: item.task_key,
                db_id: Some(id),
                seq: item.seq,
                persisted: true,
                ts: item.ts,
                payload_json: item.payload_json,
            });
        }
        Err(e) => {
            metrics.record_event_persist_error(is_sqlite_busy(&e), elapsed);
            tracing::error!(
                task_id = %item.task_key,
                seq = item.seq,
                event_type = item.event_type,
                stage = "persist",
                error = %redact_secrets(&e.to_string()),
                "failed to persist finished task event; broadcasting live-only"
            );
            let _ = broadcast.send(SseFrame {
                task_id: item.task_key,
                db_id: None,
                seq: item.seq,
                persisted: false,
                ts: item.ts,
                payload_json: item.payload_json,
            });
        }
    }
}

async fn emit_truncated_and_live_only(
    item: PendingEvent,
    cap: usize,
    state: &mut TaskPersistState,
    pool: &SqlitePool,
    broadcast: &broadcast::Sender<SseFrame>,
    metrics: &Metrics,
) {
    if !state.truncated_emitted {
        state.truncated_emitted = true;
        metrics.inc_truncated_tasks();
        let trunc_event = TaskEvent::HistoryTruncated {
            cap,
            persisted_count: state.count,
        };
        let trunc_ts = secuscan_core::models::now_iso();
        let trunc_level = event_level(&trunc_event);
        let trunc_payload = serde_json::to_string(&trunc_event).unwrap_or_else(|_| "{}".into());
        tracing::warn!(
            task_id = %item.task_key,
            event_type = "history_truncated",
            stage = "persist",
            cap,
            persisted_count = state.count,
            reason = "persisted_event_cap_reached",
            "persisted event cap reached; truncating persisted history"
        );
        let start = std::time::Instant::now();
        let res = repo::misc::insert_event_seq(
            pool,
            &repo::misc::NewTaskEventSeq {
                task_id: &item.task_key,
                ts: &trunc_ts,
                level: trunc_level,
                payload_json: &trunc_payload,
                seq: None,
            },
        )
        .await;
        let elapsed = start.elapsed();
        match res {
            Ok(trunc_id) => {
                metrics.record_event_persisted(1, elapsed);
                let _ = broadcast.send(SseFrame {
                    task_id: item.task_key.clone(),
                    db_id: Some(trunc_id),
                    seq: 0,
                    persisted: true,
                    ts: trunc_ts,
                    payload_json: trunc_payload,
                });
            }
            Err(e) => {
                metrics.record_event_persist_error(is_sqlite_busy(&e), elapsed);
                tracing::error!(
                    task_id = %item.task_key,
                    event_type = "history_truncated",
                    stage = "persist",
                    error = %redact_secrets(&e.to_string()),
                    "failed to persist history_truncated marker"
                );
                let _ = broadcast.send(SseFrame {
                    task_id: item.task_key.clone(),
                    db_id: None,
                    seq: 0,
                    persisted: false,
                    ts: trunc_ts,
                    payload_json: trunc_payload,
                });
            }
        }
    }
    // Cap reached: broadcast live-only without DB cursor id.
    let _ = broadcast.send(SseFrame {
        task_id: item.task_key,
        db_id: None,
        seq: item.seq,
        persisted: false,
        ts: item.ts,
        payload_json: item.payload_json,
    });
}

async fn recorder_with_cap(
    mut rx: mpsc::Receiver<EventEnvelope>,
    pool: SqlitePool,
    broadcast: broadcast::Sender<SseFrame>,
    metrics: Arc<Metrics>,
    cap: usize,
) {
    let mut persisted: std::collections::HashMap<String, TaskPersistState> =
        std::collections::HashMap::new();
    let normal_cap = cap.saturating_sub(2);
    let mut pending: Vec<PendingEvent> = Vec::with_capacity(RECORDER_MAX_BATCH);

    while let Some(first) = rx.recv().await {
        let mut ready = Vec::with_capacity(RECORDER_MAX_BATCH);
        ready.push(first);
        while ready.len() < RECORDER_MAX_BATCH {
            match rx.try_recv() {
                Ok(env) => ready.push(env),
                Err(_) => break,
            }
        }

        for env in ready {
            let payload_json = serde_json::to_string(&env.event).unwrap_or_else(|_| "{}".into());
            let level = event_level(&env.event);
            let event_type = event_type_name(&env.event);
            let task_key = env.task_id.to_string();
            let is_finished = matches!(env.event, TaskEvent::Finished { .. });
            let item = PendingEvent {
                task_key: task_key.clone(),
                ts: env.ts,
                level,
                event_type,
                payload_json,
                seq: env.seq,
            };

            if is_finished {
                flush_pending_events(&mut pending, &pool, &broadcast, &metrics, &mut persisted)
                    .await;
                persist_finished_event(item, &pool, &broadcast, &metrics).await;
                // Drop per-task tracking AFTER handling Finished so the map stays bounded.
                persisted.remove(&task_key);
                continue;
            }

            let committed = persisted.get(&task_key).map_or(0, |s| s.count);
            let in_batch = pending.iter().filter(|p| p.task_key == task_key).count();
            if committed + in_batch < normal_cap {
                pending.push(item);
                continue;
            }

            // Cap boundary reached for this task: flush any buffered normal events first
            // so DB order and `state.count` are exact before handling truncation.
            flush_pending_events(&mut pending, &pool, &broadcast, &metrics, &mut persisted).await;
            let state = persisted.entry(task_key).or_default();
            if state.count < normal_cap {
                // Preceding flush failed to persist; try this item via single insert
                // (preserving live-only fallback on DB error).
                persist_single_event_with_fallback(
                    item,
                    &pool,
                    &broadcast,
                    &metrics,
                    &mut persisted,
                )
                .await;
            } else {
                emit_truncated_and_live_only(item, cap, state, &pool, &broadcast, &metrics).await;
            }
        }

        // Flush remaining buffered normal events once the current drained batch finishes.
        flush_pending_events(&mut pending, &pool, &broadcast, &metrics, &mut persisted).await;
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
            db_max_connections: 5,
            db_busy_timeout_ms: 5000,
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
            std::time::Duration::from_millis(5),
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
                "follow-up task blocked or failed (status={}, error={:?})",
                row.status,
                row.error
            );
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        }
        while mgr.is_running(&t2.id).await {
            assert!(std::time::Instant::now() < deadline2);
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(mgr.global.available_permits(), 1);
    }

    #[tokio::test]
    async fn recorder_enforces_cap_and_live_fallback_on_db_error() {
        let dir = tempfile::tempdir().unwrap();
        let plugins_dir = tempfile::tempdir().unwrap();
        let config = test_config(dir.path(), plugins_dir.path());
        let pool = secuscan_db::open(&config.db_url).await.unwrap();
        let user = repo::users::create(&pool, "rec@test.local", "Rec", "h", "scanner")
            .await
            .unwrap();
        let task = repo::tasks::create(
            &pool,
            repo::tasks::NewTask {
                user_id: &user.id,
                plugin_id: "sevtest",
                plugin_name: "SevTest",
                target: Some("rec.example.test"),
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

        let (tx, rx) = mpsc::channel(64);
        let (btx, mut brx) = broadcast::channel(64);
        let metrics = Arc::new(Metrics::new());
        let rec = tokio::spawn(recorder_with_cap(
            rx,
            pool.clone(),
            btx,
            Arc::clone(&metrics),
            5,
        ));

        let task_uuid = uuid::Uuid::parse_str(&task.id).unwrap();
        let sink = EventSink::new(task_uuid, tx);
        sink.emit(TaskEvent::Phase(secuscan_core::models::Phase::Running))
            .await;
        for i in 0..4 {
            sink.emit(TaskEvent::LogLine {
                stream: secuscan_exec::StreamKind::Stdout,
                line: format!("line {i}"),
            })
            .await;
        }
        sink.emit(TaskEvent::Finished {
            status: TaskStatus::Completed,
            exit_code: Some(0),
        })
        .await;
        drop(sink);
        rec.await.unwrap();

        let rows = repo::misc::list_events(&pool, &task.id, 0, 100)
            .await
            .unwrap();
        // cap=5 -> 3 normal + 1 history_truncated + 1 finished = 5 rows
        assert_eq!(rows.len(), 5, "rows: {rows:?}");
        assert_eq!(rows[0].level, "phase");
        assert_eq!(rows[1].level, "log");
        assert_eq!(rows[2].level, "log");
        assert_eq!(rows[3].level, "truncated");
        assert_eq!(rows[3].seq, None);
        assert_eq!(rows[4].level, "finished");
        assert_eq!(rows[4].seq, Some(6));

        let mut frames = Vec::new();
        while let Ok(f) = brx.try_recv() {
            frames.push(f);
        }
        // Broadcast sees 3 normal + 1 truncated + 2 post-cap live-only + 1 finished = 7 frames
        assert_eq!(frames.len(), 7, "frames: {frames:?}");
        assert!(frames[3].persisted && frames[3].db_id.is_some());
        assert!(!frames[4].persisted && frames[4].db_id.is_none() && frames[4].seq == 4);
        assert!(!frames[5].persisted && frames[5].db_id.is_none() && frames[5].seq == 5);
        assert!(frames[6].persisted && frames[6].db_id.is_some() && frames[6].seq == 6);

        let snap = metrics.snapshot(0, 4096, 5, 4);
        assert_eq!(snap.events.truncated_tasks_total, 1);
        assert_eq!(snap.events.persisted_total, 5);

        // Now verify DB write failure still broadcasts live-only without cursor id.
        sqlx::query(
            "CREATE TRIGGER fail_task_events_insert
             BEFORE INSERT ON task_events
             FOR EACH ROW
             BEGIN
                 SELECT RAISE(ABORT, 'simulated event insert failure');
             END;",
        )
        .execute(&pool)
        .await
        .unwrap();

        let (tx2, rx2) = mpsc::channel(16);
        let (btx2, mut brx2) = broadcast::channel(16);
        let metrics2 = Arc::new(Metrics::new());
        let rec2 = tokio::spawn(recorder_with_cap(
            rx2,
            pool.clone(),
            btx2,
            Arc::clone(&metrics2),
            10,
        ));
        let sink2 = EventSink::new(task_uuid, tx2);
        sink2.emit(TaskEvent::Info("still live".into())).await;
        drop(sink2);
        rec2.await.unwrap();

        let live = brx2.try_recv().unwrap();
        assert!(!live.persisted);
        assert!(live.db_id.is_none());
        assert_eq!(live.seq, 1);
        assert_eq!(
            metrics2
                .snapshot(0, 4096, 5, 4)
                .events
                .persistence_errors_total,
            1
        );
    }

    #[tokio::test]
    async fn recorder_micro_batches_ready_backlog_preserving_order() {
        let dir = tempfile::tempdir().unwrap();
        let plugins_dir = tempfile::tempdir().unwrap();
        let config = test_config(dir.path(), plugins_dir.path());
        let pool = secuscan_db::open(&config.db_url).await.unwrap();
        let user = repo::users::create(&pool, "batch@test.local", "Batch", "h", "scanner")
            .await
            .unwrap();
        let task = repo::tasks::create(
            &pool,
            repo::tasks::NewTask {
                user_id: &user.id,
                plugin_id: "sevtest",
                plugin_name: "SevTest",
                target: Some("batch.example.test"),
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

        let (tx, rx) = mpsc::channel(256);
        let (btx, mut brx) = broadcast::channel(256);
        let metrics = Arc::new(Metrics::new());

        let task_uuid = uuid::Uuid::parse_str(&task.id).unwrap();
        let sink = EventSink::new(task_uuid, tx);
        // Pre-populate 130 events before spawning recorder so backlog exists immediately.
        for i in 0..129 {
            sink.emit(TaskEvent::LogLine {
                stream: secuscan_exec::StreamKind::Stdout,
                line: format!("batch line {i}"),
            })
            .await;
        }
        sink.emit(TaskEvent::Finished {
            status: TaskStatus::Completed,
            exit_code: Some(0),
        })
        .await;
        drop(sink);

        let rec = tokio::spawn(recorder_with_cap(
            rx,
            pool.clone(),
            btx,
            Arc::clone(&metrics),
            500,
        ));
        rec.await.unwrap();

        let rows = repo::misc::list_events(&pool, &task.id, 0, 500)
            .await
            .unwrap();
        assert_eq!(rows.len(), 130);
        for (idx, row) in rows.iter().enumerate() {
            assert_eq!(row.seq, Some((idx + 1) as i64));
        }

        let mut frames = Vec::new();
        while let Ok(f) = brx.try_recv() {
            frames.push(f);
        }
        assert_eq!(frames.len(), 130);
        assert_eq!(frames.last().unwrap().seq, 130);

        let snap = metrics.snapshot(0, 4096, 5, 4);
        assert_eq!(snap.events.persisted_total, 130);
        // 129 normal events batched in <=3 transactions + 1 Finished write <= 5 DB writes total
        assert!(
            snap.events.write_latency_ms.count <= 5,
            "expected batched writes, got count={}",
            snap.events.write_latency_ms.count
        );
    }
}
