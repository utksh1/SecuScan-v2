//! `secuscan-worker` — an out-of-process scan executor (Max-Parity Sprint 4,
//! issue #34).
//!
//! Workers share the API's SQLite database and claim queued tasks with an
//! atomic `BEGIN IMMEDIATE` transaction, so several workers (or the API's
//! own in-process TaskManager) can run side by side without double-claiming.
//! Each worker:
//!
//! * registers with a name + JSON capability tags + a max-concurrency cap,
//! * heartbeats every 10 s (the API prunes workers and releases claims
//!   whose heartbeat lapsed),
//! * claims → executes (the same `execute_task` path as the API) → persists
//!   findings → releases the claim,
//! * exits when `SECUSCAN_WORKER_IDLE_EXIT=secs` elapses without work (for
//!   autoscaled/CI workers).
//!
//! Configuration: `SECUSCAN_DB_URL`, `SECUSCAN_WORKER_NAME`, `SECUSCAN_WORKER_TAGS`
//! (comma-separated), `SECUSCAN_WORKER_MAX_CONCURRENT`, `SECUSCAN_ENC_KEY`,
//! `SECUSCAN_PLUGINS_DIR`. One worker per host needs nothing else; the
//! single-node default (no workers registered) keeps the API's in-process
//! execution.

use secuscan_db::repo;
use std::time::Duration;

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key)
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| default.to_string())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "secuscan_worker=info,secuscan_api=info,secuscan=info".into()),
        )
        .init();

    // Encryption: same key file/env contract as the API, so a worker can
    // decrypt credential-bearing columns.
    // Same contract as the API: init_from_env_or_file checks
    // SECUSCAN_ENC_KEY first, then the shared data-dir key file.
    let _ = secuscan_core::crypto::init_from_env_or_file(std::path::Path::new(&env_or(
        "SECUSCAN_DATA_DIR",
        "./data",
    )));
    secuscan_exec::init_tls();

    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(run())
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let db_url = env_or("SECUSCAN_DB_URL", "sqlite://./data/secuscan.db?mode=rwc");
    let pool = secuscan_db::open(&db_url).await?;
    secuscan_exec::native::set_db_pool(pool.clone());

    let worker_id = uuid::Uuid::new_v4().to_string();
    let name = env_or(
        "SECUSCAN_WORKER_NAME",
        &format!("worker-{}", &worker_id[..8]),
    );
    let tags: Vec<String> = env_or("SECUSCAN_WORKER_TAGS", "")
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let max_concurrent: i64 = env_or("SECUSCAN_WORKER_MAX_CONCURRENT", "4")
        .parse()
        .unwrap_or(4);
    let poll_interval = Duration::from_secs(
        env_or("SECUSCAN_WORKER_POLL_SECS", "2")
            .parse()
            .unwrap_or(2)
            .max(1),
    );
    let idle_exit_secs: Option<u64> = std::env::var("SECUSCAN_WORKER_IDLE_EXIT")
        .ok()
        .and_then(|v| v.parse().ok());
    let heartbeat_secs: u64 = 10;

    repo::misc::register_worker(
        &pool,
        &worker_id,
        &name,
        &serde_json::to_string(&tags).unwrap_or_else(|_| "[]".into()),
        max_concurrent,
    )
    .await?;
    tracing::info!(
        "worker {name} ({worker_id}) registered: tags={tags:?} max_concurrent={max_concurrent}"
    );

    let mut last_heartbeat = tokio::time::Instant::now();
    let mut last_work = tokio::time::Instant::now();
    // Capacity: one permit per running task, released when its run ends
    // (the old `active` counter was incremented and never decremented, so
    // after max_concurrent tasks the worker stopped claiming forever).
    let slots = std::sync::Arc::new(tokio::sync::Semaphore::new(max_concurrent.max(1) as usize));

    loop {
        tokio::time::sleep(poll_interval).await;

        // Heartbeat every 10 s.
        if last_heartbeat.elapsed() >= Duration::from_secs(heartbeat_secs) {
            last_heartbeat = tokio::time::Instant::now();
            if let Err(e) = repo::misc::heartbeat_worker(&pool, &worker_id).await {
                tracing::warn!("heartbeat failed: {e}");
            }
        }

        // Capacity check: never exceed the worker's own cap.
        let Ok(permit) = std::sync::Arc::clone(&slots).try_acquire_owned() else {
            continue;
        };

        match repo::tasks::claim_next(&pool, &worker_id).await {
            Ok(Some(task)) => {
                last_work = tokio::time::Instant::now();
                let _ = repo::misc::bump_worker_claims(&pool, &worker_id, 1).await;
                tracing::info!("claimed task {} ({})", task.id, task.plugin_id);
                let (pool, worker_id) = (pool.clone(), worker_id.clone());
                tokio::spawn(async move {
                    let _permit = permit; // held for the whole run, even on panic
                    run_task(pool, worker_id, task).await;
                });
            }
            Ok(None) => {
                // Idle: optionally exit (CI/autoscaled workers).
                if let Some(idle) = idle_exit_secs {
                    if last_work.elapsed() >= Duration::from_secs(idle) {
                        tracing::info!("idle for {idle}s — worker exiting");
                        break;
                    }
                }
            }
            Err(e) => tracing::error!("claim failed: {e}"),
        }
    }
    Ok(())
}

/// Execute one claimed task: same `execute_task` path as the API's manager.
async fn run_task(pool: sqlx::SqlitePool, worker_id: String, task: secuscan_db::models::TaskRow) {
    let plugins_dir = env_or("SECUSCAN_PLUGINS_DIR", "./plugins");
    run_task_in_dir(pool, worker_id, task, std::path::Path::new(&plugins_dir)).await;
}

async fn run_task_in_dir(
    pool: sqlx::SqlitePool,
    worker_id: String,
    task: secuscan_db::models::TaskRow,
    plugins_dir: &std::path::Path,
) {
    let started = std::time::Instant::now();
    // Start only while we still hold the claim: a claim released by the
    // stale sweeper and re-claimed elsewhere (or a task cancelled while
    // queued) must not run here as well.
    match repo::tasks::mark_running_claimed(&pool, &task.id, &worker_id).await {
        Ok(true) => {}
        Ok(false) => {
            tracing::warn!("task {} no longer held by this worker; skipping", task.id);
            finish_worker_bookkeeping(&pool, &worker_id, &task.id).await;
            return;
        }
        Err(e) => {
            tracing::error!("mark_running for task {} failed: {e}", task.id);
            finish_worker_bookkeeping(&pool, &worker_id, &task.id).await;
            return;
        }
    }

    let fail = |error: String, detail: &'static str| {
        let (pool, worker_id, id) = (pool.clone(), worker_id.clone(), task.id.clone());
        async move {
            let _ = repo::tasks::finish_claimed(
                &pool,
                &id,
                &worker_id,
                repo::tasks::FinishTask {
                    status: secuscan_core::models::TaskStatus::Failed,
                    exit_code: None,
                    error: Some(&error),
                    stats_json: "{}",
                    output: "",
                    output_truncated: false,
                    status_detail: Some(detail),
                },
            )
            .await;
            finish_worker_bookkeeping(&pool, &worker_id, &id).await;
        }
    };

    // Load the manifest from the shared plugins dir.
    let Some(manifest) = secuscan_core::PluginRegistry::load_dir(plugins_dir)
        .get(&task.plugin_id)
        .cloned()
    else {
        fail(
            format!("plugin `{}` not available on this worker", task.plugin_id),
            "plugin_unavailable_on_worker",
        )
        .await;
        return;
    };

    let (tx, rx) = tokio::sync::mpsc::channel::<secuscan_exec::EventEnvelope>(4096);
    let task_uuid = uuid::Uuid::parse_str(&task.id).unwrap_or_else(|_| uuid::Uuid::new_v4());
    let sink = secuscan_exec::EventSink::new(task_uuid, tx);
    // Persist events with the exact same cap, level mapping, and seq contract
    // as the API's recorder.
    let rec_pool = pool.clone();
    let recorder = tokio::spawn(record_worker_events_with_cap(
        rx,
        rec_pool,
        repo::misc::MAX_PERSISTED_EVENTS_PER_TASK,
    ));

    // An attached auth profile must resolve, exactly as in the API's
    // manager: silently scanning unauthenticated would produce misleading
    // results (the old worker dropped the profile and ran anyway).
    let auth = match secuscan_exec::native::resolve_for_task(
        &pool,
        task.auth_profile_id.as_deref(),
        &sink,
    )
    .await
    {
        Ok(a) => a,
        Err(e) => {
            drop(sink);
            let _ = recorder.await;
            fail(
                format!("auth profile resolution failed: {e}"),
                "auth_failed",
            )
            .await;
            return;
        }
    };

    // API-side cancellation (workers mode) flips the row to `cancelled`;
    // watch for it and stop the scan.
    let cancel = tokio_util::sync::CancellationToken::new();
    let watcher = {
        let (pool, id, cancel) = (pool.clone(), task.id.clone(), cancel.clone());
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                match repo::tasks::get(&pool, &id).await {
                    Ok(t) if t.status == "cancelled" => {
                        cancel.cancel();
                        return;
                    }
                    Ok(_) => {}
                    Err(e) => tracing::warn!("cancel watch for task {id}: {e}"),
                }
            }
        })
    };

    // Same per-scan soft cap as the manager (minutes -> seconds).
    let max_scan_time_secs: Option<u64> =
        serde_json::from_str::<serde_json::Value>(&task.options_json)
            .ok()
            .and_then(|o| o.get("max_scan_time_minutes").and_then(|v| v.as_i64()))
            .filter(|m| (1..=1440).contains(m))
            .map(|m| (m * 60) as u64);

    let inputs: std::collections::BTreeMap<String, serde_json::Value> =
        serde_json::from_str(&task.inputs_json).unwrap_or_default();

    let oob = secuscan_exec::native::OobCtx {
        task_id: task.id.clone(),
        workspace_id: task.workspace_id.clone(),
        marker: task.oob_marker.clone(),
        public_url: std::env::var("SECUSCAN_PUBLIC_URL")
            .ok()
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty()),
    };

    let outcome = secuscan_exec::execute_task(
        &manifest,
        &inputs,
        &sink,
        cancel,
        auth,
        Some(oob),
        max_scan_time_secs,
    )
    .await;
    let outcome = secuscan_exec::with_duration(outcome, started);
    watcher.abort();
    drop(sink);
    let _ = recorder.await;

    let stats_json = serde_json::json!({
        "findings": outcome.findings.len(),
        "duration_ms": outcome.duration_ms,
        "tool_exit_nonzero": outcome.tool_exit_nonzero,
        "worker": worker_id,
    })
    .to_string();
    let status_detail: Option<&str> = outcome
        .error
        .as_deref()
        .filter(|e| e.starts_with("timed out"))
        .map(|_| "timed_out");

    // Atomically persist terminal state (claim-conditional, cancel-sticky) +
    // findings, FP memory, dedup grouping, and inherited triage in one txn.
    let wrote = repo::tasks::persist_claimed_task_outcome(
        &pool,
        &task.id,
        &worker_id,
        repo::tasks::TaskOutcome {
            finish: repo::tasks::FinishTask {
                status: outcome.status,
                exit_code: outcome.exit_code.map(|c| c as i64),
                error: outcome.error.as_deref(),
                stats_json: &stats_json,
                output: &outcome.output,
                output_truncated: outcome.output_truncated,
                status_detail,
            },
            plugin_id: &task.plugin_id,
            plugin_version: Some(manifest.plugin.version.as_str()),
            workspace_id: task.workspace_id.as_deref(),
            target: task.target.as_deref(),
            findings: &outcome.findings,
        },
    )
    .await;

    match wrote {
        Ok(true) => {
            secuscan_api::attack_surface_aggregator::aggregate_for_task(
                &pool,
                task.workspace_id.as_deref(),
                &task.id,
                &task.plugin_id,
                &outcome.findings,
            )
            .await;
            secuscan_api::manager::spawn_post_commit_effects(
                pool.clone(),
                task.id.clone(),
                outcome.findings.clone(),
                true,
            );
        }
        Ok(false) => {
            tracing::warn!(
                "task {} was reassigned while running; discarding this worker's results",
                task.id
            );
        }
        Err(e) => {
            tracing::error!(
                task_id = %task.id,
                event_type = "finished",
                stage = "finish_task",
                error = %secuscan_core::models::redact_secrets(&e.to_string()),
                "failed to persist outcome for task"
            );
            let persist_err = format!("failed to persist task outcome: {e}");
            match repo::tasks::finish_claimed(
                &pool,
                &task.id,
                &worker_id,
                repo::tasks::FinishTask {
                    status: secuscan_core::models::TaskStatus::Failed,
                    exit_code: outcome.exit_code.map(|c| c as i64),
                    error: Some(&persist_err),
                    stats_json: &stats_json,
                    output: &outcome.output,
                    output_truncated: outcome.output_truncated,
                    status_detail: Some("persistence_failed"),
                },
            )
            .await
            {
                Ok(true) => {
                    secuscan_api::manager::spawn_post_commit_effects(
                        pool.clone(),
                        task.id.clone(),
                        Vec::new(),
                        false,
                    );
                }
                Ok(false) => {
                    tracing::warn!(
                        task_id = %task.id,
                        stage = "finish_task_fallback",
                        "task lost claim while recording persistence failure"
                    );
                }
                Err(e2) => {
                    tracing::error!(
                        task_id = %task.id,
                        event_type = "finished",
                        stage = "finish_task_fallback",
                        error = %secuscan_core::models::redact_secrets(&e2.to_string()),
                        "failed to mark task failed after persistence error"
                    );
                }
            }
        }
    }

    finish_worker_bookkeeping(&pool, &worker_id, &task.id).await;
    tracing::info!(
        "task {} finished: {:?} ({} findings, {:.1?})",
        task.id,
        outcome.status,
        outcome.findings.len(),
        started.elapsed()
    );
}

async fn record_worker_events_with_cap(
    mut rx: tokio::sync::mpsc::Receiver<secuscan_exec::EventEnvelope>,
    rec_pool: sqlx::SqlitePool,
    cap: usize,
) {
    let normal_cap = cap.saturating_sub(2);
    let mut persisted_count: usize = 0;
    let mut truncated_emitted = false;

    while let Some(env) = rx.recv().await {
        let task_key = env.task_id.to_string();
        let level = secuscan_exec::events::event_level(&env.event);
        let event_type = secuscan_exec::events::event_type_name(&env.event);
        let payload_json = serde_json::to_string(&env.event).unwrap_or_else(|_| "{}".into());

        if matches!(env.event, secuscan_exec::TaskEvent::Finished { .. }) {
            if let Err(e) = repo::misc::insert_event_seq(
                &rec_pool,
                &repo::misc::NewTaskEventSeq {
                    task_id: &task_key,
                    ts: &env.ts,
                    level,
                    payload_json: &payload_json,
                    seq: Some(env.seq as i64),
                },
            )
            .await
            {
                tracing::error!(
                    task_id = %task_key,
                    seq = env.seq,
                    event_type,
                    stage = "persist",
                    error = %secuscan_core::models::redact_secrets(&e.to_string()),
                    "worker failed to persist finished task event"
                );
            }
            continue;
        }

        if persisted_count < normal_cap {
            match repo::misc::insert_event_seq(
                &rec_pool,
                &repo::misc::NewTaskEventSeq {
                    task_id: &task_key,
                    ts: &env.ts,
                    level,
                    payload_json: &payload_json,
                    seq: Some(env.seq as i64),
                },
            )
            .await
            {
                Ok(_) => {
                    persisted_count += 1;
                }
                Err(e) => {
                    tracing::error!(
                        task_id = %task_key,
                        seq = env.seq,
                        event_type,
                        stage = "persist",
                        error = %secuscan_core::models::redact_secrets(&e.to_string()),
                        "worker failed to persist task event"
                    );
                }
            }
        } else if !truncated_emitted {
            truncated_emitted = true;
            let trunc_event = secuscan_exec::TaskEvent::HistoryTruncated {
                cap,
                persisted_count,
            };
            let trunc_ts = secuscan_core::models::now_iso();
            let trunc_level = secuscan_exec::events::event_level(&trunc_event);
            let trunc_payload = serde_json::to_string(&trunc_event).unwrap_or_else(|_| "{}".into());
            tracing::warn!(
                task_id = %task_key,
                event_type = "history_truncated",
                stage = "persist",
                cap,
                persisted_count,
                reason = "persisted_event_cap_reached",
                "worker persisted event cap reached; truncating persisted history"
            );
            if let Err(e) = repo::misc::insert_event_seq(
                &rec_pool,
                &repo::misc::NewTaskEventSeq {
                    task_id: &task_key,
                    ts: &trunc_ts,
                    level: trunc_level,
                    payload_json: &trunc_payload,
                    seq: None,
                },
            )
            .await
            {
                tracing::error!(
                    task_id = %task_key,
                    event_type = "history_truncated",
                    stage = "persist",
                    error = %secuscan_core::models::redact_secrets(&e.to_string()),
                    "worker failed to persist history_truncated marker"
                );
            }
        }
    }
}

async fn finish_worker_bookkeeping(pool: &sqlx::SqlitePool, worker_id: &str, _task_id: &str) {
    let _ = repo::misc::bump_worker_claims(pool, worker_id, -1).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use secuscan_core::models::{AnalystStatus, Finding, FindingKind, Severity, TaskStatus};

    #[tokio::test]
    async fn worker_run_task_applies_fp_dedup_triage_events_and_attack_surface() {
        let dir = tempfile::tempdir().unwrap();
        let plugins_dir = tempfile::tempdir().unwrap();
        std::fs::write(
            plugins_dir.path().join("worker-sev.toml"),
            r#"
[plugin]
id = "worker-sev"
name = "Worker Sev"
version = "1.2.3"
description = "worker test"
category = "test"

[engine]
type = "cli"
binary = "sh"
timeout_seconds = 15
output_format = "text"
argv = ["sh", "-c", "echo 'ISSUE ONE'; echo 'ISSUE TWO'"]

[[fields]]
id = "target"
label = "Target"
type = "string"
required = true

[parser]
type = "passthrough"

[[static_rules]]
pattern = "ISSUE ONE"
title = "Worker issue one"
severity = "high"
category = "Test"

[[static_rules]]
pattern = "ISSUE TWO"
title = "Worker issue two"
severity = "low"
category = "Test"

[safety]
level = "safe"
requires_consent = false
max_concurrent = 2
max_per_hour = 0
"#,
        )
        .unwrap();

        let db_url = format!("sqlite://{}/w.db?mode=rwc", dir.path().display());
        let pool = secuscan_db::open(&db_url).await.unwrap();
        let user = repo::users::create(&pool, "w@test.local", "W", "h", "scanner")
            .await
            .unwrap();
        repo::misc::register_worker(&pool, "w1", "worker-1", "[]", 2)
            .await
            .unwrap();

        // Pre-seed task 1 with triage override on "Worker issue one" and FP memory on "Worker issue two".
        let seed_task = repo::tasks::create(
            &pool,
            repo::tasks::NewTask {
                user_id: &user.id,
                plugin_id: "worker-sev",
                plugin_name: "Worker Sev",
                target: Some("worker-target.test"),
                inputs_json: r#"{"target":"worker-target.test"}"#,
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
        let mut f_seed = Finding::new(
            "Worker issue one",
            "Test",
            Severity::High,
            FindingKind::ValidatedIssue,
        );
        f_seed.url = Some("https://worker-target.test/a".into());
        let seed_ids = repo::tasks::persist_task_outcome(
            &pool,
            &seed_task.id,
            repo::tasks::TaskOutcome {
                finish: repo::tasks::FinishTask {
                    status: TaskStatus::Completed,
                    exit_code: Some(0),
                    error: None,
                    stats_json: "{}",
                    output: "",
                    output_truncated: false,
                    status_detail: None,
                },
                plugin_id: "worker-sev",
                plugin_version: Some("1.2.3"),
                workspace_id: None,
                target: Some("worker-target.test"),
                findings: &[f_seed],
            },
        )
        .await
        .unwrap();
        repo::findings::update_triage(
            &pool,
            &seed_ids[0],
            Some(AnalystStatus::Confirmed),
            Some(Some("critical")),
            Some("high"),
            Some(true),
            Some("confirmed"),
            &user.id,
        )
        .await
        .unwrap();
        repo::finding_dedup::remember_false_positive(
            &pool,
            None,
            "worker-sev",
            "Worker issue two",
            "worker-target.test",
            &user.id,
            Some("fp"),
        )
        .await
        .unwrap();

        // Now create task 2, claim it as worker w1, and execute via run_task_in_dir.
        let t2 = repo::tasks::create(
            &pool,
            repo::tasks::NewTask {
                user_id: &user.id,
                plugin_id: "worker-sev",
                plugin_name: "Worker Sev",
                target: Some("worker-target.test"),
                inputs_json: r#"{"target":"worker-target.test"}"#,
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
        let claimed = repo::tasks::claim_next(&pool, "w1").await.unwrap().unwrap();
        assert_eq!(claimed.id, t2.id);

        run_task_in_dir(pool.clone(), "w1".to_string(), claimed, plugins_dir.path()).await;

        let done = repo::tasks::get(&pool, &t2.id).await.unwrap();
        assert_eq!(done.status, "completed");

        let findings = repo::findings::list_all_for_task(&pool, &t2.id)
            .await
            .unwrap();
        assert_eq!(findings.len(), 2);
        let one = findings
            .iter()
            .find(|f| f.title == "Worker issue one")
            .unwrap();
        assert_eq!(one.plugin_version.as_deref(), Some("1.2.3"));
        assert_eq!(one.severity_override.as_deref(), Some("critical"));
        assert_eq!(one.risk_level.as_deref(), Some("high"));
        assert_eq!(one.verified, Some(1));
        assert!(one.group_id.is_some());

        let two = findings
            .iter()
            .find(|f| f.title == "Worker issue two")
            .unwrap();
        assert_eq!(two.analyst_status, "false_positive");
        assert!(two.group_id.is_some());

        // task_events actually landed under t2.id (no FK drop!).
        let events = repo::misc::list_events(&pool, &t2.id, 0, 50).await.unwrap();
        assert!(!events.is_empty(), "worker events recorded against task id");
    }

    #[tokio::test]
    async fn worker_run_task_marks_persistence_failed_on_finding_insert_error() {
        let dir = tempfile::tempdir().unwrap();
        let plugins_dir = tempfile::tempdir().unwrap();
        std::fs::write(
            plugins_dir.path().join("worker-persist.toml"),
            r#"
[plugin]
id = "worker-persist"
name = "Worker Persist"
version = "1.0.0"
description = "worker persistence test"
category = "test"

[engine]
type = "cli"
binary = "sh"
timeout_seconds = 15
output_format = "text"
argv = ["sh", "-c", "echo 'ISSUE ONE'; echo 'ISSUE TWO'"]

[[fields]]
id = "target"
label = "Target"
type = "string"
required = true

[parser]
type = "passthrough"

[[static_rules]]
pattern = "ISSUE ONE"
title = "Worker issue one"
severity = "high"
category = "Test"

[[static_rules]]
pattern = "ISSUE TWO"
title = "Worker issue two"
severity = "low"
category = "Test"

[safety]
level = "safe"
requires_consent = false
max_concurrent = 2
max_per_hour = 0
"#,
        )
        .unwrap();

        let db_url = format!("sqlite://{}/wp.db?mode=rwc", dir.path().display());
        let pool = secuscan_db::open(&db_url).await.unwrap();
        let user = repo::users::create(&pool, "wp@test.local", "WP", "h", "scanner")
            .await
            .unwrap();
        repo::misc::register_worker(&pool, "w1", "worker-1", "[]", 2)
            .await
            .unwrap();

        let task = repo::tasks::create(
            &pool,
            repo::tasks::NewTask {
                user_id: &user.id,
                plugin_id: "worker-persist",
                plugin_name: "Worker Persist",
                target: Some("wp.example.test"),
                inputs_json: r#"{"target":"wp.example.test"}"#,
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
        let claimed = repo::tasks::claim_next(&pool, "w1").await.unwrap().unwrap();
        repo::misc::bump_worker_claims(&pool, "w1", 1)
            .await
            .unwrap();

        sqlx::query(
            "CREATE TRIGGER fail_worker_findings_insert
             BEFORE INSERT ON findings
             FOR EACH ROW
             WHEN NEW.title = 'Worker issue two'
             BEGIN
                 SELECT RAISE(ABORT, 'simulated insert failure');
             END;",
        )
        .execute(&pool)
        .await
        .unwrap();

        run_task_in_dir(pool.clone(), "w1".to_string(), claimed, plugins_dir.path()).await;

        let done = repo::tasks::get(&pool, &task.id).await.unwrap();
        assert_eq!(done.status, "failed");
        assert_eq!(done.status_detail.as_deref(), Some("persistence_failed"));
        let err = done.error.as_deref().unwrap_or("");
        assert!(
            !err.is_empty() && err.contains("simulated insert failure"),
            "expected persistence failure error, got: {err:?}"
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

        let workers = repo::misc::list_workers(&pool).await.unwrap();
        assert_eq!(workers[0].claimed_count, 0);
    }

    #[tokio::test]
    async fn worker_run_task_fails_loudly_with_auth_failed_when_auth_profile_missing() {
        let dir = tempfile::tempdir().unwrap();
        let plugins_dir = tempfile::tempdir().unwrap();
        let sentinel = dir.path().join("scanner_ran");
        std::fs::write(
            plugins_dir.path().join("worker-auth.toml"),
            r#"
[plugin]
id = "worker-auth"
name = "Worker Auth"
version = "1.0.0"
description = "worker auth test"
category = "test"

[engine]
type = "cli"
binary = "sh"
timeout_seconds = 15
output_format = "text"
argv = ["sh", "-c", "touch \"$1\" && echo 'ISSUE ONE'", "sh", "{flag_path}"]

[[fields]]
id = "target"
label = "Target"
type = "string"
required = true

[[fields]]
id = "flag_path"
label = "Flag Path"
type = "string"
required = true

[parser]
type = "passthrough"

[[static_rules]]
pattern = "ISSUE ONE"
title = "Worker issue one"
severity = "high"
category = "Test"

[safety]
level = "safe"
requires_consent = false
max_concurrent = 2
max_per_hour = 0
"#,
        )
        .unwrap();

        let db_url = format!("sqlite://{}/wa.db?mode=rwc", dir.path().display());
        let pool = secuscan_db::open(&db_url).await.unwrap();
        let user = repo::users::create(&pool, "wa@test.local", "WA", "h", "scanner")
            .await
            .unwrap();
        repo::misc::register_worker(&pool, "w1", "worker-1", "[]", 2)
            .await
            .unwrap();

        let profile = repo::auth_profiles::create(
            &pool,
            None,
            "ephemeral-auth",
            "header",
            r#"{"headers":{"Authorization":"Bearer tok"}}"#,
            "",
            &user.id,
        )
        .await
        .unwrap();

        let inputs = serde_json::json!({
            "target": "127.0.0.1",
            "flag_path": sentinel.to_string_lossy(),
        })
        .to_string();
        let task = repo::tasks::create(
            &pool,
            repo::tasks::NewTask {
                user_id: &user.id,
                plugin_id: "worker-auth",
                plugin_name: "Worker Auth",
                target: Some("wa.example.test"),
                inputs_json: &inputs,
                options_json: "{}",
                workflow_run_id: None,
                workspace_id: None,
                schedule_id: None,
                auth_profile_id: Some(&profile.id),
                oob_marker: None,
                vpn_profile_id: None,
            },
        )
        .await
        .unwrap();
        let claimed = repo::tasks::claim_next(&pool, "w1").await.unwrap().unwrap();
        assert_eq!(
            claimed.auth_profile_id.as_deref(),
            Some(profile.id.as_str())
        );

        // Delete the auth profile after claim so resolve_for_task cannot load it.
        sqlx::query("DELETE FROM auth_profiles WHERE id = ?1")
            .bind(&profile.id)
            .execute(&pool)
            .await
            .unwrap();

        run_task_in_dir(pool.clone(), "w1".to_string(), claimed, plugins_dir.path()).await;

        let done = repo::tasks::get(&pool, &task.id).await.unwrap();
        assert_eq!(done.status, "failed");
        assert_eq!(done.status_detail.as_deref(), Some("auth_failed"));
        let err = done.error.as_deref().unwrap_or("");
        assert!(
            err.contains("auth profile resolution failed"),
            "expected auth failure message, got: {err:?}"
        );
        assert!(
            !sentinel.exists(),
            "scanner must never execute unauthenticated when attached auth profile fails"
        );
        assert!(repo::findings::list_all_for_task(&pool, &task.id)
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn worker_run_task_discards_results_on_claim_loss() {
        let dir = tempfile::tempdir().unwrap();
        let plugins_dir = tempfile::tempdir().unwrap();
        let started_flag = dir.path().join("started");
        let proceed_flag = dir.path().join("proceed");
        std::fs::write(
            plugins_dir.path().join("worker-claim.toml"),
            r#"
[plugin]
id = "worker-claim"
name = "Worker Claim"
version = "1.0.0"
description = "worker claim loss test"
category = "test"

[engine]
type = "cli"
binary = "sh"
timeout_seconds = 15
output_format = "text"
argv = ["sh", "-c", "touch \"$1/started\"; i=0; while [ ! -f \"$1/proceed\" ] && [ $i -lt 250 ]; do sleep 0.02; i=$((i+1)); done; echo 'ISSUE ONE'", "sh", "{flag_dir}"]

[[fields]]
id = "target"
label = "Target"
type = "string"
required = true

[[fields]]
id = "flag_dir"
label = "Flag Dir"
type = "string"
required = true

[parser]
type = "passthrough"

[[static_rules]]
pattern = "ISSUE ONE"
title = "Displaced finding"
severity = "high"
category = "Test"

[safety]
level = "safe"
requires_consent = false
max_concurrent = 2
max_per_hour = 0
"#,
        )
        .unwrap();

        let db_url = format!("sqlite://{}/wc.db?mode=rwc", dir.path().display());
        let pool = secuscan_db::open(&db_url).await.unwrap();
        let user = repo::users::create(&pool, "wc@test.local", "WC", "h", "scanner")
            .await
            .unwrap();
        repo::misc::register_worker(&pool, "w1", "worker-1", "[]", 2)
            .await
            .unwrap();
        repo::misc::register_worker(&pool, "w2", "worker-2", "[]", 2)
            .await
            .unwrap();

        let inputs = serde_json::json!({
            "target": "127.0.0.1",
            "flag_dir": dir.path().to_string_lossy(),
        })
        .to_string();
        let task = repo::tasks::create(
            &pool,
            repo::tasks::NewTask {
                user_id: &user.id,
                plugin_id: "worker-claim",
                plugin_name: "Worker Claim",
                target: Some("wc.example.test"),
                inputs_json: &inputs,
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
        let claimed = repo::tasks::claim_next(&pool, "w1").await.unwrap().unwrap();
        repo::misc::bump_worker_claims(&pool, "w1", 1)
            .await
            .unwrap();

        let pdir = plugins_dir.path().to_path_buf();
        let pool_c = pool.clone();
        let handle = tokio::spawn(async move {
            run_task_in_dir(pool_c, "w1".to_string(), claimed, &pdir).await;
        });

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !started_flag.exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "worker did not start plugin execution in time"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Reassign the task claim while worker w1 is mid-execution.
        sqlx::query("UPDATE tasks SET claimed_by = 'w2' WHERE id = ?1")
            .bind(&task.id)
            .execute(&pool)
            .await
            .unwrap();
        std::fs::write(&proceed_flag, b"go").unwrap();

        handle.await.unwrap();

        assert!(repo::findings::list_all_for_task(&pool, &task.id)
            .await
            .unwrap()
            .is_empty());
        let group_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM finding_groups")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(group_count, 0);

        let after = repo::tasks::get(&pool, &task.id).await.unwrap();
        assert_eq!(after.claimed_by.as_deref(), Some("w2"));
        assert_eq!(after.status, "running");

        let workers = repo::misc::list_workers(&pool).await.unwrap();
        let w1 = workers.iter().find(|w| w.id == "w1").unwrap();
        assert_eq!(w1.claimed_count, 0);
    }

    #[tokio::test]
    async fn worker_recorder_enforces_cap_preserves_levels_and_always_persists_finished() {
        let dir = tempfile::tempdir().unwrap();
        let db_url = format!("sqlite://{}/wcap.db?mode=rwc", dir.path().display());
        let pool = secuscan_db::open(&db_url).await.unwrap();
        let user = repo::users::create(&pool, "wc@test.local", "WC", "h", "scanner")
            .await
            .unwrap();
        let task = repo::tasks::create(
            &pool,
            repo::tasks::NewTask {
                user_id: &user.id,
                plugin_id: "sevtest",
                plugin_name: "SevTest",
                target: Some("wc.example.test"),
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

        let (tx, rx) = tokio::sync::mpsc::channel(64);
        let task_uuid = uuid::Uuid::parse_str(&task.id).unwrap();
        let sink = secuscan_exec::EventSink::new(task_uuid, tx);
        let rec = tokio::spawn(record_worker_events_with_cap(rx, pool.clone(), 5));

        sink.emit(secuscan_exec::TaskEvent::Phase(
            secuscan_core::models::Phase::Running,
        ))
        .await;
        for i in 0..5 {
            sink.emit(secuscan_exec::TaskEvent::LogLine {
                stream: secuscan_exec::StreamKind::Stdout,
                line: format!("line {i}"),
            })
            .await;
        }
        sink.emit(secuscan_exec::TaskEvent::Finished {
            status: TaskStatus::Completed,
            exit_code: Some(0),
        })
        .await;
        drop(sink);
        rec.await.unwrap();

        let rows = repo::misc::list_events(&pool, &task.id, 0, 100)
            .await
            .unwrap();
        // cap=5 -> 3 normal + 1 history_truncated + 1 finished = 5
        assert_eq!(rows.len(), 5, "rows: {rows:?}");
        assert_eq!(rows[0].level, "phase");
        assert_eq!(rows[0].seq, Some(1));
        assert_eq!(rows[1].level, "log");
        assert_eq!(rows[1].seq, Some(2));
        assert_eq!(rows[2].level, "log");
        assert_eq!(rows[2].seq, Some(3));
        assert_eq!(rows[3].level, "truncated");
        assert_eq!(rows[3].seq, None);
        assert!(rows[3].payload_json.contains("history_truncated"));
        assert_eq!(rows[4].level, "finished");
        assert_eq!(rows[4].seq, Some(7));
    }
}
