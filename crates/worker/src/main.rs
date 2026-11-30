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
    let plugins_dir = env_or("SECUSCAN_PLUGINS_DIR", "./plugins");
    let Some(manifest) =
        secuscan_core::PluginRegistry::load_dir(std::path::Path::new(&plugins_dir))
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

    let (tx, mut rx) = tokio::sync::mpsc::channel::<secuscan_exec::EventEnvelope>(4096);
    let sink = secuscan_exec::EventSink::new(uuid::Uuid::new_v4(), tx);
    // Persist events exactly like the API's recorder (task_events table).
    let rec_pool = pool.clone();
    let rec_ts = secuscan_db::now();
    let recorder = tokio::spawn(async move {
        while let Some(env) = rx.recv().await {
            let level = match &env.event {
                secuscan_exec::TaskEvent::Error(_) => "error",
                secuscan_exec::TaskEvent::Warn(_) => "warn",
                _ => "info",
            };
            let _ = sqlx::query(
                "INSERT INTO task_events (task_id, ts, level, payload_json) VALUES (?1, ?2, ?3, ?4)",
            )
            .bind(env.task_id.to_string())
            .bind(&rec_ts)
            .bind(level)
            .bind(serde_json::to_string(&env.event).unwrap_or_default())
            .execute(&rec_pool)
            .await;
        }
    });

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

    let outcome = secuscan_exec::execute_task(
        &manifest,
        &inputs,
        &sink,
        cancel,
        auth,
        None, // OOB context: the receiver lives in the API process
        max_scan_time_secs,
    )
    .await;
    watcher.abort();
    drop(sink);
    let _ = recorder.await;

    // Only the claim holder may write results (cancel stays sticky).
    let wrote = repo::tasks::finish_claimed(
        &pool,
        &task.id,
        &worker_id,
        repo::tasks::FinishTask {
            status: outcome.status,
            exit_code: outcome.exit_code.map(|c| c as i64),
            error: outcome.error.as_deref(),
            stats_json: &serde_json::json!({
                "findings": outcome.findings.len(),
                "duration_ms": outcome.duration_ms,
                "worker": worker_id,
            })
            .to_string(),
            output: &outcome.output,
            output_truncated: outcome.output_truncated,
            status_detail: None,
        },
    )
    .await;

    match wrote {
        // Persist findings through the standard pipeline (FP memory, dedup).
        Ok(true) if !outcome.findings.is_empty() => {
            if let Err(e) = repo::findings::insert_many_with_provenance(
                &pool,
                &task.id,
                &task.plugin_id,
                Some(manifest.plugin.version.as_str()),
                &outcome.findings,
            )
            .await
            {
                tracing::error!("failed to persist findings for task {}: {e}", task.id);
            }
        }
        Ok(true) => {}
        Ok(false) => tracing::warn!(
            "task {} was reassigned while running; discarding this worker's results",
            task.id
        ),
        Err(e) => tracing::error!("failed to finalize task {}: {e}", task.id),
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

async fn finish_worker_bookkeeping(pool: &sqlx::SqlitePool, worker_id: &str, _task_id: &str) {
    let _ = repo::misc::bump_worker_claims(pool, worker_id, -1).await;
}
