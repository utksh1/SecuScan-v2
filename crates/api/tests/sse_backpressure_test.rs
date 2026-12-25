//! Acceptance and failure-injection tests for Issue #46:
//! task-event backpressure, per-task sequence/gap SSE signaling,
//! persisted-event cap markers, pipeline/DB metrics, and secret-redacted
//! structured logs.

use axum::Router;
use secuscan_api::metrics::Metrics;
use secuscan_api::state::AppState;
use secuscan_core::models::{Phase, TaskStatus};
use secuscan_core::PluginRegistry;
use secuscan_db::repo;
use secuscan_exec::{EventSink, StreamKind, TaskEvent};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::sync::mpsc;
use tracing_subscriber::fmt::MakeWriter;

// ---------------------------------------------------------------------------
// Global tracing capture buffer (captures logs from spawned background tasks)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct SharedLogWriter(Arc<Mutex<String>>);

impl<'a> MakeWriter<'a> for SharedLogWriter {
    type Writer = LogBufferGuard;

    fn make_writer(&'a self) -> Self::Writer {
        LogBufferGuard(Arc::clone(&self.0))
    }
}

struct LogBufferGuard(Arc<Mutex<String>>);

impl std::io::Write for LogBufferGuard {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let s = String::from_utf8_lossy(buf);
        self.0.lock().unwrap().push_str(&s);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn init_test_tracing() -> &'static Arc<Mutex<String>> {
    static LOG_BUF: OnceLock<Arc<Mutex<String>>> = OnceLock::new();
    LOG_BUF.get_or_init(|| {
        let buf = Arc::new(Mutex::new(String::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_writer(SharedLogWriter(Arc::clone(&buf)))
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .finish();
        let _ = tracing::subscriber::set_global_default(subscriber);
        buf
    })
}

// ---------------------------------------------------------------------------
// Test server & SSE helpers (mirrors tests/api_test.rs conventions)
// ---------------------------------------------------------------------------

struct TestServer {
    pub base: String,
    pub state: Arc<AppState>,
    _db_dir: tempfile::TempDir,
    _plugins_dir: tempfile::TempDir,
}

async fn spawn_app() -> TestServer {
    let _ = init_test_tracing();
    secuscan_exec::init_tls();
    let _ = secuscan_core::crypto::init_with_secret("sse-backpressure-test-enc-key");

    let db_dir = tempfile::tempdir().unwrap();
    let plugins_dir = tempfile::tempdir().unwrap();
    std::fs::write(
        plugins_dir.path().join("sevtest.toml"),
        r#"
[plugin]
id = "sevtest"
name = "Severity Test Tool"
version = "1.0.0"
description = "emits deterministic findings"
category = "test"

[engine]
type = "cli"
binary = "sh"
timeout_seconds = 30
output_format = "text"
argv = ["sh", "-c", "echo 'SEVTEST HIGH issue'; echo 'SENSITIVE_FINDING_PROOF_SECRET_ABC'"]

[[fields]]
id = "target"
label = "Target"
type = "string"
required = true

[parser]
type = "passthrough"

[[static_rules]]
pattern = "SEVTEST HIGH"
title = "High test finding"
severity = "high"
category = "Test"

[safety]
level = "safe"
requires_consent = false
max_concurrent = 4
max_per_hour = 0
"#,
    )
    .unwrap();

    let config = Arc::new(secuscan_api::config::Config {
        addr: "127.0.0.1:0".parse().unwrap(),
        db_url: format!(
            "sqlite://{}?mode=rwc",
            db_dir.path().join("test.db").display()
        ),
        db_max_connections: 5,
        db_busy_timeout_ms: 5000,
        jwt_secret: "sse-backpressure-test-jwt-secret".to_string(),
        plugins_dir: plugins_dir.path().to_path_buf(),
        frontend_dir: db_dir.path().join("no-such-frontend"),
        data_dir: db_dir.path().to_path_buf(),
        reports_dir: db_dir.path().join("reports"),
        admin_email: format!("admin-{}@test.local", uuid::Uuid::new_v4().simple()),
        admin_password: Some("admin-password-123".to_string()),
        denied_capabilities: vec![],
        allow_register: false,
        cors_origin: None,
        cookie_secure: false,
        max_concurrent_tasks: 4,
        schedule_tick_secs: 30,
        ai_base_url: None,
        ai_api_key: None,
        enc_key: None,
        exec_mode: "local".to_string(),
        preflight_reachability: false,
        public_url: Some("http://oob.test.local".to_string()),
        trust_proxy: false,
    });

    let db = secuscan_db::open(&config.db_url).await.unwrap();
    secuscan_api::seed::seed_admin(&db, &config).await;
    let registry = PluginRegistry::load_dir(&config.plugins_dir);
    assert!(registry.issues().is_empty(), "{:?}", registry.issues());
    let tasks = secuscan_api::manager::TaskManager::start(db.clone(), config.clone());
    let metrics = tasks.metrics.clone();
    let state = Arc::new(AppState {
        rate_limiter: secuscan_api::rate_limit::RateLimiter::from_env(),
        login_limiter: Default::default(),
        db,
        config: config.clone(),
        registry: Arc::new(tokio::sync::RwLock::new(registry)),
        tasks,
        metrics,
    });

    let app: Router = secuscan_api::build_app(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    TestServer {
        base: format!("http://{addr}/api/v1"),
        state,
        _db_dir: db_dir,
        _plugins_dir: plugins_dir,
    }
}

fn client() -> reqwest::Client {
    reqwest::Client::builder().build().unwrap()
}

async fn login_as(s: &TestServer, email: &str, password: &str) -> String {
    let resp = client()
        .post(format!("{}/auth/login", s.base))
        .json(&serde_json::json!({
            "email": email,
            "password": password,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    body["access_token"].as_str().unwrap().to_string()
}

async fn login_admin(s: &TestServer) -> (reqwest::Client, String) {
    let token = login_as(s, &s.state.config.admin_email, "admin-password-123").await;
    (client(), token)
}

async fn create_running_task_row(s: &TestServer) -> String {
    let admin = repo::users::find_by_email(&s.state.db, &s.state.config.admin_email)
        .await
        .unwrap()
        .unwrap();
    let task = repo::tasks::create(
        &s.state.db,
        repo::tasks::NewTask {
            user_id: &admin.id,
            plugin_id: "sevtest",
            plugin_name: "Severity Test Tool",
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
    repo::tasks::mark_running(&s.state.db, &task.id)
        .await
        .unwrap();
    task.id
}

#[derive(Debug, Clone)]
struct ParsedSseEvent {
    event: Option<String>,
    id: Option<String>,
    data: serde_json::Value,
}

fn parse_sse_blocks(raw: &str) -> Vec<ParsedSseEvent> {
    let normalized = raw.replace("\r\n", "\n");
    let mut out = Vec::new();
    for block in normalized.split("\n\n") {
        let mut event = None;
        let mut id = None;
        let mut data_lines = Vec::new();
        for line in block.lines() {
            if line.is_empty() || line.starts_with(':') {
                continue;
            }
            if let Some(rest) = line.strip_prefix("event:") {
                event = Some(rest.trim().to_string());
            } else if let Some(rest) = line.strip_prefix("id:") {
                id = Some(rest.trim().to_string());
            } else if let Some(rest) = line.strip_prefix("data:") {
                data_lines.push(rest.trim().to_string());
            }
        }
        if !data_lines.is_empty() {
            let joined = data_lines.join("\n");
            let data = serde_json::from_str::<serde_json::Value>(&joined)
                .unwrap_or_else(|_| serde_json::Value::String(joined));
            out.push(ParsedSseEvent { event, id, data });
        }
    }
    out
}

async fn fetch_metrics(c: &reqwest::Client, base: &str, token: &str) -> serde_json::Value {
    let resp = c
        .get(format!("{base}/metrics"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    resp.json().await.unwrap()
}

// ---------------------------------------------------------------------------
// 1. Slow SSE client / broadcast lag (`RecvError::Lagged`)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn sse_broadcast_lag_emits_gap_and_increments_metrics() {
    let s = spawn_app().await;
    let (c, token) = login_admin(&s).await;
    let task_id = create_running_task_row(&s).await;

    // Open a live SSE stream and immediately pause reading chunks so the
    // loopback TCP socket fills up and axum's broadcast receiver lags behind.
    let mut resp = c
        .get(format!("{}/tasks/{task_id}/stream", s.base))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    // Give the server handler a moment to register the broadcast subscriber.
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Flood ~1,800 large (16 KiB) LogLine events (~29 MiB total) so TCP
    // backpressure stalls the SSE task long enough for the 1,024-slot
    // broadcast channel to wrap around, while pacing mpsc depth so the
    // recorder does not drop.
    let sink = s.state.tasks.event_sink(&task_id);
    let payload_pad = "L".repeat(16 * 1024);
    for i in 0..1800 {
        while s.state.tasks.queue_depth() > 3500 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        sink.emit(TaskEvent::LogLine {
            stream: StreamKind::Stdout,
            line: format!("flood-{i}-{payload_pad}"),
        })
        .await;
    }

    // Wait for the recorder to finish persisting & broadcasting the flood
    // while our client is still paused.
    let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while s.state.tasks.queue_depth() > 0 && tokio::time::Instant::now() < drain_deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;

    sink.emit(TaskEvent::Finished {
        status: TaskStatus::Completed,
        exit_code: Some(0),
    })
    .await;

    // Now resume reading the SSE response until Finished closes the stream.
    let mut raw = String::new();
    let read_res = tokio::time::timeout(Duration::from_secs(15), async {
        while let Some(chunk) = resp.chunk().await.unwrap() {
            raw.push_str(&String::from_utf8_lossy(&chunk));
        }
    })
    .await;
    assert!(read_res.is_ok(), "timed out draining SSE stream after lag");

    let events = parse_sse_blocks(&raw);
    let gap = events
        .iter()
        .find(|e| {
            e.event.as_deref() == Some("gap")
                && e.data.get("reason").and_then(|r| r.as_str()) == Some("broadcast_lag")
        })
        .unwrap_or_else(|| {
            panic!(
                "expected event: gap with reason=broadcast_lag; saw {} events (last 5: {:?})",
                events.len(),
                events.iter().rev().take(5).collect::<Vec<_>>()
            )
        });

    assert!(
        gap.data["missed"].as_u64().unwrap_or(0) > 0,
        "missed must be > 0: {:?}",
        gap.data
    );
    assert!(
        gap.data.get("last_id").is_some(),
        "missing last_id: {gap:?}"
    );
    assert_eq!(
        gap.data["recovery_after"], gap.data["last_id"],
        "recovery_after should match last_id: {gap:?}"
    );
    assert_eq!(gap.data["task_id"], task_id);

    let metrics = fetch_metrics(&c, &s.base, &token).await;
    assert!(
        metrics["events"]["broadcast_lagged_total"]
            .as_u64()
            .unwrap_or(0)
            > 0,
        "broadcast_lagged_total should increment: {metrics}"
    );
}

// ---------------------------------------------------------------------------
// 2. Disconnected receivers do not block or panic recorder or task execution
// ---------------------------------------------------------------------------

#[tokio::test]
async fn disconnected_sse_receivers_do_not_block_or_panic() {
    let s = spawn_app().await;
    let (c, token) = login_admin(&s).await;
    let task_id = create_running_task_row(&s).await;

    // Connect two HTTP SSE streams + a raw broadcast subscriber, then drop all of them.
    let resp1 = c
        .get(format!("{}/tasks/{task_id}/stream", s.base))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    let resp2 = c
        .get(format!("{}/tasks/{task_id}/stream", s.base))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp1.status(), 200);
    assert_eq!(resp2.status(), 200);
    let raw_rx = s.state.tasks.subscribe();

    tokio::time::sleep(Duration::from_millis(50)).await;
    drop(resp1);
    drop(resp2);
    drop(raw_rx);

    // Wait briefly for Axum stream tasks to notice closed sockets and drop guards.
    let active_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while s.state.metrics.snapshot(0, 0, 0, 0).sse.connections_active > 0
        && tokio::time::Instant::now() < active_deadline
    {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Emit events directly via sink even with zero receivers attached.
    let sink = s.state.tasks.event_sink(&task_id);
    for i in 0..20 {
        sink.emit(TaskEvent::LogLine {
            stream: StreamKind::Stdout,
            line: format!("line-no-receivers-{i}"),
        })
        .await;
    }
    sink.emit(TaskEvent::Finished {
        status: TaskStatus::Completed,
        exit_code: Some(0),
    })
    .await;

    // Also run a real task through POST /tasks to verify full execution succeeds.
    let resp = c
        .post(format!("{}/tasks", s.base))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "plugin_id": "sevtest",
            "inputs": {"target": "127.0.0.1"},
            "consent_granted": true,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201);
    let created: serde_json::Value = resp.json().await.unwrap();
    let real_task_id = created["id"].as_str().unwrap().to_string();

    let mut status = String::new();
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let t: serde_json::Value = c
            .get(format!("{}/tasks/{real_task_id}", s.base))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        status = t["status"].as_str().unwrap().to_string();
        if status == "completed" || status == "failed" {
            break;
        }
    }
    assert_eq!(status, "completed");

    let persisted = repo::misc::list_events(&s.state.db, &task_id, 0, 100)
        .await
        .unwrap();
    assert_eq!(persisted.len(), 21);

    let metrics = fetch_metrics(&c, &s.base, &token).await;
    assert_eq!(metrics["sse"]["connections_active"], 0);
}

// ---------------------------------------------------------------------------
// 3. mpsc channel saturation & sequence gap
// ---------------------------------------------------------------------------

#[tokio::test]
async fn mpsc_small_channel_saturation_drops_bulk_bounded_and_skips_seq() {
    let metrics = Arc::new(Metrics::new());
    let (tx, mut rx) = mpsc::channel(2);
    let m_enq = Arc::clone(&metrics);
    let m_drop = Arc::clone(&metrics);
    let sink = EventSink::new(uuid::Uuid::new_v4(), tx)
        .with_timeouts(Duration::from_millis(25), Duration::from_millis(80))
        .with_enqueue_hook(move || m_enq.inc_events_enqueued())
        .with_drop_hook(move |info| m_drop.record_event_dropped(info.critical));

    // Fill the 2-slot channel with bulk events (seq 1, 2).
    sink.emit(TaskEvent::LogLine {
        stream: StreamKind::Stdout,
        line: "bulk-1".into(),
    })
    .await;
    sink.emit(TaskEvent::Progress {
        done: 1,
        total: 5,
        message: "step-1".into(),
    })
    .await;

    // Emit 2 more bulk events while no consumer reads; each must drop after ~25 ms (bounded).
    let start = std::time::Instant::now();
    sink.emit(TaskEvent::LogLine {
        stream: StreamKind::Stdout,
        line: "bulk-dropped-3".into(),
    })
    .await;
    sink.emit(TaskEvent::Progress {
        done: 2,
        total: 5,
        message: "progress-dropped-4".into(),
    })
    .await;
    assert!(
        start.elapsed() < Duration::from_millis(500),
        "bulk drops exceeded bounded wait: {:?}",
        start.elapsed()
    );

    let snap = metrics.snapshot(0, 2, 0, 0);
    assert_eq!(snap.events.enqueued_total, 2);
    assert_eq!(snap.events.dropped_total, 2);
    assert_eq!(snap.events.dropped_critical_total, 0);

    // A critical event when still saturated drops after critical_timeout and increments critical counter.
    sink.emit(TaskEvent::Phase(Phase::Running)).await; // seq 5 (dropped)
    let snap2 = metrics.snapshot(0, 2, 0, 0);
    assert_eq!(snap2.events.dropped_total, 3);
    assert_eq!(snap2.events.dropped_critical_total, 1);

    // Drain 1 slot and emit critical Finished -> delivered with seq = 6 (visible gap after seq 2).
    let e1 = rx.recv().await.unwrap();
    let e2 = rx.recv().await.unwrap();
    sink.emit(TaskEvent::Finished {
        status: TaskStatus::Completed,
        exit_code: Some(0),
    })
    .await;
    let e6 = rx.recv().await.unwrap();

    assert_eq!(e1.seq, 1);
    assert_eq!(e2.seq, 2);
    assert_eq!(e6.seq, 6, "seq must skip across dropped events");
}

#[tokio::test]
async fn mpsc_saturation_through_manager_emits_sse_sequence_gap() {
    let s = spawn_app().await;
    let (c, token) = login_admin(&s).await;
    let task_id = create_running_task_row(&s).await;

    // Open an SSE reader that drains live frames promptly so broadcast does NOT lag,
    // isolating mpsc saturation -> sequence_gap detection.
    let mut resp = c
        .get(format!("{}/tasks/{task_id}/stream", s.base))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let reader = tokio::spawn(async move {
        let mut raw = String::new();
        while let Some(chunk) = resp.chunk().await.unwrap() {
            raw.push_str(&String::from_utf8_lossy(&chunk));
        }
        raw
    });

    tokio::time::sleep(Duration::from_millis(50)).await;

    // Acquire a SQLite write lock (`BEGIN IMMEDIATE`) to temporarily block the
    // recorder on its first insert (~450 ms, well within sqlx's 5s busy timeout).
    let mut lock_conn = s.state.db.acquire().await.unwrap();
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut *lock_conn)
        .await
        .unwrap();

    let sink = s.state.tasks.event_sink(&task_id);
    let cap = s.state.tasks.queue_capacity();
    assert_eq!(cap, 4096);

    // Send seq 1 first so the recorder picks it up and blocks on the SQLite write lock.
    sink.emit(TaskEvent::Phase(Phase::Running)).await;
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Fill all remaining 4096 slots in mpsc cleanly without dropping.
    for i in 0..cap {
        sink.emit(TaskEvent::LogLine {
            stream: StreamKind::Stdout,
            line: format!("sat-{i}"),
        })
        .await;
    }

    // Channel is now full while recorder is stalled on SQLite write lock:
    // the next bulk Progress event (seq = cap + 2 = 4098) waits bulk_timeout (250 ms) and drops!
    sink.emit(TaskEvent::Progress {
        done: 1,
        total: 1,
        message: "overflow-dropped".into(),
    })
    .await;
    assert_eq!(sink.dropped_count(), 1);
    assert_eq!(sink.dropped_critical_count(), 0);

    // Release the SQLite write lock so the recorder commits seq=1..=4097 and clears the queue.
    sqlx::query("COMMIT")
        .execute(&mut *lock_conn)
        .await
        .unwrap();
    drop(lock_conn);

    // Wait for queue to drain, then emit critical Finished (seq = cap + 3 = 4099).
    let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while s.state.tasks.queue_depth() > 0 && tokio::time::Instant::now() < drain_deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    sink.emit(TaskEvent::Finished {
        status: TaskStatus::Completed,
        exit_code: Some(0),
    })
    .await;

    let raw = tokio::time::timeout(Duration::from_secs(20), reader)
        .await
        .expect("SSE stream did not close after Finished")
        .unwrap();

    let events = parse_sse_blocks(&raw);
    let seq_gap = events
        .iter()
        .find(|e| {
            e.event.as_deref() == Some("gap")
                && e.data.get("reason").and_then(|r| r.as_str()) == Some("sequence_gap")
        })
        .unwrap_or_else(|| {
            panic!(
                "expected event: gap with reason=sequence_gap; last 5 events: {:?}",
                events.iter().rev().take(5).collect::<Vec<_>>()
            )
        });

    assert_eq!(seq_gap.data["expected_seq"], (cap + 2) as u64);
    assert_eq!(seq_gap.data["received_seq"], (cap + 3) as u64);
    assert_eq!(seq_gap.data["missed"], 1);

    let metrics = fetch_metrics(&c, &s.base, &token).await;
    assert!(metrics["events"]["dropped_total"].as_u64().unwrap_or(0) >= 1);
    assert_eq!(metrics["events"]["dropped_critical_total"], 0);
}

// ---------------------------------------------------------------------------
// 4. DB write failure fallback (`persisted: false`, no `id:`, metrics)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn db_write_failure_falls_back_to_live_only_without_poisoning_cursor() {
    let s = spawn_app().await;
    let (c, token) = login_admin(&s).await;
    let task_id = create_running_task_row(&s).await;

    let mut resp = c
        .get(format!("{}/tasks/{task_id}/stream", s.base))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let reader = tokio::spawn(async move {
        let mut raw = String::new();
        while let Some(chunk) = resp.chunk().await.unwrap() {
            raw.push_str(&String::from_utf8_lossy(&chunk));
        }
        raw
    });

    tokio::time::sleep(Duration::from_millis(50)).await;

    // Emit one healthy persisted event first (seq=1) to establish a valid DB cursor.
    let sink = s.state.tasks.event_sink(&task_id);
    sink.emit(TaskEvent::Phase(Phase::Running)).await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Inject a SQLite BUSY failure on task_events inserts for this task.
    sqlx::query(
        "CREATE TRIGGER fail_task_events_busy
         BEFORE INSERT ON task_events
         FOR EACH ROW
         BEGIN
             SELECT RAISE(ABORT, 'database is locked');
         END;",
    )
    .execute(&s.state.db)
    .await
    .unwrap();

    sink.emit(TaskEvent::Info("live-during-busy-db-error".into()))
        .await;
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Replace trigger with a non-busy persistence failure and emit another event.
    sqlx::query("DROP TRIGGER fail_task_events_busy")
        .execute(&s.state.db)
        .await
        .unwrap();
    sqlx::query(
        "CREATE TRIGGER fail_task_events_generic
         BEFORE INSERT ON task_events
         FOR EACH ROW
         BEGIN
             SELECT RAISE(ABORT, 'simulated disk write failure');
         END;",
    )
    .execute(&s.state.db)
    .await
    .unwrap();

    sink.emit(TaskEvent::Warn("live-during-generic-db-error".into()))
        .await;
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Restore DB writes and emit Finished so the SSE stream terminates cleanly.
    sqlx::query("DROP TRIGGER fail_task_events_generic")
        .execute(&s.state.db)
        .await
        .unwrap();

    sink.emit(TaskEvent::Finished {
        status: TaskStatus::Completed,
        exit_code: Some(0),
    })
    .await;

    let raw = tokio::time::timeout(Duration::from_secs(10), reader)
        .await
        .unwrap()
        .unwrap();
    let events = parse_sse_blocks(&raw);
    assert_eq!(events.len(), 4, "expected 4 live SSE frames: {events:?}");

    // Frame 0 (Phase): persisted with id
    assert_eq!(events[0].data["persisted"], true);
    assert!(events[0].id.is_some());
    let first_id: i64 = events[0].id.as_deref().unwrap().parse().unwrap();

    // Frame 1 & 2 (DB failures): live-only with persisted=false and NO id: line
    for failed_ev in [&events[1], &events[2]] {
        assert_eq!(failed_ev.event.as_deref(), Some("task"));
        assert_eq!(failed_ev.data["persisted"], false);
        assert!(
            failed_ev.id.is_none(),
            "live-only fallback frame must NOT emit SSE id: {failed_ev:?}"
        );
    }
    assert_eq!(events[1].data["seq"], 2);
    assert_eq!(events[2].data["seq"], 3);

    // Frame 3 (Finished): persisted again with a valid id > first_id
    assert_eq!(events[3].data["persisted"], true);
    assert!(events[3].id.is_some());
    let finish_id: i64 = events[3].id.as_deref().unwrap().parse().unwrap();
    assert!(finish_id > first_id);

    // Metrics reflect both persistence errors and the 1 SQLITE_BUSY error.
    let metrics = fetch_metrics(&c, &s.base, &token).await;
    assert_eq!(metrics["events"]["persistence_errors_total"], 2);
    assert_eq!(metrics["db"]["busy_errors_total"], 1);

    // Cursor was not poisoned: ?after=<first_id> replays only Finished.
    let replay_raw = c
        .get(format!(
            "{}/tasks/{task_id}/stream?after={first_id}",
            s.base
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let replay_events = parse_sse_blocks(&replay_raw);
    assert_eq!(replay_events.len(), 1, "{replay_events:?}");
    assert_eq!(replay_events[0].data["event"]["type"], "finished");
}

// ---------------------------------------------------------------------------
// 5. Persisted-event-cap exhaustion (`MAX_PERSISTED_EVENTS_PER_TASK`)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn persisted_event_cap_exhaustion_marks_truncated_and_supports_after_reconnect() {
    let s = spawn_app().await;
    let (c, token) = login_admin(&s).await;
    let task_id = create_running_task_row(&s).await;

    let cap = repo::misc::MAX_PERSISTED_EVENTS_PER_TASK;
    assert_eq!(cap, 10_000);
    let normal_cap = cap - 2; // 9998

    let mut resp = c
        .get(format!("{}/tasks/{task_id}/stream", s.base))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let reader = tokio::spawn(async move {
        let mut raw = String::new();
        while let Some(chunk) = resp.chunk().await.unwrap() {
            raw.push_str(&String::from_utf8_lossy(&chunk));
        }
        raw
    });

    tokio::time::sleep(Duration::from_millis(50)).await;

    let sink = s.state.tasks.event_sink(&task_id);
    sink.emit(TaskEvent::Phase(Phase::Running)).await;
    // Emit normal_cap + 4 total normal events (so 5 intermediate events exceed normal_cap).
    for i in 0..(normal_cap + 4) {
        if i % 256 == 0 {
            while s.state.tasks.queue_depth() > 3000 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
        sink.emit(TaskEvent::LogLine {
            stream: StreamKind::Stdout,
            line: format!("cap-line-{i}"),
        })
        .await;
    }
    sink.emit(TaskEvent::Finished {
        status: TaskStatus::Completed,
        exit_code: Some(0),
    })
    .await;

    let raw = tokio::time::timeout(Duration::from_secs(30), reader)
        .await
        .expect("SSE stream timed out at cap")
        .unwrap();
    let sse_events = parse_sse_blocks(&raw);

    // Check live SSE stream markers: history_truncated + 5 post-cap live-only + Finished.
    let trunc_sse = sse_events
        .iter()
        .find(|e| e.data["event"]["type"] == "history_truncated")
        .expect("missing history_truncated SSE frame");
    assert_eq!(trunc_sse.data["persisted"], true);
    assert!(trunc_sse.id.is_some());
    assert_eq!(trunc_sse.data["event"]["cap"], cap);
    assert_eq!(trunc_sse.data["event"]["persisted_count"], normal_cap);

    let post_cap_live: Vec<_> = sse_events
        .iter()
        .filter(|e| {
            e.event.as_deref() == Some("task")
                && e.data["persisted"] == false
                && e.data["event"]["type"] != "finished"
        })
        .collect();
    assert_eq!(
        post_cap_live.len(),
        5,
        "expected 5 post-cap live-only events: {post_cap_live:?}"
    );
    for ev in &post_cap_live {
        assert!(
            ev.id.is_none(),
            "post-cap live-only frame must not carry SSE id: {ev:?}"
        );
    }

    let fin_sse = sse_events
        .iter()
        .find(|e| e.data["event"]["type"] == "finished")
        .expect("missing finished SSE frame");
    assert_eq!(fin_sse.data["persisted"], true);
    assert!(fin_sse.id.is_some());

    // Verify DB contains exactly `cap` rows: 9998 normal + history_truncated + finished.
    let total_rows = repo::misc::count_events(&s.state.db, &task_id)
        .await
        .unwrap();
    assert_eq!(total_rows as usize, cap);

    let trunc_row: secuscan_db::models::TaskEventRow = sqlx::query_as(
        "SELECT * FROM task_events WHERE task_id = ?1 AND level = 'truncated' LIMIT 1",
    )
    .bind(&task_id)
    .fetch_one(&s.state.db)
    .await
    .unwrap();
    assert_eq!(trunc_row.seq, None);

    // Metrics: truncated_tasks_total incremented.
    let metrics = fetch_metrics(&c, &s.base, &token).await;
    assert_eq!(metrics["events"]["truncated_tasks_total"], 1);
    assert_eq!(metrics["events"]["persisted_total"], cap as u64);

    // Reconnect with `?after=<id before last 2 normal events>`: retrieves 2 tail events + history_truncated + Finished.
    let tail_start_id = trunc_row.id - 3;
    let reconnect_raw = c
        .get(format!(
            "{}/tasks/{task_id}/stream?after={tail_start_id}",
            s.base
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let reconnect_events = parse_sse_blocks(&reconnect_raw);
    assert_eq!(reconnect_events.len(), 4, "{reconnect_events:?}");
    assert_eq!(
        reconnect_events[2].data["event"]["type"],
        "history_truncated"
    );
    assert_eq!(reconnect_events[3].data["event"]["type"], "finished");
}

// ---------------------------------------------------------------------------
// 6. Secret-redacted structured logs (never leak tokens, URLs, LogLine, proof)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn structured_logs_redact_secrets_and_omit_raw_payloads() {
    let log_buf = init_test_tracing();
    let s = spawn_app().await;
    let (c, token) = login_admin(&s).await;
    let task_id = create_running_task_row(&s).await;

    let start_offset = log_buf.lock().unwrap().len();

    // (a) Trigger a DB insert error containing every secret class.
    let secret_bearer = "tok_bearer_secret_999111";
    let secret_scsk = "scsk_live_secret_888222";
    let secret_scmcp = "scmcp_mcp_secret_777333";
    let secret_url_pw = "hunter2urlpass444";
    let trigger_sql = format!(
        "CREATE TRIGGER fail_redact_task_events
         BEFORE INSERT ON task_events
         FOR EACH ROW
         WHEN NEW.task_id = '{task_id}'
         BEGIN
             SELECT RAISE(ABORT, 'upstream rejected Authorization: Bearer {secret_bearer} x-api-key: {secret_scsk} token={secret_scmcp} url=https://alice:{secret_url_pw}@internal.example.test/hook');
         END;"
    );
    sqlx::query(sqlx::AssertSqlSafe(trigger_sql.as_str()))
        .execute(&s.state.db)
        .await
        .unwrap();

    let raw_log_secret = "SENSITIVE_LOG_LINE_PAYLOAD_XYZ_987";
    let sink = s.state.tasks.event_sink(&task_id);
    sink.emit(TaskEvent::LogLine {
        stream: StreamKind::Stdout,
        line: raw_log_secret.to_string(),
    })
    .await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    sqlx::query("DROP TRIGGER fail_redact_task_events")
        .execute(&s.state.db)
        .await
        .unwrap();

    // (b) Trigger EventSink drop logging with a sensitive LogLine on a saturated channel.
    let (small_tx, _small_rx) = mpsc::channel(1);
    let small_sink = EventSink::new(uuid::Uuid::parse_str(&task_id).unwrap(), small_tx)
        .with_timeouts(Duration::from_millis(10), Duration::from_millis(20));
    small_sink.emit(TaskEvent::Info("fill-slot".into())).await;
    small_sink
        .emit(TaskEvent::LogLine {
            stream: StreamKind::Stderr,
            line: raw_log_secret.to_string(),
        })
        .await;

    // (c) Trigger a real task run whose finding proof contains a secret string and
    // whose DB finding insert fails in finish_task.
    let finding_proof_secret = "SENSITIVE_FINDING_PROOF_SECRET_ABC";
    sqlx::query(
        "CREATE TRIGGER fail_redact_findings
         BEFORE INSERT ON findings
         FOR EACH ROW
         BEGIN
             SELECT RAISE(ABORT, 'finding persist failed Authorization: Bearer finding_secret_tok_555');
         END;",
    )
    .execute(&s.state.db)
    .await
    .unwrap();

    let resp = c
        .post(format!("{}/tasks", s.base))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "plugin_id": "sevtest",
            "inputs": {"target": "127.0.0.1"},
            "consent_granted": true,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201);
    let created: serde_json::Value = resp.json().await.unwrap();
    let real_task_id = created["id"].as_str().unwrap().to_string();

    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let t: serde_json::Value = c
            .get(format!("{}/tasks/{real_task_id}", s.base))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if t["status"] == "failed" || t["status"] == "completed" {
            break;
        }
    }
    sqlx::query("DROP TRIGGER fail_redact_findings")
        .execute(&s.state.db)
        .await
        .unwrap();

    let captured = log_buf.lock().unwrap()[start_offset..].to_string();

    // Secrets and raw payloads MUST NOT appear in captured logs.
    for forbidden in [
        secret_bearer,
        secret_scsk,
        secret_scmcp,
        secret_url_pw,
        "finding_secret_tok_555",
        raw_log_secret,
        finding_proof_secret,
    ] {
        assert!(
            !captured.contains(forbidden),
            "captured logs leaked forbidden secret/payload `{forbidden}`:\n{captured}"
        );
    }

    // Structured fields and [REDACTED] markers MUST appear.
    assert!(captured.contains(&task_id), "missing task_id:\n{captured}");
    assert!(
        captured.contains(&real_task_id),
        "missing real_task_id:\n{captured}"
    );
    assert!(
        captured.contains("event_type="),
        "missing event_type field:\n{captured}"
    );
    assert!(
        captured.contains("stage="),
        "missing stage field:\n{captured}"
    );
    assert!(
        captured.contains("[REDACTED]"),
        "expected [REDACTED] in structured logs:\n{captured}"
    );
    assert!(
        captured.contains("reason=\"channel_full\""),
        "expected reason=\"channel_full\" in drop log:\n{captured}"
    );
}

// ---------------------------------------------------------------------------
// 7. GET /api/v1/metrics authorization & live snapshot accuracy
// ---------------------------------------------------------------------------

#[tokio::test]
async fn metrics_endpoint_enforces_admin_auth_and_exposes_live_snapshot() {
    let s = spawn_app().await;
    let (c, admin_token) = login_admin(&s).await;

    // Unauthenticated -> 401
    let resp = c.get(format!("{}/metrics", s.base)).send().await.unwrap();
    assert_eq!(resp.status(), 401);

    // Create scanner & viewer users -> 403
    for (email, role) in [
        ("scanner-metrics@test.local", "scanner"),
        ("viewer-metrics@test.local", "viewer"),
    ] {
        let resp = c
            .post(format!("{}/admin/users", s.base))
            .bearer_auth(&admin_token)
            .json(&serde_json::json!({
                "email": email,
                "name": role,
                "password": "user-password-123",
                "role": role,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 201);

        let user_token = login_as(&s, email, "user-password-123").await;
        let resp = c
            .get(format!("{}/metrics", s.base))
            .bearer_auth(&user_token)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 403, "role {role} must receive 403");
    }

    // Run a task and hold an SSE connection open to verify live snapshot values.
    let resp = c
        .post(format!("{}/tasks", s.base))
        .bearer_auth(&admin_token)
        .json(&serde_json::json!({
            "plugin_id": "sevtest",
            "inputs": {"target": "127.0.0.1"},
            "consent_granted": true,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201);
    let task_id = resp.json::<serde_json::Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Wait for completion.
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let t: serde_json::Value = c
            .get(format!("{}/tasks/{task_id}", s.base))
            .bearer_auth(&admin_token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if t["status"] == "completed" {
            break;
        }
    }

    // Hold a live SSE connection on a running task so sse.connections_active >= 1.
    let active_task_id = create_running_task_row(&s).await;
    let sse_resp = c
        .get(format!("{}/tasks/{active_task_id}/stream", s.base))
        .bearer_auth(&admin_token)
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), 200);
    tokio::time::sleep(Duration::from_millis(40)).await;

    let snap = fetch_metrics(&c, &s.base, &admin_token).await;
    assert_eq!(snap["events"]["queue_capacity"], 4096);
    assert!(snap["events"]["enqueued_total"].as_u64().unwrap() > 0);
    assert!(snap["events"]["persisted_total"].as_u64().unwrap() > 0);
    assert!(
        snap["events"]["write_latency_ms"]["count"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert_eq!(snap["tasks"]["completed_total"], 1);
    assert!(snap["tasks"]["duration_ms"]["count"].as_u64().unwrap() >= 1);
    assert_eq!(snap["sse"]["connections_active"], 1);
    assert!(snap["db"]["pool_size"].as_u64().unwrap() >= 1);
    assert!(snap["db"]["write_latency_ms"]["count"].as_u64().unwrap() > 0);

    drop(sse_resp);
}
