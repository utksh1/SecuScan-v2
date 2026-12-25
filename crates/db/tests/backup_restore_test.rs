//! Acceptance & regression tests for SQLite scaling config and online WAL
//! backup/restore verification (issue #45).

use secuscan_core::models::{Finding, FindingKind, Severity, TaskStatus};
use secuscan_db::repo;
use secuscan_db::{open, open_with_config, DbConfig};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

fn sqlite_url(path: &std::path::Path) -> String {
    format!("sqlite://{}?mode=rwc", path.display())
}

#[tokio::test]
async fn db_config_defaults_and_custom_open_with_config_settings() {
    let default_cfg = DbConfig::default();
    assert_eq!(default_cfg.max_connections, 5);
    assert_eq!(default_cfg.busy_timeout_ms, 5000);

    let tmp = tempfile::tempdir().unwrap();

    // Default `open()` applies WAL mode, foreign_keys=ON, and busy_timeout=5000ms.
    let default_db = tmp.path().join("default.db");
    let default_pool = open(&sqlite_url(&default_db))
        .await
        .expect("open default db");
    let default_busy: i64 = sqlx::query_scalar("PRAGMA busy_timeout")
        .fetch_one(&default_pool)
        .await
        .unwrap();
    let default_wal: String = sqlx::query_scalar("PRAGMA journal_mode")
        .fetch_one(&default_pool)
        .await
        .unwrap();
    let default_fk: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
        .fetch_one(&default_pool)
        .await
        .unwrap();
    assert_eq!(default_busy, 5000);
    assert_eq!(default_wal.to_ascii_lowercase(), "wal");
    assert_eq!(default_fk, 1);

    // Custom `open_with_config` applies custom busy_timeout and clamps max_connections >= 1.
    let custom_db = tmp.path().join("custom.db");
    let custom_pool = open_with_config(
        &sqlite_url(&custom_db),
        DbConfig {
            max_connections: 3,
            busy_timeout_ms: 2750,
        },
    )
    .await
    .expect("open custom db");

    assert_eq!(custom_pool.options().get_max_connections(), 3);
    let custom_busy: i64 = sqlx::query_scalar("PRAGMA busy_timeout")
        .fetch_one(&custom_pool)
        .await
        .unwrap();
    let custom_wal: String = sqlx::query_scalar("PRAGMA journal_mode")
        .fetch_one(&custom_pool)
        .await
        .unwrap();
    let custom_fk: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
        .fetch_one(&custom_pool)
        .await
        .unwrap();
    assert_eq!(custom_busy, 2750);
    assert_eq!(custom_wal.to_ascii_lowercase(), "wal");
    assert_eq!(custom_fk, 1);

    // Zero max_connections is safely clamped to 1 rather than panicking.
    let clamped_db = tmp.path().join("clamped.db");
    let clamped_pool = open_with_config(
        &sqlite_url(&clamped_db),
        DbConfig {
            max_connections: 0,
            busy_timeout_ms: 1500,
        },
    )
    .await
    .expect("open clamped db");
    assert_eq!(clamped_pool.options().get_max_connections(), 1);
    let clamped_busy: i64 = sqlx::query_scalar("PRAGMA busy_timeout")
        .fetch_one(&clamped_pool)
        .await
        .unwrap();
    assert_eq!(clamped_busy, 1500);
}

#[tokio::test]
async fn online_wal_backup_and_restore_preserves_integrity_fks_and_data() {
    let tmp = tempfile::tempdir().unwrap();
    let source_db = tmp.path().join("source.db");
    let backup_db = tmp.path().join("backup.db");
    let restored_db = tmp.path().join("restored.db");

    let source_pool = open_with_config(
        &sqlite_url(&source_db),
        DbConfig {
            max_connections: 5,
            busy_timeout_ms: 5000,
        },
    )
    .await
    .expect("open source wal db");

    // Hold an open read transaction on one pool connection so WAL frames
    // remain active and uncheckpointed while we populate the database.
    let mut active_reader = source_pool.acquire().await.unwrap();
    sqlx::query("BEGIN")
        .execute(&mut *active_reader)
        .await
        .unwrap();
    let _: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(&mut *active_reader)
        .await
        .unwrap();

    // Seed users, api_keys, workspace, fp_memory, tasks, findings,
    // finding_groups, and sequenced task_events.
    let admin = repo::users::create(&source_pool, "admin@backup.test", "Admin", "hash1", "admin")
        .await
        .unwrap();
    let scanner = repo::users::create(
        &source_pool,
        "scanner@backup.test",
        "Scanner",
        "hash2",
        "scanner",
    )
    .await
    .unwrap();

    let created_key = repo::api_keys::create(&source_pool, &scanner.id, "wal-backup-key", None)
        .await
        .unwrap();
    let verified_key = repo::api_keys::verify(&source_pool, &created_key.raw)
        .await
        .unwrap()
        .expect("api key verifies");
    assert!(verified_key.last_used_at.is_some());

    let ws = repo::workspaces::create_workspace(
        &source_pool,
        repo::workspaces::NewWorkspace {
            name: "Backup Lab",
            description: "WAL snapshot verification",
            created_by: &admin.id,
        },
    )
    .await
    .unwrap();

    // Remember one FP tuple so subsequent finding insertion exercises both
    // `fp_memory` matching and `finding_groups` creation.
    let fp_row = repo::finding_dedup::remember_false_positive(
        &source_pool,
        Some(&ws.id),
        "port-scanner",
        "Open port 22",
        "127.0.0.1",
        &admin.id,
        Some("expected bastion listener"),
    )
    .await
    .unwrap();

    // Task 1: completed with 2 findings (one auto-marked FP, one new).
    let task1 = repo::tasks::create(
        &source_pool,
        repo::tasks::NewTask {
            user_id: &scanner.id,
            plugin_id: "port-scanner",
            plugin_name: "Port Scanner",
            target: Some("127.0.0.1"),
            inputs_json: r#"{"target":"127.0.0.1"}"#,
            options_json: "{}",
            workflow_run_id: None,
            workspace_id: Some(&ws.id),
            schedule_id: None,
            auth_profile_id: None,
            oob_marker: None,
            vpn_profile_id: None,
        },
    )
    .await
    .unwrap();
    repo::tasks::mark_running(&source_pool, &task1.id)
        .await
        .unwrap();

    let mut f_fp = Finding::new(
        "Open port 22",
        "Network Service",
        Severity::Info,
        FindingKind::Observation,
    );
    f_fp.proof = "22/tcp open".into();

    let mut f_vuln = Finding::new(
        "Missing HSTS Header",
        "HTTP Headers",
        Severity::High,
        FindingKind::ValidatedIssue,
    );
    f_vuln.description = "HSTS header absent".into();
    f_vuln.remediation = "Enable Strict-Transport-Security".into();
    f_vuln.proof = "HTTP/1.1 200 OK".into();
    f_vuln.url = Some("https://127.0.0.1/login".into());

    let task1_finding_ids = repo::tasks::persist_task_outcome(
        &source_pool,
        &task1.id,
        repo::tasks::TaskOutcome {
            finish: repo::tasks::FinishTask {
                status: TaskStatus::Completed,
                exit_code: Some(0),
                error: None,
                stats_json: r#"{"findings":2}"#,
                output: "scan complete",
                output_truncated: false,
                status_detail: None,
            },
            plugin_id: "port-scanner",
            plugin_version: Some("1.0.0"),
            workspace_id: Some(&ws.id),
            target: Some("127.0.0.1"),
            findings: &[f_fp, f_vuln],
        },
    )
    .await
    .unwrap();
    assert_eq!(task1_finding_ids.len(), 2);

    // Task 2: failed with status_detail and 1 personal-scope finding.
    let task2 = repo::tasks::create(
        &source_pool,
        repo::tasks::NewTask {
            user_id: &scanner.id,
            plugin_id: "http-headers",
            plugin_name: "HTTP Headers",
            target: Some("https://example.test"),
            inputs_json: r#"{"target":"https://example.test"}"#,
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
    repo::tasks::mark_running(&source_pool, &task2.id)
        .await
        .unwrap();

    let mut f_personal = Finding::new(
        "Missing CSP Header",
        "HTTP Headers",
        Severity::Medium,
        FindingKind::SuspectedIssue,
    );
    f_personal.url = Some("https://example.test/".into());

    repo::tasks::persist_task_outcome(
        &source_pool,
        &task2.id,
        repo::tasks::TaskOutcome {
            finish: repo::tasks::FinishTask {
                status: TaskStatus::Failed,
                exit_code: Some(1),
                error: Some("timed out"),
                stats_json: r#"{"findings":1}"#,
                output: "partial",
                output_truncated: false,
                status_detail: Some("timed_out"),
            },
            plugin_id: "http-headers",
            plugin_version: Some("2.0.0"),
            workspace_id: None,
            target: Some("https://example.test"),
            findings: &[f_personal],
        },
    )
    .await
    .unwrap();

    // Task 3: left in `queued` state to cover non-terminal status parity.
    let task3 = repo::tasks::create(
        &source_pool,
        repo::tasks::NewTask {
            user_id: &admin.id,
            plugin_id: "tls-audit",
            plugin_name: "TLS Audit",
            target: Some("example.test"),
            inputs_json: r#"{"target":"example.test"}"#,
            options_json: "{}",
            workflow_run_id: None,
            workspace_id: Some(&ws.id),
            schedule_id: None,
            auth_profile_id: None,
            oob_marker: None,
            vpn_profile_id: None,
        },
    )
    .await
    .unwrap();

    // Insert sequenced task_events (including a synthetic None-seq marker).
    let event_ids = repo::misc::insert_events_seq(
        &source_pool,
        &[
            repo::misc::NewTaskEventSeq {
                task_id: &task1.id,
                ts: "2026-12-03T12:00:01.000Z",
                level: "phase",
                payload_json: r#"{"Phase":"running"}"#,
                seq: Some(1),
            },
            repo::misc::NewTaskEventSeq {
                task_id: &task1.id,
                ts: "2026-12-03T12:00:02.000Z",
                level: "log",
                payload_json: r#"{"LogLine":{"stream":"stdout","line":"probing 127.0.0.1"}}"#,
                seq: Some(2),
            },
            repo::misc::NewTaskEventSeq {
                task_id: &task1.id,
                ts: "2026-12-03T12:00:03.000Z",
                level: "finished",
                payload_json: r#"{"Finished":{"status":"completed","exit_code":0}}"#,
                seq: Some(3),
            },
            repo::misc::NewTaskEventSeq {
                task_id: &task2.id,
                ts: "2026-12-03T12:01:01.000Z",
                level: "phase",
                payload_json: r#"{"Phase":"running"}"#,
                seq: Some(1),
            },
            repo::misc::NewTaskEventSeq {
                task_id: &task2.id,
                ts: "2026-12-03T12:01:02.000Z",
                level: "history_truncated",
                payload_json: r#"{"HistoryTruncated":{"cap":10000,"persisted_count":1,"live_only":true}}"#,
                seq: None,
            },
        ],
    )
    .await
    .unwrap();
    assert_eq!(event_ids.len(), 5);

    // Verify active WAL file contains uncheckpointed frames before online backup.
    let wal_path = tmp.path().join("source.db-wal");
    let wal_meta = std::fs::metadata(&wal_path).expect("WAL file exists while reader is open");
    assert!(
        wal_meta.len() > 0,
        "expected non-empty WAL before VACUUM INTO, got {} bytes",
        wal_meta.len()
    );

    // Keep concurrent read traffic running across the open pool during VACUUM INTO.
    let keep_reading = Arc::new(AtomicBool::new(true));
    let reader_flag = Arc::clone(&keep_reading);
    let reader_pool = source_pool.clone();
    let reader_handle = tokio::spawn(async move {
        let mut reads = 0usize;
        while reader_flag.load(Ordering::Relaxed) {
            let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM task_events")
                .fetch_one(&reader_pool)
                .await
                .unwrap();
            assert_eq!(count, 5);
            reads += 1;
            tokio::task::yield_now().await;
        }
        reads
    });

    // Perform online WAL backup via VACUUM INTO while source pool & WAL reader stay active.
    sqlx::query("VACUUM INTO ?1")
        .bind(backup_db.to_string_lossy().as_ref())
        .execute(&source_pool)
        .await
        .expect("online VACUUM INTO succeeds under active WAL traffic");

    keep_reading.store(false, Ordering::Relaxed);
    let completed_reads = reader_handle.await.unwrap();
    assert!(completed_reads > 0);
    sqlx::query("COMMIT")
        .execute(&mut *active_reader)
        .await
        .unwrap();
    drop(active_reader);

    // Snapshot source state right after backup before any subsequent mutations.
    let tables = [
        "users",
        "api_keys",
        "workspaces",
        "tasks",
        "findings",
        "finding_groups",
        "task_events",
        "fp_memory",
    ];
    let mut source_counts = Vec::new();
    for t in tables {
        let sql = format!("SELECT COUNT(*) FROM \"{t}\"");
        let c: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(sql.as_str()))
            .fetch_one(&source_pool)
            .await
            .unwrap();
        assert!(c > 0, "expected seeded rows in {t}");
        source_counts.push((t, c));
    }

    let source_tasks: Vec<(String, String, Option<String>)> =
        sqlx::query_as("SELECT id, status, status_detail FROM tasks ORDER BY id ASC")
            .fetch_all(&source_pool)
            .await
            .unwrap();
    let source_events: Vec<(String, Option<i64>, String)> =
        sqlx::query_as("SELECT task_id, seq, level FROM task_events ORDER BY id ASC")
            .fetch_all(&source_pool)
            .await
            .unwrap();
    let source_findings: Vec<(String, String, String, Option<String>)> =
        sqlx::query_as("SELECT id, title, analyst_status, group_id FROM findings ORDER BY id ASC")
            .fetch_all(&source_pool)
            .await
            .unwrap();
    let source_groups: Vec<(String, Option<String>, String, String, String)> = sqlx::query_as(
        "SELECT id, workspace_id, plugin_id, title_norm, target_fingerprint FROM finding_groups ORDER BY id ASC",
    )
    .fetch_all(&source_pool)
    .await
    .unwrap();

    // Restore by copying backup file to a clean target path and opening it.
    std::fs::copy(&backup_db, &restored_db).expect("copy backup to restored path");
    let restored_opts: SqliteConnectOptions = sqlite_url(&restored_db)
        .parse::<SqliteConnectOptions>()
        .unwrap()
        .foreign_keys(true);
    let restored_pool = SqlitePoolOptions::new()
        .max_connections(2)
        .connect_with(restored_opts)
        .await
        .expect("open restored db");

    // Verify integrity_check and foreign_key_check on restored DB.
    let integrity: String = sqlx::query_scalar("PRAGMA integrity_check")
        .fetch_one(&restored_pool)
        .await
        .unwrap();
    assert_eq!(integrity, "ok");

    let fk_violations: Vec<(String, i64, String, i64)> = sqlx::query_as("PRAGMA foreign_key_check")
        .fetch_all(&restored_pool)
        .await
        .unwrap();
    assert!(
        fk_violations.is_empty(),
        "expected zero FK violations in restored DB, got {fk_violations:?}"
    );

    // Verify exact row-count parity across all populated tables.
    for (t, expected_count) in &source_counts {
        let sql = format!("SELECT COUNT(*) FROM \"{t}\"");
        let actual: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(sql.as_str()))
            .fetch_one(&restored_pool)
            .await
            .unwrap();
        assert_eq!(
            actual, *expected_count,
            "row count mismatch for table {t}: source={expected_count} restored={actual}"
        );
    }

    // Verify exact key-field parity across tasks, task_events, findings, finding_groups, fp_memory, and api_keys.
    let restored_tasks: Vec<(String, String, Option<String>)> =
        sqlx::query_as("SELECT id, status, status_detail FROM tasks ORDER BY id ASC")
            .fetch_all(&restored_pool)
            .await
            .unwrap();
    assert_eq!(restored_tasks, source_tasks);
    assert!(restored_tasks
        .iter()
        .any(|(id, st, _)| id == &task1.id && st == "completed"));
    assert!(restored_tasks.iter().any(|(id, st, detail)| id == &task2.id
        && st == "failed"
        && detail.as_deref() == Some("timed_out")));
    assert!(restored_tasks
        .iter()
        .any(|(id, st, _)| id == &task3.id && st == "queued"));

    let restored_events: Vec<(String, Option<i64>, String)> =
        sqlx::query_as("SELECT task_id, seq, level FROM task_events ORDER BY id ASC")
            .fetch_all(&restored_pool)
            .await
            .unwrap();
    assert_eq!(restored_events, source_events);
    let task1_seqs: Vec<Option<i64>> = restored_events
        .iter()
        .filter(|(tid, _, _)| tid == &task1.id)
        .map(|(_, seq, _)| *seq)
        .collect();
    assert_eq!(task1_seqs, vec![Some(1), Some(2), Some(3)]);

    let restored_findings: Vec<(String, String, String, Option<String>)> =
        sqlx::query_as("SELECT id, title, analyst_status, group_id FROM findings ORDER BY id ASC")
            .fetch_all(&restored_pool)
            .await
            .unwrap();
    assert_eq!(restored_findings, source_findings);
    assert!(restored_findings
        .iter()
        .any(|(_, title, status, grp)| title == "Open port 22"
            && status == "false_positive"
            && grp.is_some()));

    let restored_groups: Vec<(String, Option<String>, String, String, String)> = sqlx::query_as(
        "SELECT id, workspace_id, plugin_id, title_norm, target_fingerprint FROM finding_groups ORDER BY id ASC",
    )
    .fetch_all(&restored_pool)
    .await
    .unwrap();
    assert_eq!(restored_groups, source_groups);
    assert_eq!(restored_groups.len(), 3);

    let restored_fp_reason: Option<String> =
        sqlx::query_scalar("SELECT reason FROM fp_memory WHERE id = ?1")
            .bind(&fp_row.id)
            .fetch_one(&restored_pool)
            .await
            .unwrap();
    assert_eq!(
        restored_fp_reason.as_deref(),
        Some("expected bastion listener")
    );

    let restored_key = repo::api_keys::verify(&restored_pool, &created_key.raw)
        .await
        .unwrap()
        .expect("api key verifies in restored DB");
    assert_eq!(restored_key.id, verified_key.id);

    // Prove source pool remained open and writable after online backup.
    repo::misc::insert_event_seq(
        &source_pool,
        &repo::misc::NewTaskEventSeq {
            task_id: &task3.id,
            ts: "2026-12-03T12:02:00.000Z",
            level: "phase",
            payload_json: r#"{"Phase":"queued"}"#,
            seq: Some(1),
        },
    )
    .await
    .expect("source pool remains writable after VACUUM INTO");
    assert_eq!(
        repo::misc::count_events(&source_pool, &task3.id)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        repo::misc::count_events(&restored_pool, &task3.id)
            .await
            .unwrap(),
        0
    );
}
