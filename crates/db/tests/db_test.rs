use secuscan_core::models::{AnalystStatus, Finding, FindingKind, Severity, TaskStatus};
use secuscan_db::repo;
use secuscan_db::{open, sha256_hex};

async fn test_db() -> (tempfile::TempDir, sqlx::SqlitePool) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.db");
    let url = format!("sqlite://{}?mode=rwc", path.display());
    let pool = open(&url).await.expect("db open + migrate");
    (dir, pool)
}

#[tokio::test]
async fn user_lifecycle() {
    let (_d, pool) = test_db().await;
    let u = repo::users::create(&pool, "Admin@Example.com", "Admin", "hash", "admin")
        .await
        .unwrap();
    assert_eq!(u.email, "admin@example.com"); // normalized
                                              // duplicate email
    assert!(
        repo::users::create(&pool, "admin@example.com", "X", "h", "viewer")
            .await
            .is_err()
    );
    assert!(repo::users::find_by_email(&pool, "ADMIN@example.com")
        .await
        .unwrap()
        .is_some());
    assert!(repo::users::update_role(&pool, &u.id, "scanner")
        .await
        .is_ok());
    assert!(repo::users::update_role(&pool, &u.id, "superuser")
        .await
        .is_err());
    assert_eq!(repo::users::count(&pool).await.unwrap(), 1);
}

#[tokio::test]
async fn refresh_tokens_expire() {
    let (_d, pool) = test_db().await;
    let u = repo::users::create(&pool, "a@b.c", "A", "h", "viewer")
        .await
        .unwrap();
    let past = "2020-01-01T00:00:00.000Z";
    let future = "2099-01-01T00:00:00.000Z";
    repo::users::insert_refresh_token(&pool, "t1", &u.id, &sha256_hex("tok1"), past)
        .await
        .unwrap();
    repo::users::insert_refresh_token(&pool, "t2", &u.id, &sha256_hex("tok2"), future)
        .await
        .unwrap();
    assert!(repo::users::find_refresh_token(&pool, &sha256_hex("tok1"))
        .await
        .unwrap()
        .is_none()); // expired
    assert!(repo::users::find_refresh_token(&pool, &sha256_hex("tok2"))
        .await
        .unwrap()
        .is_some());
    let removed = repo::users::delete_expired_refresh_tokens(&pool)
        .await
        .unwrap();
    assert_eq!(removed, 1);
}

#[tokio::test]
async fn api_key_roundtrip() {
    let (_d, pool) = test_db().await;
    let u = repo::users::create(&pool, "a@b.c", "A", "h", "scanner")
        .await
        .unwrap();
    let created = repo::api_keys::create(&pool, &u.id, "ci-key", None)
        .await
        .unwrap();
    assert!(created.raw.starts_with("scsk_"));
    assert_ne!(created.row.key_hash, created.raw); // hashed
    let verified = repo::api_keys::verify(&pool, &created.raw)
        .await
        .unwrap()
        .expect("key verifies");
    assert_eq!(verified.user_id, u.id);
    assert!(verified.last_used_at.is_some());
    assert!(repo::api_keys::verify(&pool, "scsk_wrong")
        .await
        .unwrap()
        .is_none());
    assert!(repo::api_keys::revoke(&pool, &created.row.id, &u.id)
        .await
        .unwrap());
    assert!(repo::api_keys::verify(&pool, &created.raw)
        .await
        .unwrap()
        .is_none()); // revoked
}

#[tokio::test]
async fn task_and_findings_flow() {
    let (_d, pool) = test_db().await;
    let u = repo::users::create(&pool, "a@b.c", "A", "h", "scanner")
        .await
        .unwrap();
    let t = repo::tasks::create(
        &pool,
        repo::tasks::NewTask {
            user_id: &u.id,
            plugin_id: "port-scanner",
            plugin_name: "TCP Port Scanner",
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
    assert_eq!(t.status(), TaskStatus::Queued);

    repo::tasks::mark_running(&pool, &t.id).await.unwrap();

    let findings = vec![
        {
            let mut f = Finding::new(
                "Open port 80",
                "Network Service",
                Severity::High,
                FindingKind::Observation,
            );
            f.description = "d".into();
            f
        },
        {
            let mut f = Finding::new(
                "Open port 22",
                "Network Service",
                Severity::Info,
                FindingKind::Observation,
            );
            f.description = "d2".into();
            f
        },
    ];
    let ids = repo::findings::insert_many(&pool, &t.id, "port-scanner", &findings)
        .await
        .unwrap();
    assert_eq!(ids.len(), 2);

    let stats = r#"{"findings":2}"#;
    repo::tasks::finish(
        &pool,
        &t.id,
        repo::tasks::FinishTask {
            status: TaskStatus::Completed,
            exit_code: Some(0),
            error: None,
            stats_json: stats,
            output: "raw output here",
            output_truncated: false,
            status_detail: None,
        },
    )
    .await
    .unwrap();

    let got = repo::tasks::get(&pool, &t.id).await.unwrap();
    assert_eq!(got.status(), TaskStatus::Completed);
    assert_eq!(got.exit_code, Some(0));
    assert_eq!(got.output.as_deref(), Some("raw output here"));

    // list omits output
    let listed = repo::tasks::list(
        &pool,
        &repo::tasks::TaskListFilters {
            user_id: Some(u.id.clone()),
            limit: 10,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(listed.len(), 1);
    assert!(listed[0].output.is_none());

    // findings sorted by severity: high before info
    let fl = repo::findings::list(
        &pool,
        &repo::findings::FindingFilters {
            task_id: Some(t.id.clone()),
            limit: 10,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(fl.len(), 2);
    assert_eq!(fl[0].severity(), Severity::High);
    assert_eq!(fl[1].severity(), Severity::Info);

    // triage
    let updated = repo::findings::update_analyst_status(&pool, &fl[0].id, AnalystStatus::Confirmed)
        .await
        .unwrap();
    assert_eq!(updated.analyst_status(), AnalystStatus::Confirmed);

    // events
    repo::misc::insert_events(
        &pool,
        &[repo::misc::NewTaskEvent {
            task_id: &t.id,
            ts: "2026-01-01T00:00:00.000Z",
            level: "info",
            payload_json: r#"{"message":"started"}"#,
        }],
    )
    .await
    .unwrap();
    let evs = repo::misc::list_events(&pool, &t.id, 0, 100).await.unwrap();
    assert_eq!(evs.len(), 1);
    let evs2 = repo::misc::list_events(&pool, &t.id, evs[0].id, 100)
        .await
        .unwrap();
    assert!(evs2.is_empty()); // cursor works

    // delete cascades
    assert!(repo::tasks::delete(&pool, &t.id).await.unwrap());
    assert_eq!(repo::misc::count_events(&pool, &t.id).await.unwrap(), 0);
    let fl2 = repo::findings::list(
        &pool,
        &repo::findings::FindingFilters {
            task_id: Some(t.id.clone()),
            limit: 10,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(fl2.is_empty());
}

#[tokio::test]
async fn settings_and_policy() {
    let (_d, pool) = test_db().await;
    assert!(repo::misc::get_require_consent(&pool).await.unwrap()); // default true
    repo::misc::set_require_consent(&pool, false).await.unwrap();
    assert!(!repo::misc::get_require_consent(&pool).await.unwrap());

    let pol = secuscan_core::policy::NetworkPolicy {
        allow: vec!["127.0.0.1".into()],
        deny: vec!["10.66.*.*".into()],
    };
    repo::misc::set_network_policy(&pool, &pol).await.unwrap();
    let got = repo::misc::get_network_policy(&pool).await.unwrap();
    assert_eq!(got, pol);

    repo::misc::set_plugin_enabled(&pool, "nmap", false)
        .await
        .unwrap();
    let m = repo::misc::enabled_map(&pool).await.unwrap();
    assert_eq!(m.get("nmap"), Some(&false));
    repo::misc::set_plugin_enabled(&pool, "nmap", true)
        .await
        .unwrap();
    let m = repo::misc::enabled_map(&pool).await.unwrap();
    assert_eq!(m.get("nmap"), Some(&true));

    let entry = secuscan_core::policy::PolicyAuditEntry::denied(
        "8.8.8.8",
        "nmap",
        "user@example.com",
        "outside allowlist",
        secuscan_core::policy::DenyLayer::GlobalAllow,
        "127.0.0.1",
    );
    repo::misc::insert_policy_audit(&pool, &entry)
        .await
        .unwrap();
    let audit = repo::misc::list_policy_audit(&pool, 10).await.unwrap();
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].target, "8.8.8.8");
}

#[tokio::test]
async fn workflow_runs() {
    let (_d, pool) = test_db().await;
    let u = repo::users::create(&pool, "a@b.c", "A", "h", "admin")
        .await
        .unwrap();
    let steps = r#"[{"plugin_id":"port-scanner","inputs":{"target":"127.0.0.1"}}]"#;
    let w = repo::workflows::create(&pool, "recon-chain", "chain", steps, &u.id)
        .await
        .unwrap();
    let run = repo::workflows::create_run(&pool, &w.id, &u.id, None)
        .await
        .unwrap();
    repo::workflows::append_run_task(&pool, &run.id, "task-1")
        .await
        .unwrap();
    repo::workflows::append_run_task(&pool, &run.id, "task-2")
        .await
        .unwrap();
    repo::workflows::finish_run(&pool, &run.id, TaskStatus::Completed, None)
        .await
        .unwrap();
    let runs = repo::workflows::list_runs(&pool, &w.id).await.unwrap();
    assert_eq!(runs.len(), 1);
    let ids: Vec<String> = serde_json::from_str(&runs[0].task_ids_json).unwrap();
    assert_eq!(ids, vec!["task-1", "task-2"]);
    assert_eq!(runs[0].status, "completed");

    assert!(repo::workflows::update(&pool, &w.id, "renamed", "d", steps)
        .await
        .is_ok());
    assert_eq!(repo::workflows::count_workflows(&pool).await.unwrap(), 1);
    assert!(repo::workflows::delete(&pool, &w.id).await.unwrap());
    assert!(repo::workflows::list_runs(&pool, &w.id)
        .await
        .unwrap()
        .is_empty()); // cascade
}

#[tokio::test]
async fn dashboard_counters() {
    let (_d, pool) = test_db().await;
    let u = repo::users::create(&pool, "a@b.c", "A", "h", "admin")
        .await
        .unwrap();
    let t = repo::tasks::create(
        &pool,
        repo::tasks::NewTask {
            user_id: &u.id,
            plugin_id: "p",
            plugin_name: "P",
            target: Some("127.0.0.1"),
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
    let mut f = Finding::new("x", "c", Severity::Critical, FindingKind::Observation);
    f.description = "d".into();
    repo::findings::insert_many(&pool, &t.id, "p", &[f])
        .await
        .unwrap();
    let s = repo::misc::dashboard_summary(&pool, None, &repo::WorkspaceScope::All)
        .await
        .unwrap();
    assert_eq!(s.tasks_total, 1);
    assert_eq!(s.tasks_queued, 1);
    assert_eq!(s.findings_critical, 1);
    assert_eq!(s.findings_new, 1);
    assert_eq!(s.users_total, 1);
}

// --- Max-Parity Sprint 1.3 (task 3.5): expired OOB handlers purge ------
#[sqlx::test]
async fn oob_expired_handlers_purge_with_hits(pool: sqlx::SqlitePool) {
    use secuscan_db::repo;
    let user = repo::users::create(
        &pool,
        "oob-purge@test.local",
        "Purge Fixture",
        "h",
        "scanner",
    )
    .await
    .unwrap();
    // ttl_seconds = -1 → already expired at creation.
    let h = repo::oob::create_handler(&pool, None, &user.id, "expired-h", "http_logger", "{}", -1)
        .await
        .unwrap();
    let live =
        repo::oob::create_handler(&pool, None, &user.id, "live-h", "http_logger", "{}", 3_600)
            .await
            .unwrap();
    repo::oob::record_hit(&pool, &h.id, None, r#"{"method":"GET"}"#)
        .await
        .unwrap();

    let purged = repo::oob::purge_expired(&pool).await.unwrap();
    assert!(
        purged >= 2,
        "expired handler + its hit purged (got {purged})"
    );

    let remaining = repo::oob::list_handlers(&pool, None).await.unwrap();
    assert_eq!(remaining.len(), 1, "only the live handler remains");
    assert_eq!(remaining[0].id, live.id);
}

// --- Max-Parity Sprint 4 (#34): distributed execution ------------------------------
#[sqlx::test]
async fn worker_claims_are_atomic_and_stale_claims_release(pool: sqlx::SqlitePool) {
    use secuscan_db::repo;
    let user = repo::users::create(&pool, "fleet@test.local", "Fleet", "h", "scanner")
        .await
        .unwrap();
    // Two queued tasks from one plugin run.
    for target in ["127.0.0.1:1", "127.0.0.1:2"] {
        repo::tasks::create(
            &pool,
            repo::tasks::NewTask {
                user_id: &user.id,
                plugin_id: "port-scanner",
                plugin_name: "Port Scanner",
                target: Some(target),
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
    }

    // Two workers claim — never the same task.
    let t1 = repo::tasks::claim_next(&pool, "worker-a")
        .await
        .unwrap()
        .unwrap();
    let t2 = repo::tasks::claim_next(&pool, "worker-b")
        .await
        .unwrap()
        .unwrap();
    assert_ne!(t1.id, t2.id, "atomic claim: no double-claim");
    assert_eq!(t1.claimed_by.as_deref(), Some("worker-a"));
    assert_eq!(t2.claimed_by.as_deref(), Some("worker-b"));
    // Pool exhausted.
    assert!(repo::tasks::claim_next(&pool, "worker-c")
        .await
        .unwrap()
        .is_none());

    // Release one claim → claimable again.
    repo::tasks::release_claim(&pool, &t1.id, "worker-a")
        .await
        .unwrap();
    let again = repo::tasks::claim_next(&pool, "worker-a")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(again.id, t1.id, "released task is re-claimable");

    // Free a task for the zombie-claim phase.
    repo::tasks::release_claim(&pool, &t2.id, "worker-b")
        .await
        .unwrap();
    // Register a worker, backdate its heartbeat, claim a task as it, then
    // verify the stale-claim sweeper releases it.
    repo::misc::register_worker(&pool, "worker-z", "zombie", "[]", 2)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE workers SET last_heartbeat = '2020-01-01T00:00:00.000Z' WHERE id = 'worker-z'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let t3 = repo::tasks::claim_next(&pool, "worker-z")
        .await
        .unwrap()
        .unwrap();
    let released = repo::tasks::release_stale_claims(&pool, 120).await.unwrap();
    assert!(released.contains(&t3.id), "zombie worker's claim released");
    let requeued = repo::tasks::get(&pool, &t3.id).await.unwrap();
    assert!(requeued.claimed_by.is_none(), "claim cleared");
}

/// Workers-mode lifecycle regressions: start/finish must be conditional on
/// the caller still holding the claim (a reclaimed task ran twice); an API
/// restart must not fail tasks that are queued for, or running on, live
/// workers (fail_orphans failed ALL of them); and cancellation must work
/// for tasks not executing in the API process.
#[sqlx::test]
async fn worker_lifecycle_is_claim_conditional_and_restart_safe(pool: sqlx::SqlitePool) {
    use secuscan_core::models::TaskStatus;
    use secuscan_db::repo;
    let user = repo::users::create(&pool, "fleet2@test.local", "Fleet", "h", "scanner")
        .await
        .unwrap();
    let mut ids = Vec::new();
    for target in ["127.0.0.1:1", "127.0.0.1:2", "127.0.0.1:3"] {
        let t = repo::tasks::create(
            &pool,
            repo::tasks::NewTask {
                user_id: &user.id,
                plugin_id: "port-scanner",
                plugin_name: "Port Scanner",
                target: Some(target),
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
        ids.push(t.id);
    }
    let finish = |status| repo::tasks::FinishTask {
        status,
        exit_code: None,
        error: None,
        stats_json: "{}",
        output: "",
        output_truncated: false,
        status_detail: None,
    };

    // Live worker A holds task 1 and starts it; a non-holder cannot.
    repo::misc::register_worker(&pool, "worker-a", "a", "[]", 2)
        .await
        .unwrap();
    let a = repo::tasks::claim_next(&pool, "worker-a")
        .await
        .unwrap()
        .unwrap();
    assert!(!repo::tasks::mark_running_claimed(&pool, &a.id, "worker-b")
        .await
        .unwrap());
    assert!(repo::tasks::mark_running_claimed(&pool, &a.id, "worker-a")
        .await
        .unwrap());
    assert!(
        !repo::tasks::mark_running_claimed(&pool, &a.id, "worker-a")
            .await
            .unwrap(),
        "a task can only be started once"
    );

    // Dead worker Z holds task 2 and was running it.
    repo::misc::register_worker(&pool, "worker-z", "z", "[]", 2)
        .await
        .unwrap();
    let z = repo::tasks::claim_next(&pool, "worker-z")
        .await
        .unwrap()
        .unwrap();
    assert!(repo::tasks::mark_running_claimed(&pool, &z.id, "worker-z")
        .await
        .unwrap());
    sqlx::query(
        "UPDATE workers SET last_heartbeat = '2020-01-01T00:00:00.000Z' WHERE id = 'worker-z'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let queued_id = ids
        .iter()
        .find(|id| **id != a.id && **id != z.id)
        .unwrap()
        .clone();

    // API restart in workers mode: only the dead worker's task fails.
    let failed = repo::tasks::fail_orphans_workers_mode(&pool, "worker died", 120)
        .await
        .unwrap();
    assert_eq!(failed, 1);
    let status = |id: String| {
        let pool = pool.clone();
        async move { repo::tasks::get(&pool, &id).await.unwrap().status }
    };
    assert_eq!(
        status(a.id.clone()).await,
        "running",
        "live worker's task kept"
    );
    assert_eq!(
        status(z.id.clone()).await,
        "failed",
        "dead worker's task failed"
    );
    assert_eq!(
        status(queued_id.clone()).await,
        "queued",
        "queued task kept for workers"
    );

    // DB-level cancel of a queued task: it can no longer be claimed.
    assert!(repo::tasks::cancel_in_db(&pool, &queued_id).await.unwrap());
    assert!(
        !repo::tasks::cancel_in_db(&pool, &queued_id).await.unwrap(),
        "terminal"
    );
    assert!(repo::tasks::claim_next(&pool, "worker-a")
        .await
        .unwrap()
        .is_none());

    // API cancels the running task 1: the holder still finalizes it (so
    // partial findings land) but cannot un-cancel it; others cannot write.
    assert!(repo::tasks::cancel_in_db(&pool, &a.id).await.unwrap());
    assert!(
        !repo::tasks::finish_claimed(&pool, &a.id, "worker-b", finish(TaskStatus::Completed))
            .await
            .unwrap()
    );
    assert!(
        repo::tasks::finish_claimed(&pool, &a.id, "worker-a", finish(TaskStatus::Completed))
            .await
            .unwrap()
    );
    assert_eq!(status(a.id.clone()).await, "cancelled", "cancel is sticky");
}

#[sqlx::test]
async fn persist_task_outcome_batches_dedup_fp_triage_and_rolls_back_on_claim_loss(
    pool: sqlx::SqlitePool,
) {
    let user = repo::users::create(&pool, "batch@test.local", "Batch", "h", "scanner")
        .await
        .unwrap();

    // Seed task 1 and persist one finding, then apply triage overrides on it.
    let t1 = repo::tasks::create(
        &pool,
        repo::tasks::NewTask {
            user_id: &user.id,
            plugin_id: "sevtest",
            plugin_name: "SevTest",
            target: Some("app.example.test"),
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
    repo::tasks::mark_running(&pool, &t1.id).await.unwrap();

    let mut f_high = Finding::new(
        "High issue",
        "Test",
        Severity::High,
        FindingKind::ValidatedIssue,
    );
    f_high.url = Some("https://app.example.test/login".into());
    let mut f_fp = Finding::new(
        "Noise issue",
        "Test",
        Severity::Low,
        FindingKind::Observation,
    );
    f_fp.url = Some("https://app.example.test/health".into());

    let ids1 = repo::tasks::persist_task_outcome(
        &pool,
        &t1.id,
        repo::tasks::TaskOutcome {
            finish: repo::tasks::FinishTask {
                status: TaskStatus::Completed,
                exit_code: Some(0),
                error: None,
                stats_json: r#"{"findings":2}"#,
                output: "ok",
                output_truncated: false,
                status_detail: None,
            },
            plugin_id: "sevtest",
            plugin_version: Some("1.0.0"),
            workspace_id: None,
            target: Some("app.example.test"),
            findings: &[f_high.clone(), f_fp.clone()],
        },
    )
    .await
    .unwrap();
    assert_eq!(ids1.len(), 2);

    // Override triage on f_high and mark f_fp false_positive (into personal fp_memory).
    repo::findings::update_triage(
        &pool,
        &ids1[0],
        Some(AnalystStatus::Confirmed),
        Some(Some("critical")),
        Some("high"),
        Some(true),
        Some("verified"),
        &user.id,
    )
    .await
    .unwrap();
    repo::finding_dedup::remember_false_positive(
        &pool,
        None,
        "sevtest",
        "Noise issue",
        "app.example.test",
        &user.id,
        Some("benign"),
    )
    .await
    .unwrap();

    // Task 2 executed by worker: emits duplicate f_high (twice!) + f_fp.
    let t2 = repo::tasks::create(
        &pool,
        repo::tasks::NewTask {
            user_id: &user.id,
            plugin_id: "sevtest",
            plugin_name: "SevTest",
            target: Some("app.example.test"),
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
    let claimed = repo::tasks::claim_next(&pool, "worker-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(claimed.id, t2.id);
    assert!(repo::tasks::mark_running_claimed(&pool, &t2.id, "worker-1")
        .await
        .unwrap());

    let committed = repo::tasks::persist_claimed_task_outcome(
        &pool,
        &t2.id,
        "worker-1",
        repo::tasks::TaskOutcome {
            finish: repo::tasks::FinishTask {
                status: TaskStatus::Completed,
                exit_code: Some(0),
                error: None,
                stats_json: r#"{"findings":3}"#,
                output: "ok",
                output_truncated: false,
                status_detail: None,
            },
            plugin_id: "sevtest",
            plugin_version: Some("1.0.0"),
            workspace_id: None,
            target: Some("app.example.test"),
            findings: &[f_high.clone(), f_high.clone(), f_fp.clone()],
        },
    )
    .await
    .unwrap();
    assert!(committed);

    let t2_findings = repo::findings::list_all_for_task(&pool, &t2.id)
        .await
        .unwrap();
    assert_eq!(t2_findings.len(), 3);
    for f in &t2_findings {
        assert!(f.group_id.is_some());
        if f.title == "High issue" {
            assert_eq!(f.severity_override.as_deref(), Some("critical"));
            assert_eq!(f.severity_original.as_deref(), Some("high"));
            assert_eq!(f.risk_level.as_deref(), Some("high"));
            assert_eq!(f.verified, Some(1));
        } else {
            assert_eq!(f.analyst_status, "false_positive");
            assert!(f.severity_override.is_none());
        }
    }

    // Personal-scope groups never duplicated across tasks or concurrent calls.
    let group_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM finding_groups")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(group_count, 2);

    // Task 3: wrong worker loses claim -> persist_claimed_task_outcome returns Ok(false)
    // and rolls back so zero orphaned findings land.
    let t3 = repo::tasks::create(
        &pool,
        repo::tasks::NewTask {
            user_id: &user.id,
            plugin_id: "sevtest",
            plugin_name: "SevTest",
            target: Some("app.example.test"),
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
    let _ = repo::tasks::claim_next(&pool, "worker-2").await.unwrap();
    assert!(repo::tasks::mark_running_claimed(&pool, &t3.id, "worker-2")
        .await
        .unwrap());
    let committed_wrong = repo::tasks::persist_claimed_task_outcome(
        &pool,
        &t3.id,
        "worker-stale",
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
            plugin_id: "sevtest",
            plugin_version: Some("1.0.0"),
            workspace_id: None,
            target: Some("app.example.test"),
            findings: &[f_high],
        },
    )
    .await
    .unwrap();
    assert!(!committed_wrong);
    assert!(repo::findings::list_all_for_task(&pool, &t3.id)
        .await
        .unwrap()
        .is_empty());
}

#[sqlx::test]
async fn refresh_token_rotation_is_atomic_and_revokes_family_on_reuse(pool: sqlx::SqlitePool) {
    let user = repo::users::create(&pool, "rot@test.local", "Rot", "h", "viewer")
        .await
        .unwrap();
    let h1 = sha256_hex("tok1");
    let h2 = sha256_hex("tok2");
    let h3 = sha256_hex("tok3");
    let future = "2099-01-01T00:00:00.000Z";
    repo::users::insert_refresh_token(&pool, "t1", &user.id, &h1, future)
        .await
        .unwrap();

    // Two concurrent rotation attempts with the same token: only one succeeds,
    // the second detects reuse and revokes the entire family (including tok2).
    let (r_a, r_b) = tokio::join!(
        repo::users::rotate_refresh_token(&pool, &h1, "t2", &h2, future),
        repo::users::rotate_refresh_token(&pool, &h1, "t3", &h3, future),
    );
    let r_a = r_a.unwrap();
    let r_b = r_b.unwrap();
    let outcomes = [r_a, r_b];
    assert!(
        outcomes
            .iter()
            .filter(|o| matches!(o, repo::users::RotateRefreshOutcome::Rotated { .. }))
            .count()
            == 1,
        "exactly one concurrent rotation succeeds: {outcomes:?}"
    );
    assert!(
        outcomes
            .iter()
            .filter(|o| matches!(o, repo::users::RotateRefreshOutcome::ReuseDetected))
            .count()
            == 1,
        "second concurrent attempt triggers reuse detection: {outcomes:?}"
    );

    // Entire family (including the newly issued token) was revoked.
    let remaining: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM refresh_tokens WHERE user_id = ?1")
            .bind(&user.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(remaining, 0);
}

#[sqlx::test]
async fn api_key_verify_throttles_last_used_at_and_rejects_bad_prefix(pool: sqlx::SqlitePool) {
    let u = repo::users::create(&pool, "ak@test.local", "AK", "h", "scanner")
        .await
        .unwrap();
    let created = repo::api_keys::create(&pool, &u.id, "k", None)
        .await
        .unwrap();
    assert!(repo::api_keys::verify(&pool, "invalid-prefix-key")
        .await
        .unwrap()
        .is_none());

    let first = repo::api_keys::verify(&pool, &created.raw)
        .await
        .unwrap()
        .unwrap();
    let ts1 = first
        .last_used_at
        .expect("first verify stamps last_used_at");

    // Immediate second verify does not rewrite last_used_at.
    tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    let second = repo::api_keys::verify(&pool, &created.raw)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(second.last_used_at.as_deref(), Some(ts1.as_str()));

    // Backdating last_used_at > 60s triggers a fresh timestamp write.
    sqlx::query("UPDATE api_keys SET last_used_at = '2020-01-01T00:00:00.000Z' WHERE id = ?1")
        .bind(&created.row.id)
        .execute(&pool)
        .await
        .unwrap();
    let third = repo::api_keys::verify(&pool, &created.raw)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(
        third.last_used_at.as_deref(),
        Some("2020-01-01T00:00:00.000Z")
    );
}

#[tokio::test]
async fn persist_outcomes_rollback_completely_on_finding_insert_trigger_failure() {
    let (_d, pool) = test_db().await;
    let user = repo::users::create(&pool, "rollback@test.local", "Rollback", "h", "scanner")
        .await
        .unwrap();

    let t_mgr = repo::tasks::create(
        &pool,
        repo::tasks::NewTask {
            user_id: &user.id,
            plugin_id: "sevtest",
            plugin_name: "SevTest",
            target: Some("rollback.example.test"),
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
    repo::tasks::mark_running(&pool, &t_mgr.id).await.unwrap();

    let t_wrk = repo::tasks::create(
        &pool,
        repo::tasks::NewTask {
            user_id: &user.id,
            plugin_id: "sevtest",
            plugin_name: "SevTest",
            target: Some("rollback.example.test"),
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
    let claimed = repo::tasks::claim_next(&pool, "worker-rb")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(claimed.id, t_wrk.id);
    assert!(
        repo::tasks::mark_running_claimed(&pool, &t_wrk.id, "worker-rb")
            .await
            .unwrap()
    );

    // Simulate a mid-batch insert failure on the second finding so we prove
    // the task row update, the first finding, and the newly created group
    // all roll back together.
    sqlx::query(
        "CREATE TRIGGER fail_findings_insert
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

    let mut f_ok = Finding::new(
        "Ok finding",
        "Test",
        Severity::Medium,
        FindingKind::Observation,
    );
    f_ok.url = Some("https://rollback.example.test/ok".into());
    let mut f_abort = Finding::new(
        "Abort finding",
        "Test",
        Severity::High,
        FindingKind::ValidatedIssue,
    );
    f_abort.url = Some("https://rollback.example.test/fail".into());
    let findings = [f_ok, f_abort];

    let mgr_err = repo::tasks::persist_task_outcome(
        &pool,
        &t_mgr.id,
        repo::tasks::TaskOutcome {
            finish: repo::tasks::FinishTask {
                status: TaskStatus::Completed,
                exit_code: Some(0),
                error: None,
                stats_json: r#"{"findings":2}"#,
                output: "done",
                output_truncated: false,
                status_detail: None,
            },
            plugin_id: "sevtest",
            plugin_version: Some("1.0.0"),
            workspace_id: None,
            target: Some("rollback.example.test"),
            findings: &findings,
        },
    )
    .await
    .unwrap_err();
    assert!(
        mgr_err.to_string().contains("simulated insert failure"),
        "unexpected error: {mgr_err}"
    );

    let t_mgr_after = repo::tasks::get(&pool, &t_mgr.id).await.unwrap();
    assert_eq!(t_mgr_after.status, "running");
    assert!(t_mgr_after.finished_at.is_none());
    assert_ne!(t_mgr_after.stats_json.as_deref(), Some(r#"{"findings":2}"#));
    assert!(repo::findings::list_all_for_task(&pool, &t_mgr.id)
        .await
        .unwrap()
        .is_empty());
    let group_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM finding_groups")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(group_count, 0);

    let wrk_err = repo::tasks::persist_claimed_task_outcome(
        &pool,
        &t_wrk.id,
        "worker-rb",
        repo::tasks::TaskOutcome {
            finish: repo::tasks::FinishTask {
                status: TaskStatus::Completed,
                exit_code: Some(0),
                error: None,
                stats_json: r#"{"findings":2}"#,
                output: "done",
                output_truncated: false,
                status_detail: None,
            },
            plugin_id: "sevtest",
            plugin_version: Some("1.0.0"),
            workspace_id: None,
            target: Some("rollback.example.test"),
            findings: &findings,
        },
    )
    .await
    .unwrap_err();
    assert!(
        wrk_err.to_string().contains("simulated insert failure"),
        "unexpected error: {wrk_err}"
    );

    let t_wrk_after = repo::tasks::get(&pool, &t_wrk.id).await.unwrap();
    assert_eq!(t_wrk_after.status, "running");
    assert_eq!(t_wrk_after.claimed_by.as_deref(), Some("worker-rb"));
    assert!(t_wrk_after.finished_at.is_none());
    assert!(repo::findings::list_all_for_task(&pool, &t_wrk.id)
        .await
        .unwrap()
        .is_empty());
    let group_count_after: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM finding_groups")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(group_count_after, 0);
}

#[tokio::test]
async fn find_or_create_group_personal_scope_concurrent_is_race_safe() {
    let (_d, pool) = test_db().await;
    let (g1, g2, g3, g4) = tokio::join!(
        repo::finding_dedup::find_or_create_group(
            &pool,
            None,
            "sevtest",
            "High   Issue",
            "app.example.test",
        ),
        repo::finding_dedup::find_or_create_group(
            &pool,
            None,
            "sevtest",
            "  high issue ",
            "app.example.test",
        ),
        repo::finding_dedup::find_or_create_group(
            &pool,
            None,
            "sevtest",
            "HIGH\tissue",
            "app.example.test",
        ),
        repo::finding_dedup::find_or_create_group(
            &pool,
            None,
            "sevtest",
            "high issue",
            "app.example.test",
        ),
    );
    let g1 = g1.unwrap();
    let g2 = g2.unwrap();
    let g3 = g3.unwrap();
    let g4 = g4.unwrap();
    assert_eq!(g1.id, g2.id);
    assert_eq!(g1.id, g3.id);
    assert_eq!(g1.id, g4.id);
    assert!(g1.workspace_id.is_none());
    assert_eq!(g1.title_norm, "high issue");

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM finding_groups")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 1);
}

#[tokio::test]
async fn api_key_verify_respects_60s_throttle_boundary_and_rejects_malformed() {
    let (_d, pool) = test_db().await;
    let u = repo::users::create(&pool, "ak60@test.local", "AK60", "h", "scanner")
        .await
        .unwrap();
    let created = repo::api_keys::create(&pool, &u.id, "k60", None)
        .await
        .unwrap();

    // Empty suffixes / overlong keys reject before DB lookup.
    assert!(repo::api_keys::verify(&pool, "scsk_")
        .await
        .unwrap()
        .is_none());
    assert!(repo::api_keys::verify(&pool, "scmcp_")
        .await
        .unwrap()
        .is_none());
    let overlong = format!("scsk_{}", "a".repeat(125));
    assert!(repo::api_keys::verify(&pool, &overlong)
        .await
        .unwrap()
        .is_none());

    // Within 60s (30s old): verify succeeds without rewriting last_used_at in DB.
    let recent_ts = (chrono::Utc::now() - chrono::Duration::seconds(30))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    sqlx::query("UPDATE api_keys SET last_used_at = ?1 WHERE id = ?2")
        .bind(&recent_ts)
        .bind(&created.row.id)
        .execute(&pool)
        .await
        .unwrap();
    let within = repo::api_keys::verify(&pool, &created.raw)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(within.last_used_at.as_deref(), Some(recent_ts.as_str()));
    let db_within: Option<String> =
        sqlx::query_scalar("SELECT last_used_at FROM api_keys WHERE id = ?1")
            .bind(&created.row.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(db_within.as_deref(), Some(recent_ts.as_str()));

    // Past 60s (61s old): verify refreshes last_used_at in both returned row and DB.
    let stale_ts = (chrono::Utc::now() - chrono::Duration::seconds(61))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    sqlx::query("UPDATE api_keys SET last_used_at = ?1 WHERE id = ?2")
        .bind(&stale_ts)
        .bind(&created.row.id)
        .execute(&pool)
        .await
        .unwrap();
    let refreshed = repo::api_keys::verify(&pool, &created.raw)
        .await
        .unwrap()
        .unwrap();
    let new_ts = refreshed.last_used_at.expect("refreshed timestamp");
    assert_ne!(new_ts, stale_ts);
    let db_refreshed: Option<String> =
        sqlx::query_scalar("SELECT last_used_at FROM api_keys WHERE id = ?1")
            .bind(&created.row.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(db_refreshed.as_deref(), Some(new_ts.as_str()));
}

#[tokio::test]
async fn rotate_refresh_token_rejects_expired_and_delete_family_isolates_sessions() {
    let (_d, pool) = test_db().await;
    let user = repo::users::create(&pool, "exp@test.local", "Exp", "h", "viewer")
        .await
        .unwrap();
    let past = "2020-01-01T00:00:00.000Z";
    let future = "2099-01-01T00:00:00.000Z";

    // Expired token is rejected as InvalidOrExpired and purged without minting a child.
    let h_exp = sha256_hex("expired-tok");
    let h_new = sha256_hex("should-not-exist");
    repo::users::insert_refresh_token(&pool, "exp1", &user.id, &h_exp, past)
        .await
        .unwrap();
    let outcome = repo::users::rotate_refresh_token(&pool, &h_exp, "new1", &h_new, future)
        .await
        .unwrap();
    assert_eq!(outcome, repo::users::RotateRefreshOutcome::InvalidOrExpired);
    let exp_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM refresh_tokens WHERE id IN ('exp1', 'new1')")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(exp_count, 0);

    // Session 1 rotates s1_root -> s1_child; Session 2 stays separate; Legacy row has family_id = NULL.
    let h_s1_root = sha256_hex("s1-root");
    let h_s1_child = sha256_hex("s1-child");
    let h_s2 = sha256_hex("s2-root");
    let h_legacy = sha256_hex("legacy-tok");
    repo::users::insert_refresh_token(&pool, "s1-root", &user.id, &h_s1_root, future)
        .await
        .unwrap();
    assert_eq!(
        repo::users::rotate_refresh_token(&pool, &h_s1_root, "s1-child", &h_s1_child, future)
            .await
            .unwrap(),
        repo::users::RotateRefreshOutcome::Rotated {
            user_id: user.id.clone(),
        }
    );
    repo::users::insert_refresh_token(&pool, "s2-root", &user.id, &h_s2, future)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO refresh_tokens (id, user_id, token_hash, family_id, expires_at, created_at)
         VALUES ('legacy', ?1, ?2, NULL, ?3, ?4)",
    )
    .bind(&user.id)
    .bind(&h_legacy)
    .bind(future)
    .bind("2026-01-01T00:00:00.000Z")
    .execute(&pool)
    .await
    .unwrap();

    // Deleting family by child hash revokes the entire Session 1 family while leaving Session 2 & legacy intact.
    repo::users::delete_refresh_family_by_hash(&pool, &h_s1_child)
        .await
        .unwrap();
    let s1_left: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM refresh_tokens WHERE id IN ('s1-root', 's1-child')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(s1_left, 0);
    assert!(repo::users::find_refresh_token(&pool, &h_s2)
        .await
        .unwrap()
        .is_some());
    assert!(repo::users::find_refresh_token(&pool, &h_legacy)
        .await
        .unwrap()
        .is_some());

    // NULL family_id fallback deletes only that row, preserving Session 2.
    repo::users::delete_refresh_family_by_hash(&pool, &h_legacy)
        .await
        .unwrap();
    assert!(repo::users::find_refresh_token(&pool, &h_legacy)
        .await
        .unwrap()
        .is_none());
    assert!(repo::users::find_refresh_token(&pool, &h_s2)
        .await
        .unwrap()
        .is_some());
}
