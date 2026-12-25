//! SecuScan v2 — task executor.
//!
//! Runs plugin tasks:
//! - `cli` plugins through [`runner`] (tokio subprocess, no shell, timeout,
//!   cancellation, output caps, per-task temp working dir, scrubbed env),
//! - `native` plugins through in-process Rust scanners ([`native`]),
//!
//! Live [`events`] are streamed to the API layer, and per-plugin
//! concurrency/hourly limits are enforced by [`limiter`].

pub mod events;
pub mod limiter;
#[cfg(target_os = "linux")]
mod linux_sandbox;
pub mod native;
pub mod runner;

pub use events::{EventEnvelope, EventSink, StreamKind, TaskEvent};
pub use limiter::{LimitVerdict, PluginLimiter};
pub use native::AuthMaterial;
pub use native::{NativeCtx, NativeScanner, OobCtx};
pub use runner::{run_cli, CliOutcome};

use secuscan_core::manifest::PluginManifest;
use secuscan_core::models::{now_iso, Finding, TaskStatus};
use std::collections::BTreeMap;

pub(crate) fn tls_provider() -> rustls::crypto::CryptoProvider {
    // SecuScan explicitly selects ring for compatibility across the client
    // and server TLS stacks. Ring does not offer the newer post-quantum
    // groups, which is why rustls marks its default-provider helper.
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    provider
}

/// Install the process-wide rustls crypto provider (ring). Must be called
/// once before any TLS client is built; safe to call repeatedly.
pub fn init_tls() {
    let _ = tls_provider().install_default();
}

/// Result of executing one task.
#[derive(Debug)]
pub struct TaskOutcome {
    pub status: TaskStatus,
    pub exit_code: Option<i32>,
    /// Raw captured output (stdout + stderr interleaved), capped.
    pub output: String,
    pub output_truncated: bool,
    pub findings: Vec<Finding>,
    pub error: Option<String>,
    pub duration_ms: u128,
    /// Tool exited non-zero (surfaced as a warning, not a failure).
    pub tool_exit_nonzero: bool,
}

/// Execute a plugin task end-to-end (engine dispatch + parsing).
/// Inputs must already be normalized via [`secuscan_core::validate::normalize_inputs`].
/// `auth` carries resolved auth-profile material for native HTTP scanners
/// (None = unauthenticated).
pub async fn execute_task(
    manifest: &PluginManifest,
    inputs: &BTreeMap<String, serde_json::Value>,
    sink: &EventSink,
    cancel: tokio_util::sync::CancellationToken,
    auth: Option<AuthMaterial>,
    oob: Option<native::OobCtx>,
    // User-set per-scan cap in seconds (issue #25): when it fires the run
    // ends Completed with partial findings — reporting-friendly, unlike the
    // hard manifest timeout. Capped at the manifest timeout so a plugin's
    // safety bound still applies.
    max_scan_time_secs: Option<u64>,
) -> TaskOutcome {
    let started = std::time::Instant::now();
    let manifest_timeout = std::time::Duration::from_secs(match &manifest.engine {
        secuscan_core::manifest::EngineSpec::Cli {
            timeout_seconds, ..
        } => *timeout_seconds,
        secuscan_core::manifest::EngineSpec::Native {
            timeout_seconds, ..
        } => *timeout_seconds,
    });
    let hard_timeout = if matches!(
        &manifest.engine,
        secuscan_core::manifest::EngineSpec::Cli { .. }
    ) {
        let operator_max_timeout = std::env::var("SECUSCAN_PLUGIN_MAX_TIMEOUT_SECS")
            .ok()
            .and_then(|raw| raw.parse::<u64>().ok())
            .filter(|value| *value > 0)
            .map(std::time::Duration::from_secs)
            .unwrap_or(std::time::Duration::from_secs(300));
        manifest_timeout.min(operator_max_timeout)
    } else {
        manifest_timeout
    };
    let timeout = hard_timeout;
    // Soft cap (max_scan_time) = min(user cap, hard timeout); the runner
    // maps its expiry to Completed-with-partials.
    let soft_timeout =
        max_scan_time_secs.map(|secs| std::time::Duration::from_secs(secs).min(hard_timeout));

    sink.emit(TaskEvent::Phase(secuscan_core::models::Phase::Running))
        .await;

    // Sprint 2.3 (#6) — connect-time destination guard: resolve the target
    // and validate every DNS answer before any scan traffic leaves. Metadata
    // endpoints are always refused; strict mode (env) additionally blocks
    // private resolutions for hostname targets.
    if let Some(target) = inputs.get("target").and_then(|v| v.as_str()) {
        let local_filesystem_target = manifest
            .safety
            .capabilities
            .iter()
            .any(|capability| capability == "filesystem")
            && std::path::Path::new(target).is_absolute();
        if !local_filesystem_target {
            match native::net_guard::check_target_scope(target).await {
                Ok(scope) if !scope.pinned.is_empty() => {
                    // Resolved IPs recorded for diagnostics; per-client pinning
                    // happens in the web scanners' client builders.
                }
                Ok(_) => {}
                Err(e) => {
                    sink.emit(TaskEvent::Error(e.clone())).await;
                    return failure(sink, e, started).await;
                }
            }
        }
    }

    let outcome = match &manifest.engine {
        secuscan_core::manifest::EngineSpec::Cli { ok_exit_codes, .. } => {
            let argv = match secuscan_core::template::build_argv(&manifest.engine, inputs) {
                Ok(a) => a,
                Err(e) => {
                    return failure(sink, format!("failed to render command: {e}"), started).await;
                }
            };
            let filesystem_read_paths = match filesystem_read_paths(manifest, inputs) {
                Ok(paths) => paths,
                Err(error) => return failure(sink, error, started).await,
            };
            let allow_network = manifest.safety.capabilities.iter().any(|capability| {
                matches!(
                    capability.as_str(),
                    "network" | "network.connect" | "http.request"
                )
            });
            let cli = run_cli(
                &argv,
                runner::RunOpts {
                    timeout,
                    cancel: cancel.clone(),
                    allow_network,
                    filesystem_read_paths,
                    // Issue #11 — the plugin contract documents which
                    // non-zero codes mean "not an error" (e.g. testssl.sh
                    // exits 1/2 when vulnerabilities are found). Everything
                    // else is a tool failure and must not report Completed.
                    ok_exit_codes: ok_exit_codes.clone(),
                    soft_timeout,
                    ..Default::default()
                },
                sink,
            )
            .await;
            // Issue #25 — partial findings on cancel/max_scan_time: the
            // captured output is parsed regardless of terminal status so a
            // stopped or time-capped scan keeps everything it found.
            let findings = match secuscan_core::parser_engine::parse_output(
                &manifest.parser,
                &manifest.static_rules,
                &cli.output,
            ) {
                Ok(f) => f,
                Err(e) => {
                    return failure(sink, format!("parser error: {e}"), started).await;
                }
            };
            if cli.status == TaskStatus::Cancelled {
                sink.emit(TaskEvent::Warn(format!(
                    "cancelled — preserving {} partial finding(s) captured before the stop",
                    findings.len()
                )))
                .await;
                return TaskOutcome {
                    status: TaskStatus::Cancelled,
                    exit_code: cli.exit_code,
                    output: cli.output,
                    output_truncated: cli.truncated,
                    findings,
                    error: None,
                    duration_ms: started.elapsed().as_millis(),
                    tool_exit_nonzero: false,
                };
            }
            if cli.timeout_fired {
                sink.emit(TaskEvent::Info(format!(
                    "reached max scan time ({}s) — completing with {} partial finding(s)",
                    soft_timeout.map(|d| d.as_secs()).unwrap_or(0),
                    findings.len()
                )))
                .await;
            }
            complete(cli, findings, manifest, sink).await
        }
        secuscan_core::manifest::EngineSpec::Native { native, .. } => {
            let scanner = match native::registry().lookup(native) {
                Some(s) => s,
                None => {
                    return failure(sink, format!("unknown native scanner `{native}`"), started)
                        .await;
                }
            };
            let ctx = NativeCtx {
                sink: sink.clone(),
                cancel: cancel.clone(),
                timeout,
                auth,
                oob,
            };
            match tokio::time::timeout(timeout, scanner.run(inputs, &ctx)).await {
                Err(_) => {
                    failure(
                        sink,
                        format!("timed out after {}s", timeout.as_secs()),
                        started,
                    )
                    .await
                }
                Ok(Err(e)) => failure(sink, e, started).await,
                Ok(Ok(findings)) => {
                    sink.emit(TaskEvent::Info(format!(
                        "native scanner `{native}` produced {} finding(s)",
                        findings.len()
                    )))
                    .await;
                    // Issue #25 — a cancelled native scanner that returns its
                    // partials must NOT be reported as Completed.
                    let status = if cancel.is_cancelled() {
                        sink.emit(TaskEvent::Warn(format!(
                            "cancelled — preserving {} partial finding(s)",
                            findings.len()
                        )))
                        .await;
                        TaskStatus::Cancelled
                    } else {
                        TaskStatus::Completed
                    };
                    TaskOutcome {
                        status,
                        exit_code: Some(0),
                        output: String::new(),
                        output_truncated: false,
                        findings,
                        error: None,
                        duration_ms: started.elapsed().as_millis(),
                        tool_exit_nonzero: false,
                    }
                }
            }
        }
    };

    sink.emit(TaskEvent::Phase(secuscan_core::models::Phase::Reporting))
        .await;
    let status = outcome.status;
    let exit_code = outcome.exit_code;
    sink.emit(TaskEvent::Finished { status, exit_code }).await;
    outcome
}

async fn complete(
    cli: runner::CliOutcome,
    findings: Vec<Finding>,
    manifest: &PluginManifest,
    sink: &EventSink,
) -> TaskOutcome {
    let tool_exit_nonzero = cli.exit_code.map(|c| c != 0).unwrap_or(false);
    if tool_exit_nonzero {
        sink.emit(TaskEvent::Warn(format!(
            "tool exited with code {} — output was still parsed for findings",
            cli.exit_code.unwrap_or(-1)
        )))
        .await;
    }
    let _ = manifest;
    TaskOutcome {
        status: cli.status,
        exit_code: cli.exit_code,
        findings,
        error: cli.error,
        output: cli.output,
        output_truncated: cli.truncated,
        duration_ms: 0, // replaced by caller
        tool_exit_nonzero,
    }
}

async fn failure(sink: &EventSink, message: String, started: std::time::Instant) -> TaskOutcome {
    sink.emit(TaskEvent::Error(message.clone())).await;
    TaskOutcome {
        status: TaskStatus::Failed,
        exit_code: None,
        output: String::new(),
        output_truncated: false,
        findings: Vec::new(),
        error: Some(message),
        duration_ms: started.elapsed().as_millis(),
        tool_exit_nonzero: false,
    }
}

fn filesystem_read_paths(
    manifest: &PluginManifest,
    inputs: &BTreeMap<String, serde_json::Value>,
) -> Result<Vec<std::path::PathBuf>, String> {
    if !manifest
        .safety
        .capabilities
        .iter()
        .any(|capability| capability == "filesystem")
    {
        return Ok(Vec::new());
    }

    let configured_roots = std::env::var_os("SECUSCAN_PLUGIN_FS_ROOTS").unwrap_or_default();
    let roots: Vec<std::path::PathBuf> = std::env::split_paths(&configured_roots)
        .filter_map(|root| root.canonicalize().ok())
        .filter(|root| root.is_dir())
        .collect();
    if roots.is_empty() {
        return Err(
            "filesystem plugin denied: configure SECUSCAN_PLUGIN_FS_ROOTS with approved read roots"
                .into(),
        );
    }

    let mut allowed = Vec::new();
    for key in ["target", "config"] {
        let Some(raw) = inputs.get(key).and_then(|value| value.as_str()) else {
            continue;
        };
        if raw.trim().is_empty() {
            continue;
        }
        let path = std::path::Path::new(raw)
            .canonicalize()
            .map_err(|error| format!("filesystem input `{key}` cannot be resolved: {error}"))?;
        if !roots.iter().any(|root| path.starts_with(root)) {
            return Err(format!(
                "filesystem plugin denied: `{key}` is outside SECUSCAN_PLUGIN_FS_ROOTS"
            ));
        }
        if !allowed.contains(&path) {
            allowed.push(path);
        }
    }
    if allowed.is_empty() {
        return Err("filesystem plugin denied: no approved input paths were supplied".into());
    }
    Ok(allowed)
}

/// Ensure the outcome carries the real elapsed duration.
pub fn with_duration(mut o: TaskOutcome, started: std::time::Instant) -> TaskOutcome {
    o.duration_ms = started.elapsed().as_millis();
    o
}

/// Helper for API/CLI layers: spawn a task recorder that persists events and
/// fans them out to a broadcast channel.
pub fn now() -> String {
    now_iso()
}
