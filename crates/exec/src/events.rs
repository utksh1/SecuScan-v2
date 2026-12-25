//! Live task events streamed from executors to the API layer (and from
//! there to SSE subscribers and the `task_events` table).

use secuscan_core::models::{now_iso, Phase};
use serde::Serialize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, Mutex};
use uuid::Uuid;

/// One live event during task execution.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TaskEvent {
    Phase(Phase),
    LogLine {
        stream: StreamKind,
        line: String,
    },
    Info(String),
    Warn(String),
    Error(String),
    Progress {
        done: u64,
        total: u64,
        message: String,
    },
    /// Emitted once when a task hits `MAX_PERSISTED_EVENTS_PER_TASK`; subsequent
    /// intermediate events are live-only until `Finished`.
    HistoryTruncated {
        cap: usize,
        persisted_count: usize,
    },
    /// Terminal event; the SSE stream closes after it.
    Finished {
        status: secuscan_core::models::TaskStatus,
        exit_code: Option<i32>,
    },
}

impl TaskEvent {
    /// True for lifecycle/error events that use the full bounded wait on
    /// channel saturation and trigger critical drop accounting if lost.
    pub fn is_critical(&self) -> bool {
        matches!(
            self,
            TaskEvent::Phase(_)
                | TaskEvent::Error(_)
                | TaskEvent::HistoryTruncated { .. }
                | TaskEvent::Finished { .. }
        )
    }
}

/// Canonical `task_events.level` string shared by API manager and worker.
pub fn event_level(e: &TaskEvent) -> &'static str {
    match e {
        TaskEvent::Phase(_) => "phase",
        TaskEvent::LogLine { .. } => "log",
        TaskEvent::Info(_) => "info",
        TaskEvent::Warn(_) => "warn",
        TaskEvent::Error(_) => "error",
        TaskEvent::Progress { .. } => "progress",
        TaskEvent::HistoryTruncated { .. } => "truncated",
        TaskEvent::Finished { .. } => "finished",
    }
}

/// Canonical serde `type` name for structured operational logs.
pub fn event_type_name(e: &TaskEvent) -> &'static str {
    match e {
        TaskEvent::Phase(_) => "phase",
        TaskEvent::LogLine { .. } => "log_line",
        TaskEvent::Info(_) => "info",
        TaskEvent::Warn(_) => "warn",
        TaskEvent::Error(_) => "error",
        TaskEvent::Progress { .. } => "progress",
        TaskEvent::HistoryTruncated { .. } => "history_truncated",
        TaskEvent::Finished { .. } => "finished",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum StreamKind {
    Stdout,
    Stderr,
}

/// An event plus routing metadata, sent through the recorder channel.
#[derive(Debug, Clone)]
pub struct EventEnvelope {
    pub task_id: Uuid,
    pub seq: u64,
    pub event: TaskEvent,
    pub ts: String,
}

/// Metadata supplied to an [`EventSink`] drop callback when `tx.send` fails or times out.
#[derive(Debug, Clone)]
pub struct EventDropInfo {
    pub task_id: Uuid,
    pub seq: u64,
    pub event_type: &'static str,
    pub critical: bool,
    pub reason: &'static str,
}

pub type DropHook = Arc<dyn Fn(EventDropInfo) + Send + Sync>;
pub type EnqueueHook = Arc<dyn Fn() + Send + Sync>;

/// Cloneable handle used by executors to emit events without awaiting
/// forever on a stalled consumer: sends are bounded and dropped past their
/// timeout (the task itself must never block on logging).
#[derive(Clone)]
pub struct EventSink {
    task_id: Uuid,
    tx: mpsc::Sender<EventEnvelope>,
    /// Sequence allocation and channel insertion are one per-task critical
    /// section so concurrent stdout/stderr emitters cannot enqueue seq N+1
    /// before seq N.
    enqueue_lock: Arc<Mutex<()>>,
    seq: Arc<AtomicU64>,
    dropped: Arc<AtomicU64>,
    dropped_critical: Arc<AtomicU64>,
    bulk_timeout: Duration,
    critical_timeout: Duration,
    drop_hook: Option<DropHook>,
    enqueue_hook: Option<EnqueueHook>,
}

impl EventSink {
    pub fn new(task_id: Uuid, tx: mpsc::Sender<EventEnvelope>) -> Self {
        EventSink {
            task_id,
            tx,
            enqueue_lock: Arc::new(Mutex::new(())),
            seq: Arc::new(AtomicU64::new(0)),
            dropped: Arc::new(AtomicU64::new(0)),
            dropped_critical: Arc::new(AtomicU64::new(0)),
            bulk_timeout: Duration::from_millis(250),
            critical_timeout: Duration::from_secs(2),
            drop_hook: None,
            enqueue_hook: None,
        }
    }

    pub fn with_drop_hook<F>(mut self, hook: F) -> Self
    where
        F: Fn(EventDropInfo) + Send + Sync + 'static,
    {
        self.drop_hook = Some(Arc::new(hook));
        self
    }

    pub fn with_enqueue_hook<F>(mut self, hook: F) -> Self
    where
        F: Fn() + Send + Sync + 'static,
    {
        self.enqueue_hook = Some(Arc::new(hook));
        self
    }

    pub fn with_timeouts(mut self, bulk_timeout: Duration, critical_timeout: Duration) -> Self {
        self.bulk_timeout = bulk_timeout;
        self.critical_timeout = critical_timeout;
        self
    }

    pub fn current_seq(&self) -> u64 {
        self.seq.load(Ordering::Relaxed)
    }

    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    pub fn dropped_critical_count(&self) -> u64 {
        self.dropped_critical.load(Ordering::Relaxed)
    }

    pub async fn emit(&self, event: TaskEvent) {
        let _enqueue_guard = self.enqueue_lock.lock().await;
        let seq = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        let critical = event.is_critical();
        let event_type = event_type_name(&event);
        let timeout = if critical {
            self.critical_timeout
        } else {
            self.bulk_timeout
        };
        let env = EventEnvelope {
            task_id: self.task_id,
            seq,
            event,
            ts: now_iso(),
        };
        // Never let a stalled recorder block or kill the scan.
        let reason = match tokio::time::timeout(timeout, self.tx.send(env)).await {
            Ok(Ok(())) => {
                if let Some(hook) = &self.enqueue_hook {
                    hook();
                }
                return;
            }
            Ok(Err(_)) => "channel_closed",
            Err(_) => "channel_full",
        };
        self.dropped.fetch_add(1, Ordering::Relaxed);
        if critical {
            self.dropped_critical.fetch_add(1, Ordering::Relaxed);
            tracing::error!(
                task_id = %self.task_id,
                seq,
                event_type,
                stage = "enqueue",
                reason,
                "critical task event dropped"
            );
        } else {
            tracing::warn!(
                task_id = %self.task_id,
                seq,
                event_type,
                stage = "enqueue",
                reason,
                "bulk task event dropped"
            );
        }
        if let Some(hook) = &self.drop_hook {
            hook(EventDropInfo {
                task_id: self.task_id,
                seq,
                event_type,
                critical,
                reason,
            });
        }
    }
}

impl std::fmt::Debug for EventSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventSink")
            .field("task_id", &self.task_id)
            .field("seq", &self.seq.load(Ordering::Relaxed))
            .field("dropped", &self.dropped.load(Ordering::Relaxed))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use secuscan_core::models::TaskStatus;

    #[tokio::test]
    async fn events_flow_through_channel_with_monotonic_seq() {
        let (tx, mut rx) = mpsc::channel(16);
        let sink = EventSink::new(Uuid::new_v4(), tx);
        let sink2 = sink.clone();
        sink.emit(TaskEvent::Info("hello".into())).await;
        sink2.emit(TaskEvent::Warn("world".into())).await;
        let env1 = rx.recv().await.unwrap();
        let env2 = rx.recv().await.unwrap();
        assert_eq!(env1.seq, 1);
        assert_eq!(env2.seq, 2);
        assert!(matches!(env1.event, TaskEvent::Info(ref m) if m == "hello"));
        assert!(!env1.ts.is_empty());
    }

    #[tokio::test]
    async fn concurrent_emitters_enqueue_in_sequence_order() {
        let (tx, mut rx) = mpsc::channel(64);
        let sink = EventSink::new(Uuid::new_v4(), tx);
        let mut emitters = Vec::new();
        for i in 0..32 {
            let sink = sink.clone();
            emitters.push(tokio::spawn(async move {
                sink.emit(TaskEvent::Info(format!("event-{i}"))).await;
            }));
        }
        for emitter in emitters {
            emitter.await.unwrap();
        }

        for expected_seq in 1..=32 {
            assert_eq!(rx.recv().await.unwrap().seq, expected_seq);
        }
    }

    #[tokio::test]
    async fn stalled_consumer_does_not_block_longer_than_timeout() {
        let (tx, _rx) = mpsc::channel(1); // tiny buffer, no reader
        let drops = Arc::new(AtomicU64::new(0));
        let drops_cb = Arc::clone(&drops);
        let sink = EventSink::new(Uuid::new_v4(), tx)
            .with_timeouts(Duration::from_millis(50), Duration::from_millis(100))
            .with_drop_hook(move |info| {
                if info.reason == "channel_full" {
                    drops_cb.fetch_add(1, Ordering::Relaxed);
                }
            });
        // fill the buffer then overflow with bulk and critical events
        for _ in 0..2 {
            let start = std::time::Instant::now();
            sink.emit(TaskEvent::Info("x".into())).await;
            assert!(start.elapsed() < std::time::Duration::from_secs(5));
        }
        sink.emit(TaskEvent::Error("boom".into())).await;
        assert_eq!(sink.dropped_count(), 2);
        assert_eq!(sink.dropped_critical_count(), 1);
        assert_eq!(drops.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn event_level_and_critical_classification() {
        assert_eq!(event_level(&TaskEvent::Phase(Phase::Running)), "phase");
        assert_eq!(
            event_level(&TaskEvent::HistoryTruncated {
                cap: 10000,
                persisted_count: 9998
            }),
            "truncated"
        );
        assert_eq!(
            event_level(&TaskEvent::Finished {
                status: TaskStatus::Completed,
                exit_code: Some(0)
            }),
            "finished"
        );
        assert!(TaskEvent::Phase(Phase::Running).is_critical());
        assert!(TaskEvent::Error("e".into()).is_critical());
        assert!(TaskEvent::HistoryTruncated {
            cap: 10,
            persisted_count: 8
        }
        .is_critical());
        assert!(TaskEvent::Finished {
            status: TaskStatus::Completed,
            exit_code: Some(0)
        }
        .is_critical());
        assert!(!TaskEvent::Info("i".into()).is_critical());
        assert!(!TaskEvent::Warn("w".into()).is_critical());
        assert!(!TaskEvent::LogLine {
            stream: StreamKind::Stdout,
            line: "l".into()
        }
        .is_critical());
        assert!(!TaskEvent::Progress {
            done: 1,
            total: 2,
            message: "m".into()
        }
        .is_critical());
    }
}
