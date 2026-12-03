//! Pipeline, SSE, task, and SQLite write-contention metrics (issue #46).

use secuscan_core::models::TaskStatus;
use serde::Serialize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

#[derive(Debug, Default)]
pub struct LatencyTracker {
    count: AtomicU64,
    sum_us: AtomicU64,
    max_us: AtomicU64,
}

impl LatencyTracker {
    pub fn record(&self, elapsed: Duration) {
        let us = elapsed.as_micros().min(u64::MAX as u128) as u64;
        self.count.fetch_add(1, Ordering::Relaxed);
        self.sum_us.fetch_add(us, Ordering::Relaxed);
        self.max_us.fetch_max(us, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> LatencySnapshot {
        let count = self.count.load(Ordering::Relaxed);
        let sum_us = self.sum_us.load(Ordering::Relaxed);
        let max_us = self.max_us.load(Ordering::Relaxed);
        let sum = (sum_us as f64) / 1000.0;
        let max = (max_us as f64) / 1000.0;
        let avg = if count == 0 {
            0.0
        } else {
            sum / (count as f64)
        };
        LatencySnapshot {
            count,
            sum,
            max,
            avg,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct LatencySnapshot {
    pub count: u64,
    pub sum: f64,
    pub max: f64,
    pub avg: f64,
}

#[derive(Debug, Default)]
pub struct Metrics {
    pub events_enqueued_total: AtomicU64,
    pub events_dropped_total: AtomicU64,
    pub events_dropped_critical_total: AtomicU64,
    pub events_broadcast_lagged_total: AtomicU64,
    pub events_persisted_total: AtomicU64,
    pub event_persistence_errors_total: AtomicU64,
    pub events_truncated_tasks_total: AtomicU64,
    pub event_write_latency: LatencyTracker,

    pub tasks_active: AtomicU64,
    pub tasks_completed_total: AtomicU64,
    pub tasks_failed_total: AtomicU64,
    pub tasks_cancelled_total: AtomicU64,
    pub task_duration: LatencyTracker,

    pub sse_connections_active: AtomicU64,

    pub db_write_latency: LatencyTracker,
    pub db_busy_errors_total: AtomicU64,
}

impl Metrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn inc_events_enqueued(&self) {
        self.events_enqueued_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_event_dropped(&self, critical: bool) {
        self.events_dropped_total.fetch_add(1, Ordering::Relaxed);
        if critical {
            self.events_dropped_critical_total
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn inc_broadcast_lagged(&self, missed: u64) {
        self.events_broadcast_lagged_total
            .fetch_add(missed, Ordering::Relaxed);
    }

    pub fn record_event_persisted(&self, count: u64, elapsed: Duration) {
        self.events_persisted_total
            .fetch_add(count, Ordering::Relaxed);
        self.event_write_latency.record(elapsed);
        self.db_write_latency.record(elapsed);
    }

    pub fn record_event_persist_error(&self, is_busy: bool, elapsed: Duration) {
        self.event_persistence_errors_total
            .fetch_add(1, Ordering::Relaxed);
        self.event_write_latency.record(elapsed);
        self.db_write_latency.record(elapsed);
        if is_busy {
            self.db_busy_errors_total.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn inc_truncated_tasks(&self) {
        self.events_truncated_tasks_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_db_write(&self, elapsed: Duration, is_busy: bool) {
        self.db_write_latency.record(elapsed);
        if is_busy {
            self.db_busy_errors_total.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn inc_active_tasks(&self) {
        self.tasks_active.fetch_add(1, Ordering::Relaxed);
    }

    pub fn dec_active_tasks(&self) {
        dec_saturating(&self.tasks_active);
    }

    pub fn record_task_finished(&self, status: TaskStatus, elapsed: Duration) {
        match status {
            TaskStatus::Completed => {
                self.tasks_completed_total.fetch_add(1, Ordering::Relaxed);
            }
            TaskStatus::Failed => {
                self.tasks_failed_total.fetch_add(1, Ordering::Relaxed);
            }
            TaskStatus::Cancelled => {
                self.tasks_cancelled_total.fetch_add(1, Ordering::Relaxed);
            }
            TaskStatus::Queued | TaskStatus::Running => {}
        }
        self.task_duration.record(elapsed);
    }

    pub fn inc_sse_connections(&self) {
        self.sse_connections_active.fetch_add(1, Ordering::Relaxed);
    }

    pub fn dec_sse_connections(&self) {
        dec_saturating(&self.sse_connections_active);
    }

    pub fn snapshot(
        &self,
        queue_depth: usize,
        queue_capacity: usize,
        pool_size: u32,
        pool_idle: usize,
    ) -> MetricsSnapshot {
        MetricsSnapshot {
            events: EventMetricsSnapshot {
                queue_depth,
                queue_capacity,
                enqueued_total: self.events_enqueued_total.load(Ordering::Relaxed),
                dropped_total: self.events_dropped_total.load(Ordering::Relaxed),
                dropped_critical_total: self.events_dropped_critical_total.load(Ordering::Relaxed),
                broadcast_lagged_total: self.events_broadcast_lagged_total.load(Ordering::Relaxed),
                persisted_total: self.events_persisted_total.load(Ordering::Relaxed),
                persistence_errors_total: self
                    .event_persistence_errors_total
                    .load(Ordering::Relaxed),
                truncated_tasks_total: self.events_truncated_tasks_total.load(Ordering::Relaxed),
                write_latency_ms: self.event_write_latency.snapshot(),
            },
            tasks: TaskMetricsSnapshot {
                active: self.tasks_active.load(Ordering::Relaxed),
                completed_total: self.tasks_completed_total.load(Ordering::Relaxed),
                failed_total: self.tasks_failed_total.load(Ordering::Relaxed),
                cancelled_total: self.tasks_cancelled_total.load(Ordering::Relaxed),
                duration_ms: self.task_duration.snapshot(),
            },
            sse: SseMetricsSnapshot {
                connections_active: self.sse_connections_active.load(Ordering::Relaxed),
            },
            db: DbMetricsSnapshot {
                pool_size,
                pool_idle,
                write_latency_ms: self.db_write_latency.snapshot(),
                busy_errors_total: self.db_busy_errors_total.load(Ordering::Relaxed),
            },
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct MetricsSnapshot {
    pub events: EventMetricsSnapshot,
    pub tasks: TaskMetricsSnapshot,
    pub sse: SseMetricsSnapshot,
    pub db: DbMetricsSnapshot,
}

#[derive(Debug, Clone, Serialize)]
pub struct EventMetricsSnapshot {
    pub queue_depth: usize,
    pub queue_capacity: usize,
    pub enqueued_total: u64,
    pub dropped_total: u64,
    pub dropped_critical_total: u64,
    pub broadcast_lagged_total: u64,
    pub persisted_total: u64,
    pub persistence_errors_total: u64,
    pub truncated_tasks_total: u64,
    pub write_latency_ms: LatencySnapshot,
}

#[derive(Debug, Clone, Serialize)]
pub struct TaskMetricsSnapshot {
    pub active: u64,
    pub completed_total: u64,
    pub failed_total: u64,
    pub cancelled_total: u64,
    pub duration_ms: LatencySnapshot,
}

#[derive(Debug, Clone, Serialize)]
pub struct SseMetricsSnapshot {
    pub connections_active: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DbMetricsSnapshot {
    pub pool_size: u32,
    pub pool_idle: usize,
    pub write_latency_ms: LatencySnapshot,
    pub busy_errors_total: u64,
}

fn dec_saturating(counter: &AtomicU64) {
    let mut cur = counter.load(Ordering::Relaxed);
    while cur > 0 {
        match counter.compare_exchange_weak(cur, cur - 1, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(next) => cur = next,
        }
    }
}

/// Detect SQLite lock/busy contention errors for `db.busy_errors_total`.
pub fn is_sqlite_busy(err: &secuscan_db::DbError) -> bool {
    if let secuscan_db::DbError::Sqlx(sqlx::Error::Database(db_err)) = err {
        if let Some(code) = db_err.code() {
            let code_s = code.as_ref();
            if code_s == "5" || code_s == "6" || code_s == "517" || code_s == "SQLITE_BUSY" {
                return true;
            }
        }
    }
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("database is locked")
        || msg.contains("database table is locked")
        || msg.contains("sqlite_busy")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latency_tracker_computes_count_sum_max_avg() {
        let lt = LatencyTracker::default();
        assert_eq!(lt.snapshot().count, 0);
        assert_eq!(lt.snapshot().avg, 0.0);

        lt.record(Duration::from_millis(10));
        lt.record(Duration::from_millis(30));
        let s = lt.snapshot();
        assert_eq!(s.count, 2);
        assert!((s.sum - 40.0).abs() < 0.01);
        assert!((s.max - 30.0).abs() < 0.01);
        assert!((s.avg - 20.0).abs() < 0.01);
    }

    #[test]
    fn active_and_sse_counters_never_underflow() {
        let m = Metrics::new();
        m.dec_active_tasks();
        m.dec_sse_connections();
        let snap = m.snapshot(0, 4096, 5, 4);
        assert_eq!(snap.tasks.active, 0);
        assert_eq!(snap.sse.connections_active, 0);
    }
}
