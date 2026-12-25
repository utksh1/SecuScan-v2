//! Server-Sent Events: live task console.
//!
//! Protocol: replay persisted events from the `task_events` table (bounded to
//! the most recent 2000), then switch to the live broadcast. Persisted frames
//! carry SSE `id: <db_id>` and advance `?after=` cursor state; post-cap or
//! fallback live-only frames (`persisted: false`) omit `id:` and are
//! deduplicated by per-task `seq`. Broadcast lag or sequence discontinuities
//! emit a named `event: gap` JSON frame so clients can detect incomplete streams
//! and recover persisted history via `?after=<recovery_after>`.

use crate::access::{require_resource, WorkspacePermission};
use crate::auth::extractor::CurrentUser;
use crate::error::ApiResult;
use crate::manager::SseFrame;
use crate::state::SharedState;
use axum::extract::{Path, Query, State};
use axum::response::sse::{Event, KeepAlive, Sse};
use futures::stream::Stream;
use secuscan_db::models::TaskEventRow;
use secuscan_db::repo;
use std::collections::VecDeque;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

pub fn router() -> axum::Router<SharedState> {
    axum::Router::new().route("/tasks/:id/stream", axum::routing::get(stream))
}

#[derive(serde::Deserialize, Default)]
struct StreamQuery {
    /// Replay only events with DB id strictly greater than this cursor.
    after: Option<i64>,
}

struct SseConnectionGuard {
    metrics: Arc<crate::metrics::Metrics>,
}

impl Drop for SseConnectionGuard {
    fn drop(&mut self) {
        self.metrics.dec_sse_connections();
    }
}

async fn stream(
    State(state): State<SharedState>,
    user: CurrentUser,
    Path(id): Path<String>,
    Query(q): Query<StreamQuery>,
) -> ApiResult<Sse<impl Stream<Item = Result<Event, Infallible>>>> {
    let task = crate::routes::tasks::load_task_for_user(&state, &user, &id).await?;
    let after = q.after.unwrap_or(0);

    // Subscribe BEFORE reading the DB so nothing is missed in between.
    let live = state.tasks.subscribe();
    let replay = repo::misc::list_events(&state.db, &id, after, 2000).await?;
    let cursor = replay.last().map(|e| e.id).unwrap_or(after);
    let mut last_seq: u64 = replay
        .iter()
        .filter_map(|e| e.seq.filter(|&s| s > 0).map(|s| s as u64))
        .max()
        .unwrap_or(0);
    let mut track_seq = last_seq > 0 || after == 0;
    if last_seq == 0 && after > 0 {
        if let Ok(Some(prior_seq)) =
            repo::misc::last_persisted_seq_at_or_before(&state.db, &id, after).await
        {
            if prior_seq > 0 {
                last_seq = prior_seq as u64;
                track_seq = true;
            }
        }
    }
    let terminal = task.status().is_terminal() && !state.tasks.is_running(&id).await;

    state.metrics.inc_sse_connections();
    let conn_guard = SseConnectionGuard {
        metrics: Arc::clone(&state.metrics),
    };

    struct St {
        state: SharedState,
        user: CurrentUser,
        owner_user_id: String,
        workspace_id: Option<String>,
        replay: VecDeque<TaskEventRow>,
        live: tokio::sync::broadcast::Receiver<SseFrame>,
        cursor: i64,
        last_seq: u64,
        track_seq: bool,
        lagged_pending: bool,
        pending_frame: Option<SseFrame>,
        task_id: String,
        terminal: bool,
        grace_deadline: Option<tokio::time::Instant>,
        done: bool,
        _conn_guard: SseConnectionGuard,
    }

    let st = St {
        state: state.clone(),
        user: user.clone(),
        owner_user_id: task.user_id.clone(),
        workspace_id: task.workspace_id.clone(),
        replay: replay.into(),
        live,
        cursor,
        last_seq,
        track_seq,
        lagged_pending: false,
        pending_frame: None,
        task_id: id,
        terminal,
        grace_deadline: if terminal {
            Some(tokio::time::Instant::now() + Duration::from_secs(3))
        } else {
            None
        },
        done: false,
        _conn_guard: conn_guard,
    };

    fn emit_frame(st: &mut St, f: SseFrame) -> Event {
        st.lagged_pending = false;
        if f.persisted {
            if let Some(db_id) = f.db_id {
                st.cursor = st.cursor.max(db_id);
            }
        }
        if f.seq > 0 {
            st.last_seq = st.last_seq.max(f.seq);
            st.track_seq = true;
        }
        if is_finished_frame(&f.payload_json) {
            st.done = true;
        }
        frame_event(
            &f.ts,
            f.db_id.filter(|_| f.persisted),
            f.seq,
            f.persisted,
            &f.payload_json,
        )
    }

    fn handle_live_frame(st: &mut St, f: SseFrame) -> Option<Event> {
        if f.task_id != st.task_id {
            return None;
        }
        if f.persisted {
            if f.db_id.is_some_and(|db_id| db_id <= st.cursor) {
                return None;
            }
        } else if f.seq > 0 && st.last_seq > 0 && f.seq <= st.last_seq {
            return None;
        }

        if f.seq > 0 && st.track_seq && f.seq > st.last_seq + 1 {
            if !st.lagged_pending {
                let expected_seq = st.last_seq + 1;
                let missed = f.seq - expected_seq;
                st.state.metrics.inc_broadcast_lagged(missed);
                tracing::warn!(
                    task_id = %st.task_id,
                    event_type = "gap",
                    stage = "sse_live",
                    expected_seq,
                    received_seq = f.seq,
                    missed,
                    last_id = st.cursor,
                    reason = "sequence_gap",
                    "detected sequence gap on SSE stream"
                );
                st.last_seq = f.seq;
                let gap = gap_event(
                    &st.task_id,
                    missed,
                    st.cursor,
                    Some(expected_seq),
                    Some(f.seq),
                    "sequence_gap",
                );
                st.pending_frame = Some(f);
                return Some(gap);
            }
            st.lagged_pending = false;
        }

        Some(emit_frame(st, f))
    }

    let stream = futures::stream::unfold(st, |mut st| async move {
        if st.done {
            return None;
        }
        // Re-check against the live membership database on every replay
        // and event emission, so revoked members cannot continue reading an
        // already-open SSE stream after their authorization is removed.
        if require_resource(
            &st.state,
            &st.user,
            st.workspace_id.as_deref(),
            &st.owner_user_id,
            WorkspacePermission::Read,
        )
        .await
        .is_err()
        {
            return None;
        }
        // 1) drain persisted replay first
        if let Some(ev) = st.replay.pop_front() {
            let is_finished = ev.level == "finished";
            st.cursor = st.cursor.max(ev.id);
            let seq = ev.seq.filter(|&s| s > 0).map(|s| s as u64).unwrap_or(0);
            if seq > 0 {
                st.last_seq = st.last_seq.max(seq);
                st.track_seq = true;
            }
            if is_finished {
                st.done = true;
            }
            return Some((
                Ok(frame_event(
                    &ev.ts,
                    Some(ev.id),
                    seq,
                    true,
                    &ev.payload_json,
                )),
                st,
            ));
        }
        // 1b) flush frame deferred behind a sequence-gap marker
        if let Some(f) = st.pending_frame.take() {
            return Some((Ok(emit_frame(&mut st, f)), st));
        }
        // 2) task already terminal → grace window for the final flush, then close
        if st.terminal {
            let deadline = st
                .grace_deadline
                .unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_secs(3));
            let grace = tokio::time::sleep_until(deadline);
            tokio::select! {
                frame = st.live.recv() => {
                    match frame {
                        Ok(f) => {
                            if require_resource(
                                &st.state,
                                &st.user,
                                st.workspace_id.as_deref(),
                                &st.owner_user_id,
                                WorkspacePermission::Read,
                            )
                            .await
                            .is_err()
                            {
                                return None;
                            }
                            if let Some(ev) = handle_live_frame(&mut st, f) {
                                return Some((Ok(ev), st));
                            }
                            return Some((Ok(Event::default().comment("skip")), st));
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(missed)) => {
                            st.state.metrics.inc_broadcast_lagged(missed);
                            st.lagged_pending = true;
                            tracing::warn!(
                                task_id = %st.task_id,
                                event_type = "gap",
                                stage = "sse_broadcast",
                                missed,
                                last_id = st.cursor,
                                expected_seq = st.last_seq + 1,
                                reason = "broadcast_lag",
                                "SSE broadcast receiver lagged during terminal grace window"
                            );
                            let ev = gap_event(
                                &st.task_id,
                                missed,
                                st.cursor,
                                Some(st.last_seq + 1),
                                None,
                                "broadcast_lag",
                            );
                            return Some((Ok(ev), st));
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
                    }
                }
                _ = grace => return None,
            }
        }
        // 3) live events
        match st.live.recv().await {
            Ok(f) => {
                if require_resource(
                    &st.state,
                    &st.user,
                    st.workspace_id.as_deref(),
                    &st.owner_user_id,
                    WorkspacePermission::Read,
                )
                .await
                .is_err()
                {
                    None
                } else if let Some(ev) = handle_live_frame(&mut st, f) {
                    Some((Ok(ev), st))
                } else {
                    Some((Ok(Event::default().comment("skip")), st))
                }
            }
            Err(tokio::sync::broadcast::error::RecvError::Lagged(missed)) => {
                st.state.metrics.inc_broadcast_lagged(missed);
                st.lagged_pending = true;
                tracing::warn!(
                    task_id = %st.task_id,
                    event_type = "gap",
                    stage = "sse_broadcast",
                    missed,
                    last_id = st.cursor,
                    expected_seq = st.last_seq + 1,
                    reason = "broadcast_lag",
                    "SSE broadcast receiver lagged"
                );
                let ev = gap_event(
                    &st.task_id,
                    missed,
                    st.cursor,
                    Some(st.last_seq + 1),
                    None,
                    "broadcast_lag",
                );
                Some((Ok(ev), st))
            }
            Err(tokio::sync::broadcast::error::RecvError::Closed) => None,
        }
    });

    Ok(Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("ping"),
    ))
}

/// Parse the frame payload and check its `type` tag — string matching
/// against user-controlled text (e.g. echoed argv) would false-positive.
fn is_finished_frame(payload_json: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(payload_json)
        .ok()
        .and_then(|v| {
            v.get("type")
                .and_then(|t| t.as_str())
                .map(|t| t == "finished")
        })
        .unwrap_or(false)
}

fn frame_event(
    ts: &str,
    db_id: Option<i64>,
    seq: u64,
    persisted: bool,
    payload_json: &str,
) -> Event {
    let ev = Event::default().event("task").data(format!(
        r#"{{"ts":"{ts}","seq":{seq},"persisted":{persisted},"event":{payload_json}}}"#
    ));
    match db_id {
        Some(id) if persisted => ev.id(id.to_string()),
        _ => ev,
    }
}

fn gap_event(
    task_id: &str,
    missed: u64,
    last_id: i64,
    expected_seq: Option<u64>,
    received_seq: Option<u64>,
    reason: &str,
) -> Event {
    let payload = serde_json::json!({
        "task_id": task_id,
        "missed": missed,
        "last_id": last_id,
        "expected_seq": expected_seq,
        "received_seq": received_seq,
        "reason": reason,
        "recovery_after": last_id,
    });
    Event::default().event("gap").data(payload.to_string())
}
