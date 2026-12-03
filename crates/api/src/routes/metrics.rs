//! Pipeline and database observability metrics (`GET /api/v1/metrics`).

use crate::auth::extractor::CurrentUser;
use crate::error::ApiResult;
use crate::state::SharedState;
use axum::extract::State;
use axum::Json;
use serde_json::Value;

pub fn router() -> axum::Router<SharedState> {
    axum::Router::new().route("/metrics", axum::routing::get(get_metrics))
}

async fn get_metrics(
    State(state): State<SharedState>,
    user: CurrentUser,
) -> ApiResult<Json<Value>> {
    user.require_admin()?;
    let snap = state.metrics.snapshot(
        state.tasks.queue_depth(),
        state.tasks.queue_capacity(),
        state.db.size(),
        state.db.num_idle(),
    );
    Ok(Json(serde_json::to_value(snap).unwrap_or_default()))
}
