//! Engagements group authorized scans and analyst-authored findings into a
//! single report deliverable.

use crate::access::{require_resource, WorkspacePermission};
use crate::auth::extractor::CurrentUser;
use crate::error::{ApiError, ApiResult};
use crate::report_jobs::{job_to_json, spawn_job, MAX_ACTIVE_JOBS_PER_USER};
use crate::routes::tasks::load_task_for_user;
use crate::state::SharedState;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use secuscan_core::models::{FindingKind, Severity};
use secuscan_db::models::FindingRow;
use secuscan_db::repo;
use serde::Deserialize;
use serde_json::{json, Value};

pub fn router() -> axum::Router<SharedState> {
    axum::Router::new()
        .route("/engagements", axum::routing::get(list).post(create))
        .route("/engagements/:id", axum::routing::get(get_one))
        .route("/engagements/:id/tasks", axum::routing::post(add_tasks))
        .route(
            "/engagements/:id/manual-findings",
            axum::routing::post(add_manual_finding),
        )
        .route(
            "/engagements/:id/manual-findings/:finding_id",
            axum::routing::patch(update_manual_finding).delete(delete_manual_finding),
        )
        .route(
            "/engagements/:id/reports",
            axum::routing::post(create_report),
        )
}

async fn load_for_user(
    state: &SharedState,
    user: &CurrentUser,
    id: &str,
    permission: WorkspacePermission,
) -> ApiResult<secuscan_db::models::EngagementRow> {
    let engagement = repo::engagements::get(&state.db, id).await?;
    require_resource(
        state,
        user,
        engagement.workspace_id.as_deref(),
        &engagement.created_by,
        permission,
    )
    .await?;
    Ok(engagement)
}

#[derive(Deserialize)]
struct CreateEngagementRequest {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    workspace_id: Option<String>,
}

async fn create(
    State(state): State<SharedState>,
    user: CurrentUser,
    Json(body): Json<CreateEngagementRequest>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    user.require_scanner()?;
    if body.name.trim().is_empty() || body.name.chars().count() > 120 {
        return Err(ApiError::BadRequest(
            "name must contain 1..=120 characters".into(),
        ));
    }
    if body.description.chars().count() > 4000 {
        return Err(ApiError::BadRequest(
            "description must be at most 4000 characters".into(),
        ));
    }
    if let Some(workspace_id) = body.workspace_id.as_deref() {
        let workspace = repo::workspaces::get_workspace(&state.db, workspace_id).await?;
        require_resource(
            &state,
            &user,
            Some(workspace_id),
            &workspace.created_by,
            WorkspacePermission::Write,
        )
        .await?;
    }
    let row = repo::engagements::create(
        &state.db,
        repo::engagements::NewEngagement {
            workspace_id: body.workspace_id.as_deref(),
            name: body.name.trim(),
            description: body.description.trim(),
            created_by: &user.0.id,
        },
    )
    .await?;
    Ok((StatusCode::CREATED, Json(json!(row))))
}

async fn list(State(state): State<SharedState>, user: CurrentUser) -> ApiResult<Json<Value>> {
    let rows = repo::engagements::list(
        &state.db,
        if user.is_admin() {
            None
        } else {
            Some(&user.0.id)
        },
    )
    .await?;
    let mut items = Vec::new();
    for row in rows {
        if load_for_user(&state, &user, &row.id, WorkspacePermission::Read)
            .await
            .is_ok()
        {
            let task_ids = repo::engagements::task_ids(&state.db, &row.id).await?;
            let manual_findings = repo::engagements::manual_findings(&state.db, &row.id).await?;
            items.push(json!({
                "id": row.id,
                "workspace_id": row.workspace_id,
                "name": row.name,
                "description": row.description,
                "created_by": row.created_by,
                "created_at": row.created_at,
                "updated_at": row.updated_at,
                "task_count": task_ids.len(),
                "manual_finding_count": manual_findings.len(),
            }));
        }
    }
    Ok(Json(json!({"items": items})))
}

async fn get_one(
    State(state): State<SharedState>,
    user: CurrentUser,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let row = load_for_user(&state, &user, &id, WorkspacePermission::Read).await?;
    let task_ids = repo::engagements::task_ids(&state.db, &id).await?;
    let manual_findings = repo::engagements::manual_findings(&state.db, &id).await?;
    Ok(Json(json!({
        "engagement": row,
        "task_ids": task_ids,
        "manual_findings": manual_findings,
    })))
}

#[derive(Deserialize)]
struct AddTasksRequest {
    task_ids: Vec<String>,
}

async fn add_tasks(
    State(state): State<SharedState>,
    user: CurrentUser,
    Path(id): Path<String>,
    Json(body): Json<AddTasksRequest>,
) -> ApiResult<Json<Value>> {
    user.require_scanner()?;
    let engagement = load_for_user(&state, &user, &id, WorkspacePermission::Write).await?;
    if body.task_ids.is_empty() || body.task_ids.len() > 100 {
        return Err(ApiError::BadRequest(
            "task_ids must contain 1..=100 IDs".into(),
        ));
    }
    let mut added = 0usize;
    for task_id in &body.task_ids {
        let task = load_task_for_user(&state, &user, task_id).await?;
        require_resource(
            &state,
            &user,
            task.workspace_id.as_deref(),
            &task.user_id,
            WorkspacePermission::Write,
        )
        .await?;
        if task.workspace_id != engagement.workspace_id {
            return Err(ApiError::BadRequest(
                "engagement scans must belong to the engagement workspace".into(),
            ));
        }
        repo::engagements::add_task(&state.db, &id, task_id).await?;
        added += 1;
    }
    Ok(Json(json!({"added": added})))
}

#[derive(Deserialize)]
struct AddManualFindingRequest {
    title: String,
    severity: String,
    #[serde(default = "default_manual_category")]
    category: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    remediation: String,
    #[serde(default)]
    proof: String,
}

fn default_manual_category() -> String {
    "Manual assessment".into()
}

async fn add_manual_finding(
    State(state): State<SharedState>,
    user: CurrentUser,
    Path(id): Path<String>,
    Json(body): Json<AddManualFindingRequest>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    user.require_scanner()?;
    load_for_user(&state, &user, &id, WorkspacePermission::Write).await?;
    let severity = Severity::parse(&body.severity)
        .ok_or_else(|| ApiError::BadRequest("unknown finding severity".into()))?;
    if body.title.trim().is_empty() || body.title.chars().count() > 500 {
        return Err(ApiError::BadRequest(
            "title must contain 1..=500 characters".into(),
        ));
    }
    for (field, value, max) in [
        ("category", body.category.as_str(), 200usize),
        ("description", body.description.as_str(), 20_000usize),
        ("remediation", body.remediation.as_str(), 20_000usize),
        ("proof", body.proof.as_str(), 100_000usize),
    ] {
        if value.chars().count() > max {
            return Err(ApiError::BadRequest(format!("{field} is too long")));
        }
    }
    let row = repo::engagements::add_manual_finding(
        &state.db,
        &id,
        severity.label(),
        body.category.trim(),
        body.title.trim(),
        body.description.trim(),
        body.remediation.trim(),
        body.proof.trim(),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(json!(row))))
}

async fn update_manual_finding(
    State(state): State<SharedState>,
    user: CurrentUser,
    Path((id, finding_id)): Path<(String, String)>,
    Json(body): Json<AddManualFindingRequest>,
) -> ApiResult<Json<Value>> {
    user.require_scanner()?;
    load_for_user(&state, &user, &id, WorkspacePermission::Write).await?;
    let severity = Severity::parse(&body.severity)
        .ok_or_else(|| ApiError::BadRequest("unknown finding severity".into()))?;
    if body.title.trim().is_empty() || body.title.chars().count() > 500 {
        return Err(ApiError::BadRequest(
            "title must contain 1..=500 characters".into(),
        ));
    }
    for (field, value, max) in [
        ("category", body.category.as_str(), 200usize),
        ("description", body.description.as_str(), 20_000usize),
        ("remediation", body.remediation.as_str(), 20_000usize),
        ("proof", body.proof.as_str(), 100_000usize),
    ] {
        if value.chars().count() > max {
            return Err(ApiError::BadRequest(format!("{field} is too long")));
        }
    }
    let row = repo::engagements::update_manual_finding(
        &state.db,
        &id,
        &finding_id,
        severity.label(),
        body.category.trim(),
        body.title.trim(),
        body.description.trim(),
        body.remediation.trim(),
        body.proof.trim(),
    )
    .await?;
    Ok(Json(json!(row)))
}

async fn delete_manual_finding(
    State(state): State<SharedState>,
    user: CurrentUser,
    Path((id, finding_id)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    user.require_scanner()?;
    load_for_user(&state, &user, &id, WorkspacePermission::Write).await?;
    repo::engagements::delete_manual_finding(&state.db, &id, &finding_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct CreateEngagementReportRequest {
    format: String,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    executive: bool,
    #[serde(default)]
    filters: Option<crate::reports_render::ReportFilters>,
    #[serde(default)]
    group_by: Option<String>,
}

async fn create_report(
    State(state): State<SharedState>,
    user: CurrentUser,
    Path(id): Path<String>,
    Json(body): Json<CreateEngagementReportRequest>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    user.require_scanner()?;
    let engagement = load_for_user(&state, &user, &id, WorkspacePermission::Write).await?;
    let task_ids = repo::engagements::task_ids(&state.db, &id).await?;
    if task_ids.is_empty() {
        return Err(ApiError::BadRequest(
            "add at least one scan before generating an engagement report".into(),
        ));
    }
    let mut tasks = Vec::with_capacity(task_ids.len());
    for task_id in &task_ids {
        let task = load_task_for_user(&state, &user, task_id).await?;
        require_resource(
            &state,
            &user,
            task.workspace_id.as_deref(),
            &task.user_id,
            WorkspacePermission::Write,
        )
        .await?;
        if task.workspace_id != engagement.workspace_id {
            return Err(ApiError::BadRequest(
                "engagement contains a scan from another workspace".into(),
            ));
        }
        tasks.push(task);
    }
    let format = if body.format == "markdown" {
        "md"
    } else {
        body.format.as_str()
    };
    if !crate::reports_render::FORMATS.contains(&format) {
        return Err(ApiError::BadRequest("unsupported report format".into()));
    }
    if let Some(severity) = body.severity.as_deref() {
        if !crate::reports_render::SEVERITY_THRESHOLDS.contains(&severity) {
            return Err(ApiError::BadRequest("unknown minimum severity".into()));
        }
    }
    if let Some(group_by) = body.group_by.as_deref() {
        if !matches!(group_by, "target" | "vulnerability") {
            return Err(ApiError::BadRequest(
                "group_by must be target or vulnerability".into(),
            ));
        }
    }
    let filters_json = serde_json::to_string(&body.filters.clone().unwrap_or_default())
        .map_err(|e| ApiError::BadRequest(format!("invalid report filters: {e}")))?;
    let active = repo::reports::count_active_for_user(&state.db, &user.0.id).await?;
    if active >= MAX_ACTIVE_JOBS_PER_USER {
        return Err(ApiError::TooManyRequests(
            "too many report jobs in flight".into(),
        ));
    }
    let task_id = &task_ids[0];
    let manual: Vec<FindingRow> = repo::engagements::manual_findings(&state.db, &id)
        .await?
        .into_iter()
        .map(|row| FindingRow {
            id: row.id,
            task_id: task_id.clone(),
            plugin_id: "engagement-manual".into(),
            severity: row.severity,
            kind: FindingKind::ValidatedIssue.label().into(),
            analyst_status: "new".into(),
            category: row.category,
            title: row.title,
            description: row.description,
            remediation: row.remediation,
            proof: row.proof,
            created_at: row.created_at,
            ..FindingRow::default()
        })
        .collect();
    let manual_json =
        serde_json::to_string(&manual).map_err(|e| ApiError::Internal(e.to_string()))?;
    let job = repo::reports::create(
        &state.db,
        repo::reports::NewReportJob {
            task_id,
            task_ids: &task_ids,
            user_id: &user.0.id,
            format,
            severity_filter: body.severity.as_deref(),
            executive: body.executive,
            manual_findings_json: Some(&manual_json),
            filters_json: Some(&filters_json),
            group_by: body.group_by.as_deref(),
            finding_ids_json: None,
            webhook_url: None,
            webhook_secret: None,
        },
    )
    .await?;
    spawn_job(state, job.clone());
    Ok((StatusCode::ACCEPTED, Json(job_to_json(&job))))
}
