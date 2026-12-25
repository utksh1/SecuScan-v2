//! Engagement groups and engagement-scoped manual findings.

use crate::models::{EngagementManualFindingRow, EngagementRow};
use crate::{new_id, now, DbError, DbResult};
use sqlx::SqlitePool;

pub struct NewEngagement<'a> {
    pub workspace_id: Option<&'a str>,
    pub name: &'a str,
    pub description: &'a str,
    pub created_by: &'a str,
}

pub async fn create(pool: &SqlitePool, input: NewEngagement<'_>) -> DbResult<EngagementRow> {
    let ts = now();
    let row = EngagementRow {
        id: new_id(),
        workspace_id: input.workspace_id.map(str::to_string),
        name: input.name.to_string(),
        description: input.description.to_string(),
        created_by: input.created_by.to_string(),
        created_at: ts.clone(),
        updated_at: ts,
    };
    sqlx::query("INSERT INTO engagements (id, workspace_id, name, description, created_by, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)")
        .bind(&row.id).bind(&row.workspace_id).bind(&row.name).bind(&row.description)
        .bind(&row.created_by).bind(&row.created_at).bind(&row.updated_at).execute(pool).await?;
    Ok(row)
}

pub async fn get(pool: &SqlitePool, id: &str) -> DbResult<EngagementRow> {
    sqlx::query_as::<_, EngagementRow>("SELECT * FROM engagements WHERE id = ?1")
        .bind(id)
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| DbError::NotFound(format!("engagement {id}")))
}

pub async fn list(pool: &SqlitePool, user_id: Option<&str>) -> DbResult<Vec<EngagementRow>> {
    match user_id {
        Some(user_id) => sqlx::query_as::<_, EngagementRow>("SELECT * FROM engagements WHERE created_by = ?1 OR workspace_id IN (SELECT workspace_id FROM workspace_members WHERE user_id = ?1) ORDER BY updated_at DESC")
            .bind(user_id).fetch_all(pool).await.map_err(Into::into),
        None => sqlx::query_as::<_, EngagementRow>("SELECT * FROM engagements ORDER BY updated_at DESC")
            .fetch_all(pool).await.map_err(Into::into),
    }
}

pub async fn add_task(pool: &SqlitePool, engagement_id: &str, task_id: &str) -> DbResult<()> {
    sqlx::query("INSERT INTO engagement_tasks (engagement_id, task_id, added_at) VALUES (?1, ?2, ?3) ON CONFLICT(engagement_id, task_id) DO NOTHING")
        .bind(engagement_id).bind(task_id).bind(now()).execute(pool).await?;
    sqlx::query("UPDATE engagements SET updated_at = ?1 WHERE id = ?2")
        .bind(now())
        .bind(engagement_id)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn task_ids(pool: &SqlitePool, engagement_id: &str) -> DbResult<Vec<String>> {
    sqlx::query_scalar(
        "SELECT task_id FROM engagement_tasks WHERE engagement_id = ?1 ORDER BY added_at, task_id",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await
    .map_err(Into::into)
}

#[allow(clippy::too_many_arguments)]
pub async fn add_manual_finding(
    pool: &SqlitePool,
    engagement_id: &str,
    severity: &str,
    category: &str,
    title: &str,
    description: &str,
    remediation: &str,
    proof: &str,
) -> DbResult<EngagementManualFindingRow> {
    let row = EngagementManualFindingRow {
        id: new_id(),
        engagement_id: engagement_id.to_string(),
        severity: severity.to_string(),
        category: category.to_string(),
        title: title.to_string(),
        description: description.to_string(),
        remediation: remediation.to_string(),
        proof: proof.to_string(),
        created_at: now(),
    };
    sqlx::query("INSERT INTO engagement_manual_findings (id, engagement_id, severity, category, title, description, remediation, proof, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)")
        .bind(&row.id).bind(engagement_id).bind(severity).bind(category).bind(title)
        .bind(description).bind(remediation).bind(proof).bind(&row.created_at).execute(pool).await?;
    sqlx::query("UPDATE engagements SET updated_at = ?1 WHERE id = ?2")
        .bind(now())
        .bind(engagement_id)
        .execute(pool)
        .await?;
    Ok(row)
}

pub async fn manual_findings(
    pool: &SqlitePool,
    engagement_id: &str,
) -> DbResult<Vec<EngagementManualFindingRow>> {
    sqlx::query_as::<_, EngagementManualFindingRow>(
        "SELECT * FROM engagement_manual_findings WHERE engagement_id = ?1 ORDER BY created_at, id",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await
    .map_err(Into::into)
}

#[allow(clippy::too_many_arguments)]
pub async fn update_manual_finding(
    pool: &SqlitePool,
    engagement_id: &str,
    finding_id: &str,
    severity: &str,
    category: &str,
    title: &str,
    description: &str,
    remediation: &str,
    proof: &str,
) -> DbResult<EngagementManualFindingRow> {
    let result = sqlx::query("UPDATE engagement_manual_findings SET severity = ?1, category = ?2, title = ?3, description = ?4, remediation = ?5, proof = ?6 WHERE id = ?7 AND engagement_id = ?8")
        .bind(severity).bind(category).bind(title).bind(description).bind(remediation).bind(proof)
        .bind(finding_id).bind(engagement_id).execute(pool).await?;
    if result.rows_affected() == 0 {
        return Err(DbError::NotFound(format!("manual finding {finding_id}")));
    }
    sqlx::query_as::<_, EngagementManualFindingRow>(
        "SELECT * FROM engagement_manual_findings WHERE id = ?1 AND engagement_id = ?2",
    )
    .bind(finding_id)
    .bind(engagement_id)
    .fetch_one(pool)
    .await
    .map_err(Into::into)
}

pub async fn delete_manual_finding(
    pool: &SqlitePool,
    engagement_id: &str,
    finding_id: &str,
) -> DbResult<()> {
    let result =
        sqlx::query("DELETE FROM engagement_manual_findings WHERE id = ?1 AND engagement_id = ?2")
            .bind(finding_id)
            .bind(engagement_id)
            .execute(pool)
            .await?;
    if result.rows_affected() == 0 {
        return Err(DbError::NotFound(format!("manual finding {finding_id}")));
    }
    sqlx::query("UPDATE engagements SET updated_at = ?1 WHERE id = ?2")
        .bind(now())
        .bind(engagement_id)
        .execute(pool)
        .await?;
    Ok(())
}
