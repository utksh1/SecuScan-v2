//! Finding evidence persistence and scanner metadata extraction.

use crate::models::FindingEvidenceRow;
use crate::{new_id, now, sha256_hex, DbError, DbResult};
use secuscan_core::models::{redact_secrets, Finding};
use serde_json::{json, Map, Value};
use sqlx::SqlitePool;

const MAX_EVIDENCE_BYTES: usize = 256 * 1024;

fn redact_value(value: &Value) -> Value {
    match value {
        Value::Object(object) => {
            let mut redacted = Map::new();
            for (key, value) in object {
                let key_lower = key.to_ascii_lowercase();
                let secret_key = [
                    "authorization",
                    "cookie",
                    "password",
                    "passwd",
                    "secret",
                    "token",
                    "api_key",
                    "api-key",
                ]
                .iter()
                .any(|needle| key_lower.contains(needle));
                redacted.insert(
                    key.clone(),
                    if secret_key {
                        Value::String("[REDACTED]".into())
                    } else {
                        redact_value(value)
                    },
                );
            }
            Value::Object(redacted)
        }
        Value::Array(values) => Value::Array(values.iter().map(redact_value).collect()),
        Value::String(text) => Value::String(redact_secrets(text)),
        _ => value.clone(),
    }
}

/// Extract bounded typed evidence from scanner metadata. All finding insert
/// paths call this inside their current transaction, so evidence cannot
/// outlive a failed finding insert.
pub(crate) async fn insert_for_finding(
    conn: &mut sqlx::SqliteConnection,
    finding_id: &str,
    finding: &Finding,
) -> DbResult<()> {
    let mut records = Vec::new();
    if let (Some(request), Some(response)) = (
        finding.metadata.get("request"),
        finding.metadata.get("response"),
    ) {
        records.push((
            "http_pair",
            json!({ "request": request, "response": response }),
        ));
    }
    for (key, kind) in [
        ("screenshot", "screenshot"),
        ("command_output", "command_output"),
    ] {
        if let Some(payload) = finding.metadata.get(key) {
            records.push((kind, payload.clone()));
        }
    }
    for (kind, raw_content) in records {
        insert_payload(conn, finding_id, kind, raw_content).await?;
    }
    Ok(())
}

async fn insert_payload(
    conn: &mut sqlx::SqliteConnection,
    finding_id: &str,
    evidence_type: &str,
    raw_content: Value,
) -> DbResult<()> {
    let mut content = redact_value(&raw_content);
    let mut encoded = serde_json::to_string(&content)
        .map_err(|e| DbError::Invalid(format!("evidence serialization failed: {e}")))?;
    if encoded.len() > MAX_EVIDENCE_BYTES {
        let mut end = MAX_EVIDENCE_BYTES;
        while !encoded.is_char_boundary(end) {
            end -= 1;
        }
        encoded.truncate(end);
        content = json!({ "truncated": true, "redacted_excerpt": encoded });
        encoded = serde_json::to_string(&content)
            .map_err(|e| DbError::Invalid(format!("evidence serialization failed: {e}")))?;
    } else {
        content = serde_json::from_str(&encoded)
            .map_err(|e| DbError::Invalid(format!("redacted evidence is invalid JSON: {e}")))?;
        encoded = content.to_string();
    }
    let hash = sha256_hex(&encoded);
    sqlx::query(
        "INSERT INTO finding_evidence (id, finding_id, evidence_type, content_json, content_sha256, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )
    .bind(new_id())
    .bind(finding_id)
    .bind(evidence_type)
    .bind(encoded)
    .bind(hash)
    .bind(now())
    .execute(&mut *conn)
    .await?;
    Ok(())
}

pub async fn list_for_finding(
    pool: &SqlitePool,
    finding_id: &str,
) -> DbResult<Vec<FindingEvidenceRow>> {
    sqlx::query_as::<_, FindingEvidenceRow>(
        "SELECT * FROM finding_evidence WHERE finding_id = ?1 ORDER BY created_at ASC, id ASC",
    )
    .bind(finding_id)
    .fetch_all(pool)
    .await
    .map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;
    use secuscan_core::models::Finding;
    use serde_json::json;

    #[tokio::test]
    async fn scanner_http_metadata_is_redacted_hashed_and_linked() {
        let db = crate::open("sqlite::memory:").await.unwrap();
        let user = crate::repo::users::create(&db, "evidence@test", "Evidence", "hash", "admin")
            .await
            .unwrap();
        let task = crate::repo::tasks::create(
            &db,
            crate::repo::tasks::NewTask {
                user_id: &user.id,
                plugin_id: "website-scanner",
                plugin_name: "Website Scanner",
                target: Some("https://example.test"),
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
        let finding = Finding {
            metadata: json!({
                "request": { "method": "GET", "url": "https://example.test", "authorization": "Bearer secret-token" },
                "response": { "status": 200, "body_excerpt": "safe response" },
                "screenshot": { "base64": "cG5n" },
                "command_output": "password=private-value"
            }),
            ..Finding::default()
        };
        let ids = crate::repo::findings::insert_many(&db, &task.id, "website-scanner", &[finding])
            .await
            .unwrap();
        let finding_id = &ids[0];
        let rows = list_for_finding(&db, finding_id).await.unwrap();
        assert_eq!(rows.len(), 3);
        let http = rows
            .iter()
            .find(|row| row.evidence_type == "http_pair")
            .unwrap();
        let screenshot = rows
            .iter()
            .find(|row| row.evidence_type == "screenshot")
            .unwrap();
        let command = rows
            .iter()
            .find(|row| row.evidence_type == "command_output")
            .unwrap();
        assert!(
            http.content_json.contains("[REDACTED]"),
            "evidence was not redacted: {}",
            http.content_json
        );
        assert_eq!(http.content_sha256, sha256_hex(&http.content_json));
        assert!(screenshot.content_json.contains("cG5n"));
        assert!(!command.content_json.contains("private-value"));
    }
}
