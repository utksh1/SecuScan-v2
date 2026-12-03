//! SecuScan v2 — persistence layer (SQLite via sqlx).

pub mod models;
pub mod repo;

use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use sqlx::SqlitePool;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum DbError {
    #[error("database error: {0}")]
    Sqlx(#[from] sqlx::Error),
    #[error("row not found: {0}")]
    NotFound(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("invalid data: {0}")]
    Invalid(String),
}

pub type DbResult<T> = Result<T, DbError>;

/// Pool and SQLite connection tuning parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DbConfig {
    pub max_connections: u32,
    pub busy_timeout_ms: u64,
}

impl Default for DbConfig {
    fn default() -> Self {
        Self {
            max_connections: 5,
            busy_timeout_ms: 5000,
        }
    }
}

/// Open (and create if needed) the SQLite database using [`DbConfig::default()`],
/// apply PRAGMAs and run migrations. `url` examples:
/// - `sqlite://data/secuscan.db?mode=rwc`
/// - `sqlite::memory:`
pub async fn open(url: &str) -> DbResult<SqlitePool> {
    open_with_config(url, DbConfig::default()).await
}

/// Open (and create if needed) the SQLite database with explicit pool and
/// `busy_timeout` settings, apply WAL/synchronous/foreign_keys PRAGMAs, and
/// run migrations.
pub async fn open_with_config(url: &str, cfg: DbConfig) -> DbResult<SqlitePool> {
    let max_connections = cfg.max_connections.max(1);
    let busy_timeout = std::time::Duration::from_millis(cfg.busy_timeout_ms);
    let opts: SqliteConnectOptions = url
        .parse::<SqliteConnectOptions>()
        .map_err(|e| DbError::Invalid(format!("bad database url `{url}`: {e}")))?;
    let opts = opts
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(sqlx::sqlite::SqliteSynchronous::Normal)
        .busy_timeout(busy_timeout)
        .foreign_keys(true);

    let pool = SqlitePoolOptions::new()
        .max_connections(max_connections)
        .acquire_timeout(std::time::Duration::from_secs(10))
        .connect_with(opts)
        .await?;

    let migrations = sqlx::migrate!("./migrations");
    if let Err(e) = migrations.run(&pool).await {
        tracing::error!("database migrations failed: {e}");
        return Err(DbError::Sqlx(e.into()));
    }
    Ok(pool)
}

/// New random id.
pub fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// Current UTC timestamp in RFC 3339.
pub fn now() -> String {
    secuscan_core::models::now_iso()
}

/// SHA-256 hex digest (used for token hashing).
pub fn sha256_hex(data: &str) -> String {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(data.as_bytes());
    hex::encode(h.finalize())
}

/// Generate a URL-safe random token with a readable prefix, e.g.
/// `scsk_3f9a...`.
pub fn generate_token(prefix: &str) -> String {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    let bytes: [u8; 32] = rng.gen();
    format!("{prefix}_{}", hex::encode(bytes))
}

/// Hex-encode caller-provided entropy under a prefix (used for refresh
/// tokens where the caller already drew OS randomness).
pub fn generate_token_from(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn db_config_defaults_match_scaling_contract() {
        let cfg = DbConfig::default();
        assert_eq!(cfg.max_connections, 5);
        assert_eq!(cfg.busy_timeout_ms, 5000);
    }

    #[tokio::test]
    async fn open_with_config_applies_wal_foreign_keys_and_busy_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("cfg.db");
        let url = format!("sqlite://{}?mode=rwc", db_path.display());

        let pool = open_with_config(
            &url,
            DbConfig {
                max_connections: 3,
                busy_timeout_ms: 4200,
            },
        )
        .await
        .unwrap();

        let journal_mode: String = sqlx::query_scalar("PRAGMA journal_mode")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(journal_mode.to_ascii_lowercase(), "wal");

        let busy_timeout: i64 = sqlx::query_scalar("PRAGMA busy_timeout")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(busy_timeout, 4200);

        let foreign_keys: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(foreign_keys, 1);

        // Verify `open()` inherits the 5000ms busy_timeout default.
        let default_path = dir.path().join("default.db");
        let default_url = format!("sqlite://{}?mode=rwc", default_path.display());
        let default_pool = open(&default_url).await.unwrap();
        let default_busy: i64 = sqlx::query_scalar("PRAGMA busy_timeout")
            .fetch_one(&default_pool)
            .await
            .unwrap();
        assert_eq!(default_busy, 5000);
    }
}
