//! Auth routes: login / refresh / logout / me / register / API keys.

use crate::auth::{
    hash_password, issue_access_token, new_refresh_token, refresh_expiry_iso, verify_password,
    REFRESH_COOKIE, REFRESH_TTL_SECS,
};
use crate::error::{ApiError, ApiResult};
use crate::state::SharedState;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::Json;
use axum_extra::extract::cookie::{Cookie, SameSite};
use secuscan_db::repo;
use secuscan_db::sha256_hex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub fn router() -> axum::Router<SharedState> {
    axum::Router::new()
        .route("/auth/login", axum::routing::post(login))
        .route("/auth/login/totp", axum::routing::post(login_totp))
        .route("/auth/refresh", axum::routing::post(refresh))
        .route("/auth/logout", axum::routing::post(logout))
        .route("/auth/me", axum::routing::get(me))
        .route("/auth/register", axum::routing::post(register))
        .route("/auth/api-keys", axum::routing::post(create_api_key))
        .route("/auth/api-keys", axum::routing::get(list_api_keys))
        .route("/auth/api-keys/:id", axum::routing::delete(revoke_api_key))
        .route("/auth/password", axum::routing::post(change_password))
        .route("/auth/totp/status", axum::routing::get(totp_status))
        .route("/auth/totp/enroll", axum::routing::post(totp_enroll))
        .route("/auth/totp/confirm", axum::routing::post(totp_confirm))
        .route("/auth/totp/disable", axum::routing::post(totp_disable))
}

#[derive(Deserialize)]
struct LoginRequest {
    email: String,
    password: String,
}

#[derive(Serialize)]
struct UserDto {
    id: String,
    email: String,
    name: String,
    role: String,
    created_at: String,
}

impl UserDto {
    fn from_row(u: &secuscan_db::models::UserRow) -> Self {
        UserDto {
            id: u.id.clone(),
            email: u.email.clone(),
            name: u.name.clone(),
            role: u.role.clone(),
            created_at: u.created_at.clone(),
        }
    }
}

// --- brute-force protection -------------------------------------------------

const LOGIN_WINDOW: Duration = Duration::from_secs(60);
const LOGIN_MAX_ATTEMPTS: usize = 30;
const MAX_LOGIN_BUCKETS: usize = 10_000;

#[derive(Default)]
struct LoginBuckets {
    map: HashMap<String, VecDeque<Instant>>,
    checks: usize,
}

#[derive(Clone, Default)]
pub struct LoginLimiter {
    inner: Arc<Mutex<LoginBuckets>>,
}

fn prune_queue(q: &mut VecDeque<Instant>, now: Instant) {
    while let Some(front) = q.front() {
        if now.duration_since(*front) >= LOGIN_WINDOW {
            q.pop_front();
        } else {
            break;
        }
    }
}

fn prune_login_buckets(map: &mut HashMap<String, VecDeque<Instant>>, now: Instant) {
    map.retain(|_, q| {
        prune_queue(q, now);
        !q.is_empty()
    });
}

impl LoginLimiter {
    pub fn check(&self, ip: &str, email: &str) -> ApiResult<()> {
        let now = Instant::now();
        let mut state = self.inner.lock().expect("login limiter");
        state.checks += 1;
        if state.checks.is_multiple_of(256) || state.map.len() >= MAX_LOGIN_BUCKETS {
            prune_login_buckets(&mut state.map, now);
        }

        let ip_key = format!("ip:{ip}");
        let email_norm = email.trim().to_ascii_lowercase();
        let email_key = format!("email:{}", sha256_hex(&email_norm));

        if let Some(q) = state.map.get_mut(&ip_key) {
            prune_queue(q, now);
            if q.len() >= LOGIN_MAX_ATTEMPTS {
                return Err(ApiError::TooManyRequests(
                    "too many login attempts — wait a minute and retry".into(),
                ));
            }
            if q.is_empty() {
                state.map.remove(&ip_key);
            }
        }
        if let Some(q) = state.map.get_mut(&email_key) {
            prune_queue(q, now);
            if q.len() >= LOGIN_MAX_ATTEMPTS {
                return Err(ApiError::TooManyRequests(
                    "too many login attempts — wait a minute and retry".into(),
                ));
            }
            if q.is_empty() {
                state.map.remove(&email_key);
            }
        }

        let needed = usize::from(!state.map.contains_key(&ip_key))
            + usize::from(!state.map.contains_key(&email_key));
        if state.map.len() + needed > MAX_LOGIN_BUCKETS {
            prune_login_buckets(&mut state.map, now);
            while state.map.len() + needed > MAX_LOGIN_BUCKETS {
                let victim = state
                    .map
                    .iter()
                    .filter(|(k, _)| *k != &ip_key && *k != &email_key)
                    .min_by_key(|(_, q)| q.back().copied())
                    .map(|(k, _)| k.clone());
                match victim {
                    Some(k) => {
                        state.map.remove(&k);
                    }
                    None => break,
                }
            }
        }

        state.map.entry(ip_key).or_default().push_back(now);
        state.map.entry(email_key).or_default().push_back(now);
        Ok(())
    }
}

// --- handlers ----------------------------------------------------------------

async fn login(
    State(state): State<SharedState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    Json(req): Json<LoginRequest>,
) -> ApiResult<(HeaderMap, Json<serde_json::Value>)> {
    let ip = crate::rate_limit::extract_client_ip(
        &headers,
        peer.as_ref().map(|c| &c.0),
        state.config.trust_proxy,
    );
    state.login_limiter.check(&ip, &req.email)?;
    // Constant-ish time: verify against a dummy hash when the user is
    // unknown, so response timing does not reveal account existence.
    const DUMMY_HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$YXNhbHQxc2FsdDEyc2FsdA$P13Xq8bX0ZGHGkMZYyYqXlOjSOnDZpS1LzIMiIpEymM";
    let user = repo::users::find_by_email(&state.db, &req.email).await?;
    let (user, hash) = match user {
        Some(u) => {
            let hash = u.password_hash.clone();
            (Some(u), hash)
        }
        None => (None, DUMMY_HASH.to_string()),
    };
    let password_ok = verify_password(&req.password, &hash);
    let user = match (user, password_ok) {
        (Some(u), true) => u,
        _ => return Err(ApiError::Unauthorized("invalid email or password".into())),
    };
    if let Some((_, true, _)) = repo::users::totp_config(&state.db, &user.id).await? {
        let challenge = new_refresh_token();
        let expires = (chrono::Utc::now() + chrono::Duration::minutes(5))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        repo::users::create_totp_challenge(&state.db, &sha256_hex(&challenge), &user.id, &expires)
            .await?;
        return Ok((
            HeaderMap::new(),
            Json(serde_json::json!({
                "two_factor_required": true,
                "challenge_token": challenge,
                "expires_in": 300,
            })),
        ));
    }
    let access = issue_access_token(&state.config.jwt_secret, &user.id, &user.role)?;
    let refresh = new_refresh_token();
    repo::users::insert_refresh_token(
        &state.db,
        &secuscan_db::new_id(),
        &user.id,
        &sha256_hex(&refresh),
        &refresh_expiry_iso(),
    )
    .await?;

    let cookie = Cookie::build((REFRESH_COOKIE, refresh))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(state.config.cookie_secure)
        .max_age(time::Duration::seconds(REFRESH_TTL_SECS))
        .build();
    let mut hm = HeaderMap::new();
    if let Ok(v) = header::HeaderValue::from_str(&cookie.to_string()) {
        hm.insert(header::SET_COOKIE, v);
    }
    Ok((
        hm,
        Json(serde_json::json!({
            "access_token": access,
            "token_type": "bearer",
            "user": UserDto::from_row(&user),
        })),
    ))
}

#[derive(Deserialize)]
struct TotpLoginRequest {
    challenge_token: String,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    recovery_code: Option<String>,
}

async fn login_totp(
    State(state): State<SharedState>,
    Json(req): Json<TotpLoginRequest>,
) -> ApiResult<(HeaderMap, Json<serde_json::Value>)> {
    if req.challenge_token.is_empty() || (req.code.is_some() == req.recovery_code.is_some()) {
        return Err(ApiError::BadRequest(
            "provide a challenge token and exactly one TOTP or recovery code".into(),
        ));
    }
    let challenge_hash = sha256_hex(&req.challenge_token);
    let user_id = repo::users::find_totp_challenge(&state.db, &challenge_hash)
        .await?
        .ok_or_else(|| {
            ApiError::Unauthorized("invalid or expired second-factor challenge".into())
        })?;
    let user = repo::users::find_by_id(&state.db, &user_id)
        .await?
        .ok_or_else(|| {
            ApiError::Unauthorized("invalid or expired second-factor challenge".into())
        })?;
    if !repo::users::attempt_totp_challenge(&state.db, &challenge_hash).await? {
        return Err(ApiError::TooManyRequests(
            "second-factor challenge expired or exceeded five attempts".into(),
        ));
    }
    let (encrypted, enabled, _) = repo::users::totp_config(&state.db, &user_id)
        .await?
        .ok_or_else(|| ApiError::Unauthorized("second factor is not enabled".into()))?;
    if !enabled {
        return Err(ApiError::Unauthorized(
            "second factor is not enabled".into(),
        ));
    }
    if let Some(code) = req.code.as_deref() {
        let secret = crate::totp::decrypt_secret(&state.config.jwt_secret, &encrypted)
            .map_err(ApiError::Internal)?;
        if !crate::totp::verify_code(&secret, code) {
            return Err(ApiError::Unauthorized("invalid second-factor code".into()));
        }
    } else if let Some(code) = req.recovery_code.as_deref() {
        if !repo::users::consume_totp_recovery_code(
            &state.db,
            &user_id,
            &crate::totp::recovery_hash(code),
        )
        .await?
        {
            return Err(ApiError::Unauthorized("invalid recovery code".into()));
        }
    }
    if !repo::users::consume_totp_challenge(&state.db, &challenge_hash, &user_id).await? {
        return Err(ApiError::Unauthorized(
            "second-factor challenge was already used".into(),
        ));
    }
    let access = issue_access_token(&state.config.jwt_secret, &user.id, &user.role)?;
    let refresh = new_refresh_token();
    repo::users::insert_refresh_token(
        &state.db,
        &secuscan_db::new_id(),
        &user.id,
        &sha256_hex(&refresh),
        &refresh_expiry_iso(),
    )
    .await?;
    let cookie = Cookie::build((REFRESH_COOKIE, refresh))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(state.config.cookie_secure)
        .max_age(time::Duration::seconds(REFRESH_TTL_SECS))
        .build();
    let mut hm = HeaderMap::new();
    if let Ok(value) = header::HeaderValue::from_str(&cookie.to_string()) {
        hm.insert(header::SET_COOKIE, value);
    }
    Ok((
        hm,
        Json(serde_json::json!({
            "access_token": access,
            "token_type": "bearer",
            "user": UserDto::from_row(&user),
        })),
    ))
}

async fn refresh(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> ApiResult<(HeaderMap, Json<serde_json::Value>)> {
    let raw = extract_refresh_cookie(&headers)
        .ok_or_else(|| ApiError::Unauthorized("missing refresh cookie".into()))?;
    let hash = sha256_hex(&raw);
    let new_refresh = new_refresh_token();
    let new_hash = sha256_hex(&new_refresh);
    let new_id = secuscan_db::new_id();
    let new_expires = refresh_expiry_iso();

    let user_id =
        match repo::users::rotate_refresh_token(&state.db, &hash, &new_id, &new_hash, &new_expires)
            .await?
        {
            repo::users::RotateRefreshOutcome::Rotated { user_id } => user_id,
            repo::users::RotateRefreshOutcome::ReuseDetected => {
                tracing::warn!("refresh token reuse detected; revoked token family");
                return Err(ApiError::Unauthorized(
                    "invalid or expired refresh token".into(),
                ));
            }
            repo::users::RotateRefreshOutcome::InvalidOrExpired => {
                return Err(ApiError::Unauthorized(
                    "invalid or expired refresh token".into(),
                ));
            }
        };

    let user = repo::users::find_by_id(&state.db, &user_id)
        .await?
        .ok_or_else(|| ApiError::Unauthorized("user no longer exists".into()))?;
    let access = issue_access_token(&state.config.jwt_secret, &user.id, &user.role)?;

    let cookie = Cookie::build((REFRESH_COOKIE, new_refresh))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(state.config.cookie_secure)
        .max_age(time::Duration::seconds(REFRESH_TTL_SECS))
        .build();
    let mut hm = HeaderMap::new();
    if let Ok(v) = header::HeaderValue::from_str(&cookie.to_string()) {
        hm.insert(header::SET_COOKIE, v);
    }
    Ok((
        hm,
        Json(serde_json::json!({
            "access_token": access,
            "token_type": "bearer",
            "user": UserDto::from_row(&user),
        })),
    ))
}

fn extract_refresh_cookie(headers: &HeaderMap) -> Option<String> {
    let cookies = headers.get(header::COOKIE)?.to_str().ok()?;
    for pair in cookies.split(';') {
        let mut it = pair.trim().splitn(2, '=');
        let name = it.next()?.trim();
        if name == REFRESH_COOKIE {
            return it
                .next()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty());
        }
    }
    None
}

async fn logout(State(state): State<SharedState>, headers: HeaderMap) -> ApiResult<StatusCode> {
    if let Some(raw) = extract_refresh_cookie(&headers) {
        repo::users::delete_refresh_family_by_hash(&state.db, &sha256_hex(&raw)).await?;
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn me(
    crate::auth::extractor::CurrentUser(user): crate::auth::extractor::CurrentUser,
) -> Json<UserDto> {
    Json(UserDto::from_row(&user))
}

#[derive(Deserialize)]
struct RegisterRequest {
    email: String,
    name: String,
    password: String,
}

async fn register(
    State(state): State<SharedState>,
    Json(req): Json<RegisterRequest>,
) -> ApiResult<(StatusCode, Json<UserDto>)> {
    if !state.config.allow_register {
        return Err(ApiError::Forbidden(
            "registration is disabled on this instance — ask an administrator for an account"
                .into(),
        ));
    }
    if req.name.trim().is_empty() || req.name.len() > 100 {
        return Err(ApiError::BadRequest(
            "name must be 1..=100 characters".into(),
        ));
    }
    let hash = hash_password(&req.password)?;
    let user = repo::users::create(&state.db, &req.email, &req.name, &hash, "scanner").await?;
    Ok((StatusCode::CREATED, Json(UserDto::from_row(&user))))
}

async fn totp_status(
    State(state): State<SharedState>,
    crate::auth::extractor::CurrentUser(user): crate::auth::extractor::CurrentUser,
) -> ApiResult<Json<serde_json::Value>> {
    let config = repo::users::totp_config(&state.db, &user.id).await?;
    let (enabled, remaining) = config
        .map(|(_, enabled, hashes)| {
            let count = serde_json::from_str::<Vec<String>>(&hashes)
                .map(|codes| codes.len())
                .unwrap_or(0);
            (enabled, count)
        })
        .unwrap_or((false, 0));
    Ok(Json(
        serde_json::json!({"enabled": enabled, "recovery_codes_remaining": remaining}),
    ))
}

async fn totp_enroll(
    State(state): State<SharedState>,
    crate::auth::extractor::CurrentUser(user): crate::auth::extractor::CurrentUser,
) -> ApiResult<Json<serde_json::Value>> {
    if matches!(
        repo::users::totp_config(&state.db, &user.id).await?,
        Some((_, true, _))
    ) {
        return Err(ApiError::Conflict(
            "two-factor authentication is already enabled".into(),
        ));
    }
    let secret = crate::totp::new_secret();
    let encrypted = crate::totp::encrypt_secret(&state.config.jwt_secret, &secret)
        .map_err(ApiError::Internal)?;
    let (recovery_codes, hashes) = crate::totp::recovery_codes();
    repo::users::save_totp_pending(&state.db, &user.id, &encrypted, &hashes).await?;
    Ok(Json(serde_json::json!({
        "secret": secret,
        "otpauth_uri": crate::totp::otpauth_uri(&user.email, &secret),
        "recovery_codes": recovery_codes,
    })))
}

#[derive(Deserialize)]
struct TotpCodeRequest {
    code: String,
}

async fn totp_confirm(
    State(state): State<SharedState>,
    crate::auth::extractor::CurrentUser(user): crate::auth::extractor::CurrentUser,
    Json(req): Json<TotpCodeRequest>,
) -> ApiResult<Json<serde_json::Value>> {
    let (encrypted, enabled, _) = repo::users::totp_config(&state.db, &user.id)
        .await?
        .ok_or_else(|| ApiError::BadRequest("start two-factor enrollment first".into()))?;
    if enabled {
        return Err(ApiError::Conflict(
            "two-factor authentication is already enabled".into(),
        ));
    }
    let secret = crate::totp::decrypt_secret(&state.config.jwt_secret, &encrypted)
        .map_err(ApiError::Internal)?;
    if !crate::totp::verify_code(&secret, &req.code) {
        return Err(ApiError::Unauthorized("invalid authenticator code".into()));
    }
    repo::users::enable_totp(&state.db, &user.id).await?;
    Ok(Json(serde_json::json!({"enabled": true})))
}

#[derive(Deserialize)]
struct DisableTotpRequest {
    current_password: String,
    code: String,
}

async fn totp_disable(
    State(state): State<SharedState>,
    crate::auth::extractor::CurrentUser(user): crate::auth::extractor::CurrentUser,
    Json(req): Json<DisableTotpRequest>,
) -> ApiResult<StatusCode> {
    if !verify_password(&req.current_password, &user.password_hash) {
        return Err(ApiError::Unauthorized(
            "current password did not match".into(),
        ));
    }
    let (encrypted, enabled, _) = repo::users::totp_config(&state.db, &user.id)
        .await?
        .ok_or_else(|| ApiError::BadRequest("two-factor authentication is not enabled".into()))?;
    if !enabled {
        return Err(ApiError::BadRequest(
            "two-factor authentication is not enabled".into(),
        ));
    }
    let secret = crate::totp::decrypt_secret(&state.config.jwt_secret, &encrypted)
        .map_err(ApiError::Internal)?;
    if !crate::totp::verify_code(&secret, &req.code) {
        return Err(ApiError::Unauthorized("invalid authenticator code".into()));
    }
    repo::users::disable_totp(&state.db, &user.id).await?;
    repo::users::delete_all_refresh_tokens_for_user(&state.db, &user.id).await?;
    Ok(StatusCode::NO_CONTENT)
}

// --- API keys -------------------------------------------------------------

#[derive(Deserialize)]
struct CreateApiKeyRequest {
    name: String,
    /// Max-Parity Sprint 1.3 (task 3.3): optional lifetime in days
    /// (1..=3650). Omitted/None = key never expires.
    #[serde(default)]
    expires_in_days: Option<u32>,
}

async fn create_api_key(
    State(state): State<SharedState>,
    crate::auth::extractor::CurrentUser(user): crate::auth::extractor::CurrentUser,
    Json(req): Json<CreateApiKeyRequest>,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    if req.name.trim().is_empty() || req.name.len() > 100 {
        return Err(ApiError::BadRequest(
            "name must be 1..=100 characters".into(),
        ));
    }
    if let Some(days) = req.expires_in_days {
        if days == 0 || days > 3650 {
            return Err(ApiError::BadRequest(
                "expires_in_days must be between 1 and 3650".into(),
            ));
        }
    }
    let created =
        repo::api_keys::create(&state.db, &user.id, &req.name, req.expires_in_days).await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "id": created.row.id,
            "name": created.row.name,
            "prefix": created.row.prefix,
            "scope": created.row.scope,
            "created_at": created.row.created_at,
            "expires_at": created.row.expires_at,
            // shown exactly once:
            "key": created.raw,
        })),
    ))
}

async fn list_api_keys(
    State(state): State<SharedState>,
    crate::auth::extractor::CurrentUser(user): crate::auth::extractor::CurrentUser,
) -> ApiResult<Json<serde_json::Value>> {
    let keys = repo::api_keys::list_for_user(&state.db, &user.id).await?;
    let items: Vec<serde_json::Value> = keys
        .into_iter()
        .map(|k| {
            serde_json::json!({
                "id": k.id,
                "name": k.name,
                "prefix": k.prefix,
                "scope": k.scope,
                "issued_by": k.issued_by,
                "created_at": k.created_at,
                "last_used_at": k.last_used_at,
                "revoked_at": k.revoked_at,
                "expires_at": k.expires_at,
            })
        })
        .collect();
    Ok(Json(serde_json::json!({ "items": items })))
}

async fn revoke_api_key(
    State(state): State<SharedState>,
    crate::auth::extractor::CurrentUser(user): crate::auth::extractor::CurrentUser,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    let ok = repo::api_keys::revoke(&state.db, &id, &user.id).await?;
    if ok {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::NotFound(format!("api key {id}")))
    }
}

#[derive(Deserialize)]
struct ChangePasswordRequest {
    current_password: String,
    new_password: String,
}

async fn change_password(
    State(state): State<SharedState>,
    crate::auth::extractor::CurrentUser(user): crate::auth::extractor::CurrentUser,
    Json(req): Json<ChangePasswordRequest>,
) -> ApiResult<StatusCode> {
    if !verify_password(&req.current_password, &user.password_hash) {
        return Err(ApiError::Unauthorized(
            "current password is incorrect".into(),
        ));
    }
    let hash = hash_password(&req.new_password)?;
    repo::users::update_password(&state.db, &user.id, &hash).await?;
    // Revoke all sessions: the password that minted them is no longer valid.
    repo::users::delete_all_refresh_tokens_for_user(&state.db, &user.id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_limiter_prunes_expired_entries() {
        let base = Instant::now();
        let mut map: HashMap<String, VecDeque<Instant>> = HashMap::new();
        let mut expired_q = VecDeque::new();
        for _ in 0..LOGIN_MAX_ATTEMPTS {
            expired_q.push_back(base);
        }
        let mut fresh_q = VecDeque::new();
        fresh_q.push_back(base + Duration::from_secs(30));
        map.insert("ip:192.0.2.1".to_string(), expired_q);
        map.insert("ip:192.0.2.2".to_string(), fresh_q);

        prune_login_buckets(&mut map, base + LOGIN_WINDOW);
        assert!(!map.contains_key("ip:192.0.2.1"));
        assert!(map.contains_key("ip:192.0.2.2"));

        prune_login_buckets(&mut map, base + LOGIN_WINDOW + Duration::from_secs(30));
        assert!(map.is_empty());

        // Exercise LoginLimiter::check periodic pruning and expired-throttle recovery.
        if let Some(stale) = Instant::now().checked_sub(LOGIN_WINDOW + Duration::from_secs(5)) {
            let limiter = LoginLimiter::default();
            {
                let mut state = limiter.inner.lock().unwrap();
                state.checks = 255;
                let mut q = VecDeque::new();
                for _ in 0..LOGIN_MAX_ATTEMPTS {
                    q.push_back(stale);
                }
                state.map.insert("ip:198.51.100.77".to_string(), q);
                let mut orphan_q = VecDeque::new();
                orphan_q.push_back(stale);
                state.map.insert("ip:198.51.100.88".to_string(), orphan_q);
            }
            // The 256th check triggers prune_login_buckets before checking, unblocking
            // 198.51.100.77 and dropping the expired orphan 198.51.100.88 bucket.
            assert!(limiter.check("198.51.100.77", "ok@test.local").is_ok());
            let state = limiter.inner.lock().unwrap();
            assert!(!state.map.contains_key("ip:198.51.100.88"));
            assert_eq!(
                state.map.get("ip:198.51.100.77").map(VecDeque::len),
                Some(1)
            );
        }
    }

    #[test]
    fn login_limiter_respects_max_login_buckets_cap() {
        let limiter = LoginLimiter::default();

        // Exhaust one IP bucket at LOGIN_MAX_ATTEMPTS first.
        for i in 0..LOGIN_MAX_ATTEMPTS {
            assert!(limiter
                .check("203.0.113.5", &format!("throttled-{i}@test.local"))
                .is_ok());
        }
        assert!(matches!(
            limiter.check("203.0.113.5", "extra@test.local"),
            Err(ApiError::TooManyRequests(_))
        ));

        // Insert > MAX_LOGIN_BUCKETS / 2 distinct (ip, email) pairs (each inserts 2 keys),
        // overflowing MAX_LOGIN_BUCKETS (10_000) and exercising eviction.
        for i in 0..(MAX_LOGIN_BUCKETS / 2 + 50) {
            let ip = format!("10.{}.{}.{}", (i >> 16) & 0xff, (i >> 8) & 0xff, i & 0xff);
            let email = format!("user{i}@example.test");
            assert!(limiter.check(&ip, &email).is_ok());
        }

        let state = limiter.inner.lock().unwrap();
        assert!(
            state.map.len() <= MAX_LOGIN_BUCKETS,
            "map exceeded MAX_LOGIN_BUCKETS: {}",
            state.map.len()
        );
    }
}
