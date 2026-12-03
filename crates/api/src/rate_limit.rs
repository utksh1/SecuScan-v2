//! Per-identity rate limiting for the v1 API (Max-Parity Sprint 1.3, task 3.7).
//!
//! Buckets are keyed by verified credential identity (verified JWT subject hash
//! or verified API-key id hash). Unauthenticated requests and requests carrying
//! invalid/unverified credentials are bucketed by client IP (never by raw
//! attacker-supplied header values) so attackers cannot allocate unbounded
//! buckets or bypass quotas via random tokens.
//!
//! Quotas (per minute, per identity):
//!   * read methods (GET/HEAD/OPTIONS): `SECUSCAN_RATE_LIMIT_GET` (default 250)
//!   * write methods (everything else): `SECUSCAN_RATE_LIMIT_WRITE` (default 125)
//!
//! Responses carry `X-RateLimit-Limit` / `X-RateLimit-Remaining` /
//! `X-RateLimit-Reset`; exceeding the quota returns 429 with `Retry-After`.
//! Set a limit to `0` to disable that bucket (tests, trusted deployments).

use crate::mcp_key_scope::{RejectedApiKey, VerifiedApiKey};
use crate::state::SharedState;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{header, HeaderMap, HeaderValue};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// One minute window (fixed-window counting; simple, observable, and good
/// enough for automation quotas).
const WINDOW_SECS: u64 = 60;
const DEFAULT_MAX_BUCKETS: usize = 10_000;

struct Buckets {
    /// identity → (window_start_epoch, read_count, write_count)
    map: HashMap<String, (u64, u32, u32)>,
    last_prune: u64,
    max_buckets: usize,
}

impl Default for Buckets {
    fn default() -> Self {
        Self {
            map: HashMap::new(),
            last_prune: 0,
            max_buckets: DEFAULT_MAX_BUCKETS,
        }
    }
}

#[derive(Clone)]
pub struct RateLimiter {
    inner: std::sync::Arc<Mutex<Buckets>>,
    pub get_limit: u32,
    pub write_limit: u32,
}

impl RateLimiter {
    pub fn from_env() -> Self {
        let parse = |key: &str, default: u32| -> u32 {
            std::env::var(key)
                .ok()
                .and_then(|v| v.trim().parse().ok())
                .unwrap_or(default)
        };
        RateLimiter {
            inner: std::sync::Arc::new(Mutex::new(Buckets::default())),
            get_limit: parse("SECUSCAN_RATE_LIMIT_GET", 250),
            write_limit: parse("SECUSCAN_RATE_LIMIT_WRITE", 125),
        }
    }

    pub fn with_limits(get_limit: u32, write_limit: u32) -> Self {
        RateLimiter {
            inner: std::sync::Arc::new(Mutex::new(Buckets::default())),
            get_limit,
            write_limit,
        }
    }

    fn limit_for(&self, read: bool) -> u32 {
        if read {
            self.get_limit
        } else {
            self.write_limit
        }
    }

    fn prune_and_cap(b: &mut Buckets, now: u64, incoming_key: &str) {
        if now >= b.last_prune + WINDOW_SECS || b.map.len() >= b.max_buckets {
            b.map
                .retain(|_, (window_start, _, _)| now < *window_start + WINDOW_SECS);
            b.last_prune = now;
        }
        if b.max_buckets == 0 || b.map.contains_key(incoming_key) || b.map.len() < b.max_buckets {
            return;
        }
        // Evict a bounded batch of the oldest / lowest-activity buckets so the
        // map stays capped while preserving active throttled offenders.
        let overflow = b.map.len() + 1 - b.max_buckets;
        let evict_n = overflow.max((b.max_buckets / 10).max(1)).min(b.map.len());
        let mut candidates: Vec<(String, u64, u64)> = b
            .map
            .iter()
            .map(|(k, (start, r, w))| (k.clone(), *start, (*r as u64) + (*w as u64)))
            .collect();
        candidates.sort_by_key(|(_, start, count)| (*start, *count));
        for (k, _, _) in candidates.into_iter().take(evict_n) {
            b.map.remove(&k);
        }
    }

    /// True if `identity` is already exhausted in the current active window.
    fn is_exhausted(&self, identity: &str, read: bool) -> bool {
        let limit = self.limit_for(read);
        if limit == 0 {
            return false;
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let b = self.inner.lock().expect("rate limit lock");
        match b.map.get(identity) {
            Some((start, r, w)) if now < *start + WINDOW_SECS => {
                let count = if read { *r } else { *w };
                count >= limit
            }
            _ => false,
        }
    }

    /// Consume one slot; returns (remaining, window_reset_epoch) when under
    /// the limit, or None when the bucket is exhausted.
    fn take(&self, identity: &str, read: bool) -> Option<(u32, u64)> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.take_at(identity, read, now)
    }

    fn take_at(&self, identity: &str, read: bool, now: u64) -> Option<(u32, u64)> {
        let mut b = self.inner.lock().expect("rate limit lock");
        Self::prune_and_cap(&mut b, now, identity);
        let entry = b.map.entry(identity.to_string()).or_insert((now, 0, 0));
        // Fixed window reset.
        if now >= entry.0 + WINDOW_SECS {
            *entry = (now, 0, 0);
        }
        let limit = self.limit_for(read);
        if limit == 0 {
            // Disabled: always allow, advertise no consumption.
            return Some((u32::MAX, entry.0 + WINDOW_SECS));
        }
        let count = if read { &mut entry.1 } else { &mut entry.2 };
        if *count >= limit {
            return None;
        }
        *count += 1;
        Some((limit - *count, entry.0 + WINDOW_SECS))
    }
}

/// Stable, secret-masking bucket key for verified credentials.
fn credential_identity(kind: &str, token_or_id: &str) -> String {
    format!("{kind}:{:016x}", fxhash(token_or_id))
}

/// FNV-1a (16-hex output) — bucketing only, not security.
fn fxhash(s: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn is_read(method: &axum::http::Method) -> bool {
    method == axum::http::Method::GET
        || method == axum::http::Method::HEAD
        || method == axum::http::Method::OPTIONS
}

/// Exempt ONLY the public OOB callback receiver (`["oob", <secret>]` after
/// stripping optional `/api/v1` prefix). Never use substring matching like
/// `.contains("/oob/")`, which would exempt paths such as `/tasks/oob/123`.
fn is_oob_callback_path(original_path: &str) -> bool {
    let path = original_path
        .strip_prefix("/api/v1")
        .unwrap_or(original_path);
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    matches!(parts.as_slice(), ["oob", secret] if !secret.is_empty())
}

fn is_plausible_api_key(raw: &str) -> bool {
    let Some(suffix) = raw
        .strip_prefix("scsk_")
        .or_else(|| raw.strip_prefix("scmcp_"))
    else {
        return false;
    };
    suffix.len() == 64 && suffix.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_plausible_jwt(token: &str) -> bool {
    if token.is_empty() || token.len() > 4096 {
        return false;
    }
    let mut parts = token.split('.');
    matches!(
        (parts.next(), parts.next(), parts.next(), parts.next()),
        (Some(a), Some(b), Some(c), None) if !a.is_empty() && !b.is_empty() && !c.is_empty()
    )
}

/// True when `ip` is a loopback or private address (an expected local/LAN
/// reverse-proxy hop, rather than an untrusted direct public client).
fn is_proxy_peer(ip: IpAddr) -> bool {
    matches!(
        secuscan_core::net_scope::classify_ip(ip),
        secuscan_core::net_scope::IpScope::Loopback | secuscan_core::net_scope::IpScope::Private
    )
}

/// Extract client IP using `ConnectInfo<SocketAddr>` (fallback `"unknown"`).
///
/// Only honors `X-Forwarded-For` when `trust_proxy` is enabled AND the TCP peer
/// (when known) is a loopback/private proxy address. Reads the **rightmost**
/// entry of `X-Forwarded-For` (the hop appended by the edge reverse proxy via
/// `$proxy_add_x_forwarded_for`), never the client-supplied leftmost entry, and
/// fails closed to `peer` if the rightmost entry is malformed.
pub fn extract_client_ip(
    headers: &HeaderMap,
    peer: Option<&SocketAddr>,
    trust_proxy: bool,
) -> String {
    let trusted_peer = peer.is_none_or(|addr| is_proxy_peer(addr.ip()));
    if trust_proxy && trusted_peer {
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            if let Some(last) = xff.rsplit(',').next().map(str::trim) {
                if let Ok(ip) = last.parse::<IpAddr>() {
                    return ip.to_string();
                }
            }
        }
    }
    peer.map(|addr| addr.ip().to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

fn rate_limited_response(limit: u32) -> Response {
    let limit_str = limit.to_string();
    (
        axum::http::StatusCode::TOO_MANY_REQUESTS,
        [
            ("retry-after", "60"),
            ("x-ratelimit-limit", limit_str.as_str()),
            ("x-ratelimit-remaining", "0"),
        ],
        axum::Json(serde_json::json!({
            "error": {
                "code": "rate_limited",
                "message": "API rate limit exceeded; retry after the window resets",
            }
        })),
    )
        .into_response()
}

pub async fn enforce(State(state): State<SharedState>, mut req: Request, next: Next) -> Response {
    let limiter = &state.rate_limiter;
    // OOB public callback receiver is exempt: target callbacks must never
    // be throttled by an operator's quota (handler-level hit caps already
    // bound abuse there).
    if is_oob_callback_path(req.uri().path()) {
        return next.run(req).await;
    }

    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0);
    let ip = extract_client_ip(req.headers(), peer.as_ref(), state.config.trust_proxy);
    let ip_identity = format!("ip:{ip}");
    let read = is_read(req.method());

    let has_auth = req.headers().contains_key(header::AUTHORIZATION);
    let has_api_key = req.headers().contains_key("x-api-key");

    let identity = if has_auth && has_api_key {
        // Conflicting auth headers are rejected by mcp_key_scope; rate-limit by IP.
        ip_identity
    } else if has_auth {
        let bearer = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .and_then(|v| {
                v.strip_prefix("Bearer ")
                    .or_else(|| v.strip_prefix("bearer "))
            });
        match bearer.filter(|t| is_plausible_jwt(t)) {
            Some(token) => {
                match crate::auth::verify_access_token(&state.config.jwt_secret, token) {
                    Ok(claims) => credential_identity("jwt", &claims.sub),
                    Err(_) => ip_identity,
                }
            }
            None => ip_identity,
        }
    } else if has_api_key {
        let raw_opt = req
            .headers()
            .get("x-api-key")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        match raw_opt.filter(|k| is_plausible_api_key(k)) {
            Some(raw) => {
                // Prevent flooding SQLite with random syntactically-valid fake keys
                // once this IP has already exhausted its quota.
                if limiter.is_exhausted(&ip_identity, read) {
                    return rate_limited_response(limiter.limit_for(read));
                }
                match secuscan_db::repo::api_keys::verify(&state.db, &raw).await {
                    Ok(Some(row)) => {
                        let bucket = credential_identity("key", &row.id);
                        req.extensions_mut().insert(VerifiedApiKey(row));
                        bucket
                    }
                    Ok(None) => {
                        req.extensions_mut().insert(RejectedApiKey);
                        ip_identity
                    }
                    Err(e) => return crate::error::ApiError::from(e).into_response(),
                }
            }
            None => ip_identity,
        }
    } else {
        ip_identity
    };

    match limiter.take(&identity, read) {
        Some((remaining, reset)) => {
            let mut res = next.run(req).await;
            let headers = res.headers_mut();
            let hv = |v: u64| HeaderValue::from_str(&v.to_string()).unwrap();
            headers.insert("x-ratelimit-limit", hv(limiter.limit_for(read) as u64));
            if remaining != u32::MAX {
                headers.insert("x-ratelimit-remaining", hv(remaining as u64));
            }
            headers.insert("x-ratelimit-reset", hv(reset));
            res
        }
        None => rate_limited_response(limiter.limit_for(read)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_window_counts_and_resets() {
        let rl = RateLimiter {
            inner: std::sync::Arc::new(Mutex::new(Buckets::default())),
            get_limit: 2,
            write_limit: 5,
        };
        assert!(rl.take("a", true).is_some());
        assert!(rl.take("a", true).is_some());
        assert!(rl.take("a", true).is_none(), "third read blocked");
        // Writes have a separate bucket.
        assert!(rl.take("a", false).is_some());
        // Other identities unaffected.
        assert!(rl.take("b", true).is_some());
        // Disabled bucket always allows.
        let rl0 = RateLimiter {
            inner: std::sync::Arc::new(Mutex::new(Buckets::default())),
            get_limit: 0,
            write_limit: 0,
        };
        for _ in 0..10 {
            assert!(rl0.take("a", true).is_some());
        }
    }

    #[test]
    fn identity_is_stable_and_masks_secrets() {
        let a = credential_identity("jwt", "super-secret-token");
        let b = credential_identity("jwt", "super-secret-token");
        let c = credential_identity("key", "super-secret-token");
        assert_eq!(a, b, "same credential → same bucket");
        assert_ne!(a, c, "different credential types → different buckets");
        assert!(!a.contains("super"), "raw secret never in bucket key");
    }

    #[test]
    fn oob_exemption_matches_only_callback_route() {
        assert!(is_oob_callback_path("/oob/abc123"));
        assert!(is_oob_callback_path("/api/v1/oob/abc123"));
        assert!(!is_oob_callback_path("/api/v1/tasks/oob/123"));
        assert!(!is_oob_callback_path("/tasks/oob/123"));
        assert!(!is_oob_callback_path("/api/v1/oob"));
        assert!(!is_oob_callback_path("/api/v1/oob/"));
        assert!(!is_oob_callback_path("/api/v1/oob/a/b"));
        assert!(!is_oob_callback_path("/api/v1/oob-handlers"));
    }

    #[test]
    fn client_ip_ignores_xff_unless_trust_proxy_enabled() {
        let mut h = HeaderMap::new();
        // Client spoofed leftmost entry (198.51.100.99); reverse proxy appended 203.0.113.9.
        h.insert(
            "x-forwarded-for",
            "198.51.100.99, 203.0.113.9".parse().unwrap(),
        );
        let proxy_peer: SocketAddr = "127.0.0.1:41234".parse().unwrap();
        let direct_peer: SocketAddr = "198.51.100.2:41234".parse().unwrap();

        assert_eq!(extract_client_ip(&h, Some(&proxy_peer), false), "127.0.0.1");
        assert_eq!(extract_client_ip(&h, None, false), "unknown");
        assert_eq!(
            extract_client_ip(&h, Some(&proxy_peer), true),
            "203.0.113.9",
            "must select proxy-appended rightmost IP, not client-supplied prefix"
        );
        assert_eq!(
            extract_client_ip(&h, Some(&direct_peer), true),
            "198.51.100.2",
            "direct non-proxy peer cannot spoof XFF even when trust_proxy=true"
        );

        let mut bad_h = HeaderMap::new();
        bad_h.insert("x-forwarded-for", "203.0.113.9, not-an-ip".parse().unwrap());
        assert_eq!(
            extract_client_ip(&bad_h, Some(&proxy_peer), true),
            "127.0.0.1",
            "malformed rightmost XFF must fail closed to peer, not walk left"
        );
    }

    #[test]
    fn buckets_prune_expired_and_enforce_cap() {
        let rl = RateLimiter {
            inner: std::sync::Arc::new(Mutex::new(Buckets {
                map: HashMap::new(),
                last_prune: 0,
                max_buckets: 3,
            })),
            get_limit: 5,
            write_limit: 5,
        };
        assert!(rl.take_at("k1", true, 100).is_some());
        assert!(rl.take_at("k2", true, 100).is_some());
        assert!(rl.take_at("k3", true, 100).is_some());
        // Adding k4 within the same window caps map at <= 3.
        assert!(rl.take_at("k4", true, 110).is_some());
        assert!(rl.inner.lock().unwrap().map.len() <= 3);
        // Advancing past WINDOW_SECS prunes expired entries before insert.
        assert!(rl.take_at("k5", true, 200).is_some());
        assert_eq!(rl.inner.lock().unwrap().map.len(), 1);
    }

    #[test]
    fn credential_syntax_helpers_reject_arbitrary_strings() {
        assert!(!is_plausible_api_key("random"));
        assert!(!is_plausible_api_key("scsk_short"));
        assert!(is_plausible_api_key(&format!("scsk_{}", "a".repeat(64))));
        assert!(is_plausible_api_key(&format!("scmcp_{}", "0".repeat(64))));
        assert!(!is_plausible_jwt("not-a-jwt"));
        assert!(!is_plausible_jwt("a..c"));
        assert!(is_plausible_jwt("hdr.payload.sig"));
    }

    async fn test_state(dir: &std::path::Path, rate_limiter: RateLimiter) -> SharedState {
        let db_url = format!("sqlite://{}/rl.db?mode=rwc", dir.display());
        let plugins_dir = dir.join("plugins");
        std::fs::create_dir_all(&plugins_dir).unwrap();
        let config = std::sync::Arc::new(crate::config::Config {
            addr: "127.0.0.1:0".parse().unwrap(),
            db_url,
            db_max_connections: 5,
            db_busy_timeout_ms: 5000,
            jwt_secret: "rate-limit-test-secret".to_string(),
            plugins_dir: plugins_dir.clone(),
            frontend_dir: dir.join("frontend"),
            data_dir: dir.to_path_buf(),
            reports_dir: dir.join("reports"),
            admin_email: "rl-admin@test.local".to_string(),
            admin_password: Some("pass".to_string()),
            denied_capabilities: vec![],
            allow_register: false,
            cors_origin: None,
            cookie_secure: false,
            max_concurrent_tasks: 2,
            schedule_tick_secs: 30,
            ai_base_url: None,
            ai_api_key: None,
            enc_key: None,
            exec_mode: "local".to_string(),
            preflight_reachability: false,
            public_url: None,
            trust_proxy: false,
        });
        let db = secuscan_db::open(&config.db_url).await.unwrap();
        let registry = secuscan_core::PluginRegistry::load_dir(&plugins_dir);
        let tasks = crate::manager::TaskManager::start(db.clone(), config.clone());
        let metrics = tasks.metrics.clone();
        std::sync::Arc::new(crate::state::AppState {
            rate_limiter,
            login_limiter: Default::default(),
            db,
            config,
            registry: std::sync::Arc::new(tokio::sync::RwLock::new(registry)),
            tasks,
            metrics,
        })
    }

    async fn send_req(
        app: &axum::Router,
        req: axum::http::Request<axum::body::Body>,
    ) -> axum::response::Response {
        use tower::Service;
        let mut svc = app.clone();
        std::future::poll_fn(|cx| <axum::Router as Service<Request>>::poll_ready(&mut svc, cx))
            .await
            .unwrap();
        <axum::Router as Service<Request>>::call(&mut svc, req)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn jwt_bucket_by_sub_isolated_from_exhausted_ip_and_distinct_peer_ips() {
        let dir = tempfile::tempdir().unwrap();
        let state = test_state(dir.path(), RateLimiter::with_limits(2, 2)).await;
        let u1 = secuscan_db::repo::users::create(&state.db, "u1@test.local", "U1", "h", "scanner")
            .await
            .unwrap();
        let u2 = secuscan_db::repo::users::create(&state.db, "u2@test.local", "U2", "h", "scanner")
            .await
            .unwrap();
        let jwt1 =
            crate::auth::issue_access_token(&state.config.jwt_secret, &u1.id, &u1.role).unwrap();
        let jwt2 =
            crate::auth::issue_access_token(&state.config.jwt_secret, &u2.id, &u2.role).unwrap();

        let app = crate::build_app(state);

        // 1) Exhaust the "unknown" peer bucket (no ConnectInfo) with invalid/unauthenticated requests.
        for _ in 0..2 {
            let req = axum::http::Request::builder()
                .method("GET")
                .uri("/api/v1/plugins")
                .header(header::AUTHORIZATION, "Bearer forged.jwt.token")
                .body(axum::body::Body::empty())
                .unwrap();
            assert_eq!(
                send_req(&app, req).await.status(),
                axum::http::StatusCode::UNAUTHORIZED
            );
        }
        let req_throttled = axum::http::Request::builder()
            .method("GET")
            .uri("/api/v1/plugins")
            .body(axum::body::Body::empty())
            .unwrap();
        assert_eq!(
            send_req(&app, req_throttled).await.status(),
            axum::http::StatusCode::TOO_MANY_REQUESTS
        );

        // Valid JWT originating from the same "unknown" peer IP is NOT throttled.
        let req_jwt_unknown = axum::http::Request::builder()
            .method("GET")
            .uri("/api/v1/plugins")
            .header(header::AUTHORIZATION, format!("Bearer {jwt1}"))
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = send_req(&app, req_jwt_unknown).await;
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        assert_eq!(resp.headers().get("x-ratelimit-remaining").unwrap(), "1");

        // 2) Distinct ConnectInfo<SocketAddr> peer IPs have separate unauthenticated buckets,
        // and valid JWTs from an exhausted peer IP still succeed under claims.sub.
        let peer_a: SocketAddr = "198.51.100.10:40001".parse().unwrap();
        let peer_b: SocketAddr = "198.51.100.20:40002".parse().unwrap();
        for _ in 0..2 {
            let mut req = axum::http::Request::builder()
                .method("GET")
                .uri("/api/v1/plugins")
                .body(axum::body::Body::empty())
                .unwrap();
            req.extensions_mut().insert(ConnectInfo(peer_a));
            assert_eq!(
                send_req(&app, req).await.status(),
                axum::http::StatusCode::UNAUTHORIZED
            );
        }
        let mut req_a_throttled = axum::http::Request::builder()
            .method("GET")
            .uri("/api/v1/plugins")
            .header("x-forwarded-for", "203.0.113.99")
            .body(axum::body::Body::empty())
            .unwrap();
        req_a_throttled.extensions_mut().insert(ConnectInfo(peer_a));
        assert_eq!(
            send_req(&app, req_a_throttled).await.status(),
            axum::http::StatusCode::TOO_MANY_REQUESTS
        );

        // Valid JWT for u1 from exhausted peer_a still has 1 slot left (2nd total for u1), then 429.
        let mut req_u1_a = axum::http::Request::builder()
            .method("GET")
            .uri("/api/v1/plugins")
            .header(header::AUTHORIZATION, format!("Bearer {jwt1}"))
            .body(axum::body::Body::empty())
            .unwrap();
        req_u1_a.extensions_mut().insert(ConnectInfo(peer_a));
        let resp_u1 = send_req(&app, req_u1_a).await;
        assert_eq!(resp_u1.status(), axum::http::StatusCode::OK);
        assert_eq!(resp_u1.headers().get("x-ratelimit-remaining").unwrap(), "0");

        let mut req_u1_a_over = axum::http::Request::builder()
            .method("GET")
            .uri("/api/v1/plugins")
            .header(header::AUTHORIZATION, format!("Bearer {jwt1}"))
            .body(axum::body::Body::empty())
            .unwrap();
        req_u1_a_over.extensions_mut().insert(ConnectInfo(peer_a));
        assert_eq!(
            send_req(&app, req_u1_a_over).await.status(),
            axum::http::StatusCode::TOO_MANY_REQUESTS
        );

        // Distinct JWT u2 from the same exhausted peer_a is unaffected.
        let mut req_u2_a = axum::http::Request::builder()
            .method("GET")
            .uri("/api/v1/plugins")
            .header(header::AUTHORIZATION, format!("Bearer {jwt2}"))
            .body(axum::body::Body::empty())
            .unwrap();
        req_u2_a.extensions_mut().insert(ConnectInfo(peer_a));
        let resp_u2 = send_req(&app, req_u2_a).await;
        assert_eq!(resp_u2.status(), axum::http::StatusCode::OK);
        assert_eq!(resp_u2.headers().get("x-ratelimit-remaining").unwrap(), "1");

        // Unauthenticated request from distinct peer_b has a fresh bucket (401, not 429).
        let mut req_b = axum::http::Request::builder()
            .method("GET")
            .uri("/api/v1/plugins")
            .body(axum::body::Body::empty())
            .unwrap();
        req_b.extensions_mut().insert(ConnectInfo(peer_b));
        let resp_b = send_req(&app, req_b).await;
        assert_eq!(resp_b.status(), axum::http::StatusCode::UNAUTHORIZED);
        assert_eq!(resp_b.headers().get("x-ratelimit-remaining").unwrap(), "1");
    }

    #[tokio::test]
    async fn mcp_scoped_key_and_rejected_key_enforce_without_double_db_verify() {
        use axum::extract::FromRequestParts;
        let dir = tempfile::tempdir().unwrap();
        let state = test_state(dir.path(), RateLimiter::with_limits(5, 5)).await;
        let admin =
            secuscan_db::repo::users::create(&state.db, "adm@test.local", "Admin", "h", "admin")
                .await
                .unwrap();
        let scanner = secuscan_db::repo::users::create(
            &state.db,
            "scan@test.local",
            "Scanner",
            "h",
            "scanner",
        )
        .await
        .unwrap();
        let mcp_key = secuscan_db::repo::api_keys::create_mcp_scoped(
            &state.db,
            &scanner.id,
            "mcp",
            &admin.id,
        )
        .await
        .unwrap();
        let full_key = secuscan_db::repo::api_keys::create(&state.db, &scanner.id, "full", None)
            .await
            .unwrap();

        // 1) Full pipeline (rate_limit::enforce -> mcp_key_scope::enforce -> handler):
        let app = crate::build_app(state.clone());

        let req_post_tasks = axum::http::Request::builder()
            .method("POST")
            .uri("/api/v1/tasks")
            .header("x-api-key", &mcp_key.raw)
            .header(header::CONTENT_TYPE, "application/json")
            .body(axum::body::Body::from("{}"))
            .unwrap();
        let resp_forbidden = send_req(&app, req_post_tasks).await;
        assert_eq!(resp_forbidden.status(), axum::http::StatusCode::FORBIDDEN);
        assert!(resp_forbidden.headers().contains_key("x-ratelimit-limit"));

        let req_get_plugins = axum::http::Request::builder()
            .method("GET")
            .uri("/api/v1/plugins")
            .header("x-api-key", &mcp_key.raw)
            .body(axum::body::Body::empty())
            .unwrap();
        let resp_ok = send_req(&app, req_get_plugins).await;
        assert_eq!(resp_ok.status(), axum::http::StatusCode::OK);
        assert!(resp_ok.headers().contains_key("x-ratelimit-limit"));

        let invalid_scsk = format!("scsk_{}", "f".repeat(64));
        let req_invalid = axum::http::Request::builder()
            .method("GET")
            .uri("/api/v1/plugins")
            .header("x-api-key", &invalid_scsk)
            .body(axum::body::Body::empty())
            .unwrap();
        let resp_unauth = send_req(&app, req_invalid).await;
        assert_eq!(resp_unauth.status(), axum::http::StatusCode::UNAUTHORIZED);
        assert!(resp_unauth.headers().contains_key("x-ratelimit-limit"));

        // 2) Prove downstream mcp_key_scope::enforce and CurrentUser reuse VerifiedApiKey
        // and RejectedApiKey extensions WITHOUT re-querying DB:
        let inner_app = axum::Router::new()
            .nest(
                "/api/v1",
                crate::routes::api_router().layer(axum::middleware::from_fn_with_state(
                    state.clone(),
                    crate::mcp_key_scope::enforce,
                )),
            )
            .with_state(state.clone());

        // Unmatched raw header + cached VerifiedApiKey(mcp_row) => still succeeds on GET /plugins
        // and forbids POST /tasks without DB lookup of the bogus header.
        let unmatched_header = format!("scsk_{}", "0".repeat(64));
        let mut req_cached_get = axum::http::Request::builder()
            .method("GET")
            .uri("/api/v1/plugins")
            .header("x-api-key", &unmatched_header)
            .body(axum::body::Body::empty())
            .unwrap();
        req_cached_get
            .extensions_mut()
            .insert(VerifiedApiKey(mcp_key.row.clone()));
        assert_eq!(
            send_req(&inner_app, req_cached_get).await.status(),
            axum::http::StatusCode::OK
        );

        let mut req_cached_post = axum::http::Request::builder()
            .method("POST")
            .uri("/api/v1/tasks")
            .header("x-api-key", &unmatched_header)
            .header(header::CONTENT_TYPE, "application/json")
            .body(axum::body::Body::from("{}"))
            .unwrap();
        req_cached_post
            .extensions_mut()
            .insert(VerifiedApiKey(mcp_key.row.clone()));
        assert_eq!(
            send_req(&inner_app, req_cached_post).await.status(),
            axum::http::StatusCode::FORBIDDEN
        );

        // Valid DB-backed raw header + cached RejectedApiKey => fails closed (401)
        // in both mcp_key_scope::enforce and CurrentUser without re-verifying in DB.
        let mut req_rejected = axum::http::Request::builder()
            .method("GET")
            .uri("/api/v1/plugins")
            .header("x-api-key", &full_key.raw)
            .body(axum::body::Body::empty())
            .unwrap();
        req_rejected.extensions_mut().insert(RejectedApiKey);
        assert_eq!(
            send_req(&inner_app, req_rejected).await.status(),
            axum::http::StatusCode::UNAUTHORIZED
        );

        let (mut parts, _) = axum::http::Request::builder()
            .method("GET")
            .uri("/api/v1/plugins")
            .header("x-api-key", &full_key.raw)
            .body(axum::body::Body::empty())
            .unwrap()
            .into_parts();
        parts.extensions.insert(RejectedApiKey);
        assert!(
            crate::auth::extractor::CurrentUser::from_request_parts(&mut parts, &state)
                .await
                .is_err()
        );
    }
}
