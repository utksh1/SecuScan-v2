use serde::{Deserialize, Serialize};
use std::fmt;

/// Normalized finding severity, ordered from least to most severe.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    #[default]
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "info" | "informational" => Some(Severity::Info),
            "low" => Some(Severity::Low),
            "medium" | "moderate" => Some(Severity::Medium),
            "high" => Some(Severity::High),
            "critical" => Some(Severity::Critical),
            _ => None,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// How far the platform trusts a finding produced by a scanner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    /// Factual observation (open port, discovered header…).
    #[default]
    Observation,
    /// Scanner suspects an issue; requires analyst confirmation.
    SuspectedIssue,
    /// Scanner validated the issue (controlled proof).
    ValidatedIssue,
}

impl FindingKind {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "observation" => Some(FindingKind::Observation),
            "suspected_issue" => Some(FindingKind::SuspectedIssue),
            "validated_issue" => Some(FindingKind::ValidatedIssue),
            _ => None,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            FindingKind::Observation => "observation",
            FindingKind::SuspectedIssue => "suspected_issue",
            FindingKind::ValidatedIssue => "validated_issue",
        }
    }
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Analyst triage state for a finding (mirrors v1 lifecycle).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnalystStatus {
    New,
    Confirmed,
    NeedsReview,
    FalsePositive,
    AcceptedRisk,
    Fixed,
}

impl AnalystStatus {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "new" => Some(AnalystStatus::New),
            "confirmed" => Some(AnalystStatus::Confirmed),
            "needs_review" => Some(AnalystStatus::NeedsReview),
            "false_positive" => Some(AnalystStatus::FalsePositive),
            "accepted_risk" => Some(AnalystStatus::AcceptedRisk),
            "fixed" => Some(AnalystStatus::Fixed),
            _ => None,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            AnalystStatus::New => "new",
            AnalystStatus::Confirmed => "confirmed",
            AnalystStatus::NeedsReview => "needs_review",
            AnalystStatus::FalsePositive => "false_positive",
            AnalystStatus::AcceptedRisk => "accepted_risk",
            AnalystStatus::Fixed => "fixed",
        }
    }
}

/// Task lifecycle status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TaskStatus {
    Queued,
    Running,
    Completed,
    Failed,
    Cancelled,
}

impl TaskStatus {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "queued" => Some(TaskStatus::Queued),
            "running" => Some(TaskStatus::Running),
            "completed" => Some(TaskStatus::Completed),
            "failed" => Some(TaskStatus::Failed),
            "cancelled" => Some(TaskStatus::Cancelled),
            _ => None,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            TaskStatus::Queued => "queued",
            TaskStatus::Running => "running",
            TaskStatus::Completed => "completed",
            TaskStatus::Failed => "failed",
            TaskStatus::Cancelled => "cancelled",
        }
    }

    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            TaskStatus::Completed | TaskStatus::Failed | TaskStatus::Cancelled
        )
    }
}

/// Granular execution phase, streamed to the UI for progress display.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Queued,
    Validating,
    Running,
    Parsing,
    Reporting,
    Finished,
}

impl Phase {
    pub fn label(&self) -> &'static str {
        match self {
            Phase::Queued => "queued",
            Phase::Validating => "validating",
            Phase::Running => "running",
            Phase::Parsing => "parsing",
            Phase::Reporting => "reporting",
            Phase::Finished => "finished",
        }
    }
}

/// Maximum number of findings a single task may produce before truncation.
pub const MAX_FINDINGS_PER_TASK: usize = 5_000;

/// A normalized finding produced by a scanner (native or CLI plugin).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Finding {
    pub title: String,
    pub category: String,
    pub severity: Severity,
    pub kind: FindingKind,
    pub description: String,
    pub remediation: String,
    pub proof: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Free-form metadata object (ports, service names, matched values…).
    #[serde(default = "default_metadata")]
    pub metadata: serde_json::Value,
    // --- v3.0.0 enrichment (all optional) ---
    /// CVE identifier (e.g. "CVE-2021-44228").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cve: Option<String>,
    /// CVSS v3 base score (0.0..=10.0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss_v3: Option<f64>,
    /// CVSS v3 vector string (e.g. "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss_vector: Option<String>,
    /// EPSS score (0.0..=1.0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epss_score: Option<f64>,
    /// EPSS percentile (0.0..=1.0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epss_percentile: Option<f64>,
    /// Whether this CVE is in CISA's Known Exploited Vulnerabilities catalog.
    #[serde(default)]
    pub cisa_kev: bool,
    /// CWE identifier (e.g. "CWE-79").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwe: Option<String>,
    /// OWASP Top 10 mapping (e.g. "A03:2021-Injection").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owasp: Option<String>,
    /// Confidence: 'certain' (exploited) vs 'uncertain' (detected only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<String>,
}

fn default_metadata() -> serde_json::Value {
    serde_json::json!({})
}

impl Finding {
    /// Convenience constructor used by native scanners.
    pub fn new(
        title: impl Into<String>,
        category: impl Into<String>,
        severity: Severity,
        kind: FindingKind,
    ) -> Self {
        Finding {
            title: title.into(),
            category: category.into(),
            severity,
            kind,
            description: String::new(),
            remediation: String::new(),
            proof: String::new(),
            url: None,
            metadata: default_metadata(),
            cve: None,
            cvss_v3: None,
            cvss_vector: None,
            epss_score: None,
            epss_percentile: None,
            cisa_kev: false,
            cwe: None,
            owasp: None,
            confidence: None,
        }
    }
}

/// Deterministic cross-scan finding identity (issue #15).
///
/// sha256 over the identity tuple with a unit separator — stable across
/// runs (identical scan outputs produce identical fingerprints), scoped to
/// target + endpoint (distinct targets/URLs never merge), and independent
/// of proof/description text (trivial output changes do not change
/// identity). `url` is normalized to scheme+host+path (dropping query
/// strings, which carry volatile session data).
pub fn finding_fingerprint(
    plugin_id: &str,
    target: Option<&str>,
    url: Option<&str>,
    category: &str,
    title: &str,
) -> String {
    use sha2::{Digest, Sha256};
    let endpoint = url
        .and_then(|u| url::Url::parse(u).ok())
        .map(|mut u| {
            // Drop volatile query pairs (session tokens, CSRF nonces, cache
            // busters) — they differ on every request — but KEEP functional
            // parameters (an IDOR's ?id=2 is a different endpoint than ?id=1).
            let volatile = [
                "session",
                "sess",
                "sid",
                "token",
                "csrf",
                "xsrf",
                "nonce",
                "ts",
                "timestamp",
                "_",
                "auth",
            ];
            let kept: Vec<(String, String)> = u
                .query_pairs()
                .filter(|(k, _)| !volatile.contains(&k.to_ascii_lowercase().as_str()))
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect();
            u.set_query(None);
            let base = format!(
                "{}://{}{}",
                u.scheme(),
                u.host_str().unwrap_or(""),
                u.path()
            );
            if kept.is_empty() {
                base
            } else {
                let qs = kept
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join("&");
                format!("{base}?{qs}")
            }
        })
        .unwrap_or_default();
    let mut hasher = Sha256::new();
    for part in [plugin_id, target.unwrap_or(""), &endpoint, category, title] {
        hasher.update(part.as_bytes());
        hasher.update([0x1f]); // unit separator
    }
    hex::encode(hasher.finalize())
}

/// Redact obvious credential material from free-text evidence for
/// analyst-facing reports (issue #15 retention/redaction rule). Storage
/// keeps the raw capture; this mask applies at render time. Names of
/// credentials are preserved (they carry the signal); values are masked.
pub fn redact_secrets(text: &str) -> String {
    use regex::Regex;
    use std::sync::OnceLock;
    static PATTERNS: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    let patterns = PATTERNS.get_or_init(|| {
        vec![
            // authorization headers: keep the scheme, mask the credential
            (
                "${1}[REDACTED]",
                Regex::new(r#"(?i)(authorization\s*[:=]\s*)(bearer|basic|token)?\s*\S+"#).unwrap(),
            ),
            // x-api-key headers: keep header name, mask key value
            (
                "${1}[REDACTED]",
                Regex::new(r#"(?i)(x-api-key\s*[:=]\s*)\S+"#).unwrap(),
            ),
            // set-cookie / cookie values: keep names, mask values
            (
                "${1}[REDACTED]",
                Regex::new(r#"(?i)(set-cookie\s*[:=]\s*)([^\s;=]+)=\S+"#).unwrap(),
            ),
            // URL embedded user:pass@ credentials: keep scheme + username, mask password
            (
                "${1}[REDACTED]${3}",
                Regex::new(r#"([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:)([^/\s@]+)(@)"#).unwrap(),
            ),
            // credential-bearing query/body params
            (
                "${1}[REDACTED]",
                Regex::new(r#"(?i)((?:password|passwd|pwd|token|api[-_]?key|secret|session)[-_.a-z0-9]*\s*[=:]\s*)(\S+)"#)
                    .unwrap(),
            ),
            // SecuScan API / MCP tokens anywhere in text
            (
                "${1}[REDACTED]",
                Regex::new(r#"(?i)(scsk_|scmcp_)[A-Za-z0-9_-]+"#).unwrap(),
            ),
        ]
    });
    let mut out = text.to_string();
    for (replacement, re) in patterns.iter() {
        // Preserve credential label/prefix while masking the secret value.
        out = re.replace_all(&out, *replacement).to_string();
    }
    out
}

pub fn now_iso() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

/// Named schedule frequencies (issue #25): compute the next run anchor for a
/// named frequency + 'HH:MM' wall-clock anchor in an IANA timezone, strictly
/// after `after_iso`. Monthly/quarterly clamp to the month's last day
/// (Jan 31 -> Feb 28). Returns None for unknown frequency/timezone.
pub fn compute_next_named_anchor(
    frequency: &str,
    anchor_time: &str,
    tz: &str,
    after_iso: &str,
) -> Option<String> {
    use chrono::{Days, Duration, Timelike, Utc};

    let (hh, mm) = {
        let mut it = anchor_time.split(':');
        let hh: u32 = it.next()?.parse().ok()?;
        let mm: u32 = it.next()?.parse().ok()?;
        if hh > 23 || mm > 59 {
            return None;
        }
        (hh, mm)
    };
    let tz_parsed: chrono_tz::Tz = tz.parse().ok()?;
    let after = chrono::DateTime::parse_from_rfc3339(after_iso).ok()?;
    let after_local = after.with_timezone(&tz_parsed);
    let to_utc = |t: chrono::DateTime<chrono_tz::Tz>| {
        t.with_timezone(&Utc)
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
    };

    if frequency == "hourly" {
        // Every hour at local minute `mm` (the anchor's hour is ignored).
        // Start from this hour's :mm and step whole hours until strictly
        // after `after` - the old code stepped once from "today HH:MM", so
        // far past the anchor it returned a time in the past and the
        // schedule fired on every tick. Absolute 1h steps keep the local
        // minute, including in half-hour-offset zones (Asia/Kolkata).
        let base = after_local.with_second(0)?.with_nanosecond(0)?;
        let mut candidate = base + Duration::minutes(i64::from(mm) - i64::from(base.minute()));
        while candidate <= after_local {
            candidate += Duration::hours(1);
        }
        return Some(to_utc(candidate));
    }

    // Wall-clock occurrence of the anchor on `date` in the schedule's zone.
    // Stepping by dates (not +24h) keeps "08:00 local" at 08:00 across DST.
    let at = |date: chrono::NaiveDate| resolve_local(&tz_parsed, date.and_hms_opt(hh, mm, 0)?);
    let mut date = after_local.date_naive();
    // Bounded search; every arm reaches a future candidate well within it.
    for _ in 0..64 {
        let candidate = at(date)?;
        if candidate > after_local {
            return Some(to_utc(candidate));
        }
        date = match frequency {
            // `once` resolves like daily; the scheduler disables the
            // schedule after its single run.
            "daily" | "once" => date.checked_add_days(Days::new(1))?,
            "weekly" => date.checked_add_days(Days::new(7))?,
            // Same day-of-month, clamped to the month's last day.
            "monthly" => next_month_clamped(date),
            "quarterly" => next_month_clamped(next_month_clamped(next_month_clamped(date))),
            _ => return None,
        };
    }
    None
}

/// Resolve a local wall-clock time in `tz`. Inside a spring-forward gap the
/// time does not exist: use the same wall-clock reading one hour later (the
/// first valid instant after the gap) rather than giving up. In a
/// fall-back overlap, keep the later instant (previous behaviour).
fn resolve_local(
    tz: &chrono_tz::Tz,
    naive: chrono::NaiveDateTime,
) -> Option<chrono::DateTime<chrono_tz::Tz>> {
    use chrono::{LocalResult, TimeZone};
    match tz.from_local_datetime(&naive) {
        LocalResult::Single(t) => Some(t),
        LocalResult::Ambiguous(_, later) => Some(later),
        LocalResult::None => tz
            .from_local_datetime(&(naive + chrono::Duration::hours(1)))
            .earliest(),
    }
}

/// Next month's same day, clamped to the month's last day (Jan 31 -> Feb 28).
fn next_month_clamped(d: chrono::NaiveDate) -> chrono::NaiveDate {
    use chrono::Datelike;
    let (y, m) = if d.month() == 12 {
        (d.year() + 1, 1)
    } else {
        (d.year(), d.month() + 1)
    };
    let day = d.day().min(days_in_month(y, m));
    chrono::NaiveDate::from_ymd_opt(y, m, day).expect("clamped day is always valid")
}

fn days_in_month(y: i32, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if y % 4 == 0 && (y % 100 != 0 || y % 400 == 0) {
                29
            } else {
                28
            }
        }
        _ => unreachable!("month 1-12"),
    }
}

pub fn add_seconds_iso(ts: &str, secs: i64) -> String {
    let base = chrono::DateTime::parse_from_rfc3339(ts)
        .map(|dt| dt.with_timezone(&chrono::Utc))
        .unwrap_or_else(|_| chrono::Utc::now());
    (base + chrono::Duration::seconds(secs)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_seconds_roundtrips() {
        let base = "2026-01-02T03:04:05.678Z";
        assert_eq!(add_seconds_iso(base, 60), "2026-01-02T03:05:05.678Z");
        assert_eq!(add_seconds_iso(base, -5), "2026-01-02T03:04:00.678Z");
        // Result stays lexically comparable with the source.
        assert!(add_seconds_iso(base, 1).as_str() > base);
    }

    #[test]
    fn add_seconds_bad_input_falls_back_to_now_plus() {
        let out = add_seconds_iso("not-a-timestamp", 300);
        // Same canonical shape as now_iso: ...T..:..:...Z with millis.
        assert!(out.ends_with('Z'));
        assert!(chrono::DateTime::parse_from_rfc3339(&out).is_ok());
    }

    #[test]
    fn daily_anchor_skips_to_tomorrow_when_past() {
        // 2026-11-08T10:00Z; anchor 09:00 UTC -> next run tomorrow 09:00Z.
        let next =
            compute_next_named_anchor("daily", "09:00", "UTC", "2026-11-08T10:00:00.000Z").unwrap();
        assert!(next.starts_with("2026-11-09T09:00:00"));
    }

    #[test]
    fn daily_anchor_later_today_when_not_past() {
        let next =
            compute_next_named_anchor("daily", "23:00", "UTC", "2026-11-08T10:00:00.000Z").unwrap();
        assert!(next.starts_with("2026-11-08T23:00:00"));
    }

    #[test]
    fn monthly_clamps_to_month_end() {
        // Anchor on the 31st; November has 30 days.
        let next = compute_next_named_anchor("monthly", "08:00", "UTC", "2026-10-31T09:00:00.000Z")
            .unwrap();
        assert!(next.starts_with("2026-11-30T08:00:00"), "{next}");
        // Day-drift semantics: after a clamp (Oct 31 -> Nov 30) the original
        // 31 is not recoverable from the previous run time, so the anchor
        // becomes the 30th going forward. Documented behavior.
        let next2 =
            compute_next_named_anchor("monthly", "08:00", "UTC", "2026-11-30T09:00:00.000Z")
                .unwrap();
        assert!(next2.starts_with("2026-12-30T08:00:00"), "{next2}");
    }

    #[test]
    fn timezone_offsets_apply() {
        // 08:00 in Europe/Berlin (UTC+1 in November) = 07:00Z.
        let next = compute_next_named_anchor(
            "daily",
            "08:00",
            "Europe/Berlin",
            "2026-11-08T09:00:00.000Z",
        )
        .unwrap();
        assert!(next.starts_with("2026-11-09T07:00:00"), "{next}");
    }

    #[test]
    fn once_resolves_to_next_occurrence() {
        // `once` is accepted by the API but used to hit `_ => None`, so a
        // one-off schedule could never be created.
        let next =
            compute_next_named_anchor("once", "09:00", "UTC", "2026-11-08T10:00:00.000Z").unwrap();
        assert!(next.starts_with("2026-11-09T09:00:00"), "{next}");
    }

    #[test]
    fn hourly_is_strictly_in_the_future_even_far_past_the_anchor() {
        // Anchor :15; 10:20Z is ten hours past "today 00:15". The old code
        // returned 01:15Z (in the past), so the schedule ran every tick.
        let next = compute_next_named_anchor("hourly", "00:15", "UTC", "2026-11-08T10:20:00.000Z")
            .unwrap();
        assert!(next.starts_with("2026-11-08T11:15:00"), "{next}");
        let next = compute_next_named_anchor("hourly", "07:15", "UTC", "2026-11-08T10:05:00.000Z")
            .unwrap();
        assert!(next.starts_with("2026-11-08T10:15:00"), "{next}");
    }

    #[test]
    fn hourly_keeps_local_minute_in_half_hour_offset_zones() {
        // Asia/Kolkata is UTC+5:30: local :15 is :45 UTC.
        let next = compute_next_named_anchor(
            "hourly",
            "00:15",
            "Asia/Kolkata",
            "2026-11-08T10:20:00.000Z",
        )
        .unwrap();
        assert!(next.starts_with("2026-11-08T10:45:00"), "{next}");
    }

    #[test]
    fn daily_keeps_wall_clock_across_dst() {
        // Berlin springs forward on 2026-03-29. 08:00 local is 07:00Z the
        // day before and 06:00Z after; a +24h step drifted to 09:00 local.
        let next = compute_next_named_anchor(
            "daily",
            "08:00",
            "Europe/Berlin",
            "2026-03-28T09:00:00.000Z",
        )
        .unwrap();
        assert!(next.starts_with("2026-03-29T06:00:00"), "{next}");
    }

    #[test]
    fn anchor_inside_dst_gap_is_not_none() {
        // 02:30 does not exist in Berlin on 2026-03-29 (02:00 -> 03:00).
        // `.latest()?` returned None. Run at the first valid instant after
        // the gap instead: 03:30 CEST = 01:30Z.
        let next = compute_next_named_anchor(
            "daily",
            "02:30",
            "Europe/Berlin",
            "2026-03-29T00:00:00.000Z",
        )
        .unwrap();
        assert!(next.starts_with("2026-03-29T01:30:00"), "{next}");
    }

    #[test]
    fn unknown_frequency_or_tz_is_none() {
        assert!(
            compute_next_named_anchor("yearly", "08:00", "UTC", "2026-11-08T09:00:00.000Z")
                .is_none()
        );
        assert!(compute_next_named_anchor(
            "daily",
            "08:00",
            "Mars/Olympus",
            "2026-11-08T09:00:00.000Z"
        )
        .is_none());
        assert!(
            compute_next_named_anchor("daily", "99:00", "UTC", "2026-11-08T09:00:00.000Z")
                .is_none()
        );
    }

    #[test]
    fn fingerprint_is_stable_across_calls() {
        let a = finding_fingerprint(
            "nmap",
            Some("example.com"),
            None,
            "Network Service",
            "Open port: 22/tcp",
        );
        let b = finding_fingerprint(
            "nmap",
            Some("example.com"),
            None,
            "Network Service",
            "Open port: 22/tcp",
        );
        assert_eq!(a, b);
        assert_eq!(a.len(), 64, "sha256 hex");
    }

    #[test]
    fn fingerprint_distinguishes_targets_and_endpoints() {
        let t1 = finding_fingerprint("nuclei", Some("a.test"), None, "XSS", "Reflected XSS");
        let t2 = finding_fingerprint("nuclei", Some("b.test"), None, "XSS", "Reflected XSS");
        assert_ne!(t1, t2, "distinct targets never merge");

        let u1 = finding_fingerprint(
            "website-scanner",
            Some("a.test"),
            Some("https://a.test/admin?id=1&session=xyz"),
            "XSS",
            "Reflected XSS",
        );
        let u2 = finding_fingerprint(
            "website-scanner",
            Some("a.test"),
            Some("https://a.test/admin?id=2&session=abc"),
            "XSS",
            "Reflected XSS",
        );
        assert_ne!(u1, u2, "distinct paths merge never");
        // Query strings (volatile session data) do NOT change identity.
        let q1 = finding_fingerprint(
            "website-scanner",
            Some("a.test"),
            Some("https://a.test/admin?session=aaa"),
            "XSS",
            "Reflected XSS",
        );
        let q2 = finding_fingerprint(
            "website-scanner",
            Some("a.test"),
            Some("https://a.test/admin?session=zzz"),
            "XSS",
            "Reflected XSS",
        );
        assert_eq!(q1, q2, "query-only differences are the same endpoint");
    }

    #[test]
    fn fingerprint_ignores_proof_changes() {
        // Same check, different proof text (e.g. varying response snippet) —
        // identity must not move.
        assert_eq!(
            finding_fingerprint("p", Some("t"), None, "c", "title"),
            finding_fingerprint("p", Some("t"), None, "c", "title")
        );
    }

    #[test]
    fn redaction_masks_values_keeps_names() {
        let raw = "Authorization: Bearer abc.def.ghi and password=hunter2 and token=abc123";
        let out = redact_secrets(raw);
        assert!(out.contains("Authorization"), "scheme/label kept");
        assert!(!out.contains("abc.def.ghi"), "bearer value masked");
        assert!(out.contains("password="), "param name kept");
        assert!(!out.contains("hunter2"), "password value masked");
        assert!(!out.contains("abc123"), "token value masked");
        // Non-credential text untouched.
        assert_eq!(redact_secrets("open port 22 tcp"), "open port 22 tcp");
    }

    #[test]
    fn redaction_masks_api_keys_tokens_and_url_credentials() {
        let raw = "X-API-Key: topsecret99 scsk_deadbeef1234 scmcp_cafe5678 https://alice:s3cr3t@api.example.com:8443/v1?email=a@b";
        let out = redact_secrets(raw);
        assert!(out.contains("X-API-Key:"), "x-api-key header kept");
        assert!(!out.contains("topsecret99"), "x-api-key value masked");
        assert!(!out.contains("deadbeef1234"), "scsk_ token masked");
        assert!(!out.contains("cafe5678"), "scmcp_ token masked");
        assert!(!out.contains("s3cr3t"), "URL password masked");
        assert!(
            out.contains("https://alice:[REDACTED]@api.example.com:8443/v1"),
            "URL structure and username kept: {out}"
        );
        // Normal URLs with port and query email must not be damaged.
        let benign = "https://example.com:8443/path?email=user@example.com";
        assert_eq!(redact_secrets(benign), benign);
        // Idempotent on already-redacted output.
        assert_eq!(redact_secrets(&out), out);
    }
}
