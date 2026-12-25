//! Reproducible holdout evaluation and validation-only calibration for the
//! soft-404 classifier (`#44`), consuming `#43`'s `schema_version = "1.0"`
//! dataset format.

use crate::soft404::{
    classify_with_calibration, extract_features, legacy_is_soft_404, score_features,
    Soft404Features, Soft404Label,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;
use thiserror::Error;

pub const SCHEMA_VERSION: &str = "1.0";
pub const FEATURE_VERSION: &str = "1.0";

const LABEL_ORDER: [Soft404Label; 4] = [
    Soft404Label::Hit,
    Soft404Label::Miss,
    Soft404Label::Partial,
    Soft404Label::Inconclusive,
];

const MULTI_PART_TLDS: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "gov.uk", "net.uk", "com.au", "net.au", "org.au", "edu.au",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "co.in", "net.in", "org.in", "com.br", "net.br", "com.cn",
    "net.cn", "org.cn", "co.nz", "co.za", "com.mx", "com.sg", "co.kr",
];

#[derive(Debug, Error)]
pub enum Soft404EvalError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON parse error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid dataset: {0}")]
    Validation(String),
    #[error(
        "domain overlap detected across splits: `{domain}` appears in both `{split_a}` and `{split_b}`"
    )]
    DomainOverlap {
        domain: String,
        split_a: String,
        split_b: String,
    },
    #[error("split leakage guard triggered: calibration received `{found}` row (expected `val`)")]
    SplitLeakage { found: String },
    #[error("no rows found for split `{0}`")]
    EmptySplit(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Split {
    Train,
    Val,
    Holdout,
}

impl Split {
    pub fn as_str(&self) -> &'static str {
        match self {
            Split::Train => "train",
            Split::Val => "val",
            Split::Holdout => "holdout",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, Soft404EvalError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "train" => Ok(Split::Train),
            "val" => Ok(Split::Val),
            "holdout" => Ok(Split::Holdout),
            other => Err(Soft404EvalError::Validation(format!(
                "invalid split `{other}`; expected train, val, or holdout"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    Timeout,
    Oversized,
    RedirectLimit,
    Network,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedirectHop {
    pub url: String,
    pub status: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawObservation {
    pub http_status: Option<u16>,
    pub content_type: Option<String>,
    pub body_bytes: usize,
    pub body_truncated: bool,
    pub error: Option<String>,
    pub error_kind: Option<ErrorKind>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Soft404DatasetRow {
    pub schema_version: String,
    pub collector_version: String,
    pub target: String,
    pub url: String,
    pub path: String,
    pub timestamp: String,
    pub status: Option<u16>,
    pub content_length: Option<usize>,
    pub redirect_chain: Vec<RedirectHop>,
    pub label: Soft404Label,
    pub needs_review: bool,
    #[serde(default)]
    pub suggested_label: Option<Soft404Label>,
    #[serde(default)]
    pub suggested_probability: Option<f64>,
    pub raw_observation: RawObservation,
    pub features: Option<Soft404Features>,
    #[serde(default)]
    pub source_domain: Option<String>,
    #[serde(default)]
    pub split: Option<Split>,
    #[serde(default)]
    pub capture_date: Option<String>,
    #[serde(default)]
    pub content_hash: Option<String>,
    #[serde(default)]
    pub feature_version: Option<String>,
    #[serde(default)]
    pub reviewer: Option<String>,
    #[serde(default)]
    pub label_rationale: Option<String>,
    #[serde(default)]
    pub fixture_body: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CorpusConfig {
    pub paths_requested: usize,
    pub concurrency: usize,
    pub rate_limit_rps: f64,
    #[serde(default)]
    pub min_delay_ms: Option<u64>,
    pub timeout_ms: u64,
    pub max_bytes: usize,
    pub max_redirects: usize,
    pub budget: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorpusCounts {
    pub attempted: usize,
    pub completed: usize,
    pub skipped: usize,
    pub failed: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Soft404DatasetCorpus {
    pub schema_version: String,
    pub collector_version: String,
    pub generated_at: String,
    pub target: String,
    #[serde(default)]
    pub dataset_version: Option<String>,
    pub config: CorpusConfig,
    pub counts: CorpusCounts,
    pub rows: Vec<Soft404DatasetRow>,
}

/// Normalize a hostname (strip whitespace, optional port, trailing dots,
/// lowercase ASCII).
pub fn normalize_hostname(raw: &str) -> Result<String, Soft404EvalError> {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return Err(Soft404EvalError::Validation(
            "source_domain must be non-empty".to_string(),
        ));
    }
    if trimmed.contains("://") || trimmed.contains('/') || trimmed.chars().any(char::is_whitespace)
    {
        return Err(Soft404EvalError::Validation(format!(
            "source_domain `{trimmed}` must be a bare host/domain without scheme, path, or whitespace"
        )));
    }

    let without_port = if let Some(rest) = trimmed.strip_prefix('[') {
        // Bracketed IPv6 `[::1]:8080` or `[::1]`
        if let Some((addr, port_part)) = rest.split_once("]:") {
            if port_part.is_empty() || !port_part.chars().all(|c| c.is_ascii_digit()) {
                return Err(Soft404EvalError::Validation(format!(
                    "invalid port in source_domain `{trimmed}`"
                )));
            }
            addr
        } else if let Some(addr) = rest.strip_suffix(']') {
            addr
        } else {
            return Err(Soft404EvalError::Validation(format!(
                "invalid IPv6 source_domain `{trimmed}`"
            )));
        }
    } else if let Some((host, port)) = trimmed.rsplit_once(':') {
        if !host.contains(':') {
            if port.is_empty() || !port.chars().all(|c| c.is_ascii_digit()) {
                return Err(Soft404EvalError::Validation(format!(
                    "invalid port in source_domain `{trimmed}`"
                )));
            }
            host
        } else {
            trimmed
        }
    } else {
        trimmed
    };

    let host = without_port.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.starts_with('.') || host.contains("..") {
        return Err(Soft404EvalError::Validation(format!(
            "invalid source_domain `{raw}`"
        )));
    }
    Ok(host)
}

/// Normalize `source_domain` to a registrable domain (lowercased, no port or
/// trailing dot, collapsing subdomains to eTLD+1).
pub fn normalize_registrable_domain(raw: &str) -> Result<String, Soft404EvalError> {
    let host = normalize_hostname(raw)?;
    if host.contains(':') {
        return Ok(host);
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() <= 1 || labels.iter().all(|l| l.chars().all(|c| c.is_ascii_digit())) {
        return Ok(host);
    }
    if labels.len() >= 3 {
        let tail2 = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
        if MULTI_PART_TLDS.contains(&tail2.as_str()) {
            return Ok(format!("{}.{tail2}", labels[labels.len() - 3]));
        }
    }
    Ok(format!(
        "{}.{}",
        labels[labels.len() - 2],
        labels[labels.len() - 1]
    ))
}

/// Verify that zero registrable domains — and zero parent/subdomain hierarchies
/// — appear in more than one split (`train`, `val`, `holdout`).
pub fn validate_domain_disjointness(
    rows: &[Soft404DatasetRow],
) -> Result<BTreeMap<Split, BTreeSet<String>>, Soft404EvalError> {
    let mut reg_by_split: BTreeMap<Split, BTreeSet<String>> = BTreeMap::new();
    let mut hosts_by_split: BTreeMap<Split, BTreeSet<String>> = BTreeMap::new();

    for (idx, row) in rows.iter().enumerate() {
        let split = row.split.ok_or_else(|| {
            Soft404EvalError::Validation(format!("rows[{idx}].split is required"))
        })?;
        let raw_domain = row.source_domain.as_deref().ok_or_else(|| {
            Soft404EvalError::Validation(format!("rows[{idx}].source_domain is required"))
        })?;
        let host = normalize_hostname(raw_domain)?;
        let reg = normalize_registrable_domain(raw_domain)?;
        hosts_by_split.entry(split).or_default().insert(host);
        reg_by_split.entry(split).or_default().insert(reg);
    }

    let splits = [Split::Train, Split::Val, Split::Holdout];
    for i in 0..splits.len() {
        for j in (i + 1)..splits.len() {
            let sa = splits[i];
            let sb = splits[j];
            if let (Some(da), Some(db)) = (reg_by_split.get(&sa), reg_by_split.get(&sb)) {
                if let Some(overlap) = da.intersection(db).next() {
                    return Err(Soft404EvalError::DomainOverlap {
                        domain: overlap.clone(),
                        split_a: sa.as_str().to_string(),
                        split_b: sb.as_str().to_string(),
                    });
                }
            }
            if let (Some(ha), Some(hb)) = (hosts_by_split.get(&sa), hosts_by_split.get(&sb)) {
                for a in ha {
                    for b in hb {
                        if a == b || a.ends_with(&format!(".{b}")) || b.ends_with(&format!(".{a}"))
                        {
                            return Err(Soft404EvalError::DomainOverlap {
                                domain: format!("{a} / {b}"),
                                split_a: sa.as_str().to_string(),
                                split_b: sb.as_str().to_string(),
                            });
                        }
                    }
                }
            }
        }
    }

    Ok(reg_by_split)
}

/// Parse either a schema v1.0 JSON corpus or JSONL sequence of dataset rows.
pub fn parse_dataset_str(raw: &str) -> Result<Soft404DatasetCorpus, Soft404EvalError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Soft404EvalError::Validation(
            "dataset input is empty".to_string(),
        ));
    }

    if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
        if val.get("rows").is_some() {
            let corpus: Soft404DatasetCorpus = serde_json::from_value(val)?;
            return Ok(corpus);
        }
    }

    let mut rows = Vec::new();
    for (idx, line) in trimmed.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let row: Soft404DatasetRow = serde_json::from_str(line)
            .map_err(|e| Soft404EvalError::Validation(format!("JSONL line {}: {e}", idx + 1)))?;
        rows.push(row);
    }
    if rows.is_empty() {
        return Err(Soft404EvalError::Validation(
            "JSONL dataset contains zero rows".to_string(),
        ));
    }

    let first = &rows[0];
    let failed = rows
        .iter()
        .filter(|r| r.raw_observation.error_kind.is_some())
        .count();
    let total = rows.len();
    Ok(Soft404DatasetCorpus {
        schema_version: first.schema_version.clone(),
        collector_version: first.collector_version.clone(),
        generated_at: first.timestamp.clone(),
        target: first.target.clone(),
        dataset_version: None,
        config: CorpusConfig {
            paths_requested: total,
            concurrency: 1,
            rate_limit_rps: 0.0,
            min_delay_ms: None,
            timeout_ms: 8000,
            max_bytes: 524_288,
            max_redirects: 3,
            budget: total,
        },
        counts: CorpusCounts {
            attempted: total,
            completed: total.saturating_sub(failed),
            skipped: 0,
            failed,
        },
        rows,
    })
}

pub fn load_dataset_file(path: &Path) -> Result<Soft404DatasetCorpus, Soft404EvalError> {
    let raw = std::fs::read_to_string(path)?;
    parse_dataset_str(&raw)
}

fn is_valid_capture_date(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    let year_ok = bytes[0..4].iter().all(u8::is_ascii_digit);
    let month: u32 = match s[5..7].parse() {
        Ok(m) => m,
        Err(_) => return false,
    };
    let day: u32 = match s[8..10].parse() {
        Ok(d) => d,
        Err(_) => return false,
    };
    year_ok && (1..=12).contains(&month) && (1..=31).contains(&day)
}

fn is_valid_content_hash(s: &str) -> bool {
    let Some(hex_part) = s.strip_prefix("sha256:") else {
        return false;
    };
    hex_part.len() == 64 && hex_part.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn sha256_prefixed(body: &str) -> String {
    let digest = Sha256::digest(body.as_bytes());
    format!("sha256:{}", hex::encode(digest))
}

/// Validate a parsed corpus against `#43` schema v1.0 and `#44` evaluation
/// metadata requirements, including feature parity with `fixture_body` and
/// domain-disjoint split checks.
pub fn validate_eval_corpus(corpus: &Soft404DatasetCorpus) -> Result<(), Soft404EvalError> {
    if corpus.schema_version != SCHEMA_VERSION {
        return Err(Soft404EvalError::Validation(format!(
            "unsupported schema_version `{}`; expected `{SCHEMA_VERSION}`",
            corpus.schema_version
        )));
    }
    if corpus.collector_version.trim().is_empty()
        || corpus.target.trim().is_empty()
        || corpus.generated_at.trim().is_empty()
    {
        return Err(Soft404EvalError::Validation(
            "corpus collector_version, target, and generated_at must be non-empty".to_string(),
        ));
    }
    if corpus.rows.is_empty() {
        return Err(Soft404EvalError::Validation(
            "corpus.rows must not be empty".to_string(),
        ));
    }

    for (idx, row) in corpus.rows.iter().enumerate() {
        let prefix = format!("rows[{idx}]");
        if row.schema_version != SCHEMA_VERSION {
            return Err(Soft404EvalError::Validation(format!(
                "{prefix}.schema_version must be `{SCHEMA_VERSION}`"
            )));
        }
        if row.collector_version.trim().is_empty()
            || row.target.trim().is_empty()
            || row.url.trim().is_empty()
            || row.path.is_empty()
            || row.timestamp.trim().is_empty()
        {
            return Err(Soft404EvalError::Validation(format!(
                "{prefix} has empty required provenance field"
            )));
        }
        if let Some(status) = row.status {
            if !(100..=599).contains(&status) {
                return Err(Soft404EvalError::Validation(format!(
                    "{prefix}.status `{status}` out of range 100..=599"
                )));
            }
        }
        if let Some(status) = row.raw_observation.http_status {
            if !(100..=599).contains(&status) {
                return Err(Soft404EvalError::Validation(format!(
                    "{prefix}.raw_observation.http_status `{status}` out of range 100..=599"
                )));
            }
        }
        if (row.raw_observation.error_kind.is_some() || row.raw_observation.body_truncated)
            && row.label != Soft404Label::Inconclusive
        {
            return Err(Soft404EvalError::Validation(format!(
                "{prefix} has failed/truncated raw_observation so label must be `inconclusive`"
            )));
        }

        let date = row.capture_date.as_deref().ok_or_else(|| {
            Soft404EvalError::Validation(format!("{prefix}.capture_date is required"))
        })?;
        if !is_valid_capture_date(date) {
            return Err(Soft404EvalError::Validation(format!(
                "{prefix}.capture_date `{date}` must match YYYY-MM-DD"
            )));
        }

        let hash = row.content_hash.as_deref().ok_or_else(|| {
            Soft404EvalError::Validation(format!("{prefix}.content_hash is required"))
        })?;
        if !is_valid_content_hash(hash) {
            return Err(Soft404EvalError::Validation(format!(
                "{prefix}.content_hash `{hash}` must match sha256:<64 hex chars>"
            )));
        }

        let fv = row.feature_version.as_deref().ok_or_else(|| {
            Soft404EvalError::Validation(format!("{prefix}.feature_version is required"))
        })?;
        if fv != FEATURE_VERSION {
            return Err(Soft404EvalError::Validation(format!(
                "{prefix}.feature_version `{fv}` must be `{FEATURE_VERSION}`"
            )));
        }

        if row.reviewer.as_deref().is_none_or(|s| s.trim().is_empty()) {
            return Err(Soft404EvalError::Validation(format!(
                "{prefix}.reviewer is required"
            )));
        }
        if row
            .label_rationale
            .as_deref()
            .is_none_or(|s| s.trim().is_empty())
        {
            return Err(Soft404EvalError::Validation(format!(
                "{prefix}.label_rationale is required"
            )));
        }

        if let Some(body) = &row.fixture_body {
            let computed_hash = sha256_prefixed(body);
            if !computed_hash.eq_ignore_ascii_case(hash) {
                return Err(Soft404EvalError::Validation(format!(
                    "{prefix}.content_hash mismatch: expected {computed_hash}, found {hash}"
                )));
            }
            let extracted = extract_features(body, Some(&row.path));
            if let Some(existing) = &row.features {
                if existing != &extracted {
                    return Err(Soft404EvalError::Validation(format!(
                        "{prefix}.features does not match extract_features(fixture_body, path)"
                    )));
                }
            }
        } else if row.features.is_none()
            && row.raw_observation.error_kind.is_none()
            && !row.raw_observation.body_truncated
        {
            return Err(Soft404EvalError::Validation(format!(
                "{prefix} must provide either `features` or `fixture_body`"
            )));
        }
    }

    validate_domain_disjointness(&corpus.rows)?;
    Ok(())
}

fn resolve_features(row: &Soft404DatasetRow) -> Option<Soft404Features> {
    row.features.clone().or_else(|| {
        row.fixture_body
            .as_deref()
            .map(|b| extract_features(b, Some(&row.path)))
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct CalibrationParams {
    pub scale_a: f64,
    pub bias_b: f64,
}

impl Default for CalibrationParams {
    fn default() -> Self {
        Self {
            scale_a: 1.0,
            bias_b: 0.0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ThresholdConfig {
    pub hit_threshold: f64,
    pub partial_threshold: f64,
    pub conflict_low: f64,
    pub conflict_high: f64,
}

impl Default for ThresholdConfig {
    fn default() -> Self {
        Self {
            hit_threshold: 0.85,
            partial_threshold: 0.45,
            conflict_low: 0.35,
            conflict_high: 0.65,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FittedCalibration {
    pub method: String,
    pub params: CalibrationParams,
    pub thresholds: ThresholdConfig,
    pub val_sample_count: usize,
    pub val_binary_hit_f1: f64,
}

/// Fit Platt logit scaling (`sigmoid(a * z + b)`) and decision thresholds
/// strictly on `Split::Val` rows. Returns [`Soft404EvalError::SplitLeakage`]
/// if any non-`val` row is passed.
pub fn fit_calibration_strict(
    val_rows: &[&Soft404DatasetRow],
) -> Result<FittedCalibration, Soft404EvalError> {
    if val_rows.is_empty() {
        return Err(Soft404EvalError::EmptySplit("val".to_string()));
    }
    for row in val_rows {
        if row.split != Some(Split::Val) {
            return Err(Soft404EvalError::SplitLeakage {
                found: row
                    .split
                    .map(|s| s.as_str().to_string())
                    .unwrap_or_else(|| "none".to_string()),
            });
        }
    }

    let mut samples: Vec<(Soft404Features, f64, Soft404Label)> = Vec::new();
    let mut binary_points: Vec<(f64, f64)> = Vec::new();
    for row in val_rows {
        if let Some(f) = resolve_features(row) {
            let (z, _, _) = score_features(&f);
            match row.label {
                Soft404Label::Hit => binary_points.push((z, 1.0)),
                Soft404Label::Miss => binary_points.push((z, 0.0)),
                Soft404Label::Partial | Soft404Label::Inconclusive => {}
            }
            samples.push((f, z, row.label));
        }
    }

    if samples.is_empty() {
        return Err(Soft404EvalError::EmptySplit("val (scorable)".to_string()));
    }

    // Regularized Platt scaling around identity (a = 1.0, b = 0.0) so small
    // validation sets cannot diverge to +/- infinity.
    let mut a = 1.0f64;
    let mut b = 0.0f64;
    let has_pos = binary_points.iter().any(|(_, y)| *y > 0.5);
    let has_neg = binary_points.iter().any(|(_, y)| *y < 0.5);
    if has_pos && has_neg {
        let lr = 0.05;
        let reg = 0.05;
        let n = binary_points.len() as f64;
        for _ in 0..600 {
            let mut grad_a = reg * (a - 1.0);
            let mut grad_b = reg * b;
            for &(z, y) in &binary_points {
                let p = 1.0 / (1.0 + (-(a * z + b)).exp());
                let diff = p - y;
                grad_a += (diff * z) / n;
                grad_b += diff / n;
            }
            a = (a - lr * grad_a).clamp(0.25, 4.0);
            b = (b - lr * grad_b).clamp(-4.0, 4.0);
        }
    }

    let params = CalibrationParams {
        scale_a: round4(a),
        bias_b: round4(b),
    };

    // Deterministic grid search over hit/partial thresholds using ONLY val rows.
    let hit_candidates = [0.55, 0.60, 0.65, 0.70, 0.75, 0.80, 0.85, 0.90];
    let partial_candidates = [0.30, 0.35, 0.40, 0.45, 0.50, 0.55];

    let mut best_thresholds = ThresholdConfig::default();
    let mut best_score = f64::NEG_INFINITY;
    let mut best_val_hit_f1 = 0.0f64;
    let mut best_dist = f64::INFINITY;

    for &hit_t in &hit_candidates {
        for &part_t in &partial_candidates {
            if part_t > hit_t - 0.15 {
                continue;
            }
            let cand = ThresholdConfig {
                hit_threshold: hit_t,
                partial_threshold: part_t,
                conflict_low: 0.35,
                conflict_high: 0.65,
            };
            let mut pairs = Vec::with_capacity(samples.len());
            for (f, _, actual) in &samples {
                let verdict = classify_with_calibration(
                    f,
                    params.scale_a,
                    params.bias_b,
                    cand.hit_threshold,
                    cand.partial_threshold,
                    cand.conflict_low,
                    cand.conflict_high,
                );
                pairs.push((*actual, verdict.label));
            }
            let bin = compute_binary_metrics_from_pairs(&pairs);
            let acc_4 = pairs.iter().filter(|(a, p)| a == p).count() as f64 / pairs.len() as f64;
            let objective = 0.65 * bin.f1 + 0.35 * acc_4;
            let dist = (hit_t - 0.85).abs() + (part_t - 0.45).abs();

            if objective > best_score + 1e-12
                || ((objective - best_score).abs() <= 1e-12 && dist < best_dist - 1e-12)
            {
                best_score = objective;
                best_thresholds = cand;
                best_val_hit_f1 = bin.f1;
                best_dist = dist;
            }
        }
    }

    Ok(FittedCalibration {
        method: "platt_val_only".to_string(),
        params,
        thresholds: best_thresholds,
        val_sample_count: samples.len(),
        val_binary_hit_f1: best_val_hit_f1,
    })
}

/// Convenience wrapper filtering `rows` strictly to `Split::Val` before fitting.
pub fn fit_calibration_on_val(
    rows: &[Soft404DatasetRow],
) -> Result<FittedCalibration, Soft404EvalError> {
    let val_rows: Vec<&Soft404DatasetRow> = rows
        .iter()
        .filter(|r| r.split == Some(Split::Val))
        .collect();
    fit_calibration_strict(&val_rows)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitSummary {
    pub rows: usize,
    pub domains: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfusionMatrix {
    pub labels: [String; 4],
    /// `matrix[actual_idx][predicted_idx]`
    pub matrix: [[usize; 4]; 4],
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClassMetrics {
    pub label: Soft404Label,
    pub support: usize,
    pub tp: usize,
    pub fp: usize,
    #[serde(rename = "fn")]
    pub fn_count: usize,
    pub tn: usize,
    pub precision: f64,
    pub recall: f64,
    pub f1: f64,
    pub false_positive_rate: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BinaryMetrics {
    pub positive_label: String,
    pub support_positive: usize,
    pub support_negative: usize,
    pub tp: usize,
    pub fp: usize,
    #[serde(rename = "fn")]
    pub fn_count: usize,
    pub tn: usize,
    pub precision: f64,
    pub recall: f64,
    pub f1: f64,
    pub false_positive_rate: f64,
    pub accuracy: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CalibrationBin {
    pub bin_index: usize,
    pub lower: f64,
    pub upper: f64,
    pub count: usize,
    pub avg_confidence: f64,
    pub empirical_accuracy: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CalibrationMetrics {
    pub target: String,
    pub sample_count: usize,
    pub brier_score: f64,
    pub ece: f64,
    pub bins: Vec<CalibrationBin>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RowPrediction {
    pub url: String,
    pub path: String,
    pub source_domain: String,
    pub actual: Soft404Label,
    pub predicted: Soft404Label,
    pub probability: f64,
    pub legacy_hit: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvalOptions {
    pub split: Split,
    pub calibrate: bool,
    pub commit: Option<String>,
    pub ece_bins: usize,
}

impl Default for EvalOptions {
    fn default() -> Self {
        Self {
            split: Split::Holdout,
            calibrate: true,
            commit: None,
            ece_bins: 10,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Soft404EvalReport {
    pub dataset_version: String,
    pub schema_version: String,
    pub feature_version: String,
    pub commit: String,
    pub evaluated_split: Split,
    pub sample_count: usize,
    pub unscored_error_rows: usize,
    pub calibration_method: String,
    pub calibration_params: CalibrationParams,
    pub thresholds: ThresholdConfig,
    pub split_counts: BTreeMap<String, SplitSummary>,
    pub confusion_matrix: ConfusionMatrix,
    pub per_label: Vec<ClassMetrics>,
    pub binary_classifier: BinaryMetrics,
    pub binary_legacy_baseline: BinaryMetrics,
    pub calibration: CalibrationMetrics,
    pub predictions: Vec<RowPrediction>,
}

fn label_index(l: Soft404Label) -> usize {
    match l {
        Soft404Label::Hit => 0,
        Soft404Label::Miss => 1,
        Soft404Label::Partial => 2,
        Soft404Label::Inconclusive => 3,
    }
}

fn safe_div(num: f64, den: f64) -> f64 {
    if den <= 0.0 {
        0.0
    } else {
        num / den
    }
}

fn round4(v: f64) -> f64 {
    (v * 10_000.0).round() / 10_000.0
}

fn compute_binary_metrics_from_pairs(pairs: &[(Soft404Label, Soft404Label)]) -> BinaryMetrics {
    let mut tp = 0usize;
    let mut fp = 0usize;
    let mut fn_count = 0usize;
    let mut tn = 0usize;

    for &(actual, pred) in pairs {
        let a_hit = actual == Soft404Label::Hit;
        let p_hit = pred == Soft404Label::Hit;
        match (a_hit, p_hit) {
            (true, true) => tp += 1,
            (false, true) => fp += 1,
            (true, false) => fn_count += 1,
            (false, false) => tn += 1,
        }
    }

    let precision = safe_div(tp as f64, (tp + fp) as f64);
    let recall = safe_div(tp as f64, (tp + fn_count) as f64);
    let f1 = safe_div(2.0 * precision * recall, precision + recall);
    let fpr = safe_div(fp as f64, (fp + tn) as f64);
    let total = tp + fp + fn_count + tn;
    let accuracy = safe_div((tp + tn) as f64, total as f64);

    BinaryMetrics {
        positive_label: "hit (no-crawl) vs non-hit (crawl)".to_string(),
        support_positive: tp + fn_count,
        support_negative: fp + tn,
        tp,
        fp,
        fn_count,
        tn,
        precision,
        recall,
        f1,
        false_positive_rate: fpr,
        accuracy,
    }
}

fn compute_calibration_metrics(
    probs_and_targets: &[(f64, bool)],
    num_bins: usize,
) -> CalibrationMetrics {
    let n_bins = num_bins.max(1);
    let n = probs_and_targets.len();
    let mut brier_sum = 0.0f64;
    let mut bin_counts = vec![0usize; n_bins];
    let mut bin_conf_sum = vec![0.0f64; n_bins];
    let mut bin_acc_sum = vec![0.0f64; n_bins];

    for &(p_raw, is_hit) in probs_and_targets {
        let p = p_raw.clamp(0.0, 1.0);
        let y = if is_hit { 1.0 } else { 0.0 };
        brier_sum += (p - y) * (p - y);
        let mut idx = (p * n_bins as f64).floor() as usize;
        if idx >= n_bins {
            idx = n_bins - 1;
        }
        bin_counts[idx] += 1;
        bin_conf_sum[idx] += p;
        bin_acc_sum[idx] += y;
    }

    let mut ece = 0.0f64;
    let mut bins = Vec::with_capacity(n_bins);
    for i in 0..n_bins {
        let count = bin_counts[i];
        let avg_conf = safe_div(bin_conf_sum[i], count as f64);
        let emp_acc = safe_div(bin_acc_sum[i], count as f64);
        if count > 0 && n > 0 {
            ece += (count as f64 / n as f64) * (emp_acc - avg_conf).abs();
        }
        bins.push(CalibrationBin {
            bin_index: i,
            lower: i as f64 / n_bins as f64,
            upper: (i + 1) as f64 / n_bins as f64,
            count,
            avg_confidence: avg_conf,
            empirical_accuracy: emp_acc,
        });
    }

    CalibrationMetrics {
        target: "hit_vs_non_hit".to_string(),
        sample_count: n,
        brier_score: safe_div(brier_sum, n as f64),
        ece,
        bins,
    }
}

/// Evaluate a validated corpus on `opts.split` (default `Split::Holdout`).
/// Calibration & threshold tuning (when `opts.calibrate == true`) strictly uses
/// `Split::Val` and never reads `Split::Holdout`.
pub fn evaluate_corpus(
    corpus: &Soft404DatasetCorpus,
    opts: &EvalOptions,
) -> Result<Soft404EvalReport, Soft404EvalError> {
    validate_eval_corpus(corpus)?;
    let domains_by_split = validate_domain_disjointness(&corpus.rows)?;

    let mut split_counts = BTreeMap::new();
    for split in [Split::Train, Split::Val, Split::Holdout] {
        let row_count = corpus
            .rows
            .iter()
            .filter(|r| r.split == Some(split))
            .count();
        let dom_count = domains_by_split.get(&split).map_or(0, BTreeSet::len);
        split_counts.insert(
            split.as_str().to_string(),
            SplitSummary {
                rows: row_count,
                domains: dom_count,
            },
        );
    }

    let (cal_method, cal_params, thresholds) = if opts.calibrate {
        let fitted = fit_calibration_on_val(&corpus.rows)?;
        (fitted.method, fitted.params, fitted.thresholds)
    } else {
        (
            "none (default_weights)".to_string(),
            CalibrationParams::default(),
            ThresholdConfig::default(),
        )
    };

    let eval_rows: Vec<&Soft404DatasetRow> = corpus
        .rows
        .iter()
        .filter(|r| r.split == Some(opts.split))
        .collect();
    if eval_rows.is_empty() {
        return Err(Soft404EvalError::EmptySplit(
            opts.split.as_str().to_string(),
        ));
    }

    let mut matrix = [[0usize; 4]; 4];
    let mut clf_pairs = Vec::new();
    let mut legacy_pairs = Vec::new();
    let mut probs_and_targets = Vec::new();
    let mut predictions = Vec::new();
    let mut unscored_error_rows = 0usize;

    for row in eval_rows {
        let Some(features) = resolve_features(row) else {
            unscored_error_rows += 1;
            continue;
        };
        let verdict = classify_with_calibration(
            &features,
            cal_params.scale_a,
            cal_params.bias_b,
            thresholds.hit_threshold,
            thresholds.partial_threshold,
            thresholds.conflict_low,
            thresholds.conflict_high,
        );
        let legacy_hit = legacy_is_soft_404(&features);
        let legacy_label = if legacy_hit {
            Soft404Label::Hit
        } else {
            Soft404Label::Miss
        };

        let ai = label_index(row.label);
        let pi = label_index(verdict.label);
        matrix[ai][pi] += 1;

        clf_pairs.push((row.label, verdict.label));
        legacy_pairs.push((row.label, legacy_label));
        probs_and_targets.push((verdict.probability, row.label == Soft404Label::Hit));
        predictions.push(RowPrediction {
            url: row.url.clone(),
            path: row.path.clone(),
            source_domain: row
                .source_domain
                .as_deref()
                .map(|d| normalize_registrable_domain(d).unwrap_or_else(|_| d.to_string()))
                .unwrap_or_default(),
            actual: row.label,
            predicted: verdict.label,
            probability: verdict.probability,
            legacy_hit,
        });
    }

    if clf_pairs.is_empty() {
        return Err(Soft404EvalError::EmptySplit(format!(
            "{} (all rows lacked features)",
            opts.split.as_str()
        )));
    }

    let total_scored = clf_pairs.len();
    let mut per_label = Vec::with_capacity(4);
    for (ci, &label) in LABEL_ORDER.iter().enumerate() {
        let tp = matrix[ci][ci];
        let fn_count: usize = (0..4).filter(|&j| j != ci).map(|j| matrix[ci][j]).sum();
        let fp: usize = (0..4).filter(|&i| i != ci).map(|i| matrix[i][ci]).sum();
        let tn = total_scored.saturating_sub(tp + fn_count + fp);
        let support = tp + fn_count;
        let precision = safe_div(tp as f64, (tp + fp) as f64);
        let recall = safe_div(tp as f64, (tp + fn_count) as f64);
        let f1 = safe_div(2.0 * precision * recall, precision + recall);
        let fpr = safe_div(fp as f64, (fp + tn) as f64);
        per_label.push(ClassMetrics {
            label,
            support,
            tp,
            fp,
            fn_count,
            tn,
            precision,
            recall,
            f1,
            false_positive_rate: fpr,
        });
    }

    let binary_classifier = compute_binary_metrics_from_pairs(&clf_pairs);
    let binary_legacy_baseline = compute_binary_metrics_from_pairs(&legacy_pairs);
    let calibration = compute_calibration_metrics(&probs_and_targets, opts.ece_bins);

    Ok(Soft404EvalReport {
        dataset_version: corpus
            .dataset_version
            .clone()
            .unwrap_or_else(|| corpus.schema_version.clone()),
        schema_version: corpus.schema_version.clone(),
        feature_version: FEATURE_VERSION.to_string(),
        commit: opts.commit.clone().unwrap_or_else(|| "unknown".to_string()),
        evaluated_split: opts.split,
        sample_count: total_scored,
        unscored_error_rows,
        calibration_method: cal_method,
        calibration_params: cal_params,
        thresholds,
        split_counts,
        confusion_matrix: ConfusionMatrix {
            labels: [
                "hit".to_string(),
                "miss".to_string(),
                "partial".to_string(),
                "inconclusive".to_string(),
            ],
            matrix,
        },
        per_label,
        binary_classifier,
        binary_legacy_baseline,
        calibration,
        predictions,
    })
}

pub fn report_to_json(report: &Soft404EvalReport) -> Result<String, Soft404EvalError> {
    Ok(serde_json::to_string_pretty(report)?)
}

fn csv_escape(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

pub fn report_to_csv(report: &Soft404EvalReport) -> String {
    let mut out = String::from(
        "dataset_version,feature_version,commit,split,calibration_method,model,label,support,tp,fp,fn,tn,precision,recall,f1,false_positive_rate,brier_score,ece\n",
    );

    let dv = csv_escape(&report.dataset_version);
    let fv = csv_escape(&report.feature_version);
    let cm = csv_escape(&report.commit);
    let sp = report.evaluated_split.as_str();
    let cal = csv_escape(&report.calibration_method);

    for m in &report.per_label {
        let _ = writeln!(
            out,
            "{dv},{fv},{cm},{sp},{cal},classifier,{},{},{},{},{},{},{:.6},{:.6},{:.6},{:.6},{:.6},{:.6}",
            m.label.label(),
            m.support,
            m.tp,
            m.fp,
            m.fn_count,
            m.tn,
            m.precision,
            m.recall,
            m.f1,
            m.false_positive_rate,
            report.calibration.brier_score,
            report.calibration.ece,
        );
    }

    let bc = &report.binary_classifier;
    let _ = writeln!(
        out,
        "{dv},{fv},{cm},{sp},{cal},classifier,binary_hit,{},{},{},{},{},{:.6},{:.6},{:.6},{:.6},{:.6},{:.6}",
        bc.support_positive,
        bc.tp,
        bc.fp,
        bc.fn_count,
        bc.tn,
        bc.precision,
        bc.recall,
        bc.f1,
        bc.false_positive_rate,
        report.calibration.brier_score,
        report.calibration.ece,
    );

    let bl = &report.binary_legacy_baseline;
    let _ = writeln!(
        out,
        "{dv},{fv},{cm},{sp},{cal},legacy_baseline,binary_hit,{},{},{},{},{},{:.6},{:.6},{:.6},{:.6},,",
        bl.support_positive,
        bl.tp,
        bl.fp,
        bl.fn_count,
        bl.tn,
        bl.precision,
        bl.recall,
        bl.f1,
        bl.false_positive_rate,
    );

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registrable_domain_normalizes_subdomains_and_ports() {
        assert_eq!(
            normalize_registrable_domain("API.Example.COM:8443.").unwrap(),
            "example.com"
        );
        assert_eq!(
            normalize_registrable_domain("shop.portal.co.uk").unwrap(),
            "portal.co.uk"
        );
        assert_eq!(
            normalize_registrable_domain("127.0.0.1:8080").unwrap(),
            "127.0.0.1"
        );
        assert!(normalize_registrable_domain("example.com:abc").is_err());
        assert!(normalize_registrable_domain("example.com:").is_err());
    }

    fn dummy_row(domain: &str, split: Split, body: &str, label: Soft404Label) -> Soft404DatasetRow {
        let features = extract_features(body, Some("/test/path"));
        Soft404DatasetRow {
            schema_version: "1.0".to_string(),
            collector_version: "2.0.0".to_string(),
            target: format!("https://{domain}"),
            url: format!("https://{domain}/test/path"),
            path: "/test/path".to_string(),
            timestamp: "2026-12-03T10:00:00Z".to_string(),
            status: Some(200),
            content_length: Some(body.len()),
            redirect_chain: vec![],
            label,
            needs_review: false,
            suggested_label: None,
            suggested_probability: None,
            raw_observation: RawObservation {
                http_status: Some(200),
                content_type: Some("text/html".to_string()),
                body_bytes: body.len(),
                body_truncated: false,
                error: None,
                error_kind: None,
            },
            features: Some(features),
            source_domain: Some(domain.to_string()),
            split: Some(split),
            capture_date: Some("2026-12-03".to_string()),
            content_hash: Some(sha256_prefixed(body)),
            feature_version: Some("1.0".to_string()),
            reviewer: Some("tester".to_string()),
            label_rationale: Some("synthetic unit test".to_string()),
            fixture_body: Some(body.to_string()),
        }
    }

    #[test]
    fn domain_overlap_including_subdomains_is_rejected() {
        let rows = vec![
            dummy_row(
                "api.example.com",
                Split::Train,
                "<title>404 Not Found</title>404",
                Soft404Label::Hit,
            ),
            dummy_row(
                "example.com",
                Split::Holdout,
                "<title>Home</title><p>Welcome to our site</p>",
                Soft404Label::Miss,
            ),
        ];
        let err = validate_domain_disjointness(&rows).unwrap_err();
        assert!(matches!(err, Soft404EvalError::DomainOverlap { .. }));
    }

    #[test]
    fn strict_calibration_rejects_holdout_leakage() {
        let holdout = dummy_row(
            "holdout.example",
            Split::Holdout,
            "<title>404 Not Found</title>404",
            Soft404Label::Hit,
        );
        let err = fit_calibration_strict(&[&holdout]).unwrap_err();
        assert!(matches!(err, Soft404EvalError::SplitLeakage { .. }));
    }
}
