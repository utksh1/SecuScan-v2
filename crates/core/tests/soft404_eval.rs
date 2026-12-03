//! Black-box acceptance and regression tests for `#44` — Reproducible
//! soft-404 holdout evaluation and validation-only calibration, consuming
//! `#43`'s `schema_version = "1.0"` dataset manifest.

use secuscan_core::soft404::{extract_features, legacy_is_soft_404, Soft404Label};
use secuscan_core::soft404_eval::{
    evaluate_corpus, fit_calibration_on_val, fit_calibration_strict, load_dataset_file,
    normalize_hostname, normalize_registrable_domain, parse_dataset_str, report_to_csv,
    report_to_json, sha256_prefixed, validate_domain_disjointness, validate_eval_corpus,
    EvalOptions, Soft404DatasetCorpus, Soft404DatasetRow, Soft404EvalError, Split, FEATURE_VERSION,
    SCHEMA_VERSION,
};
use std::collections::BTreeSet;
use std::path::PathBuf;

fn manifest_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/soft404/manifest.json")
}

fn load_fixture_manifest() -> Soft404DatasetCorpus {
    load_dataset_file(&manifest_path()).expect("fixtures/soft404/manifest.json must load cleanly")
}

#[test]
fn manifest_complies_with_v1_schema_and_feature_parity() {
    let corpus = load_fixture_manifest();
    validate_eval_corpus(&corpus).expect("tracked manifest must pass full schema validation");

    assert_eq!(corpus.schema_version, SCHEMA_VERSION);
    assert_eq!(corpus.counts.attempted, corpus.rows.len());
    assert_eq!(corpus.counts.completed, corpus.rows.len());
    assert_eq!(corpus.counts.failed, 0);
    assert!(
        corpus.rows.len() >= 30,
        "manifest should contain a substantial reviewed corpus (got {})",
        corpus.rows.len()
    );

    for (idx, row) in corpus.rows.iter().enumerate() {
        assert_eq!(row.schema_version, "1.0", "rows[{idx}].schema_version");
        assert!(
            !row.collector_version.trim().is_empty(),
            "rows[{idx}].collector_version"
        );
        assert!(!row.target.trim().is_empty(), "rows[{idx}].target");
        assert!(!row.url.trim().is_empty(), "rows[{idx}].url");
        assert!(!row.path.is_empty(), "rows[{idx}].path");
        assert!(!row.timestamp.trim().is_empty(), "rows[{idx}].timestamp");
        assert!(row.status.is_some(), "rows[{idx}].status");
        assert!(
            !row.needs_review,
            "rows[{idx}] in tracked manifest must be manually reviewed (needs_review=false)"
        );
        assert_eq!(
            row.feature_version.as_deref(),
            Some(FEATURE_VERSION),
            "rows[{idx}].feature_version"
        );
        assert!(
            row.source_domain.as_deref().is_some_and(|s| !s.is_empty()),
            "rows[{idx}].source_domain"
        );
        assert!(row.split.is_some(), "rows[{idx}].split");
        assert!(
            row.capture_date.as_deref().is_some_and(|s| s.len() == 10),
            "rows[{idx}].capture_date"
        );
        assert!(
            row.reviewer
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty()),
            "rows[{idx}].reviewer"
        );
        assert!(
            row.label_rationale
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty()),
            "rows[{idx}].label_rationale"
        );

        let body = row
            .fixture_body
            .as_deref()
            .unwrap_or_else(|| panic!("rows[{idx}].fixture_body must be present"));
        assert_eq!(
            row.raw_observation.body_bytes,
            body.len(),
            "rows[{idx}].raw_observation.body_bytes must match fixture_body UTF-8 byte len"
        );
        assert_eq!(
            row.content_hash.as_deref(),
            Some(sha256_prefixed(body).as_str()),
            "rows[{idx}].content_hash must match SHA-256 of fixture_body"
        );

        let expected_features = extract_features(body, Some(&row.path));
        assert_eq!(
            row.features.as_ref(),
            Some(&expected_features),
            "rows[{idx}].features must match extract_features(fixture_body, path)"
        );
    }
}

#[test]
fn schema_validation_rejects_tampered_hash_features_and_error_labels() {
    let base = load_fixture_manifest();

    // 1. Unsupported schema_version
    let mut bad_schema = base.clone();
    bad_schema.schema_version = "0.9".to_string();
    assert!(matches!(
        validate_eval_corpus(&bad_schema),
        Err(Soft404EvalError::Validation(_))
    ));

    // 2. Content hash mismatch against fixture_body
    let mut bad_hash = base.clone();
    bad_hash.rows[0].content_hash = Some(format!("sha256:{}", "0".repeat(64)));
    assert!(matches!(
        validate_eval_corpus(&bad_hash),
        Err(Soft404EvalError::Validation(_))
    ));

    // 3. Feature mismatch against fixture_body
    let mut bad_features = base.clone();
    if let Some(ref mut f) = bad_features.rows[0].features {
        f.body_len += 1;
    }
    assert!(matches!(
        validate_eval_corpus(&bad_features),
        Err(Soft404EvalError::Validation(_))
    ));

    // 4. Failed/truncated observation cannot be labeled `miss` or `hit`
    let mut bad_err_label = base.clone();
    bad_err_label.rows[0].raw_observation.body_truncated = true;
    bad_err_label.rows[0].label = Soft404Label::Miss;
    assert!(matches!(
        validate_eval_corpus(&bad_err_label),
        Err(Soft404EvalError::Validation(_))
    ));

    // 5. Missing reviewer/rationale rejected
    let mut bad_reviewer = base;
    bad_reviewer.rows[0].reviewer = Some("   ".to_string());
    assert!(matches!(
        validate_eval_corpus(&bad_reviewer),
        Err(Soft404EvalError::Validation(_))
    ));
}

#[test]
fn jsonl_dataset_format_parses_and_handles_unscored_error_rows() {
    let mut corpus = load_fixture_manifest();
    // Add an error row in holdout without features (must be counted as unscored_error_rows)
    let mut err_row = corpus
        .rows
        .iter()
        .find(|r| r.split == Some(Split::Holdout))
        .unwrap()
        .clone();
    err_row.url = "https://holdout-corp.example/timeout-probe".to_string();
    err_row.path = "/timeout-probe".to_string();
    err_row.status = None;
    err_row.content_length = None;
    err_row.label = Soft404Label::Inconclusive;
    err_row.needs_review = true;
    err_row.raw_observation.http_status = None;
    err_row.raw_observation.body_bytes = 0;
    err_row.raw_observation.body_truncated = false;
    err_row.raw_observation.error = Some("request timed out".to_string());
    err_row.raw_observation.error_kind = Some(secuscan_core::soft404_eval::ErrorKind::Timeout);
    err_row.features = None;
    err_row.fixture_body = None;
    err_row.content_hash = Some(sha256_prefixed(""));
    corpus.rows.push(err_row);

    let jsonl = corpus
        .rows
        .iter()
        .map(|r| serde_json::to_string(r).unwrap())
        .collect::<Vec<_>>()
        .join("\n");

    let parsed = parse_dataset_str(&jsonl).expect("JSONL dataset should parse");
    assert_eq!(parsed.rows.len(), corpus.rows.len());
    assert_eq!(parsed.counts.failed, 1);

    let report = evaluate_corpus(
        &parsed,
        &EvalOptions {
            split: Split::Holdout,
            calibrate: true,
            commit: Some("jsonl-check".to_string()),
            ece_bins: 10,
        },
    )
    .expect("evaluation over JSONL with error row should succeed");
    assert_eq!(report.unscored_error_rows, 1);
}

#[test]
fn domain_normalization_and_split_disjointness_enforce_zero_overlap() {
    assert_eq!(
        normalize_hostname("  API.Example.COM:8443. ").unwrap(),
        "api.example.com"
    );
    assert_eq!(
        normalize_registrable_domain("API.Example.COM:8443.").unwrap(),
        "example.com"
    );
    assert_eq!(
        normalize_registrable_domain("cdn.shop.portal.co.uk.").unwrap(),
        "portal.co.uk"
    );
    assert_eq!(normalize_registrable_domain("[::1]:8080").unwrap(), "::1");
    assert!(normalize_registrable_domain("https://example.com").is_err());
    assert!(normalize_registrable_domain("example.com/path").is_err());
    assert!(normalize_registrable_domain("").is_err());

    let corpus = load_fixture_manifest();
    let domains_by_split = validate_domain_disjointness(&corpus.rows)
        .expect("manifest splits must be domain-disjoint");

    let train = &domains_by_split[&Split::Train];
    let val = &domains_by_split[&Split::Val];
    let holdout = &domains_by_split[&Split::Holdout];

    assert!(!train.is_empty());
    assert!(!val.is_empty());
    assert!(!holdout.is_empty());
    assert!(train.is_disjoint(val), "train and val share a domain");
    assert!(
        train.is_disjoint(holdout),
        "train and holdout share a domain"
    );
    assert!(val.is_disjoint(holdout), "val and holdout share a domain");

    // Exact domain overlap across train and holdout must fail
    let mut exact_overlap = corpus.clone();
    let holdout_domain = exact_overlap
        .rows
        .iter()
        .find(|r| r.split == Some(Split::Holdout))
        .unwrap()
        .source_domain
        .clone();
    exact_overlap
        .rows
        .iter_mut()
        .find(|r| r.split == Some(Split::Train))
        .unwrap()
        .source_domain = holdout_domain;
    assert!(matches!(
        validate_domain_disjointness(&exact_overlap.rows),
        Err(Soft404EvalError::DomainOverlap { .. })
    ));

    // Parent / subdomain overlap across splits (api.example.com vs example.com) must fail
    let mut subdomain_overlap = corpus.clone();
    let train_row = subdomain_overlap
        .rows
        .iter_mut()
        .find(|r| r.split == Some(Split::Train))
        .unwrap();
    train_row.source_domain = Some("api.shared-overlap.example".to_string());
    let holdout_row = subdomain_overlap
        .rows
        .iter_mut()
        .find(|r| r.split == Some(Split::Holdout))
        .unwrap();
    holdout_row.source_domain = Some("shared-overlap.example".to_string());
    assert!(matches!(
        validate_domain_disjointness(&subdomain_overlap.rows),
        Err(Soft404EvalError::DomainOverlap { .. })
    ));

    // Sibling subdomains across val and holdout (a.multi.co.uk vs b.multi.co.uk) must fail
    let mut sibling_overlap = corpus;
    sibling_overlap
        .rows
        .iter_mut()
        .find(|r| r.split == Some(Split::Val))
        .unwrap()
        .source_domain = Some("a.multi.co.uk:8443".to_string());
    sibling_overlap
        .rows
        .iter_mut()
        .find(|r| r.split == Some(Split::Holdout))
        .unwrap()
        .source_domain = Some("b.multi.co.uk.".to_string());
    assert!(matches!(
        validate_eval_corpus(&sibling_overlap),
        Err(Soft404EvalError::DomainOverlap { .. })
    ));
}

#[test]
fn evaluation_is_bit_for_bit_reproducible_for_json_and_csv() {
    let corpus = load_fixture_manifest();
    let opts = EvalOptions {
        split: Split::Holdout,
        calibrate: true,
        commit: Some("deadbeef".to_string()),
        ece_bins: 10,
    };

    let r1 = evaluate_corpus(&corpus, &opts).expect("first evaluation run");
    let r2 = evaluate_corpus(&corpus, &opts).expect("second evaluation run");
    assert_eq!(r1, r2);

    let json1 = report_to_json(&r1).unwrap();
    let json2 = report_to_json(&r2).unwrap();
    assert_eq!(json1, json2, "JSON output must be bit-for-bit identical");

    let csv1 = report_to_csv(&r1);
    let csv2 = report_to_csv(&r2);
    assert_eq!(csv1, csv2, "CSV output must be bit-for-bit identical");

    // Verify expected fields exist in serialized JSON and CSV
    let parsed_json: serde_json::Value = serde_json::from_str(&json1).unwrap();
    assert_eq!(parsed_json["dataset_version"], "1.0.0");
    assert_eq!(parsed_json["schema_version"], "1.0");
    assert_eq!(parsed_json["feature_version"], "1.0");
    assert_eq!(parsed_json["commit"], "deadbeef");
    assert_eq!(parsed_json["calibration_method"], "platt_val_only");
    assert!(parsed_json["thresholds"]["hit_threshold"].is_f64());
    assert!(parsed_json["confusion_matrix"]["matrix"].is_array());
    assert_eq!(parsed_json["per_label"].as_array().unwrap().len(), 4);

    let csv_lines: Vec<&str> = csv1.lines().collect();
    assert_eq!(
        csv_lines.len(),
        7,
        "CSV must have header + 4 per-label rows + binary classifier + binary legacy baseline"
    );
    assert!(csv_lines[0].starts_with(
        "dataset_version,feature_version,commit,split,calibration_method,model,label,"
    ));
    assert!(csv1.contains(",classifier,binary_hit,"));
    assert!(csv1.contains(",legacy_baseline,binary_hit,"));
}

#[test]
fn holdout_is_never_leaked_into_calibration_or_threshold_tuning() {
    let corpus = load_fixture_manifest();

    let train_row = corpus
        .rows
        .iter()
        .find(|r| r.split == Some(Split::Train))
        .unwrap();
    let val_row = corpus
        .rows
        .iter()
        .find(|r| r.split == Some(Split::Val))
        .unwrap();
    let holdout_row = corpus
        .rows
        .iter()
        .find(|r| r.split == Some(Split::Holdout))
        .unwrap();

    // fit_calibration_strict must reject empty, train, holdout, mixed, or None split rows
    assert!(matches!(
        fit_calibration_strict(&[]),
        Err(Soft404EvalError::EmptySplit(_))
    ));
    assert!(matches!(
        fit_calibration_strict(&[train_row]),
        Err(Soft404EvalError::SplitLeakage { found }) if found == "train"
    ));
    assert!(matches!(
        fit_calibration_strict(&[holdout_row]),
        Err(Soft404EvalError::SplitLeakage { found }) if found == "holdout"
    ));
    assert!(matches!(
        fit_calibration_strict(&[val_row, holdout_row]),
        Err(Soft404EvalError::SplitLeakage { found }) if found == "holdout"
    ));
    let mut no_split_row = val_row.clone();
    no_split_row.split = None;
    assert!(matches!(
        fit_calibration_strict(&[&no_split_row]),
        Err(Soft404EvalError::SplitLeakage { found }) if found == "none"
    ));

    // Mutating or dropping holdout rows must not alter fitted calibration params or thresholds
    let baseline_cal = fit_calibration_on_val(&corpus.rows).unwrap();
    let baseline_report = evaluate_corpus(
        &corpus,
        &EvalOptions {
            split: Split::Holdout,
            calibrate: true,
            commit: Some("leak-check".to_string()),
            ece_bins: 10,
        },
    )
    .unwrap();

    let mut mutated_corpus = corpus.clone();
    for row in &mut mutated_corpus.rows {
        if row.split == Some(Split::Holdout) {
            row.label = match row.label {
                Soft404Label::Hit => Soft404Label::Miss,
                _ => Soft404Label::Hit,
            };
            if let Some(ref mut f) = row.features {
                f.body_len = 9999;
                f.title_error_hits = 0;
            }
        }
    }
    let mutated_cal = fit_calibration_on_val(&mutated_corpus.rows).unwrap();
    assert_eq!(
        baseline_cal, mutated_cal,
        "mutating holdout rows must never affect fitted calibration"
    );

    let mut dropped_holdout = corpus;
    let mut kept_one_holdout = false;
    dropped_holdout.rows.retain(|r| {
        if r.split == Some(Split::Holdout) {
            if !kept_one_holdout {
                kept_one_holdout = true;
                true
            } else {
                false
            }
        } else {
            true
        }
    });
    let dropped_report = evaluate_corpus(
        &dropped_holdout,
        &EvalOptions {
            split: Split::Holdout,
            calibrate: true,
            commit: Some("leak-check".to_string()),
            ece_bins: 10,
        },
    )
    .unwrap();
    assert_eq!(
        baseline_report.calibration_params, dropped_report.calibration_params,
        "dropping holdout rows must not change Platt calibration params"
    );
    assert_eq!(
        baseline_report.thresholds, dropped_report.thresholds,
        "dropping holdout rows must not change tuned thresholds"
    );
}

#[test]
fn baseline_comparison_metrics_and_calibration_invariants_hold_on_frozen_holdout() {
    let corpus = load_fixture_manifest();
    let holdout_rows: Vec<&Soft404DatasetRow> = corpus
        .rows
        .iter()
        .filter(|r| r.split == Some(Split::Holdout))
        .collect();

    let report = evaluate_corpus(
        &corpus,
        &EvalOptions {
            split: Split::Holdout,
            calibrate: true,
            commit: Some("eval-check".to_string()),
            ece_bins: 10,
        },
    )
    .unwrap();

    assert_eq!(report.evaluated_split, Split::Holdout);
    assert_eq!(report.sample_count, holdout_rows.len());
    assert_eq!(report.predictions.len(), holdout_rows.len());
    assert_eq!(report.calibration_method, "platt_val_only");

    // Confusion matrix sums & per-label consistency
    let total_cm: usize = report
        .confusion_matrix
        .matrix
        .iter()
        .flat_map(|r| r.iter())
        .sum();
    assert_eq!(total_cm, report.sample_count);

    for (i, m) in report.per_label.iter().enumerate() {
        let row_sum: usize = report.confusion_matrix.matrix[i].iter().sum();
        assert_eq!(m.support, row_sum);
        assert_eq!(m.tp + m.fn_count, m.support);
        assert_eq!(m.tp + m.fp + m.fn_count + m.tn, report.sample_count);
        assert!((0.0..=1.0).contains(&m.precision));
        assert!((0.0..=1.0).contains(&m.recall));
        assert!((0.0..=1.0).contains(&m.f1));
        assert!((0.0..=1.0).contains(&m.false_positive_rate));
    }

    // Both classifier and legacy_is_soft_404 evaluated on exact same frozen holdout rows
    assert_eq!(
        report.binary_classifier.support_positive + report.binary_classifier.support_negative,
        report.sample_count
    );
    assert_eq!(
        report.binary_legacy_baseline.support_positive
            + report.binary_legacy_baseline.support_negative,
        report.sample_count
    );
    assert_eq!(
        report.binary_classifier.support_positive,
        report.binary_legacy_baseline.support_positive
    );
    assert_eq!(
        report.binary_classifier.support_negative,
        report.binary_legacy_baseline.support_negative
    );

    for (row, pred) in holdout_rows.iter().zip(report.predictions.iter()) {
        assert_eq!(pred.url, row.url);
        assert_eq!(pred.actual, row.label);
        let f = row.features.as_ref().unwrap();
        assert_eq!(pred.legacy_hit, legacy_is_soft_404(f));
    }

    // Calibration metrics invariants
    assert_eq!(report.calibration.sample_count, report.sample_count);
    assert!((0.0..=1.0).contains(&report.calibration.brier_score));
    assert!((0.0..=1.0).contains(&report.calibration.ece));
    assert_eq!(report.calibration.bins.len(), 10);
    let bin_total: usize = report.calibration.bins.iter().map(|b| b.count).sum();
    assert_eq!(bin_total, report.sample_count);

    // Uncalibrated evaluation mode also works cleanly
    let uncal = evaluate_corpus(
        &corpus,
        &EvalOptions {
            split: Split::Holdout,
            calibrate: false,
            commit: Some("eval-uncal".to_string()),
            ece_bins: 10,
        },
    )
    .unwrap();
    assert_eq!(uncal.calibration_params.scale_a, 1.0);
    assert_eq!(uncal.calibration_params.bias_b, 0.0);
    assert_eq!(uncal.sample_count, report.sample_count);
}

#[test]
fn manifest_covers_synthetic_regression_archetypes_and_passes_release_gate() {
    let corpus = load_fixture_manifest();

    let has_spa_shell = corpus.rows.iter().any(|r| {
        let f = r.features.as_ref().unwrap();
        r.label == Soft404Label::Miss && f.script_count > 5 && f.body_len < 1000
    });
    let has_branded_soft_404 = corpus.rows.iter().any(|r| {
        r.label == Soft404Label::Hit
            && r.status == Some(200)
            && r.features.as_ref().is_some_and(|f| f.link_count >= 15)
    });
    let has_auth_wall = corpus.rows.iter().any(|r| {
        r.label == Soft404Label::Miss
            && r.features.as_ref().is_some_and(|f| f.form_count >= 1)
            && r.fixture_body
                .as_deref()
                .is_some_and(|b| b.to_ascii_lowercase().contains("password"))
    });
    let has_redirect = corpus.rows.iter().any(|r| !r.redirect_chain.is_empty());
    let has_short_genuine = corpus.rows.iter().any(|r| {
        r.label == Soft404Label::Miss && r.features.as_ref().is_some_and(|f| f.body_len < 300)
    });
    let has_path_echo_miss = corpus.rows.iter().any(|r| {
        r.label == Soft404Label::Miss
            && r.features
                .as_ref()
                .is_some_and(|f| f.requested_path_echo && f.body_error_hits > 0)
    });
    let has_path_echo_inconclusive = corpus.rows.iter().any(|r| {
        r.label == Soft404Label::Inconclusive
            && r.features
                .as_ref()
                .is_some_and(|f| f.requested_path_echo && f.title_error_hits > 0)
    });
    let has_genuine_404 = corpus
        .rows
        .iter()
        .any(|r| r.label == Soft404Label::Hit && r.status == Some(404));

    assert!(has_spa_shell, "manifest must cover SPA shells");
    assert!(
        has_branded_soft_404,
        "manifest must cover branded 200-OK soft-404s"
    );
    assert!(has_auth_wall, "manifest must cover authentication walls");
    assert!(has_redirect, "manifest must cover redirect chains");
    assert!(
        has_short_genuine,
        "manifest must cover short genuine responses"
    );
    assert!(
        has_path_echo_miss && has_path_echo_inconclusive,
        "manifest must cover path-echo pages (both miss and conflicting inconclusive)"
    );
    assert!(
        has_genuine_404,
        "manifest must cover genuine HTTP 404 pages"
    );

    // Verify all 3 splits and all 4 canonical labels are represented
    let labels_present: BTreeSet<Soft404Label> = corpus.rows.iter().map(|r| r.label).collect();
    assert_eq!(labels_present.len(), 4);

    let report = evaluate_corpus(
        &corpus,
        &EvalOptions {
            split: Split::Holdout,
            calibrate: true,
            commit: Some("release-gate".to_string()),
            ece_bins: 10,
        },
    )
    .unwrap();

    // Regression check on individual holdout archetypes: genuine Miss rows must not be suppressed as Hit
    for pred in &report.predictions {
        if pred.actual == Soft404Label::Miss {
            assert_ne!(
                pred.predicted,
                Soft404Label::Hit,
                "genuine content `{}` must not be misclassified as soft-404 Hit (p={:.3})",
                pred.url,
                pred.probability
            );
        }
        if pred.actual == Soft404Label::Hit {
            assert_eq!(
                pred.predicted,
                Soft404Label::Hit,
                "soft-404 `{}` must be caught as Hit (p={:.3})",
                pred.url,
                pred.probability
            );
        }
    }

    // Agreed release-gate bounds on frozen holdout
    let clf = &report.binary_classifier;
    let base = &report.binary_legacy_baseline;
    assert!(
        clf.f1 >= 0.80,
        "holdout binary Hit F1 {:.4} fell below release gate 0.80",
        clf.f1
    );
    assert!(
        clf.precision >= 0.70,
        "holdout binary Hit precision {:.4} fell below release gate 0.70",
        clf.precision
    );
    assert!(
        clf.false_positive_rate <= 0.25,
        "holdout binary Hit FPR {:.4} exceeded release gate 0.25",
        clf.false_positive_rate
    );

    // Classifier must beat or match legacy heuristic baseline across F1, precision, and FPR
    assert!(
        clf.f1 >= base.f1,
        "classifier F1 ({:.4}) must meet or beat legacy baseline F1 ({:.4})",
        clf.f1,
        base.f1
    );
    assert!(
        clf.precision >= base.precision,
        "classifier precision ({:.4}) must meet or beat legacy baseline precision ({:.4})",
        clf.precision,
        base.precision
    );
    assert!(
        clf.false_positive_rate <= base.false_positive_rate,
        "classifier FPR ({:.4}) must be <= legacy baseline FPR ({:.4})",
        clf.false_positive_rate,
        base.false_positive_rate
    );
}
