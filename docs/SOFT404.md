# Soft-404 Dataset Collection & Schema (`v1.0`)

This document describes the hardened soft-404 dataset collector (`scripts/soft404_dataset.mjs`) and shared schema/feature parity module (`scripts/soft404_schema.mjs`), aligned with `crates/core/src/soft404.rs`.

---

## 1. Authorized Use Policy

`scripts/soft404_dataset.mjs` performs active HTTP probing against a target origin.
- **Authorized targets only:** Run the collector **only** against systems you own, local test fixtures, or environments for which you hold explicit written authorization.
- **No unapproved crawling:** Never point the collector at third-party internet hosts without authorization.
- **No sensitive payloads in tracked fixtures:** Reviewed datasets stored in git (`fixtures/soft404/`) must never contain real customer data, credentials, cookies, or secrets.

---

## 2. Collector Safety Limits & Defaults

Every request issued by `scripts/soft404_dataset.mjs` is bounded across body size, latency, redirects, concurrency, request rate, and total budget:

| Flag / Option | Default | Bounds / Behavior |
| --- | --- | --- |
| `--target <url>` | *(required)* | `http://` or `https://` base URL. |
| `--paths <n>` | `200` | Number of candidate paths (`DISCOVERY_PATHS` + `/not-real-<n>-xyzzy`). |
| `--concurrency <n>` | `2` | Per-host concurrent HTTP requests, bounded `1..=8`. |
| `--rate-limit <rps>` | `5` | Maximum requests per second per host. |
| `--min-delay-ms <ms>` | `200` | Minimum pacing delay (ms) between request starts per host. |
| `--timeout-ms <ms>` | `8000` | End-to-end `AbortSignal` timeout covering headers, redirects, and full streaming body read. |
| `--max-bytes <bytes>` | `524288` (512 KiB) | Response body cap. Bodies **strictly** exceeding `maxBytes` (`Content-Length > maxBytes` or streamed bytes `> maxBytes`) are cancelled/truncated (`error_kind: "oversized"`, `body_truncated: true`). Exact `maxBytes` responses succeed normally. |
| `--max-redirects <n>` | `3` | Manual redirect handling (`redirect: "manual"`). Records `redirect_chain` and stops on loops or when `maxRedirects` is exceeded (`error_kind: "redirect_limit"`). |
| `--budget <n>` | `paths * (maxRedirects + 1)` | Total HTTP request budget across initial probes and redirect hops. Remaining paths after budget exhaustion are counted under `counts.skipped`. |
| `--format <json\|jsonl>` | `json` | Output format (`json` full corpus object, or `jsonl` one row per line). |
| `--out <file>` | stdout | Writes formatted output to `<file>`. Summary counts always print to `stderr`. |

---

## 3. Canonical Labels & Normalization

The classifier and dataset schema share a closed lowercase canonical label enum (`CANONICAL_LABELS`):

- **`"hit"`** — High-confidence soft-404 (noise; suppress/skip in discovery).
- **`"miss"`** — Genuine content page (trustworthy finding/endpoint).
- **`"partial"`** — Ambiguous soft-404 signal (demote or review).
- **`"inconclusive"`** — Conflicting signals, unreviewed live capture, non-2xx HTTP response, or collection/network/timeout/oversized/redirect failure. **Never** treated as a negative (`"miss"`) training example.

### Label Normalization & Capture Rules
- `normalizeLabel(raw)` in `scripts/soft404_schema.mjs`:
  - Accepts canonical `"hit"`, `"miss"`, `"partial"`, `"inconclusive"` (trimmed, lowercased).
  - Maps legacy collector labels `"hit (true 404)"`, `"candidate*"`, and `"other*"` to `"inconclusive"` because HTTP status codes alone never prove a soft-404 `hit` or `miss`.
  - Throws an `Error` on unrecognized labels.
- Live capture rules (`scripts/soft404_dataset.mjs`):
  - **Errors & truncated bodies** (`timeout`, `network`, `redirect_limit`, `oversized`): `label = "inconclusive"`, `needs_review = true`, `features = null`.
  - **Non-2xx readable responses** (`404`, `410`, `3xx` without `Location`, `5xx`): `label = "inconclusive"`, `needs_review = true`, `features` extracted, `suggested_label = null`.
  - **`2xx` full bounded responses**: `features` extracted, `suggested_label` and `suggested_probability` populated from `classifyFeatures(features)`, and `label = "inconclusive"`, `needs_review = true` pending human review.
  - **Cross-origin redirects** are refused before following them; only the explicitly supplied target origin is probed.

---

## 4. Schema `1.0` & Feature Parity

### Top-Level Corpus (`json` format)
```json
{
  "schema_version": "1.0",
  "collector_version": "2.0.0",
  "generated_at": "2026-12-03T10:30:00.000Z",
  "target": "http://127.0.0.1:8080",
  "config": {
    "paths_requested": 200,
    "concurrency": 2,
    "rate_limit_rps": 5,
    "min_delay_ms": 200,
    "timeout_ms": 8000,
    "max_bytes": 524288,
    "max_redirects": 3,
    "budget": 800
  },
  "counts": {
    "attempted": 200,
    "completed": 196,
    "skipped": 0,
    "failed": 4
  },
  "rows": []
}
```

### Per-Row Fields (`Soft404DatasetRow`)
- `schema_version`: `"1.0"`
- `collector_version`: `string`
- `target`: `string`
- `url`: `string` (initial requested URL)
- `path`: `string`
- `timestamp`: RFC 3339 UTC string
- `status`: `number | null`
- `content_length`: `number | null` (declared HTTP `Content-Length` header integer, or `null` if absent/invalid)
- `redirect_chain`: `Array<{ url: string, status: number }>`
- `label`: `"hit" | "miss" | "partial" | "inconclusive"`
- `needs_review`: `boolean`
- `suggested_label`: `"hit" | "miss" | "partial" | "inconclusive" | null`
- `suggested_probability`: `number | null`
- `raw_observation`: `{ http_status, content_type, body_bytes, body_truncated, error, error_kind }` where `error_kind` is `"timeout" | "oversized" | "redirect_limit" | "network" | null`
- `features`: `Soft404Features | null` (`body_len`, `word_count`, `link_count`, `form_count`, `script_count`, `title_error_hits`, `body_error_hits`, `requested_path_echo`)

Feature extraction (`extractFeatures`) and logistic scoring (`classifyFeatures`) in `scripts/soft404_schema.mjs` mirror `crates/core/src/soft404.rs` (UTF-8 byte lengths, ASCII-only lowercasing, identical 12 `ERROR_KEYWORDS`, and identical weights/thresholds). Rows and corpora are validated with `validateDatasetRow` / `validateDatasetCorpus`.

---

## 5. Reproducible Example Commands

Inspect CLI flags and safety defaults:
```bash
node scripts/soft404_dataset.mjs --help
```

Collect a bounded JSON corpus from an authorized local lab target:
```bash
node scripts/soft404_dataset.mjs \
  --target http://127.0.0.1:8080 \
  --paths 50 \
  --concurrency 2 \
  --rate-limit 5 \
  --timeout-ms 5000 \
  --max-bytes 524288 \
  --max-redirects 3 \
  --format json \
  --out /tmp/soft404_corpus.json
```

Collect as JSONL (one row per line):
```bash
node scripts/soft404_dataset.mjs \
  --target http://127.0.0.1:8080 \
  --paths 50 \
  --format jsonl \
  --out /tmp/soft404_corpus.jsonl
```

---

## 6. Holdout Evaluation Protocol (`#44`)

`crates/core/src/soft404_eval.rs` and `secuscan soft404-eval` implement deterministic, leakage-free evaluation against `#43`'s `schema_version: "1.0"` manifests.

### Tracked Manifest (`fixtures/soft404/manifest.json`)
- Stored under `fixtures/soft404/manifest.json` (git-tracked, **never** under gitignored `data/`).
- Contains only synthetic, manually reviewed fixtures with zero real secrets, cookies, or customer data.
- Every row includes `#43` provenance + `#44` evaluation metadata:
  - `source_domain` (bare host/domain)
  - `split` (`"train"`, `"val"`, or `"holdout"`)
  - `capture_date` (`YYYY-MM-DD`)
  - `content_hash` (`sha256:<hex>` matching `fixture_body`)
  - `feature_version` (`"1.0"`)
  - `reviewer` and `label_rationale`
  - `fixture_body` + precomputed `features` (verified for exact parity with `secuscan_core::soft404::extract_features`).

---

## 7. Manual Labeling Guidance

When reviewing rows for `fixtures/soft404/manifest.json` (`needs_review: false`):

| Label | Definition | Positive Examples | Negative / Counter-Examples |
| --- | --- | --- | --- |
| **`hit`** | High-confidence missing/error page (noise; suppress during discovery). | Branded 200-OK error pages, default nginx/Apache/WordPress 404 templates, minimal `"404 Not Found"` bodies, redirects landing on a 404 template, reviewed genuine HTTP 404 templates. | Auth walls, SPA root shells, search results echoing the requested path. |
| **`miss`** | Genuine application or content endpoint (keep finding). | Full documentation/news articles, SPA shells (`<div id="root">` + script bundles), login walls (`<form>` + sign-in prompt), short JSON status/health endpoints, redirects to canonical landing/login pages, search pages echoing the queried segment. | Thin error blurbs with no content or echoed query. |
| **`partial`** | Ambiguous signal requiring caution (demote to `Info` in discovery). | Sparse empty category/tag/upcoming-release pages, generic `"something went wrong"` widget notices without an explicit 404 title. | Clear 404 error pages (`hit`) or substantive content (`miss`). |
| **`inconclusive`** | Conflicting strong signals or collection failure (never treated as `miss`). | Pages whose `<title>` contains an error keyword while the body echoes the requested path with real item matches; any row with `error_kind != null` or `body_truncated: true`. | Unambiguous `hit` or `miss` pages. |

Ambiguous rows require manual review (`label_rationale` documenting the tie-breaker) before setting `needs_review: false`.

---

## 8. Domain-Disjoint Split Rules

To prevent template memorization and domain leakage across splits:
1. `source_domain` is normalized to a registrable domain (lowercased ASCII, stripped port and trailing dot, collapsed via eTLD+1).
2. `validate_domain_disjointness` programmatically enforces **zero domain overlap** across `train`, `val`, and `holdout` — including parent/subdomain hierarchies (for example, `api.example.com` in `train` and `example.com` or `www.example.com` in `holdout` is rejected with `DomainOverlap`).
3. `holdout` is frozen and **never** inspected by calibration or threshold selection (`fit_calibration_strict` raises `SplitLeakage` if any non-`val` row is passed).

---

## 9. Validation-Only Calibration & Threshold Selection

- **Calibration method (`platt_val_only`):** Fits two Platt logit-scaling parameters `(scale_a, bias_b)` on `Split::Val` rows (`Hit = 1.0`, `Miss = 0.0`) via 600 steps of deterministic L2-regularized gradient descent (`lr = 0.05`, `reg = 0.05` around identity `(1.0, 0.0)`), mapping raw linear logit `z` from `score_features` to `p_cal = sigmoid(scale_a * z + bias_b)`.
- **Threshold selection:** Searches `hit_threshold in [0.55..0.90]` and `partial_threshold in [0.30..0.55]` (`partial_threshold <= hit_threshold - 0.15`) on `Split::Val` to maximize `0.65 * binary_hit_f1 + 0.35 * four_class_accuracy` (tie-breaking toward default `0.85 / 0.45`).
- **Calibration metrics:** Reports Brier score and 10-bin Expected Calibration Error (`ece`) on the evaluated split for `hit` vs non-`hit`.
- Pass `--no-calibrate` to evaluate uncalibrated default weights (`scale_a = 1.0, bias_b = 0.0, hit_threshold = 0.85, partial_threshold = 0.45`) for direct comparison.

---

## 10. Baseline Comparison & Reproducible CLI Gate

`soft404-eval` evaluates both the logistic classifier and the deterministic legacy baseline (`secuscan_core::soft404::legacy_is_soft_404`: `body_len < 4096 && (title_error_hits > 0 || body_error_hits > 0)`) on the exact same frozen `holdout` rows.

Reproduce the holdout JSON report locally or in CI:
```bash
cargo run -q -p secuscan-cli --locked -- soft404-eval --dataset fixtures/soft404/manifest.json
```

Export deterministic JSON + CSV artifacts and enforce explicit binary Hit release-gate bounds:
```bash
cargo run -q -p secuscan-cli --locked -- soft404-eval \
  --dataset fixtures/soft404/manifest.json \
  --split holdout \
  --format csv \
  --out-json /tmp/soft404_holdout_report.json \
  --out-csv /tmp/soft404_holdout_report.csv \
  --min-hit-f1 0.80 \
  --min-hit-precision 0.70 \
  --max-hit-fpr 0.25
```

Run the Rust evaluation & regression test suite:
```bash
cargo test -p secuscan-core --locked --test soft404_eval
```

The collector and shared Node schema regressions run in CI with:
```bash
node --test scripts/soft404_dataset.test.mjs scripts/db_scaling.test.mjs
```
