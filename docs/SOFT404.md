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
