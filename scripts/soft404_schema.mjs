/**
 * Soft-404 dataset schema v1.0, label normalization, and feature/classifier
 * parity module (`crates/core/src/soft404.rs`).
 *
 * Zero external dependencies — uses Node.js built-ins only.
 */

export const SCHEMA_VERSION = "1.0";
export const FEATURE_VERSION = "1.0";

export const CANONICAL_LABELS = Object.freeze([
  "hit",
  "miss",
  "partial",
  "inconclusive",
]);

export const ERROR_KINDS = Object.freeze([
  "timeout",
  "oversized",
  "redirect_limit",
  "network",
]);

export const VALID_SPLITS = Object.freeze(["train", "val", "holdout"]);

/**
 * Exact 12 error keywords from `crates/core/src/soft404.rs`.
 */
export const ERROR_KEYWORDS = Object.freeze([
  "not found",
  "404",
  "page cannot be found",
  "cannot be found",
  "does not exist",
  "couldn't find",
  "could not find",
  "nothing here",
  "no results found",
  "page you requested",
  "oops",
  "went wrong",
]);

const CANONICAL_SET = new Set(CANONICAL_LABELS);
const ERROR_KIND_SET = new Set(ERROR_KINDS);
const SPLIT_SET = new Set(VALID_SPLITS);

function toAsciiLower(str) {
  return str.replace(/[A-Z]/g, (c) => c.toLowerCase());
}

function countSubstring(haystack, needle) {
  if (!needle) return 0;
  let count = 0;
  let idx = 0;
  while (true) {
    const found = haystack.indexOf(needle, idx);
    if (found === -1) break;
    count++;
    idx = found + needle.length;
  }
  return count;
}

/**
 * Normalize legacy or canonical soft-404 labels into the closed canonical
 * vocabulary: `"hit" | "miss" | "partial" | "inconclusive"`.
 *
 * - `"hit (true 404)"` -> `"inconclusive"` (HTTP 404 status alone is not a soft-404)
 * - `"candidate*"` -> `"inconclusive"`
 * - `"other*"` -> `"inconclusive"`
 * - Exact canonical labels pass through after trim + lowercase.
 * - Unrecognized or non-string values throw an Error.
 */
export function normalizeLabel(raw) {
  if (typeof raw !== "string") {
    throw new Error(`Invalid soft-404 label: expected string, got ${typeof raw}`);
  }
  const normalized = raw.trim().toLowerCase();
  if (normalized.length === 0) {
    throw new Error("Invalid soft-404 label: empty string");
  }
  if (CANONICAL_SET.has(normalized)) {
    return normalized;
  }
  if (
    normalized === "hit (true 404)" ||
    normalized.startsWith("candidate") ||
    normalized.startsWith("other")
  ) {
    return "inconclusive";
  }
  throw new Error(
    `Unrecognized soft-404 label ${JSON.stringify(raw)}; expected one of ${CANONICAL_LABELS.join(", ")}`,
  );
}

/**
 * Extract page features with exact parity to
 * `crates/core/src/soft404.rs::extract_features`.
 */
export function extractFeatures(body, requestedPath = null) {
  if (typeof body !== "string") {
    throw new TypeError(`extractFeatures expects string body, got ${typeof body}`);
  }

  const lower = toAsciiLower(body);
  const body_len = Buffer.byteLength(body, "utf8");
  const link_count =
    countSubstring(lower, "<a ") + countSubstring(lower, "<a\n");
  const form_count = countSubstring(lower, "<form");
  const script_count = countSubstring(lower, "<script");

  let word_count = 0;
  const tokens = body.split(/[\s<>\/"]+/);
  for (let i = 0; i < tokens.length; i++) {
    if (Buffer.byteLength(tokens[i], "utf8") > 1) {
      word_count++;
    }
  }

  let title = "";
  const titleIdx = lower.indexOf("<title");
  if (titleIdx !== -1) {
    const rest = lower.slice(titleIdx);
    const gtIdx = rest.indexOf(">");
    const openEnd = gtIdx === -1 ? 0 : gtIdx;
    const closeRel = rest.indexOf("</title>", openEnd);
    if (closeRel !== -1) {
      title = rest.slice(openEnd + 1, closeRel);
    }
  }

  let title_error_hits = 0;
  let body_error_hits = 0;
  for (let i = 0; i < ERROR_KEYWORDS.length; i++) {
    const kw = ERROR_KEYWORDS[i];
    if (title.includes(kw)) title_error_hits++;
    if (lower.includes(kw)) body_error_hits++;
  }

  let requested_path_echo = false;
  if (typeof requestedPath === "string" && requestedPath.length > 0) {
    const parts = requestedPath.split("/");
    let lastSeg = "";
    for (let i = parts.length - 1; i >= 0; i--) {
      if (parts[i].length > 0) {
        lastSeg = parts[i];
        break;
      }
    }
    if (Buffer.byteLength(lastSeg, "utf8") > 3) {
      requested_path_echo = lower.includes(toAsciiLower(lastSeg));
    }
  }

  return {
    body_len,
    word_count,
    link_count,
    form_count,
    script_count,
    title_error_hits,
    body_error_hits,
    requested_path_echo,
  };
}

/**
 * Classify extracted features with exact parity to
 * `crates/core/src/soft404.rs::classify`.
 */
export function classifyFeatures(f) {
  if (!f || typeof f !== "object") {
    throw new TypeError("classifyFeatures expects a features object");
  }

  let z = -1.5;
  const reasons = [];

  if (f.body_len < 800) {
    z += 1.2;
    reasons.push("tiny body");
  } else if (f.body_len < 2500) {
    z += 0.4;
    reasons.push("small body");
  } else if (f.body_len > 5000) {
    z -= 1.5;
    reasons.push("large body");
  }

  if (f.word_count < 100) {
    z += 0.8;
    reasons.push("few words");
  } else if (f.word_count > 300) {
    z -= 1.0;
    reasons.push("rich text");
  }

  if (f.title_error_hits > 0) {
    z += 1.8;
    reasons.push("error keywords in title");
  }
  if (f.body_error_hits > 0) {
    z += Math.min(0.8, f.body_error_hits * 0.5);
    reasons.push("error keywords in body");
  }

  if (f.word_count < 15 && f.body_error_hits > 0) {
    z += 1.5;
    reasons.push("nothing but an error blurb");
  }

  if (f.link_count >= 15 && f.word_count < 150) {
    z += 0.8;
    reasons.push("link-heavy, text-light");
  }

  if (f.form_count >= 1 && f.body_len < 1500) {
    z += 0.3;
    reasons.push("form on small page");
  }

  if (f.script_count > 5) {
    z -= 0.4;
    reasons.push("script-heavy page");
  }

  if (f.requested_path_echo) {
    z -= 1.8;
    reasons.push("requested path echoed");
  }

  const probability = 1.0 / (1.0 + Math.exp(-z));
  const conflicting = Boolean(f.requested_path_echo) && f.title_error_hits > 0;

  let label;
  if (conflicting && probability >= 0.35 && probability < 0.65) {
    label = "inconclusive";
  } else if (probability >= 0.85) {
    label = "hit";
  } else if (probability >= 0.45) {
    label = "partial";
  } else {
    label = "miss";
  }

  return { probability, label, reasons };
}

export function classifyBody(body, requestedPath = null) {
  return classifyFeatures(extractFeatures(body, requestedPath));
}

function isPlainObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function assertNonEmptyString(val, field) {
  if (typeof val !== "string" || val.trim().length === 0) {
    throw new Error(`Invalid ${field}: expected non-empty string`);
  }
}

function assertNonNegInt(val, field) {
  if (!Number.isInteger(val) || val < 0) {
    throw new Error(`Invalid ${field}: expected non-negative integer, got ${JSON.stringify(val)}`);
  }
}

function assertNullableHttpStatus(val, field) {
  if (val === null) return;
  if (!Number.isInteger(val) || val < 100 || val > 599) {
    throw new Error(`Invalid ${field}: expected HTTP status 100..599 or null, got ${JSON.stringify(val)}`);
  }
}

function assertTimestamp(val, field) {
  assertNonEmptyString(val, field);
  if (Number.isNaN(Date.parse(val))) {
    throw new Error(`Invalid ${field}: invalid timestamp ${JSON.stringify(val)}`);
  }
}

function validateFeatures(features, prefix) {
  if (!isPlainObject(features)) {
    throw new Error(`Invalid ${prefix}: expected object or null`);
  }
  const intFields = [
    "body_len",
    "word_count",
    "link_count",
    "form_count",
    "script_count",
    "title_error_hits",
    "body_error_hits",
  ];
  for (const key of intFields) {
    assertNonNegInt(features[key], `${prefix}.${key}`);
  }
  if (typeof features.requested_path_echo !== "boolean") {
    throw new Error(`Invalid ${prefix}.requested_path_echo: expected boolean`);
  }
}

/**
 * Validate a single Soft404DatasetRow against schema v1.0.
 * Throws a descriptive Error if malformed; returns `true` when valid.
 */
export function validateDatasetRow(row, context = "row") {
  if (!isPlainObject(row)) {
    throw new Error(`Invalid ${context}: expected object`);
  }
  if (row.schema_version !== SCHEMA_VERSION) {
    throw new Error(
      `Invalid ${context}.schema_version: expected ${JSON.stringify(SCHEMA_VERSION)}, got ${JSON.stringify(row.schema_version)}`,
    );
  }
  assertNonEmptyString(row.collector_version, `${context}.collector_version`);
  assertNonEmptyString(row.target, `${context}.target`);
  assertNonEmptyString(row.url, `${context}.url`);
  if (typeof row.path !== "string" || row.path.length === 0) {
    throw new Error(`Invalid ${context}.path: expected non-empty string`);
  }
  assertTimestamp(row.timestamp, `${context}.timestamp`);
  assertNullableHttpStatus(row.status, `${context}.status`);

  if (row.content_length !== null) {
    assertNonNegInt(row.content_length, `${context}.content_length`);
  }

  if (!Array.isArray(row.redirect_chain)) {
    throw new Error(`Invalid ${context}.redirect_chain: expected array`);
  }
  for (let i = 0; i < row.redirect_chain.length; i++) {
    const hop = row.redirect_chain[i];
    if (!isPlainObject(hop)) {
      throw new Error(`Invalid ${context}.redirect_chain[${i}]: expected object`);
    }
    assertNonEmptyString(hop.url, `${context}.redirect_chain[${i}].url`);
    assertNullableHttpStatus(hop.status, `${context}.redirect_chain[${i}].status`);
    if (hop.status === null) {
      throw new Error(`Invalid ${context}.redirect_chain[${i}].status: expected HTTP status integer`);
    }
  }

  if (typeof row.label !== "string" || !CANONICAL_SET.has(row.label)) {
    throw new Error(
      `Invalid ${context}.label: expected one of ${CANONICAL_LABELS.join(", ")}, got ${JSON.stringify(row.label)}`,
    );
  }
  if (typeof row.needs_review !== "boolean") {
    throw new Error(`Invalid ${context}.needs_review: expected boolean`);
  }

  if (!isPlainObject(row.raw_observation)) {
    throw new Error(`Invalid ${context}.raw_observation: expected object`);
  }
  const obs = row.raw_observation;
  assertNullableHttpStatus(obs.http_status, `${context}.raw_observation.http_status`);
  if (obs.content_type !== null && typeof obs.content_type !== "string") {
    throw new Error(`Invalid ${context}.raw_observation.content_type: expected string or null`);
  }
  assertNonNegInt(obs.body_bytes, `${context}.raw_observation.body_bytes`);
  if (typeof obs.body_truncated !== "boolean") {
    throw new Error(`Invalid ${context}.raw_observation.body_truncated: expected boolean`);
  }
  if (obs.error !== null && typeof obs.error !== "string") {
    throw new Error(`Invalid ${context}.raw_observation.error: expected string or null`);
  }
  if (
    obs.error_kind !== null &&
    (typeof obs.error_kind !== "string" || !ERROR_KIND_SET.has(obs.error_kind))
  ) {
    throw new Error(
      `Invalid ${context}.raw_observation.error_kind: expected null or one of ${ERROR_KINDS.join(", ")}, got ${JSON.stringify(obs.error_kind)}`,
    );
  }

  if ((obs.error_kind !== null || obs.body_truncated) && row.label !== "inconclusive") {
    throw new Error(
      `Invalid ${context}.label: failed or truncated observations must be labeled "inconclusive", got ${JSON.stringify(row.label)}`,
    );
  }

  if (row.features !== null) {
    validateFeatures(row.features, `${context}.features`);
  }

  if (row.suggested_label !== undefined && row.suggested_label !== null) {
    if (typeof row.suggested_label !== "string" || !CANONICAL_SET.has(row.suggested_label)) {
      throw new Error(
        `Invalid ${context}.suggested_label: expected canonical label or null, got ${JSON.stringify(row.suggested_label)}`,
      );
    }
  }
  if (row.suggested_probability !== undefined && row.suggested_probability !== null) {
    if (
      typeof row.suggested_probability !== "number" ||
      !Number.isFinite(row.suggested_probability) ||
      row.suggested_probability < 0 ||
      row.suggested_probability > 1
    ) {
      throw new Error(
        `Invalid ${context}.suggested_probability: expected number in [0, 1] or null`,
      );
    }
  }

  // Optional #44 evaluation metadata checks when present
  if (row.source_domain !== undefined) {
    assertNonEmptyString(row.source_domain, `${context}.source_domain`);
  }
  if (row.split !== undefined) {
    if (typeof row.split !== "string" || !SPLIT_SET.has(row.split)) {
      throw new Error(
        `Invalid ${context}.split: expected one of ${VALID_SPLITS.join(", ")}`,
      );
    }
  }
  if (row.capture_date !== undefined) {
    if (typeof row.capture_date !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(row.capture_date)) {
      throw new Error(`Invalid ${context}.capture_date: expected YYYY-MM-DD`);
    }
  }
  if (row.content_hash !== undefined) {
    if (
      typeof row.content_hash !== "string" ||
      !/^sha256:[0-9a-f]{64}$/i.test(row.content_hash)
    ) {
      throw new Error(`Invalid ${context}.content_hash: expected sha256:<64 hex chars>`);
    }
  }
  if (row.feature_version !== undefined && row.feature_version !== FEATURE_VERSION) {
    throw new Error(
      `Invalid ${context}.feature_version: expected ${JSON.stringify(FEATURE_VERSION)}`,
    );
  }
  if (row.reviewer !== undefined) {
    assertNonEmptyString(row.reviewer, `${context}.reviewer`);
  }
  if (row.label_rationale !== undefined) {
    assertNonEmptyString(row.label_rationale, `${context}.label_rationale`);
  }
  if (row.fixture_body !== undefined && typeof row.fixture_body !== "string") {
    throw new Error(`Invalid ${context}.fixture_body: expected string`);
  }

  return true;
}

/**
 * Validate a top-level soft-404 dataset corpus against schema v1.0.
 * Throws a descriptive Error if malformed; returns `true` when valid.
 */
export function validateDatasetCorpus(corpus) {
  if (!isPlainObject(corpus)) {
    throw new Error("Invalid corpus: expected object");
  }
  if (corpus.schema_version !== SCHEMA_VERSION) {
    throw new Error(
      `Invalid corpus.schema_version: expected ${JSON.stringify(SCHEMA_VERSION)}, got ${JSON.stringify(corpus.schema_version)}`,
    );
  }
  assertNonEmptyString(corpus.collector_version, "corpus.collector_version");
  assertTimestamp(corpus.generated_at, "corpus.generated_at");
  assertNonEmptyString(corpus.target, "corpus.target");

  if (!isPlainObject(corpus.config)) {
    throw new Error("Invalid corpus.config: expected object");
  }
  const cfg = corpus.config;
  assertNonNegInt(cfg.paths_requested, "corpus.config.paths_requested");
  assertNonNegInt(cfg.concurrency, "corpus.config.concurrency");
  if (cfg.concurrency < 1) {
    throw new Error("Invalid corpus.config.concurrency: expected >= 1");
  }
  if (typeof cfg.rate_limit_rps !== "number" || !Number.isFinite(cfg.rate_limit_rps) || cfg.rate_limit_rps < 0) {
    throw new Error("Invalid corpus.config.rate_limit_rps: expected finite number >= 0");
  }
  assertNonNegInt(cfg.timeout_ms, "corpus.config.timeout_ms");
  if (cfg.timeout_ms < 1) {
    throw new Error("Invalid corpus.config.timeout_ms: expected >= 1");
  }
  assertNonNegInt(cfg.max_bytes, "corpus.config.max_bytes");
  if (cfg.max_bytes < 1) {
    throw new Error("Invalid corpus.config.max_bytes: expected >= 1");
  }
  assertNonNegInt(cfg.max_redirects, "corpus.config.max_redirects");
  assertNonNegInt(cfg.budget, "corpus.config.budget");

  if (!isPlainObject(corpus.counts)) {
    throw new Error("Invalid corpus.counts: expected object");
  }
  assertNonNegInt(corpus.counts.attempted, "corpus.counts.attempted");
  assertNonNegInt(corpus.counts.completed, "corpus.counts.completed");
  assertNonNegInt(corpus.counts.skipped, "corpus.counts.skipped");
  assertNonNegInt(corpus.counts.failed, "corpus.counts.failed");

  if (!Array.isArray(corpus.rows)) {
    throw new Error("Invalid corpus.rows: expected array");
  }
  for (let i = 0; i < corpus.rows.length; i++) {
    validateDatasetRow(corpus.rows[i], `corpus.rows[${i}]`);
  }

  return true;
}
