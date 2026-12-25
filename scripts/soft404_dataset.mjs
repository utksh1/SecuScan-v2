#!/usr/bin/env node
/**
 * Soft-404 labeled-corpus collector (Issue #43).
 *
 * Crawls an authorized TARGET for 404-shaped responses and known-content pages,
 * enforcing bounded response bodies, end-to-end request timeouts, manual
 * redirect limits, per-host concurrency, rate limiting, and total request
 * budgets. Emits schema v1.0 JSON or JSONL with canonical labels and
 * `crates/core/src/soft404.rs`-aligned feature extraction.
 *
 * Authorized use only — crawl only systems you own or have explicit permission
 * to assess.
 */
import { realpathSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  SCHEMA_VERSION,
  classifyFeatures,
  extractFeatures,
  validateDatasetCorpus,
} from "./soft404_schema.mjs";

export const COLLECTOR_VERSION = "2.0.0";
export const MAX_CONCURRENCY = 8;

export const DEFAULT_OPTIONS = Object.freeze({
  paths: 200,
  concurrency: 2,
  rateLimitRps: 5,
  minDelayMs: 200,
  timeoutMs: 8000,
  maxBytes: 524288,
  maxRedirects: 3,
  format: "json",
});

// Common discovery paths plus generated nonexistent paths for soft-404 probing.
export const DISCOVERY_PATHS = Object.freeze([
  "/.env",
  "/.git/config",
  "/phpinfo.php",
  "/admin",
  "/admin.php",
  "/login",
  "/backup",
  "/backups",
  "/config.php.bak",
  "/wp-admin/",
  "/administrator/",
  "/api",
  "/api/v1",
  "/debug",
  "/server-status",
  "/test",
  "/old",
  "/dev",
  "/dashboard",
  "/console",
  "/sql",
  "/db.sql",
  "/dump.sql",
  "/.DS_Store",
]);

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

export function buildCandidatePaths(count) {
  if (!Number.isInteger(count) || count < 1) {
    throw new Error(`paths count must be a positive integer, got ${JSON.stringify(count)}`);
  }
  const out = [];
  for (let i = 0; i < DISCOVERY_PATHS.length && out.length < count; i++) {
    out.push(DISCOVERY_PATHS[i]);
  }
  let idx = 0;
  while (out.length < count) {
    out.push(`/not-real-${idx}-xyzzy`);
    idx++;
  }
  return out;
}

function parseContentLength(headerVal) {
  if (headerVal === null || headerVal === undefined) return null;
  const trimmed = String(headerVal).trim();
  if (!/^\d+$/.test(trimmed)) return null;
  const n = Number(trimmed);
  return Number.isSafeInteger(n) && n >= 0 ? n : null;
}

function sleep(ms, signal) {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(signal.reason ?? new Error("Aborted"));
      return;
    }
    const onAbort = () => {
      clearTimeout(id);
      reject(signal.reason ?? new Error("Aborted"));
    };
    const id = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

class HostScheduler {
  constructor(concurrency, minIntervalMs) {
    this.concurrency = concurrency;
    this.minIntervalMs = minIntervalMs;
    this.hosts = new Map();
  }

  #getState(host) {
    let st = this.hosts.get(host);
    if (!st) {
      st = {
        active: 0,
        waiters: [],
        nextAllowedAt: 0,
        rateChain: Promise.resolve(),
      };
      this.hosts.set(host, st);
    }
    return st;
  }

  async acquirePermit(host, signal) {
    const st = this.#getState(host);
    if (st.active < this.concurrency) {
      st.active++;
      return;
    }
    await new Promise((resolve, reject) => {
      if (signal?.aborted) {
        reject(signal.reason ?? new Error("Aborted"));
        return;
      }
      const waiter = {
        resolve: () => {
          signal?.removeEventListener("abort", onAbort);
          resolve();
        },
        aborted: false,
      };
      const onAbort = () => {
        waiter.aborted = true;
        const idx = st.waiters.indexOf(waiter);
        if (idx !== -1) st.waiters.splice(idx, 1);
        reject(signal.reason ?? new Error("Aborted"));
      };
      signal?.addEventListener("abort", onAbort, { once: true });
      st.waiters.push(waiter);
    });
  }

  releasePermit(host) {
    const st = this.#getState(host);
    while (st.waiters.length > 0) {
      const next = st.waiters.shift();
      if (!next.aborted) {
        next.resolve();
        return;
      }
    }
    st.active = Math.max(0, st.active - 1);
  }

  async waitRateSlot(host, signal) {
    if (this.minIntervalMs <= 0) return;
    const st = this.#getState(host);
    const ticket = st.rateChain.then(async () => {
      if (signal?.aborted) {
        throw signal.reason ?? new Error("Aborted");
      }
      const now = Date.now();
      const waitMs = st.nextAllowedAt - now;
      if (waitMs > 0) {
        await sleep(waitMs, signal);
      }
      st.nextAllowedAt = Date.now() + this.minIntervalMs;
    });
    st.rateChain = ticket.catch(() => {});
    await ticket;
  }
}

async function readBoundedBody(res, maxBytes) {
  const declaredLength = parseContentLength(res.headers.get("content-length"));
  if (declaredLength !== null && declaredLength > maxBytes) {
    try {
      await res.body?.cancel();
    } catch {
      // ignore cancel errors
    }
    return {
      ok: false,
      body: null,
      bodyBytes: 0,
      truncated: true,
      errorKind: "oversized",
      error: `Declared Content-Length (${declaredLength}) exceeds max_bytes (${maxBytes})`,
    };
  }

  if (!res.body) {
    return {
      ok: true,
      body: "",
      bodyBytes: 0,
      truncated: false,
      errorKind: null,
      error: null,
    };
  }

  const reader = res.body.getReader();
  const chunks = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;

      if (totalBytes + value.byteLength > maxBytes) {
        const remaining = maxBytes - totalBytes;
        if (remaining > 0) {
          chunks.push(value.subarray(0, remaining));
          totalBytes += remaining;
        }
        try {
          await reader.cancel("max_bytes exceeded");
        } catch {
          // ignore cancel errors
        }
        return {
          ok: false,
          body: null,
          bodyBytes: totalBytes,
          truncated: true,
          errorKind: "oversized",
          error: `Response body exceeded max_bytes (${maxBytes})`,
        };
      }

      chunks.push(value);
      totalBytes += value.byteLength;
    }
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // ignore if stream already closed/released
    }
  }

  const combined = Buffer.concat(chunks, totalBytes);
  return {
    ok: true,
    body: combined.toString("utf8"),
    bodyBytes: totalBytes,
    truncated: false,
    errorKind: null,
    error: null,
  };
}

function normalizeOptions(raw = {}) {
  if (!raw || typeof raw !== "object") {
    throw new Error("Options must be an object");
  }
  if (typeof raw.target !== "string" || raw.target.trim().length === 0) {
    throw new Error("target URL is required");
  }
  let parsedTarget;
  try {
    parsedTarget = new URL(raw.target);
  } catch {
    throw new Error(`Invalid target URL: ${JSON.stringify(raw.target)}`);
  }
  if (parsedTarget.protocol !== "http:" && parsedTarget.protocol !== "https:") {
    throw new Error(`Unsupported target protocol ${parsedTarget.protocol}; expected http: or https:`);
  }
  const target = parsedTarget.toString().replace(/\/$/, "");

  let pathList;
  if (Array.isArray(raw.paths)) {
    if (raw.paths.length === 0) {
      throw new Error("paths array must not be empty");
    }
    pathList = raw.paths.map((p) => {
      if (typeof p !== "string" || p.length === 0) {
        throw new Error("Each path in paths array must be a non-empty string");
      }
      return p.startsWith("/") ? p : `/${p}`;
    });
  } else {
    const pathCount = raw.paths ?? DEFAULT_OPTIONS.paths;
    pathList = buildCandidatePaths(pathCount);
  }

  const rawConcurrency = raw.concurrency ?? DEFAULT_OPTIONS.concurrency;
  if (!Number.isInteger(rawConcurrency) || rawConcurrency < 1) {
    throw new Error(`concurrency must be a positive integer (1..=${MAX_CONCURRENCY}), got ${JSON.stringify(rawConcurrency)}`);
  }
  const concurrency = Math.min(MAX_CONCURRENCY, rawConcurrency);

  const hasRateLimit = raw.rateLimitRps !== undefined;
  const hasMinDelay = raw.minDelayMs !== undefined;

  let rateLimitRps;
  let minDelayMs;
  if (!hasRateLimit && !hasMinDelay) {
    rateLimitRps = DEFAULT_OPTIONS.rateLimitRps;
    minDelayMs = DEFAULT_OPTIONS.minDelayMs;
  } else {
    rateLimitRps = hasRateLimit ? raw.rateLimitRps : 0;
    minDelayMs = hasMinDelay ? raw.minDelayMs : 0;
  }

  if (typeof rateLimitRps !== "number" || !Number.isFinite(rateLimitRps) || rateLimitRps < 0) {
    throw new Error(`rateLimitRps must be a finite number >= 0, got ${JSON.stringify(rateLimitRps)}`);
  }
  if (typeof minDelayMs !== "number" || !Number.isFinite(minDelayMs) || minDelayMs < 0) {
    throw new Error(`minDelayMs must be a finite number >= 0, got ${JSON.stringify(minDelayMs)}`);
  }

  const effectiveIntervalMs = Math.max(
    minDelayMs,
    rateLimitRps > 0 ? Math.ceil(1000 / rateLimitRps) : 0,
  );
  const effectiveRateLimitRps =
    effectiveIntervalMs > 0 ? Number((1000 / effectiveIntervalMs).toFixed(4)) : 0;

  const timeoutMs = raw.timeoutMs ?? DEFAULT_OPTIONS.timeoutMs;
  if (!Number.isInteger(timeoutMs) || timeoutMs < 1) {
    throw new Error(`timeoutMs must be a positive integer, got ${JSON.stringify(timeoutMs)}`);
  }

  const maxBytes = raw.maxBytes ?? DEFAULT_OPTIONS.maxBytes;
  if (!Number.isInteger(maxBytes) || maxBytes < 1) {
    throw new Error(`maxBytes must be a positive integer, got ${JSON.stringify(maxBytes)}`);
  }

  const maxRedirects = raw.maxRedirects ?? DEFAULT_OPTIONS.maxRedirects;
  if (!Number.isInteger(maxRedirects) || maxRedirects < 0) {
    throw new Error(`maxRedirects must be a non-negative integer, got ${JSON.stringify(maxRedirects)}`);
  }

  const defaultBudget = pathList.length * (maxRedirects + 1);
  const budget = raw.budget ?? defaultBudget;
  if (!Number.isInteger(budget) || budget < 0) {
    throw new Error(`budget must be a non-negative integer, got ${JSON.stringify(budget)}`);
  }

  const fetchImpl = raw.fetchImpl ?? globalThis.fetch;
  if (typeof fetchImpl !== "function") {
    throw new Error("fetch implementation is unavailable");
  }

  return {
    target,
    pathList,
    concurrency,
    rateLimitRps: hasRateLimit ? rateLimitRps : effectiveRateLimitRps,
    minDelayMs: effectiveIntervalMs,
    timeoutMs,
    maxBytes,
    maxRedirects,
    budget,
    fetchImpl,
  };
}

/**
 * Collect a soft-404 dataset corpus from an authorized target.
 * Enforces bounded body reads, end-to-end timeouts, manual redirect limits,
 * per-host concurrency, rate limiting, and total request budget.
 */
export async function collectDataset(options = {}) {
  const cfg = normalizeOptions(options);
  const scheduler = new HostScheduler(cfg.concurrency, cfg.minDelayMs);

  let budgetUsed = 0;
  function tryConsumeBudget() {
    if (budgetUsed >= cfg.budget) return false;
    budgetUsed++;
    return true;
  }

  const rows = new Array(cfg.pathList.length);
  let completed = 0;
  let failed = 0;
  let skipped = 0;
  let nextIndex = 0;

  async function probePath(path) {
    const initialUrl = cfg.target + path;
    const timestamp = new Date().toISOString();
    const redirectChain = [];
    const visitedUrls = new Set([initialUrl]);

    const controller = new AbortController();
    const timeoutErr = new Error(`Request timed out after ${cfg.timeoutMs}ms`);
    timeoutErr.name = "TimeoutError";
    let timer = null;
    let timerStarted = false;

    const ensureTimerStarted = () => {
      if (!timerStarted) {
        timerStarted = true;
        timer = setTimeout(() => controller.abort(timeoutErr), cfg.timeoutMs);
      }
    };

    let currentUrl = initialUrl;
    let redirectsFollowed = 0;

    try {
      while (true) {
        const currentHost = new URL(currentUrl).host;
        await scheduler.acquirePermit(currentHost, timerStarted ? controller.signal : undefined);
        try {
          await scheduler.waitRateSlot(currentHost, timerStarted ? controller.signal : undefined);
          ensureTimerStarted();

          const res = await cfg.fetchImpl(currentUrl, {
            method: "GET",
            redirect: "manual",
            signal: controller.signal,
            headers: {
              "user-agent": `SecuScan-Soft404Collector/${COLLECTOR_VERSION}`,
            },
          });

          const status = res.status;
          const contentType = res.headers.get("content-type") ?? null;
          const contentLength = parseContentLength(res.headers.get("content-length"));
          const location = res.headers.get("location");

          if (REDIRECT_STATUSES.has(status) && location !== null && location.trim().length > 0) {
            try {
              await res.body?.cancel();
            } catch {
              // ignore cancel errors
            }
            redirectChain.push({ url: currentUrl, status });

            if (redirectsFollowed >= cfg.maxRedirects) {
              return {
                schema_version: SCHEMA_VERSION,
                collector_version: COLLECTOR_VERSION,
                target: cfg.target,
                url: initialUrl,
                path,
                timestamp,
                status,
                content_length: contentLength,
                redirect_chain: redirectChain,
                label: "inconclusive",
                needs_review: true,
                suggested_label: null,
                suggested_probability: null,
                raw_observation: {
                  http_status: status,
                  content_type: contentType,
                  body_bytes: 0,
                  body_truncated: false,
                  error: `Exceeded max redirects (${cfg.maxRedirects})`,
                  error_kind: "redirect_limit",
                },
                features: null,
              };
            }

            let nextUrl;
            try {
              nextUrl = new URL(location, currentUrl);
            } catch {
              return {
                schema_version: SCHEMA_VERSION,
                collector_version: COLLECTOR_VERSION,
                target: cfg.target,
                url: initialUrl,
                path,
                timestamp,
                status,
                content_length: contentLength,
                redirect_chain: redirectChain,
                label: "inconclusive",
                needs_review: true,
                suggested_label: null,
                suggested_probability: null,
                raw_observation: {
                  http_status: status,
                  content_type: contentType,
                  body_bytes: 0,
                  body_truncated: false,
                  error: `Invalid redirect Location: ${JSON.stringify(location)}`,
                  error_kind: "redirect_limit",
                },
                features: null,
              };
            }

            if (nextUrl.protocol !== "http:" && nextUrl.protocol !== "https:") {
              return {
                schema_version: SCHEMA_VERSION,
                collector_version: COLLECTOR_VERSION,
                target: cfg.target,
                url: initialUrl,
                path,
                timestamp,
                status,
                content_length: contentLength,
                redirect_chain: redirectChain,
                label: "inconclusive",
                needs_review: true,
                suggested_label: null,
                suggested_probability: null,
                raw_observation: {
                  http_status: status,
                  content_type: contentType,
                  body_bytes: 0,
                  body_truncated: false,
                  error: `Disallowed redirect protocol: ${nextUrl.protocol}`,
                  error_kind: "redirect_limit",
                },
                features: null,
              };
            }

            // The collector is scoped to the explicitly supplied target. A
            // redirect must not silently expand that authorization boundary.
            const targetOrigin = new URL(cfg.target).origin;
            if (nextUrl.origin !== targetOrigin) {
              return {
                schema_version: SCHEMA_VERSION,
                collector_version: COLLECTOR_VERSION,
                target: cfg.target,
                url: initialUrl,
                path,
                timestamp,
                status,
                content_length: contentLength,
                redirect_chain: redirectChain,
                label: "inconclusive",
                needs_review: true,
                suggested_label: null,
                suggested_probability: null,
                raw_observation: {
                  http_status: status,
                  content_type: contentType,
                  body_bytes: 0,
                  body_truncated: false,
                  error: `Cross-origin redirect refused: ${nextUrl.origin}`,
                  error_kind: "redirect_limit",
                },
                features: null,
              };
            }

            const nextUrlStr = nextUrl.toString();
            if (visitedUrls.has(nextUrlStr)) {
              return {
                schema_version: SCHEMA_VERSION,
                collector_version: COLLECTOR_VERSION,
                target: cfg.target,
                url: initialUrl,
                path,
                timestamp,
                status,
                content_length: contentLength,
                redirect_chain: redirectChain,
                label: "inconclusive",
                needs_review: true,
                suggested_label: null,
                suggested_probability: null,
                raw_observation: {
                  http_status: status,
                  content_type: contentType,
                  body_bytes: 0,
                  body_truncated: false,
                  error: `Redirect loop detected to ${nextUrlStr}`,
                  error_kind: "redirect_limit",
                },
                features: null,
              };
            }

            if (!tryConsumeBudget()) {
              return {
                schema_version: SCHEMA_VERSION,
                collector_version: COLLECTOR_VERSION,
                target: cfg.target,
                url: initialUrl,
                path,
                timestamp,
                status,
                content_length: contentLength,
                redirect_chain: redirectChain,
                label: "inconclusive",
                needs_review: true,
                suggested_label: null,
                suggested_probability: null,
                raw_observation: {
                  http_status: status,
                  content_type: contentType,
                  body_bytes: 0,
                  body_truncated: false,
                  error: `Request budget (${cfg.budget}) exhausted during redirect`,
                  error_kind: "redirect_limit",
                },
                features: null,
              };
            }

            visitedUrls.add(nextUrlStr);
            currentUrl = nextUrlStr;
            redirectsFollowed++;
            continue;
          }

          const bodyRes = await readBoundedBody(res, cfg.maxBytes);
          if (!bodyRes.ok) {
            return {
              schema_version: SCHEMA_VERSION,
              collector_version: COLLECTOR_VERSION,
              target: cfg.target,
              url: initialUrl,
              path,
              timestamp,
              status,
              content_length: contentLength,
              redirect_chain: redirectChain,
              label: "inconclusive",
              needs_review: true,
              suggested_label: null,
              suggested_probability: null,
              raw_observation: {
                http_status: status,
                content_type: contentType,
                body_bytes: bodyRes.bodyBytes,
                body_truncated: bodyRes.truncated,
                error: bodyRes.error,
                error_kind: bodyRes.errorKind,
              },
              features: null,
            };
          }

          const features = extractFeatures(bodyRes.body, path);
          const is2xx = status >= 200 && status < 300;
          const verdict = is2xx ? classifyFeatures(features) : null;

          return {
            schema_version: SCHEMA_VERSION,
            collector_version: COLLECTOR_VERSION,
            target: cfg.target,
            url: initialUrl,
            path,
            timestamp,
            status,
            content_length: contentLength,
            redirect_chain: redirectChain,
            label: "inconclusive",
            needs_review: true,
            suggested_label: verdict ? verdict.label : null,
            suggested_probability: verdict ? verdict.probability : null,
            raw_observation: {
              http_status: status,
              content_type: contentType,
              body_bytes: bodyRes.bodyBytes,
              body_truncated: false,
              error: null,
              error_kind: null,
            },
            features,
          };
        } finally {
          scheduler.releasePermit(currentHost);
        }
      }
    } catch (err) {
      const isTimeout =
        controller.signal.aborted ||
        err?.name === "TimeoutError" ||
        err?.name === "AbortError";
      const errorKind = isTimeout ? "timeout" : "network";
      const errorMsg = isTimeout
        ? `Request timed out after ${cfg.timeoutMs}ms`
        : err?.cause?.message
          ? `${err.message}: ${err.cause.message}`
          : String(err?.message ?? err);

      return {
        schema_version: SCHEMA_VERSION,
        collector_version: COLLECTOR_VERSION,
        target: cfg.target,
        url: initialUrl,
        path,
        timestamp,
        status: null,
        content_length: null,
        redirect_chain: redirectChain,
        label: "inconclusive",
        needs_review: true,
        suggested_label: null,
        suggested_probability: null,
        raw_observation: {
          http_status: null,
          content_type: null,
          body_bytes: 0,
          body_truncated: false,
          error: errorMsg,
          error_kind: errorKind,
        },
        features: null,
      };
    } finally {
      if (timer !== null) {
        clearTimeout(timer);
      }
    }
  }

  async function worker() {
    while (true) {
      const idx = nextIndex++;
      if (idx >= cfg.pathList.length) break;

      if (!tryConsumeBudget()) {
        skipped++;
        continue;
      }

      const row = await probePath(cfg.pathList[idx]);
      rows[idx] = row;
      if (row.raw_observation.error !== null || row.raw_observation.body_truncated) {
        failed++;
      } else {
        completed++;
      }
    }
  }

  const workerCount = Math.min(cfg.concurrency, cfg.pathList.length);
  await Promise.all(Array.from({ length: workerCount }, () => worker()));

  const collectedRows = rows.filter(Boolean);
  const corpus = {
    schema_version: SCHEMA_VERSION,
    collector_version: COLLECTOR_VERSION,
    generated_at: new Date().toISOString(),
    target: cfg.target,
    config: {
      paths_requested: cfg.pathList.length,
      concurrency: cfg.concurrency,
      rate_limit_rps: cfg.rateLimitRps,
      min_delay_ms: cfg.minDelayMs,
      timeout_ms: cfg.timeoutMs,
      max_bytes: cfg.maxBytes,
      max_redirects: cfg.maxRedirects,
      budget: cfg.budget,
    },
    counts: {
      attempted: collectedRows.length,
      completed,
      skipped,
      failed,
    },
    rows: collectedRows,
  };

  validateDatasetCorpus(corpus);
  return corpus;
}

export function formatCorpus(corpus, format = "json") {
  if (format === "json") {
    return `${JSON.stringify(corpus, null, 2)}\n`;
  }
  if (format === "jsonl") {
    if (corpus.rows.length === 0) return "";
    return `${corpus.rows.map((r) => JSON.stringify(r)).join("\n")}\n`;
  }
  throw new Error(`Unsupported format ${JSON.stringify(format)}; expected "json" or "jsonl"`);
}

export function printHelp() {
  console.log(`SecuScan Soft-404 Dataset Collector v${COLLECTOR_VERSION} (schema ${SCHEMA_VERSION})

Authorized use only — crawl only systems you own or have explicit permission to assess.

Usage:
  node scripts/soft404_dataset.mjs --target <base-url> [options]

Options:
  --target <url>          Target base URL (http:// or https://) [required]
  --paths <n>             Number of candidate paths to probe (default: ${DEFAULT_OPTIONS.paths})
  --out <file>            Write output to FILE instead of stdout
  --format <json|jsonl>   Output format: json or jsonl (default: ${DEFAULT_OPTIONS.format})
  --concurrency <n>       Per-host concurrent requests, bounded 1..=${MAX_CONCURRENCY} (default: ${DEFAULT_OPTIONS.concurrency})
  --rate-limit <rps>      Max requests per second per host (default: ${DEFAULT_OPTIONS.rateLimitRps})
  --min-delay-ms <ms>     Minimum delay in ms between per-host requests (default: ${DEFAULT_OPTIONS.minDelayMs})
  --timeout-ms <ms>       End-to-end request timeout in ms (default: ${DEFAULT_OPTIONS.timeoutMs})
  --max-bytes <bytes>     Maximum response body bytes before truncation (default: ${DEFAULT_OPTIONS.maxBytes})
  --max-redirects <n>     Maximum manual redirects per path (default: ${DEFAULT_OPTIONS.maxRedirects})
  --budget <n>            Total HTTP request budget across all paths & redirects
                          (default: paths * (maxRedirects + 1))
  --help, -h              Show this help message and exit
`);
}

export function parseArgs(argv) {
  const opts = {};
  let help = false;
  let out;
  let format = DEFAULT_OPTIONS.format;

  const needValue = (flag, i) => {
    if (i + 1 >= argv.length || argv[i + 1].startsWith("--")) {
      throw new Error(`Missing value for ${flag}`);
    }
    return argv[i + 1];
  };

  const parseIntFlag = (flag, val) => {
    if (!/^-?\d+$/.test(val.trim())) {
      throw new Error(`Invalid integer for ${flag}: ${JSON.stringify(val)}`);
    }
    return Number(val);
  };

  const parseNumFlag = (flag, val) => {
    const n = Number(val);
    if (!Number.isFinite(n)) {
      throw new Error(`Invalid number for ${flag}: ${JSON.stringify(val)}`);
    }
    return n;
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    switch (arg) {
      case "--help":
      case "-h":
        help = true;
        break;
      case "--target":
        opts.target = needValue(arg, i++);
        break;
      case "--paths":
        opts.paths = parseIntFlag(arg, needValue(arg, i++));
        break;
      case "--out":
        out = needValue(arg, i++);
        break;
      case "--format":
        format = needValue(arg, i++);
        if (format !== "json" && format !== "jsonl") {
          throw new Error(`Invalid --format ${JSON.stringify(format)}; expected "json" or "jsonl"`);
        }
        break;
      case "--concurrency":
        opts.concurrency = parseIntFlag(arg, needValue(arg, i++));
        break;
      case "--rate-limit":
        opts.rateLimitRps = parseNumFlag(arg, needValue(arg, i++));
        break;
      case "--min-delay-ms":
        opts.minDelayMs = parseNumFlag(arg, needValue(arg, i++));
        break;
      case "--timeout-ms":
        opts.timeoutMs = parseIntFlag(arg, needValue(arg, i++));
        break;
      case "--max-bytes":
        opts.maxBytes = parseIntFlag(arg, needValue(arg, i++));
        break;
      case "--max-redirects":
        opts.maxRedirects = parseIntFlag(arg, needValue(arg, i++));
        break;
      case "--budget":
        opts.budget = parseIntFlag(arg, needValue(arg, i++));
        break;
      default:
        throw new Error(`Unknown argument: ${arg}`);
    }
  }

  return { help, out, format, options: opts };
}

function isMainModule() {
  if (!process.argv[1]) return false;
  try {
    const selfPath = realpathSync(fileURLToPath(import.meta.url));
    const argPath = realpathSync(process.argv[1]);
    return selfPath === argPath;
  } catch {
    return false;
  }
}

async function runCli() {
  let parsed;
  try {
    parsed = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`Error: ${err.message}`);
    console.error("Run with --help for usage.");
    process.exit(2);
  }

  if (parsed.help) {
    printHelp();
    process.exit(0);
  }

  if (!parsed.options.target) {
    console.error("Error: --target is required.");
    console.error("Run with --help for usage.");
    process.exit(2);
  }

  try {
    const corpus = await collectDataset(parsed.options);
    const serialized = formatCorpus(corpus, parsed.format);

    if (parsed.out) {
      writeFileSync(parsed.out, serialized, "utf8");
    } else {
      process.stdout.write(serialized);
    }

    const c = corpus.counts;
    console.error(
      `collected ${c.attempted} attempted (${c.completed} completed, ${c.failed} failed, ${c.skipped} skipped) from ${corpus.target}`,
    );
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exit(1);
  }
}

if (isMainModule()) {
  await runCli();
}
