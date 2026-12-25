import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import {
  ERROR_KEYWORDS,
  classifyBody,
  classifyFeatures,
  extractFeatures,
  normalizeLabel,
  validateDatasetCorpus,
  validateDatasetRow,
} from "./soft404_schema.mjs";
import { collectDataset } from "./soft404_dataset.mjs";

const execFileAsync = promisify(execFile);
const __dirname = dirname(fileURLToPath(import.meta.url));
const COLLECTOR_SCRIPT = join(__dirname, "soft404_dataset.mjs");

async function startFixtureServer(handler) {
  const sockets = new Set();
  const server = http.createServer(handler);
  server.on("connection", (socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
  });

  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });

  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  async function close() {
    for (const socket of sockets) {
      socket.destroy();
    }
    if (typeof server.closeAllConnections === "function") {
      server.closeAllConnections();
    }
    await new Promise((resolve) => server.close(() => resolve()));
  }

  return { server, baseUrl, close };
}

function buildRealPageHtml(slug = "documentation") {
  const filler = Array.from(
    { length: 40 },
    (_, i) =>
      `Paragraph ${i + 1} documents the ${slug} service endpoints, configuration schema, authentication headers, and operational metrics in detail.`,
  ).join(" ");
  return `<!DOCTYPE html>
<html>
<head><title>Service Guide - ${slug}</title></head>
<body>
  <script src="/app.js"></script><script src="/vendor.js"></script>
  <script src="/ui.js"></script><script src="/charts.js"></script>
  <script src="/metrics.js"></script><script src="/init.js"></script>
  <main>
    <h1>${slug}</h1>
    <p>${filler}</p>
  </main>
</body>
</html>`;
}

function buildBrandedSoft404Html() {
  return `<!DOCTYPE html>
<html>
<head><title>404 - Page Not Found</title></head>
<body>
  <h1>Oops! That page cannot be found.</h1>
  <p>The page you requested does not exist here.</p>
</body>
</html>`;
}

test("collects normal 200 page, true 404 page, and branded soft-404 with canonical inconclusive labels", async () => {
  const realHtml = buildRealPageHtml("real-page");
  const brandedSoft404 = buildBrandedSoft404Html();
  const true404Html = "<html><head><title>404 Not Found</title></head><body><h1>404 Not Found</h1></body></html>";

  const srv = await startFixtureServer((req, res) => {
    if (req.url === "/real-page") {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end(realHtml);
    } else if (req.url === "/true-404") {
      res.writeHead(404, { "content-type": "text/html; charset=utf-8" });
      res.end(true404Html);
    } else if (req.url === "/branded-soft404") {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end(brandedSoft404);
    } else {
      res.writeHead(404);
      res.end("Not Found");
    }
  });

  try {
    const corpus = await collectDataset({
      target: srv.baseUrl,
      paths: ["/real-page", "/true-404", "/branded-soft404"],
      concurrency: 2,
      rateLimitRps: 0,
      minDelayMs: 0,
      timeoutMs: 2000,
      maxBytes: 65536,
      maxRedirects: 3,
    });

    assert.equal(validateDatasetCorpus(corpus), true);
    assert.deepEqual(corpus.counts, {
      attempted: 3,
      completed: 3,
      skipped: 0,
      failed: 0,
    });

    const [realRow, true404Row, soft404Row] = corpus.rows;

    assert.equal(realRow.status, 200);
    assert.equal(realRow.label, "inconclusive");
    assert.equal(realRow.needs_review, true);
    assert.equal(realRow.suggested_label, "miss");
    assert.equal(realRow.raw_observation.http_status, 200);
    assert.equal(realRow.raw_observation.error_kind, null);
    assert.equal(realRow.features.requested_path_echo, true);

    assert.equal(true404Row.status, 404);
    assert.equal(true404Row.label, "inconclusive");
    assert.equal(true404Row.needs_review, true);
    assert.equal(true404Row.suggested_label, null);
    assert.equal(true404Row.suggested_probability, null);
    assert.equal(true404Row.raw_observation.http_status, 404);
    assert.notEqual(true404Row.label, "hit");

    assert.equal(soft404Row.status, 200);
    assert.equal(soft404Row.label, "inconclusive");
    assert.equal(soft404Row.needs_review, true);
    assert.equal(soft404Row.suggested_label, "hit");
    assert.ok(soft404Row.suggested_probability >= 0.85);
    assert.equal(soft404Row.raw_observation.http_status, 200);
    assert.equal(soft404Row.raw_observation.error_kind, null);
  } finally {
    await srv.close();
  }
});

test("handles bounded multi-hop redirects, max-redirects exceeded, and redirect loops", async () => {
  const srv = await startFixtureServer((req, res) => {
    if (req.url === "/redir-start") {
      res.writeHead(301, { location: "/redir-hop-1" });
      res.end();
    } else if (req.url === "/redir-hop-1") {
      res.writeHead(302, { location: "/redir-hop-2" });
      res.end();
    } else if (req.url === "/redir-hop-2") {
      res.writeHead(307, { location: "/redir-final" });
      res.end();
    } else if (req.url === "/redir-final") {
      res.writeHead(200, { "content-type": "text/html" });
      res.end(buildBrandedSoft404Html());
    } else if (req.url === "/too-many-1") {
      res.writeHead(302, { location: "/too-many-2" });
      res.end();
    } else if (req.url === "/too-many-2") {
      res.writeHead(302, { location: "/too-many-3" });
      res.end();
    } else if (req.url === "/too-many-3") {
      res.writeHead(302, { location: "/too-many-4" });
      res.end();
    } else if (req.url === "/too-many-4") {
      res.writeHead(302, { location: "/redir-final" });
      res.end();
    } else if (req.url === "/loop-a") {
      res.writeHead(302, { location: "/loop-b" });
      res.end();
    } else if (req.url === "/loop-b") {
      res.writeHead(302, { location: "/loop-a" });
      res.end();
    } else {
      res.writeHead(404);
      res.end("Not Found");
    }
  });

  try {
    const corpus = await collectDataset({
      target: srv.baseUrl,
      paths: ["/redir-start", "/too-many-1", "/loop-a"],
      concurrency: 1,
      rateLimitRps: 0,
      minDelayMs: 0,
      timeoutMs: 2000,
      maxBytes: 65536,
      maxRedirects: 3,
    });

    assert.equal(validateDatasetCorpus(corpus), true);
    assert.deepEqual(corpus.counts, {
      attempted: 3,
      completed: 1,
      skipped: 0,
      failed: 2,
    });

    const [okRedir, exceededRow, loopRow] = corpus.rows;

    assert.equal(okRedir.status, 200);
    assert.equal(okRedir.raw_observation.error_kind, null);
    assert.deepEqual(okRedir.redirect_chain, [
      { url: `${srv.baseUrl}/redir-start`, status: 301 },
      { url: `${srv.baseUrl}/redir-hop-1`, status: 302 },
      { url: `${srv.baseUrl}/redir-hop-2`, status: 307 },
    ]);

    assert.equal(exceededRow.label, "inconclusive");
    assert.equal(exceededRow.needs_review, true);
    assert.equal(exceededRow.features, null);
    assert.equal(exceededRow.raw_observation.error_kind, "redirect_limit");
    assert.equal(exceededRow.redirect_chain.length, 4);

    assert.equal(loopRow.label, "inconclusive");
    assert.equal(loopRow.needs_review, true);
    assert.equal(loopRow.features, null);
    assert.equal(loopRow.raw_observation.error_kind, "redirect_limit");
    assert.match(loopRow.raw_observation.error, /loop/i);
    assert.deepEqual(loopRow.redirect_chain, [
      { url: `${srv.baseUrl}/loop-a`, status: 302 },
      { url: `${srv.baseUrl}/loop-b`, status: 302 },
    ]);
  } finally {
    await srv.close();
  }
});

test("refuses cross-origin redirects without probing the redirected host", async () => {
  let redirectedRequests = 0;
  const destination = await startFixtureServer((_req, res) => {
    redirectedRequests++;
    res.writeHead(200, { "content-type": "text/plain" });
    res.end("destination must not be reached");
  });
  const source = await startFixtureServer((_req, res) => {
    res.writeHead(302, { location: `${destination.baseUrl}/outside-scope` });
    res.end();
  });

  try {
    const corpus = await collectDataset({
      target: source.baseUrl,
      paths: ["/redirect-outside"],
      rateLimitRps: 0,
      minDelayMs: 0,
      timeoutMs: 2000,
    });

    assert.equal(corpus.rows[0].label, "inconclusive");
    assert.equal(corpus.rows[0].raw_observation.error_kind, "redirect_limit");
    assert.match(corpus.rows[0].raw_observation.error, /Cross-origin redirect refused/);
    assert.equal(redirectedRequests, 0);
  } finally {
    await source.close();
    await destination.close();
  }
});

test("fails explicitly with timeout on both slow headers and slow streaming body", async () => {
  const pendingTimers = [];
  const srv = await startFixtureServer((req, res) => {
    if (req.url === "/slow-headers") {
      const id = setTimeout(() => {
        if (!res.writableEnded) {
          res.writeHead(200, { "content-type": "text/plain" });
          res.end("too late");
        }
      }, 1500);
      pendingTimers.push(id);
    } else if (req.url === "/slow-body") {
      res.writeHead(200, { "content-type": "text/plain" });
      res.write("initial chunk\n");
      const id = setTimeout(() => {
        if (!res.writableEnded) {
          res.end("delayed final chunk");
        }
      }, 1500);
      pendingTimers.push(id);
    } else {
      res.writeHead(200);
      res.end("ok");
    }
  });

  try {
    const corpus = await collectDataset({
      target: srv.baseUrl,
      paths: ["/slow-headers", "/slow-body"],
      concurrency: 2,
      rateLimitRps: 0,
      minDelayMs: 0,
      timeoutMs: 120,
      maxBytes: 65536,
      maxRedirects: 2,
    });

    assert.equal(validateDatasetCorpus(corpus), true);
    assert.deepEqual(corpus.counts, {
      attempted: 2,
      completed: 0,
      skipped: 0,
      failed: 2,
    });

    for (const row of corpus.rows) {
      assert.equal(row.label, "inconclusive");
      assert.equal(row.needs_review, true);
      assert.equal(row.features, null);
      assert.equal(row.raw_observation.error_kind, "timeout");
      assert.ok(row.raw_observation.error);
    }
  } finally {
    for (const id of pendingTimers) {
      clearTimeout(id);
    }
    await srv.close();
  }
});

test("enforces exact maxBytes boundary and rejects maxBytes + 1 for declared Content-Length and chunked streams", async () => {
  const maxBytes = 1024;
  const exactBuf = Buffer.alloc(maxBytes, "a");
  const overBuf = Buffer.alloc(maxBytes + 1, "b");

  const srv = await startFixtureServer((req, res) => {
    if (req.url === "/exact-cl") {
      res.writeHead(200, {
        "content-type": "text/plain",
        "content-length": String(exactBuf.byteLength),
      });
      res.end(exactBuf);
    } else if (req.url === "/exact-chunked") {
      res.writeHead(200, { "content-type": "text/plain" });
      res.write(exactBuf.subarray(0, 512));
      res.end(exactBuf.subarray(512));
    } else if (req.url === "/over-cl") {
      res.writeHead(200, {
        "content-type": "text/plain",
        "content-length": String(overBuf.byteLength),
      });
      res.end(overBuf);
    } else if (req.url === "/over-chunked") {
      res.writeHead(200, { "content-type": "text/plain" });
      res.write(overBuf.subarray(0, 512));
      res.write(overBuf.subarray(512, 1024));
      res.end(overBuf.subarray(1024));
    } else {
      res.writeHead(404);
      res.end("Not Found");
    }
  });

  try {
    const corpus = await collectDataset({
      target: srv.baseUrl,
      paths: ["/exact-cl", "/exact-chunked", "/over-cl", "/over-chunked"],
      concurrency: 2,
      rateLimitRps: 0,
      minDelayMs: 0,
      timeoutMs: 2000,
      maxBytes,
      maxRedirects: 2,
    });

    assert.equal(validateDatasetCorpus(corpus), true);
    assert.deepEqual(corpus.counts, {
      attempted: 4,
      completed: 2,
      skipped: 0,
      failed: 2,
    });

    const [exactCl, exactChunked, overCl, overChunked] = corpus.rows;

    for (const okRow of [exactCl, exactChunked]) {
      assert.equal(okRow.status, 200);
      assert.equal(okRow.raw_observation.body_truncated, false);
      assert.equal(okRow.raw_observation.error_kind, null);
      assert.equal(okRow.raw_observation.body_bytes, maxBytes);
      assert.equal(okRow.features.body_len, maxBytes);
    }
    assert.equal(exactCl.content_length, maxBytes);
    assert.equal(exactChunked.content_length, null);

    for (const badRow of [overCl, overChunked]) {
      assert.equal(badRow.status, 200);
      assert.equal(badRow.label, "inconclusive");
      assert.equal(badRow.needs_review, true);
      assert.equal(badRow.features, null);
      assert.equal(badRow.raw_observation.body_truncated, true);
      assert.equal(badRow.raw_observation.error_kind, "oversized");
    }
    assert.equal(overCl.content_length, maxBytes + 1);
    assert.equal(overChunked.content_length, null);
    assert.equal(overChunked.raw_observation.body_bytes, maxBytes);
  } finally {
    await srv.close();
  }
});

test("records explicit network error when connecting to unreachable port", async () => {
  // Bind and immediately close an ephemeral port to obtain an unreachable local port.
  const srv = await startFixtureServer((_req, res) => res.end("ok"));
  const closedBaseUrl = srv.baseUrl;
  await srv.close();

  const corpus = await collectDataset({
    target: closedBaseUrl,
    paths: ["/probe-a", "/probe-b"],
    concurrency: 2,
    rateLimitRps: 0,
    minDelayMs: 0,
    timeoutMs: 2000,
    maxBytes: 8192,
    maxRedirects: 1,
  });

  assert.equal(validateDatasetCorpus(corpus), true);
  assert.deepEqual(corpus.counts, {
    attempted: 2,
    completed: 0,
    skipped: 0,
    failed: 2,
  });

  for (const row of corpus.rows) {
    assert.equal(row.status, null);
    assert.equal(row.label, "inconclusive");
    assert.equal(row.needs_review, true);
    assert.equal(row.features, null);
    assert.equal(row.raw_observation.http_status, null);
    assert.equal(row.raw_observation.error_kind, "network");
    assert.ok(row.raw_observation.error);
  }
});

test("enforces budget exhaustion, per-host concurrency bounds, and rate-limit spacing", async () => {
  let inFlight = 0;
  let maxObservedInFlight = 0;
  const timestamps = [];

  const srv = await startFixtureServer((req, res) => {
    inFlight++;
    if (inFlight > maxObservedInFlight) {
      maxObservedInFlight = inFlight;
    }
    timestamps.push(Date.now());

    setTimeout(() => {
      inFlight--;
      if (req.url === "/redirect-costs-budget") {
        res.writeHead(302, { location: "/dest" });
        res.end();
      } else {
        res.writeHead(200, { "content-type": "text/plain" });
        res.end("ok");
      }
    }, 30);
  });

  try {
    // 1) Budget accounting: 5 paths with budget=3 -> 3 attempted, 2 skipped.
    const budgetCorpus = await collectDataset({
      target: srv.baseUrl,
      paths: ["/p1", "/p2", "/p3", "/p4", "/p5"],
      concurrency: 2,
      rateLimitRps: 0,
      minDelayMs: 0,
      timeoutMs: 2000,
      maxBytes: 8192,
      maxRedirects: 2,
      budget: 3,
    });

    assert.equal(validateDatasetCorpus(budgetCorpus), true);
    assert.deepEqual(budgetCorpus.counts, {
      attempted: 3,
      completed: 3,
      skipped: 2,
      failed: 0,
    });
    assert.equal(budgetCorpus.rows.length, 3);
    assert.ok(maxObservedInFlight <= 2);

    // 2) Redirect consumes budget too: 2 paths, first redirects once (uses 2 requests total),
    // budget=2 leaves 0 budget for path 2 -> 1 completed, 1 skipped.
    const redirectBudgetCorpus = await collectDataset({
      target: srv.baseUrl,
      paths: ["/redirect-costs-budget", "/never-reached"],
      concurrency: 1,
      rateLimitRps: 0,
      minDelayMs: 0,
      timeoutMs: 2000,
      maxBytes: 8192,
      maxRedirects: 2,
      budget: 2,
    });
    assert.deepEqual(redirectBudgetCorpus.counts, {
      attempted: 1,
      completed: 1,
      skipped: 1,
      failed: 0,
    });

    // 3) Concurrency clamping above 8 and rate-limit spacing
    timestamps.length = 0;
    const pacedCorpus = await collectDataset({
      target: srv.baseUrl,
      paths: ["/r1", "/r2", "/r3"],
      concurrency: 32,
      minDelayMs: 40,
      timeoutMs: 2000,
      maxBytes: 8192,
      maxRedirects: 1,
    });
    assert.equal(pacedCorpus.config.concurrency, 8);
    assert.equal(pacedCorpus.counts.completed, 3);
    assert.equal(timestamps.length, 3);
    const totalSpanMs = timestamps[2] - timestamps[0];
    assert.ok(totalSpanMs >= 70, `expected >= 70ms spacing across 3 requests, got ${totalSpanMs}ms`);
  } finally {
    await srv.close();
  }
});

test("normalizeLabel maps legacy labels to inconclusive and rejects invalid labels", () => {
  assert.equal(normalizeLabel("hit"), "hit");
  assert.equal(normalizeLabel("  MISS "), "miss");
  assert.equal(normalizeLabel("Partial"), "partial");
  assert.equal(normalizeLabel("inconclusive"), "inconclusive");

  assert.equal(normalizeLabel("hit (true 404)"), "inconclusive");
  assert.equal(normalizeLabel("  HIT (True 404) "), "inconclusive");
  assert.equal(normalizeLabel("candidate (review: soft404)"), "inconclusive");
  assert.equal(normalizeLabel("other (302)"), "inconclusive");
  assert.equal(normalizeLabel("other"), "inconclusive");

  assert.throws(() => normalizeLabel(""), /empty/i);
  assert.throws(() => normalizeLabel("unknown_label"), /unrecognized/i);
  assert.throws(() => normalizeLabel("soft404"), /unrecognized/i);
  assert.throws(() => normalizeLabel(null), /expected string/i);
  assert.throws(() => normalizeLabel(404), /expected string/i);
});

test("validateDatasetRow and validateDatasetCorpus reject malformed structures", () => {
  const validRow = {
    schema_version: "1.0",
    collector_version: "2.0.0",
    target: "http://127.0.0.1:8080",
    url: "http://127.0.0.1:8080/missing",
    path: "/missing",
    timestamp: "2026-12-03T10:30:00.000Z",
    status: 200,
    content_length: 120,
    redirect_chain: [{ url: "http://127.0.0.1:8080/old", status: 301 }],
    label: "inconclusive",
    needs_review: true,
    suggested_label: "hit",
    suggested_probability: 0.91,
    raw_observation: {
      http_status: 200,
      content_type: "text/html",
      body_bytes: 120,
      body_truncated: false,
      error: null,
      error_kind: null,
    },
    features: {
      body_len: 120,
      word_count: 10,
      link_count: 0,
      form_count: 0,
      script_count: 0,
      title_error_hits: 1,
      body_error_hits: 1,
      requested_path_echo: false,
    },
  };

  assert.equal(validateDatasetRow(validRow), true);

  assert.throws(
    () => validateDatasetRow({ ...validRow, schema_version: "0.9" }),
    /schema_version/,
  );
  assert.throws(
    () => validateDatasetRow({ ...validRow, label: "hit (true 404)" }),
    /label/,
  );
  assert.throws(
    () =>
      validateDatasetRow({
        ...validRow,
        label: "miss",
        raw_observation: { ...validRow.raw_observation, error_kind: "timeout", error: "timed out" },
      }),
    /must be labeled "inconclusive"/,
  );
  assert.throws(
    () =>
      validateDatasetRow({
        ...validRow,
        label: "hit",
        raw_observation: { ...validRow.raw_observation, body_truncated: true },
      }),
    /must be labeled "inconclusive"/,
  );
  assert.throws(
    () =>
      validateDatasetRow({
        ...validRow,
        raw_observation: { ...validRow.raw_observation, error_kind: "dns_magic" },
      }),
    /error_kind/,
  );
  assert.throws(
    () =>
      validateDatasetRow({
        ...validRow,
        redirect_chain: [{ url: "http://127.0.0.1/a", status: null }],
      }),
    /redirect_chain\[0\]\.status/,
  );
  assert.throws(
    () =>
      validateDatasetRow({
        ...validRow,
        features: { ...validRow.features, body_len: -1 },
      }),
    /body_len/,
  );
  assert.throws(
    () => validateDatasetRow({ ...validRow, split: "dev" }),
    /split/,
  );
  assert.throws(
    () => validateDatasetRow({ ...validRow, content_hash: "md5:1234" }),
    /content_hash/,
  );

  const validCorpus = {
    schema_version: "1.0",
    collector_version: "2.0.0",
    generated_at: "2026-12-03T10:30:00.000Z",
    target: "http://127.0.0.1:8080",
    config: {
      paths_requested: 1,
      concurrency: 2,
      rate_limit_rps: 5,
      timeout_ms: 8000,
      max_bytes: 524288,
      max_redirects: 3,
      budget: 4,
    },
    counts: { attempted: 1, completed: 1, skipped: 0, failed: 0 },
    rows: [validRow],
  };
  assert.equal(validateDatasetCorpus(validCorpus), true);
  assert.throws(
    () => validateDatasetCorpus({ ...validCorpus, counts: { ...validCorpus.counts, failed: -1 } }),
    /counts\.failed/,
  );
});

test("extractFeatures and classifyFeatures match crates/core/src/soft404.rs parity", () => {
  // Exact fixtures from crates/core/src/soft404.rs
  const NGINX_404 = `<html>
<head><title>404 Not Found</title></head>
<body>
<center><h1>404 Not Found</h1></center>
<hr><center>nginx/1.24.0</center>
</body></html>`;

  const REAL_DOC_PAGE = `<!DOCTYPE html>
<html><head><title>Configuration Guide – Admin Backups</title>
<script src="/app.js"></script><script src="/vendor.js"></script>
<script src="/charts.js"></script><script src="/theme.js"></script>
<script src="/analytics.js"></script><script src="/i18n.js"></script>
</head><body>
<nav><a href="/">Home</a> <a href="/docs">Docs</a> <a href="/api">API</a></nav>
<main><h1>Admin Backups configuration</h1>
<p>Backups are configured under <code>/etc/app/backups.yml</code>. The backup
directory defaults to /var/backups/admin-backups and includes the full
database dump plus uploaded attachments. Retention is 30 days by default.
To restore, run the restore command with the backup id. The scheduler writes
a manifest next to every archive containing the checksum and the schema
version, which the restore path validates before applying. Encryption at
rest uses the deployment key; rotating it requires re-sealing every archive.
Failures are written to the backup log and surfaced on the dashboard.</p>
<p>The same flow applies to attachments, exports and scheduled dumps.</p>
</main>
<footer>Docs – Acme Corp</footer>
</body></html>`;

  assert.equal(classifyBody(NGINX_404, "/definitely/not/here").label, "hit");
  assert.equal(classifyBody(REAL_DOC_PAGE, "/docs/admin/backups").label, "miss");

  // Multi-byte UTF-8 body_len & word_count ("€" = 3 bytes -> counted as token with len > 1)
  const utf8Html = "<html><head><title>café</title></head><body>€ 🚀 a <a href='/x'>x</a><a\nhref='/y'>y</a><a>z</a><FORM></FORM><Script></Script></body></html>";
  const f = extractFeatures(utf8Html, "/utf8_slug/");
  assert.equal(f.body_len, Buffer.byteLength(utf8Html, "utf8"));
  assert.ok(f.body_len > utf8Html.length);
  assert.equal(f.link_count, 2); // "<a " + "<a\n", NOT "<a>"
  assert.equal(f.form_count, 1);
  assert.equal(f.script_count, 1);
  assert.equal(f.requested_path_echo, false);

  // Word count check with multi-byte 1-char token "€" (3 UTF-8 bytes > 1) vs single ASCII "a" (1 byte <= 1)
  const wordParity = extractFeatures("a € 🚀 ab", null);
  assert.equal(wordParity.word_count, 3);

  // ASCII-only lowercasing parity (non-ASCII uppercase 'É' is NOT lowered to 'é' by Rust to_ascii_lowercase)
  const asciiOnly = extractFeatures("<html><body>café</body></html>", "/caf\u00C9");
  assert.equal(asciiOnly.requested_path_echo, false);
  const asciiUpper = extractFeatures("<html><body>CAFE_SLUG</body></html>", "/cafe_slug");
  assert.equal(asciiUpper.requested_path_echo, true);
  // Short path segment (<= 3 bytes) is ignored for requested_path_echo
  assert.equal(extractFeatures("<html><body>abc</body></html>", "/abc").requested_path_echo, false);

  // All 12 ERROR_KEYWORDS verified individually in both <title> and body
  assert.equal(ERROR_KEYWORDS.length, 12);
  for (const kw of ERROR_KEYWORDS) {
    const expectedHits = kw === "page cannot be found" ? 2 : 1;
    const doc = `<html><head><title class="err">${kw.toUpperCase()}</title></head><body><p>${kw}</p></body></html>`;
    const feats = extractFeatures(doc, "/missing");
    assert.equal(
      feats.title_error_hits,
      expectedHits,
      `expected ${expectedHits} title hit(s) for keyword ${JSON.stringify(kw)}`,
    );
    assert.equal(
      feats.body_error_hits,
      expectedHits,
      `expected ${expectedHits} body hit(s) for keyword ${JSON.stringify(kw)}`,
    );
  }

  // Conflict rule -> inconclusive
  const conflictVerdict = classifyFeatures({
    body_len: 1000,
    word_count: 150,
    link_count: 2,
    form_count: 0,
    script_count: 0,
    title_error_hits: 1,
    body_error_hits: 1,
    requested_path_echo: true,
  });
  assert.equal(conflictVerdict.label, "inconclusive");
});

test("CLI invocation emits valid JSONL lines against local fixture server", async () => {
  const srv = await startFixtureServer((req, res) => {
    if (req.url === "/.env") {
      res.writeHead(200, { "content-type": "text/html" });
      res.end(buildBrandedSoft404Html());
    } else if (req.url === "/.git/config") {
      res.writeHead(302, { location: "/not-found-target" });
      res.end();
    } else if (req.url === "/not-found-target") {
      res.writeHead(404, { "content-type": "text/plain" });
      res.end("Not Found");
    } else {
      res.writeHead(200, { "content-type": "text/html" });
      res.end(buildRealPageHtml("cli-page"));
    }
  });

  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [
      COLLECTOR_SCRIPT,
      "--target",
      srv.baseUrl,
      "--paths",
      "4",
      "--format",
      "jsonl",
      "--concurrency",
      "2",
      "--rate-limit",
      "0",
      "--min-delay-ms",
      "0",
      "--timeout-ms",
      "2000",
      "--max-bytes",
      "65536",
      "--max-redirects",
      "2",
    ]);

    const lines = stdout
      .trim()
      .split("\n")
      .filter((line) => line.length > 0);
    assert.equal(lines.length, 4);

    for (let i = 0; i < lines.length; i++) {
      const row = JSON.parse(lines[i]);
      assert.equal(validateDatasetRow(row, `jsonl[${i}]`), true);
    }

    assert.match(stderr, /collected 4 attempted \(4 completed, 0 failed, 0 skipped\)/);
  } finally {
    await srv.close();
  }
});
