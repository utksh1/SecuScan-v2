#!/usr/bin/env node
/**
 * Reproducible SQLite saturation benchmark for SecuScan v2 (issue #45).
 *
 * Boots a release `secuscan-server` against an isolated temporary SQLite DB
 * under /tmp, registers an admin user + API keys, drives concurrent scans with
 * deterministic event bursts alongside concurrent X-API-Key reads, polls
 * GET /api/v1/metrics (#46), and prints a structured JSON report + stderr
 * summary (zero external npm dependencies).
 *
 * Usage:
 *   node scripts/db_saturation_bench.mjs \
 *     --concurrency 8 --tasks 20 --events-per-task 100 --api-keys 4
 */
import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import net from "node:net";
import path from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function parseArgs(argv) {
  const opts = {
    concurrency: 8,
    tasks: 20,
    eventsPerTask: 100,
    apiKeys: 4,
    serverBin: process.env.SECUSCAN_SERVER_BIN || "",
    dbMaxConnections: Number(process.env.SECUSCAN_DB_MAX_CONNECTIONS || 5),
    dbBusyTimeoutMs: Number(process.env.SECUSCAN_DB_BUSY_TIMEOUT_MS || 5000),
    keepTemp: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) {
        throw new Error(`missing value for ${arg}`);
      }
      return argv[++i];
    };
    switch (arg) {
      case "--concurrency":
        opts.concurrency = Math.max(1, Number(next()));
        break;
      case "--tasks":
        opts.tasks = Math.max(1, Number(next()));
        break;
      case "--events-per-task":
        opts.eventsPerTask = Math.max(1, Number(next()));
        break;
      case "--api-keys":
        opts.apiKeys = Math.max(0, Number(next()));
        break;
      case "--server-bin":
        opts.serverBin = next();
        break;
      case "--db-max-connections":
        opts.dbMaxConnections = Math.max(1, Number(next()));
        break;
      case "--db-busy-timeout-ms":
        opts.dbBusyTimeoutMs = Math.max(100, Number(next()));
        break;
      case "--keep-temp":
        opts.keepTemp = true;
        break;
      case "-h":
      case "--help":
        console.log(
          [
            "Usage: node scripts/db_saturation_bench.mjs [options]",
            "  --concurrency <n>          Concurrent scan workers (default: 8)",
            "  --tasks <n>                Total scan tasks to execute (default: 20)",
            "  --events-per-task <n>      Log events emitted per task (default: 100)",
            "  --api-keys <n>             API keys for concurrent X-API-Key reads (default: 4)",
            "  --server-bin <path>        Path to secuscan-server binary (default: release build)",
            "  --db-max-connections <n>   SECUSCAN_DB_MAX_CONNECTIONS (default: 5)",
            "  --db-busy-timeout-ms <ms>  SECUSCAN_DB_BUSY_TIMEOUT_MS (default: 5000)",
            "  --keep-temp                Keep temporary /tmp benchmark directory",
          ].join("\n"),
        );
        process.exit(0);
      default:
        throw new Error(`unknown argument: ${arg}`);
    }
  }
  for (const [name, val] of [
    ["concurrency", opts.concurrency],
    ["tasks", opts.tasks],
    ["events-per-task", opts.eventsPerTask],
    ["api-keys", opts.apiKeys],
    ["db-max-connections", opts.dbMaxConnections],
    ["db-busy-timeout-ms", opts.dbBusyTimeoutMs],
  ]) {
    if (!Number.isFinite(val)) {
      throw new Error(`invalid numeric value for --${name}`);
    }
  }
  return opts;
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      if (!addr || typeof addr === "string") {
        srv.close(() => reject(new Error("failed to allocate ephemeral port")));
        return;
      }
      const { port } = addr;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

function resolveServerBin(explicit) {
  if (explicit) {
    if (!existsSync(explicit)) {
      throw new Error(`server binary not found at ${explicit}`);
    }
    return path.resolve(explicit);
  }
  const releaseBin = path.join(ROOT, "target", "release", "secuscan-server");
  if (existsSync(releaseBin)) {
    return releaseBin;
  }
  console.error("[bench] building release secuscan-server...");
  const build = spawnSync(
    "cargo",
    ["build", "--locked", "--release", "--bin", "secuscan-server"],
    { cwd: ROOT, stdio: "inherit" },
  );
  if (build.status !== 0) {
    throw new Error(`cargo build failed with exit code ${build.status}`);
  }
  return releaseBin;
}

function writeBenchPlugin(pluginsDir) {
  const toml = String.raw`
[plugin]
id = "bench-burst"
name = "Benchmark Burst Echo"
version = "1.0.0"
description = "Deterministic high-frequency event-burst plugin for SQLite saturation benchmarking"
category = "test"

[engine]
type = "cli"
binary = "sh"
timeout_seconds = 60
output_format = "text"
argv = [
  "sh",
  "-c",
  "i=1; while [ \"$i\" -le \"$1\" ]; do printf 'BENCH_EVENT %s/%s target=%s\n' \"$i\" \"$1\" \"$2\"; i=$((i + 1)); done; printf 'BENCH_FINDING CRITICAL target=%s\n' \"$2\"",
  "sh",
  "{events}",
  "{target}"
]

[[fields]]
id = "target"
label = "Target"
type = "string"
required = true

[[fields]]
id = "events"
label = "Events"
type = "integer"
default = 100

[parser]
type = "passthrough"

[[static_rules]]
pattern = "BENCH_FINDING CRITICAL"
title = "Benchmark critical finding"
severity = "critical"
category = "Test"

[safety]
level = "safe"
requires_consent = false
max_concurrent = 64
max_per_hour = 0
`.trimStart();
  writeFileSync(path.join(pluginsDir, "bench-burst.toml"), toml, "utf8");
}

function statBytes(filePath) {
  try {
    return statSync(filePath).size;
  } catch {
    return 0;
  }
}

function percentile(sorted, p) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.floor(sorted.length * p));
  return sorted[idx];
}

async function apiJson(base, method, p, { token, apiKey, body } = {}) {
  const headers = { "content-type": "application/json" };
  if (token) headers.authorization = `Bearer ${token}`;
  if (apiKey) headers["x-api-key"] = apiKey;
  const res = await fetch(`${base}${p}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  let json = null;
  try {
    json = await res.json();
  } catch {
    json = null;
  }
  return { ok: res.ok, status: res.status, json };
}

async function waitHealthy(base, serverLogPath, child) {
  for (let i = 0; i < 80; i++) {
    if (child.exitCode !== null) {
      let logTail = "";
      try {
        logTail = readFileSync(serverLogPath, "utf8").slice(-2000);
      } catch {
        // ignore
      }
      throw new Error(
        `secuscan-server exited prematurely (code=${child.exitCode}):\n${logTail}`,
      );
    }
    try {
      const res = await fetch(`${base}/health`, {
        signal: AbortSignal.timeout(1000),
      });
      if (res.ok) return;
    } catch {
      // waiting for server listen
    }
    await sleep(100);
  }
  throw new Error("timed out waiting for secuscan-server /api/v1/health");
}

async function stopServer(child) {
  if (!child || child.exitCode !== null) return;
  await new Promise((resolve) => {
    const timer = setTimeout(() => {
      try {
        child.kill("SIGKILL");
      } catch {
        // ignore
      }
      resolve();
    }, 3000);
    child.once("exit", () => {
      clearTimeout(timer);
      resolve();
    });
    try {
      child.kill("SIGTERM");
    } catch {
      clearTimeout(timer);
      resolve();
    }
  });
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const serverBin = resolveServerBin(opts.serverBin);
  const port = await getFreePort();
  const base = `http://127.0.0.1:${port}/api/v1`;

  const tempDir = mkdtempSync("/tmp/secuscan-db-bench-");
  const pluginsDir = path.join(tempDir, "plugins");
  const reportsDir = path.join(tempDir, "reports");
  const frontendDir = path.join(tempDir, "frontend");
  const dbPath = path.join(tempDir, "bench.db");
  const logPath = path.join(tempDir, "server.log");
  mkdirSync(pluginsDir, { recursive: true });
  mkdirSync(reportsDir, { recursive: true });
  writeBenchPlugin(pluginsDir);

  const adminEmail = "bench-admin@secuscan.local";
  const adminPassword = `BenchPass-${randomBytes(8).toString("hex")}`;
  const jwtSecret = randomBytes(32).toString("hex");

  const logChunks = [];
  const child = spawn(serverBin, [], {
    cwd: ROOT,
    stdio: ["ignore", "pipe", "pipe"],
    env: {
      ...process.env,
      SECUSCAN_ADDR: `127.0.0.1:${port}`,
      SECUSCAN_ENV: "production",
      SECUSCAN_JWT_SECRET: jwtSecret,
      SECUSCAN_DB_URL: `sqlite://${dbPath}?mode=rwc`,
      SECUSCAN_DATA_DIR: tempDir,
      SECUSCAN_REPORTS_DIR: reportsDir,
      SECUSCAN_PLUGINS_DIR: pluginsDir,
      SECUSCAN_FRONTEND_DIR: frontendDir,
      SECUSCAN_ADMIN_EMAIL: adminEmail,
      SECUSCAN_ADMIN_PASSWORD: adminPassword,
      SECUSCAN_RATE_LIMIT_GET: "0",
      SECUSCAN_RATE_LIMIT_WRITE: "0",
      SECUSCAN_MAX_CONCURRENT_TASKS: String(Math.max(opts.concurrency, 8)),
      SECUSCAN_OUTBOUND_ALLOW_PRIVATE: "true",
      SECUSCAN_DB_MAX_CONNECTIONS: String(opts.dbMaxConnections),
      SECUSCAN_DB_BUSY_TIMEOUT_MS: String(opts.dbBusyTimeoutMs),
      RUST_LOG: "warn",
    },
  });
  child.stdout?.on("data", (d) => {
    logChunks.push(d);
    if (logChunks.length > 200) logChunks.shift();
  });
  child.stderr?.on("data", (d) => {
    logChunks.push(d);
    if (logChunks.length > 200) logChunks.shift();
  });

  const cleanup = async () => {
    await stopServer(child);
    if (!opts.keepTemp) {
      try {
        rmSync(tempDir, { recursive: true, force: true });
      } catch {
        // best effort
      }
    }
  };

  try {
    await waitHealthy(base, logPath, child);

    const login = await apiJson(base, "POST", "/auth/login", {
      body: { email: adminEmail, password: adminPassword },
    });
    if (!login.ok || !login.json?.access_token) {
      throw new Error(`admin login failed: status=${login.status}`);
    }
    const token = login.json.access_token;

    const apiKeys = [];
    for (let i = 0; i < opts.apiKeys; i++) {
      const k = await apiJson(base, "POST", "/auth/api-keys", {
        token,
        body: { name: `bench-key-${i}` },
      });
      if (!k.ok || !k.json?.key) {
        throw new Error(`create api key ${i} failed: status=${k.status}`);
      }
      apiKeys.push(k.json.key);
    }

    let maxQueueDepthObserved = 0;
    let minPoolIdleObserved = Number.POSITIVE_INFINITY;
    let metricsSamples = 0;
    let running = true;

    const metricsPoller = (async () => {
      while (running) {
        const m = await apiJson(base, "GET", "/metrics", { token });
        if (m.ok && m.json) {
          metricsSamples++;
          const qd = Number(m.json.events?.queue_depth ?? 0);
          const idle = Number(m.json.db?.pool_idle ?? 0);
          if (qd > maxQueueDepthObserved) maxQueueDepthObserved = qd;
          if (idle < minPoolIdleObserved) minPoolIdleObserved = idle;
        }
        await sleep(50);
      }
    })();

    let apiKeyReadTotal = 0;
    let apiKeyReadErrors = 0;
    const readPaths = ["/plugins", "/tasks?limit=10", "/findings?limit=10"];
    const apiKeyReaders = apiKeys.map((key, idx) =>
      (async () => {
        let step = 0;
        while (running) {
          const p = readPaths[(idx + step++) % readPaths.length];
          try {
            const r = await apiJson(base, "GET", p, { apiKey: key });
            apiKeyReadTotal++;
            if (!r.ok) apiKeyReadErrors++;
          } catch {
            apiKeyReadTotal++;
            apiKeyReadErrors++;
          }
          await sleep(10);
        }
      })(),
    );

    let nextTask = 0;
    let completed = 0;
    let failed = 0;
    const taskLatenciesMs = [];
    const t0 = Date.now();

    const taskWorkers = Array.from({ length: opts.concurrency }, () =>
      (async () => {
        for (;;) {
          const idx = nextTask++;
          if (idx >= opts.tasks) return;
          const started = Date.now();
          try {
            const created = await apiJson(base, "POST", "/tasks", {
              token,
              body: {
                plugin_id: "bench-burst",
                inputs: {
                  target: "127.0.0.1",
                  events: opts.eventsPerTask,
                },
                consent_granted: true,
              },
            });
            if (!created.ok || !created.json?.id) {
              failed++;
              continue;
            }
            const id = created.json.id;
            const deadline = Date.now() + 60_000;
            let terminal = false;
            while (Date.now() < deadline) {
              const tr = await apiJson(base, "GET", `/tasks/${id}`, { token });
              if (!tr.ok) break;
              const st = tr.json?.status;
              if (st === "completed" || st === "failed" || st === "cancelled") {
                if (st === "completed") completed++;
                else failed++;
                taskLatenciesMs.push(Date.now() - started);
                terminal = true;
                break;
              }
              await sleep(25);
            }
            if (!terminal) failed++;
          } catch {
            failed++;
          }
        }
      })(),
    );

    await Promise.all(taskWorkers);
    const wallSeconds = Math.max(0.001, (Date.now() - t0) / 1000);
    running = false;
    await Promise.all([metricsPoller, ...apiKeyReaders]);

    // Wait briefly for the async event recorder to drain any queued events.
    let finalMetrics = null;
    for (let i = 0; i < 40; i++) {
      const m = await apiJson(base, "GET", "/metrics", { token });
      if (m.ok && m.json) {
        finalMetrics = m.json;
        if ((m.json.events?.queue_depth ?? 0) === 0) break;
      }
      await sleep(50);
    }

    const dbBytes = statBytes(dbPath);
    const walBytes = statBytes(`${dbPath}-wal`);
    const shmBytes = statBytes(`${dbPath}-shm`);

    taskLatenciesMs.sort((a, b) => a - b);
    const avgTaskLatency =
      taskLatenciesMs.length === 0
        ? 0
        : taskLatenciesMs.reduce((a, b) => a + b, 0) / taskLatenciesMs.length;

    const eventsSnap = finalMetrics?.events ?? {};
    const dbSnap = finalMetrics?.db ?? {};
    const persistedEvents = Number(eventsSnap.persisted_total ?? 0);

    const report = {
      config: {
        concurrency: opts.concurrency,
        tasks: opts.tasks,
        events_per_task: opts.eventsPerTask,
        api_keys: opts.apiKeys,
        db_max_connections: opts.dbMaxConnections,
        db_busy_timeout_ms: opts.dbBusyTimeoutMs,
      },
      wall_seconds: Number(wallSeconds.toFixed(3)),
      tasks: {
        total: opts.tasks,
        completed,
        failed,
        throughput_tasks_per_sec: Number((completed / wallSeconds).toFixed(2)),
        latency_ms: {
          min: taskLatenciesMs[0] ?? 0,
          p50: percentile(taskLatenciesMs, 0.5),
          p95: percentile(taskLatenciesMs, 0.95),
          max: taskLatenciesMs[taskLatenciesMs.length - 1] ?? 0,
          avg: Number(avgTaskLatency.toFixed(2)),
        },
      },
      api_key_reads: {
        total: apiKeyReadTotal,
        errors: apiKeyReadErrors,
        throughput_rps: Number((apiKeyReadTotal / wallSeconds).toFixed(2)),
      },
      events: {
        enqueued_total: Number(eventsSnap.enqueued_total ?? 0),
        persisted_total: persistedEvents,
        dropped_total: Number(eventsSnap.dropped_total ?? 0),
        persistence_errors_total: Number(eventsSnap.persistence_errors_total ?? 0),
        throughput_events_per_sec: Number((persistedEvents / wallSeconds).toFixed(2)),
        max_queue_depth_observed: maxQueueDepthObserved,
        write_latency_ms: eventsSnap.write_latency_ms ?? {
          count: 0,
          sum: 0,
          max: 0,
          avg: 0,
        },
      },
      db: {
        pool_size: Number(dbSnap.pool_size ?? 0),
        pool_idle: Number(dbSnap.pool_idle ?? 0),
        min_pool_idle_observed: Number.isFinite(minPoolIdleObserved)
          ? minPoolIdleObserved
          : Number(dbSnap.pool_idle ?? 0),
        write_latency_ms: dbSnap.write_latency_ms ?? {
          count: 0,
          sum: 0,
          max: 0,
          avg: 0,
        },
        busy_errors_total: Number(dbSnap.busy_errors_total ?? 0),
        metrics_samples: metricsSamples,
        file_bytes: {
          db: dbBytes,
          wal: walBytes,
          shm: shmBytes,
          total: dbBytes + walBytes + shmBytes,
        },
      },
      temp_dir: opts.keepTemp ? tempDir : null,
      metrics_raw: finalMetrics,
    };

    if (opts.keepTemp) {
      writeFileSync(logPath, Buffer.concat(logChunks));
    }

    console.log(JSON.stringify(report, null, 2));
    console.error(
      `[bench] tasks=${completed}/${opts.tasks} (${report.tasks.throughput_tasks_per_sec}/s, p95=${report.tasks.latency_ms.p95}ms) ` +
        `events=${persistedEvents} (${report.events.throughput_events_per_sec}/s) ` +
        `db_write_avg=${Number(report.db.write_latency_ms.avg ?? 0).toFixed(3)}ms ` +
        `db_write_max=${Number(report.db.write_latency_ms.max ?? 0).toFixed(3)}ms ` +
        `busy_errors=${report.db.busy_errors_total} ` +
        `pool=${report.db.pool_size}(min_idle=${report.db.min_pool_idle_observed}) ` +
        `db=${dbBytes}B wal=${walBytes}B`,
    );

    if (failed > 0 || report.db.busy_errors_total > 0) {
      process.exitCode = 1;
    }
  } finally {
    await cleanup();
  }
}

main().catch((err) => {
  console.error(`[bench] fatal: ${err?.stack || err}`);
  process.exit(1);
});
