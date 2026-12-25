/**
 * Load test (Sprint 4, issue #34): run N concurrent scans against a running
 * SecuScan server and report latency/throughput. Authorized targets only.
 *
 * Usage: node scripts/load_test.mjs --server http://127.0.0.1:8080 \
 *          --key <api-key> --concurrency 20 --tasks 100
 */
import { setTimeout as sleep } from "node:timers/promises";
import { writeFile } from "node:fs/promises";

const get = (k) => {
  const i = process.argv.indexOf(k);
  return i >= 0 ? process.argv[i + 1] : undefined;
};
const server = get("--server") ?? "http://127.0.0.1:8080";
const key = get("--key") ?? process.env.SECUSCAN_API_KEY ?? "";
const concurrency = Number(get("--concurrency") ?? 20);
const total = Number(get("--tasks") ?? 100);
const timeoutMs = Number(get("--timeout-ms") ?? 180_000);
const outputPath = get("--output");
const pluginId = get("--plugin") ?? "port-scanner";
const inputArg = get("--inputs");
let inputTemplate = {};
try {
  inputTemplate = inputArg ? JSON.parse(inputArg) : {};
  if (!inputTemplate || Array.isArray(inputTemplate) || typeof inputTemplate !== "object") throw new Error("inputs must be a JSON object");
} catch (error) {
  console.error(`invalid --inputs JSON: ${error instanceof Error ? error.message : error}`);
  process.exit(2);
}

if (!Number.isSafeInteger(concurrency) || concurrency < 1 || concurrency > 1000 ||
    !Number.isSafeInteger(total) || total < 1 || total > 10000 ||
    !Number.isSafeInteger(timeoutMs) || timeoutMs < 1000) {
  console.error("concurrency (1..1000), tasks (1..10000), and timeout-ms (>=1000) must be valid integers");
  process.exit(2);
}

let launched = 0, completed = 0, failed = 0;
const latencies = [];
const failureReasons = {};
const t0 = Date.now();

function recordFailure(reason, startedAt) {
  failed++;
  const key = String(reason).replace(/\s+/g, " ").slice(0, 240);
  failureReasons[key] = (failureReasons[key] ?? 0) + 1;
  latencies.push(Date.now() - startedAt);
}

async function login() {
  const r = await fetch(`${server}/api/v1/auth/login`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      email: process.env.LOAD_EMAIL ?? "admin@secuscan.local",
      password: process.env.LOAD_PASSWORD ?? "",
    }),
  });
  if (!r.ok) throw new Error(`login failed (${r.status})`);
  const body = await r.json();
  if (body.two_factor_required || !body.access_token) throw new Error("load test needs a non-MFA account or an API key");
  return body.access_token;
}
const token = key ? null : await login();
const headers = {
  "content-type": "application/json",
  ...(key ? { "x-api-key": key } : { authorization: `Bearer ${token}` }),
};

async function runOne(i) {
  const t = Date.now();
  try {
    const r = await fetch(`${server}/api/v1/tasks`, {
      method: "POST",
      headers,
      signal: AbortSignal.timeout(timeoutMs),
      body: JSON.stringify({
        plugin_id: pluginId,
        inputs: {
          target: "127.0.0.1",
          ...inputTemplate,
          ...(pluginId === "port-scanner" && inputTemplate.ports == null
            ? { ports: String(34000 + (i % 200)) }
            : {}),
        },
        consent_granted: true,
      }),
    });
    if (!r.ok) {
      const detail = (await r.text()).slice(0, 160);
      recordFailure(`task create HTTP ${r.status}${detail ? `: ${detail}` : ""}`, t);
      return;
    }
    const { id } = await r.json();
    if (!id) throw new Error("task response did not include an id");
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      if (Date.now() >= deadline) throw new Error(`task ${id} did not reach a terminal state in ${timeoutMs}ms`);
      await sleep(500);
      const tr = await fetch(`${server}/api/v1/tasks/${id}`, {
        headers,
        signal: AbortSignal.timeout(Math.min(timeoutMs, 15000)),
      });
      if (!tr.ok) throw new Error(`task ${id} poll failed (${tr.status})`);
      const v = await tr.json();
      if (["completed", "failed", "cancelled"].includes(v.status)) {
        if (v.status === "completed") completed++;
        else recordFailure(`task ${v.status}${v.status_detail ? ` (${v.status_detail})` : ""}${v.error ? `: ${v.error}` : ""}`, t);
        if (v.status === "completed") latencies.push(Date.now() - t);
        return;
      }
    }
  } catch (error) {
    recordFailure(error instanceof Error ? error.message : error, t);
    if (failed <= 5) console.error(`scan ${i} failed: ${error instanceof Error ? error.message : error}`);
  }
}

const workers = Array.from({ length: concurrency }, (_, i) =>
  (async () => {
    while (launched++ < total) await runOne(launched);
  })()
);
await Promise.all(workers);
latencies.sort((a, b) => a - b);
const p50 = latencies[Math.floor(latencies.length * 0.5)] ?? 0;
const p95 = latencies[Math.floor(latencies.length * 0.95)] ?? 0;
const result = {
  total, completed, failed,
  concurrency,
  wall_seconds: (Date.now() - t0) / 1000,
  completed_per_second: completed / ((Date.now() - t0) / 1000),
  observed: completed + failed,
  latency_p50_ms: p50,
  latency_p95_ms: p95,
  failure_reasons: failureReasons,
};
const json = JSON.stringify(result, null, 2);
console.log(json);
if (outputPath) await writeFile(outputPath, `${json}\n`);
if (completed + failed !== total || failed > 0) process.exitCode = 1;
