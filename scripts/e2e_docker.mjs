#!/usr/bin/env node
/**
 * Docker-only scanner regression smoke suite (#49).
 * The API, fixture, and test client share a Docker network marked
 * `internal: true`; the API port is published to host loopback for inspection.
 */
import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { fileURLToPath } from "node:url";
import path from "node:path";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const COMPOSE = path.join(ROOT, "docker", "e2e", "docker-compose.yml");
const project = `secuscan-e2e-${process.pid}`;
const insideNetwork = process.env.SECUSCAN_E2E_INNER === "true";
const port = process.env.SECUSCAN_E2E_PORT ?? "18081";
const email = process.env.SECUSCAN_ADMIN_EMAIL ?? "e2e-admin@secuscan.local";
const password = process.env.SECUSCAN_ADMIN_PASSWORD ?? `E2e-${randomBytes(18).toString("hex")}`;
const jwtSecret = process.env.SECUSCAN_JWT_SECRET ?? randomBytes(32).toString("hex");
const composeEnv = {
  ...process.env,
  SECUSCAN_E2E_PORT: port,
  SECUSCAN_ADMIN_EMAIL: email,
  SECUSCAN_ADMIN_PASSWORD: password,
  SECUSCAN_JWT_SECRET: jwtSecret,
};
const base = insideNetwork
  ? "http://secuscan:8080/api/v1"
  : `http://127.0.0.1:${port}/api/v1`;
let started = false;

function runCompose(args, { allowFailure = false } = {}) {
  const result = spawnSync("docker", ["compose", "-f", COMPOSE, "-p", project, ...args], {
    cwd: ROOT,
    env: composeEnv,
    encoding: "utf8",
    maxBuffer: 4 * 1024 * 1024,
  });
  if (result.error) throw result.error;
  if (!allowFailure && result.status !== 0) {
    throw new Error(`docker compose ${args.join(" ")} failed (${result.status})\n${result.stderr}`);
  }
  return result;
}

function safeLog(text) {
  return text
    .replaceAll(password, "[redacted]")
    .replaceAll(jwtSecret, "[redacted]")
    .replace(/(Authorization:\s*Bearer\s+)\S+/gi, "$1[redacted]");
}

async function request(method, route, { token, body, signal } = {}) {
  const headers = { "content-type": "application/json" };
  if (token) headers.authorization = `Bearer ${token}`;
  const res = await fetch(`${base}${route}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    signal,
  });
  const text = await res.text();
  let json = {};
  try { json = JSON.parse(text); } catch { /* download or empty response */ }
  return { status: res.status, text, json };
}

async function waitForServer() {
  const until = Date.now() + 120_000;
  let lastProbe = "no response yet";
  while (Date.now() < until) {
    try {
      const response = await fetch(`${base}/health`, { signal: AbortSignal.timeout(1500) });
      if (response.ok) return;
      const body = (await response.text()).slice(0, 300);
      lastProbe = `HTTP ${response.status}${body ? `: ${body}` : ""}`;
    } catch (error) {
      lastProbe = error instanceof Error ? error.message : String(error);
    }
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  throw new Error(`SecuScan API did not become healthy within 120 seconds (last probe: ${lastProbe})`);
}

async function waitForTask(token, id, allowed, timeoutMs = 30_000) {
  const until = Date.now() + timeoutMs;
  while (Date.now() < until) {
    const { json } = await request("GET", `/tasks/${id}`, { token });
    if (allowed.includes(json.status)) return json;
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
  throw new Error(`task ${id} did not reach a terminal state`);
}

async function main() {
  if (!insideNetwork) {
    runCompose(["up", "-d", "--build", "--remove-orphans", "secuscan", "vuln-app"]);
    started = true;
    const runner = runCompose(["run", "--rm", "--no-deps", "e2e-runner"], { allowFailure: true });
    if (runner.status !== 0) {
      const output = `${runner.stdout ?? ""}${runner.stderr ?? ""}`;
      throw new Error(`isolated test client exited ${runner.status}\n${safeLog(output)}`);
    }
    return;
  }

  await waitForServer();

  const login = await request("POST", "/auth/login", {
    body: { email, password },
  });
  if (login.status !== 200 || !login.json.access_token) throw new Error("admin login failed");
  const token = login.json.access_token;

  // Consent and schema errors are rejected before execution.
  const noConsent = await request("POST", "/tasks", {
    token,
    body: { plugin_id: "http-headers", inputs: { target: "http://vuln-app:8899/" }, consent_granted: false },
  });
  if (noConsent.status !== 400) throw new Error(`missing consent returned ${noConsent.status}, expected 400`);
  const malformed = await request("POST", "/tasks", {
    token,
    body: { plugin_id: "http-headers", inputs: { target: "not a URL" }, consent_granted: true },
  });
  if (malformed.status !== 400) throw new Error(`malformed target returned ${malformed.status}, expected 400`);
  const outOfScope = await request("POST", "/tasks", {
    token,
    body: {
      plugin_id: "http-headers",
      inputs: { target: "http://169.254.169.254/latest/meta-data/" },
      consent_granted: true,
    },
  });
  if (outOfScope.status === 201 && outOfScope.json.id) {
    // Destination scope is checked at task start, before any scan traffic,
    // so the API may accept the task before the executor rejects its target.
    const metadataTask = await waitForTask(token, outOfScope.json.id, ["failed", "completed", "cancelled"]);
    if (metadataTask.status !== "failed" || !String(metadataTask.error ?? "").toLowerCase().includes("metadata")) {
      throw new Error(`metadata-service task was not rejected by the connect-time scope guard (${metadataTask.status})`);
    }
  } else if (outOfScope.status !== 400) {
    throw new Error(`metadata-service target returned ${outOfScope.status}, expected admission rejection or task failure`);
  }

  // A viewer may read permitted resources but cannot submit scans.
  const createdViewer = await request("POST", "/admin/users", {
    token,
    body: { email: "e2e-viewer@secuscan.local", name: "E2E Viewer", password: "E2eViewerPass1", role: "viewer" },
  });
  if (createdViewer.status !== 201) throw new Error("could not create E2E viewer account");
  const viewerLogin = await request("POST", "/auth/login", {
    body: { email: "e2e-viewer@secuscan.local", password: "E2eViewerPass1" },
  });
  const viewerToken = viewerLogin.json.access_token;
  const viewerScan = await request("POST", "/tasks", {
    token: viewerToken,
    body: { plugin_id: "http-headers", inputs: { target: "http://vuln-app:8899/" }, consent_granted: true },
  });
  if (viewerScan.status !== 403) throw new Error(`viewer scan returned ${viewerScan.status}, expected 403`);

  const created = await request("POST", "/tasks", {
    token,
    body: {
      plugin_id: "http-headers",
      inputs: { target: "http://vuln-app:8899/" },
      consent_granted: true,
    },
  });
  if (created.status !== 201 || !created.json.id) throw new Error(`scan creation failed (${created.status})`);
  const task = await waitForTask(token, created.json.id, ["completed", "failed", "cancelled"]);
  if (task.status !== "completed") throw new Error(`fixture scan ended ${task.status}: ${task.error ?? "no error detail"}`);

  const result = await request("GET", `/tasks/${created.json.id}/result`, { token });
  const findings = result.json.findings ?? [];
  if (result.status !== 200 || findings.length === 0) throw new Error("scan produced no persisted findings");
  if (findings.some((finding) => finding.task_id !== created.json.id)) {
    throw new Error("finding provenance did not retain the source task id");
  }

  // A benign security-header control must not produce findings.
  const safeScan = await request("POST", "/tasks", {
    token,
    body: {
      plugin_id: "http-headers",
      inputs: { target: "http://vuln-app:8899/safe" },
      consent_granted: true,
    },
  });
  if (safeScan.status !== 201 || !safeScan.json.id) {
    throw new Error(`benign control scan failed (${safeScan.status})`);
  }
  const safeTask = await waitForTask(token, safeScan.json.id, ["completed", "failed", "cancelled"]);
  if (safeTask.status !== "completed") {
    throw new Error(`benign control scan ended ${safeTask.status}`);
  }
  const safeResult = await request("GET", `/tasks/${safeScan.json.id}/result`, { token });
  const safeFindings = safeResult.json.findings ?? [];
  const unexpectedSafeFindings = safeFindings.filter((finding) => finding.title !== "No HTTPS redirect");
  if (safeResult.status !== 200 || unexpectedSafeFindings.length !== 0) {
    throw new Error("benign security-header control produced missing-header findings");
  }

  const report = await request("POST", `/tasks/${created.json.id}/reports`, {
    token,
    body: { format: "sarif" },
  });
  if (report.status !== 202 || !report.json.id) throw new Error("report job was not queued");
  const reportUntil = Date.now() + 15_000;
  let reportStatus = "";
  while (Date.now() < reportUntil) {
    const current = await request("GET", `/reports/${report.json.id}`, { token });
    reportStatus = current.json.status;
    if (["finished", "failed"].includes(reportStatus)) break;
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
  if (reportStatus !== "finished") throw new Error(`report job ended ${reportStatus || "without status"}`);
  const artifact = await request("GET", `/reports/${report.json.id}/download`, { token });
  if (artifact.status !== 200 || !artifact.text.includes('"2.1.0"')) {
    throw new Error("downloaded SARIF report was missing expected content");
  }

  // The slow route holds a request open so cancellation tests cross-layer cleanup.
  const cancelTask = await request("POST", "/tasks", {
    token,
    body: {
      plugin_id: "http-headers",
      inputs: { target: "http://vuln-app:8899/slow" },
      consent_granted: true,
    },
  });
  if (cancelTask.status !== 201) throw new Error("cancellation fixture task was not queued");
  await new Promise((resolve) => setTimeout(resolve, 100));
  await request("POST", `/tasks/${cancelTask.json.id}/cancel`, { token });
  const cancelled = await waitForTask(token, cancelTask.json.id, ["cancelled", "completed", "failed"]);
  if (cancelled.status !== "cancelled") throw new Error(`slow fixture task ended ${cancelled.status}, expected cancelled`);

  console.log(`Docker scanner E2E passed: vulnerable task ${created.json.id} (${findings.length} finding(s)), benign control clean, scope gate denied, SARIF report ${report.json.id}, cancellation verified.`);
}

try {
  await main();
} catch (error) {
  console.error(`Docker scanner E2E failed: ${error instanceof Error ? error.message : String(error)}`);
  if (started) {
    const logs = runCompose(["logs", "--no-color", "--tail", "120"], { allowFailure: true });
    const combined = `${logs.stdout ?? ""}${logs.stderr ?? ""}`;
    if (combined.trim()) console.error(safeLog(combined));
  }
  process.exitCode = 1;
} finally {
  if (started) runCompose(["down", "--volumes", "--remove-orphans"], { allowFailure: true });
}
