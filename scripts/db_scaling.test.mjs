#!/usr/bin/env node
/**
 * Acceptance & regression test suite for Database Scaling (#45) scripts:
 *   - scripts/db_backup_restore.mjs
 *   - scripts/pg_migration_check.mjs
 *   - scripts/db_saturation_bench.mjs (CLI flags & validation)
 *
 * Zero external npm dependencies (uses node:test + node:assert/strict).
 * Run:
 *   node --test scripts/db_scaling.test.mjs
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  existsSync,
  linkSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const MIGRATIONS_DIR = path.join(ROOT, "crates", "db", "migrations");
const BACKUP_SCRIPT = path.join(ROOT, "scripts", "db_backup_restore.mjs");
const PG_SCRIPT = path.join(ROOT, "scripts", "pg_migration_check.mjs");
const BENCH_SCRIPT = path.join(ROOT, "scripts", "db_saturation_bench.mjs");

function runNode(scriptPath, args = []) {
  return spawnSync(process.execPath, [scriptPath, ...args], {
    cwd: ROOT,
    encoding: "utf8",
  });
}

function hasCommand(cmd, args = ["--version"]) {
  const res = spawnSync(cmd, args, { encoding: "utf8" });
  return !res.error && res.status === 0;
}

function execSqliteScript(dbPath, sql) {
  if (hasCommand("sqlite3", ["-version"])) {
    const res = spawnSync("sqlite3", [dbPath], {
      input: sql,
      encoding: "utf8",
    });
    if (res.error) throw res.error;
    if (res.status !== 0) {
      throw new Error(`sqlite3 failed (${res.status}): ${res.stderr || res.stdout}`);
    }
    return;
  }
  const py = `
import sqlite3, sys
conn = sqlite3.connect(sys.argv[1])
conn.executescript(sys.stdin.read())
conn.commit()
conn.close()
`;
  const res = spawnSync("python3", ["-c", py, dbPath], {
    input: sql,
    encoding: "utf8",
  });
  if (res.error) throw res.error;
  if (res.status !== 0) {
    throw new Error(`python3 sqlite3 failed (${res.status}): ${res.stderr || res.stdout}`);
  }
}

function createPopulatedWalDb(dbPath) {
  const migrationFiles = readdirSync(MIGRATIONS_DIR)
    .filter((f) => f.endsWith(".sql"))
    .sort();
  assert.ok(migrationFiles.length >= 20, "expected SecuScan migrations in crates/db/migrations");
  const ddl = migrationFiles
    .map((f) => readFileSync(path.join(MIGRATIONS_DIR, f), "utf8"))
    .join("\n;\n");

  const seedSql = `
PRAGMA journal_mode=WAL;
PRAGMA wal_autocheckpoint=0;
PRAGMA foreign_keys=ON;

INSERT INTO users (id, email, name, password_hash, role, created_at)
VALUES
  ('u-admin', 'admin@scaling.test', 'Admin', 'hash-a', 'admin', '2026-12-03T12:00:00.000Z'),
  ('u-scan', 'scanner@scaling.test', 'Scanner', 'hash-s', 'scanner', '2026-12-03T12:00:01.000Z');

INSERT INTO workspaces (id, name, description, created_by, created_at, access_mode)
VALUES
  ('ws-1', 'Scaling Workspace', 'Disposable test DB', 'u-admin', '2026-12-03T12:00:02.000Z', 'private');

INSERT INTO workspace_members (workspace_id, user_id, role, added_at, added_by)
VALUES
  ('ws-1', 'u-scan', 'editor', '2026-12-03T12:00:03.000Z', 'u-admin');

INSERT INTO api_keys (id, user_id, name, prefix, key_hash, scope, issued_by, created_at, last_used_at)
VALUES
  ('ak-1', 'u-scan', 'bench-key', 'scsk_test1234', 'deadbeefcafe', 'full', 'u-admin', '2026-12-03T12:00:04.000Z', '2026-12-03T12:00:05.000Z');

INSERT INTO tasks (id, user_id, plugin_id, plugin_name, target, status, inputs_json, options_json, output_truncated, created_at, started_at, finished_at, workspace_id, status_detail)
VALUES
  ('t-1', 'u-scan', 'http-headers', 'HTTP Headers', 'https://example.test', 'completed', '{"target":"https://example.test"}', '{}', 0, '2026-12-03T12:00:10.000Z', '2026-12-03T12:00:11.000Z', '2026-12-03T12:00:14.000Z', 'ws-1', NULL),
  ('t-2', 'u-scan', 'port-scanner', 'Port Scanner', '127.0.0.1', 'failed', '{"target":"127.0.0.1"}', '{}', 1, '2026-12-03T12:00:20.000Z', '2026-12-03T12:00:21.000Z', '2026-12-03T12:00:25.000Z', NULL, 'timed_out');

INSERT INTO finding_groups (id, workspace_id, plugin_id, title_norm, target_fingerprint, created_at)
VALUES
  ('fg-1', 'ws-1', 'http-headers', 'missing csp header', 'example.test', '2026-12-03T12:00:14.000Z'),
  ('fg-2', NULL, 'port-scanner', 'open port 22', '127.0.0.1', '2026-12-03T12:00:25.000Z');

INSERT INTO fp_memory (id, workspace_id, plugin_id, title_norm, target_fingerprint, decided_by, decided_at, reason)
VALUES
  ('fp-1', NULL, 'port-scanner', 'open port 22', '127.0.0.1', 'u-admin', '2026-12-03T12:00:26.000Z', 'bastion ssh');

INSERT INTO findings (id, task_id, plugin_id, severity, kind, analyst_status, category, title, description, remediation, proof, url, metadata_json, created_at, group_id, cisa_kev, verified, plugin_version, fingerprint)
VALUES
  ('f-1', 't-1', 'http-headers', 'high', 'validated_issue', 'confirmed', 'Headers', 'Missing CSP Header', 'CSP absent', 'Add CSP', 'HTTP/1.1 200 OK', 'https://example.test/', '{}', '2026-12-03T12:00:14.000Z', 'fg-1', 1, 1, '1.0.0', 'fp-hash-1'),
  ('f-2', 't-2', 'port-scanner', 'info', 'observation', 'false_positive', 'Network', 'Open port 22', 'SSH port open', '', '22/tcp open', NULL, '{}', '2026-12-03T12:00:25.000Z', 'fg-2', 0, NULL, '1.0.0', 'fp-hash-2');

INSERT INTO sniper_runs (id, finding_id, workspace_id, category, target, status, state_json, outcome, created_by, created_at, finished_at)
VALUES
  ('sr-1', 'f-1', 'ws-1', 'Headers', 'https://example.test/', 'completed', '[]', 'proven', 'u-scan', '2026-12-03T12:00:30.000Z', '2026-12-03T12:00:35.000Z');

UPDATE tasks SET sniper_run_id = 'sr-1' WHERE id = 't-1';

INSERT INTO task_events (task_id, ts, level, payload_json, seq)
VALUES
  ('t-1', '2026-12-03T12:00:11.000Z', 'phase', '{"Phase":"running"}', 1),
  ('t-1', '2026-12-03T12:00:12.000Z', 'log', '{"LogLine":{"stream":"stdout","line":"checking headers"}}', 2),
  ('t-1', '2026-12-03T12:00:14.000Z', 'finished', '{"Finished":{"status":"completed","exit_code":0}}', 3),
  ('t-2', '2026-12-03T12:00:21.000Z', 'phase', '{"Phase":"running"}', 1),
  ('t-2', '2026-12-03T12:00:25.000Z', 'finished', '{"Finished":{"status":"failed","exit_code":1}}', 2);
`;

  execSqliteScript(
    dbPath,
    `PRAGMA journal_mode=WAL;\nPRAGMA foreign_keys=ON;\n${ddl}`,
  );
  execSqliteScript(dbPath, seedSql);
}

test("db_backup_restore.mjs --help prints usage and exits 0", () => {
  const res = runNode(BACKUP_SCRIPT, ["--help"]);
  assert.equal(res.status, 0, res.stderr);
  assert.match(res.stdout, /--demo/);
  assert.match(res.stdout, /--db <path>/);
  assert.match(res.stdout, /--backup <path>/);
});

test("db_backup_restore.mjs --demo passes integrity, FK, and row-count parity", () => {
  const res = runNode(BACKUP_SCRIPT, ["--demo"]);
  assert.equal(res.status, 0, `stderr: ${res.stderr}`);
  const report = JSON.parse(res.stdout);

  assert.equal(report.ok, true);
  assert.equal(report.mode, "demo");
  assert.equal(report.integrity_check, "ok");
  assert.equal(report.foreign_key_violations, 0);
  assert.equal(report.row_counts.parity, true);
  assert.deepEqual(report.row_counts.mismatches, []);
  assert.ok(report.backup_bytes > 0);
  for (const tbl of [
    "users",
    "api_keys",
    "tasks",
    "findings",
    "finding_groups",
    "task_events",
    "fp_memory",
  ]) {
    assert.ok(
      report.row_counts.backup_snapshot[tbl] > 0,
      `expected positive source count for ${tbl}`,
    );
    assert.equal(
      report.row_counts.restored[tbl],
      report.row_counts.backup_snapshot[tbl],
      `expected parity for ${tbl}`,
    );
  }
});

test("db_backup_restore.mjs verifies populated disposable WAL DB under /tmp", () => {
  const tmpDir = mkdtempSync("/tmp/secuscan-db-scaling-backup-");
  try {
    const dbPath = path.join(tmpDir, "source.db");
    const backupPath = path.join(tmpDir, "backup.db");
    const restoredPath = path.join(tmpDir, "restored.db");
    createPopulatedWalDb(dbPath);

    const res = runNode(BACKUP_SCRIPT, [
      "--db",
      dbPath,
      "--backup",
      backupPath,
      "--restore",
      restoredPath,
    ]);
    assert.equal(res.status, 0, `stderr: ${res.stderr}`);
    const report = JSON.parse(res.stdout);

    assert.equal(report.ok, true);
    assert.equal(report.mode, "live");
    assert.equal(report.integrity_check, "ok");
    assert.equal(report.foreign_key_violations, 0);
    assert.equal(report.row_counts.parity, true);
    assert.deepEqual(report.row_counts.mismatches, []);
    assert.equal(report.row_counts.backup_snapshot.users, 2);
    assert.equal(report.row_counts.backup_snapshot.api_keys, 1);
    assert.equal(report.row_counts.backup_snapshot.tasks, 2);
    assert.equal(report.row_counts.backup_snapshot.findings, 2);
    assert.equal(report.row_counts.backup_snapshot.finding_groups, 2);
    assert.equal(report.row_counts.backup_snapshot.task_events, 5);
    assert.equal(report.row_counts.backup_snapshot.fp_memory, 1);
    assert.ok(existsSync(backupPath));
    assert.ok(existsSync(restoredPath));
    assert.ok(statSync(backupPath).size > 0);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("db_backup_restore.mjs rejects source, backup, and restore path aliases", () => {
  const tmpDir = mkdtempSync("/tmp/secuscan-db-scaling-collisions-");
  try {
    const sourceDb = path.join(tmpDir, "source.db");
    const backupDb = path.join(tmpDir, "backup.db");
    const restoredDb = path.join(tmpDir, "restored.db");
    createPopulatedWalDb(sourceDb);

    for (const args of [
      ["--db", sourceDb, "--backup", sourceDb],
      ["--db", sourceDb, "--backup", backupDb, "--restore", sourceDb],
      ["--db", sourceDb, "--backup", backupDb, "--restore", backupDb],
    ]) {
      const res = runNode(BACKUP_SCRIPT, args);
      assert.notEqual(res.status, 0);
      assert.match(res.stderr, /must use distinct files/);
    }

    const hardLink = path.join(tmpDir, "source-hardlink.db");
    linkSync(sourceDb, hardLink);
    const hardLinkRes = runNode(BACKUP_SCRIPT, [
      "--db", sourceDb,
      "--backup", hardLink,
      "--restore", restoredDb,
    ]);
    assert.notEqual(hardLinkRes.status, 0);
    assert.match(hardLinkRes.stderr, /must use distinct files/);

    const safeBackup = runNode(BACKUP_SCRIPT, ["--db", sourceDb]);
    assert.equal(safeBackup.status, 0, safeBackup.stderr);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("db_backup_restore.mjs fails cleanly on missing or corrupted DB", () => {
  const tmpDir = mkdtempSync("/tmp/secuscan-db-scaling-fail-");
  try {
    const missingRes = runNode(BACKUP_SCRIPT, [
      "--db",
      path.join(tmpDir, "does-not-exist.db"),
    ]);
    assert.notEqual(missingRes.status, 0);
    assert.match(missingRes.stderr, /does not exist|fatal/i);

    const corruptPath = path.join(tmpDir, "corrupt.db");
    writeFileSync(corruptPath, "not-a-valid-sqlite-database-header\x00\xff\xfe", "utf8");
    const corruptRes = runNode(BACKUP_SCRIPT, ["--db", corruptPath]);
    assert.notEqual(corruptRes.status, 0);

    const noArgsRes = runNode(BACKUP_SCRIPT, []);
    assert.notEqual(noArgsRes.status, 0);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("pg_migration_check.mjs --demo validates DDL, topological order, parity, FKs, and rollback", () => {
  const tmpDir = mkdtempSync("/tmp/secuscan-pg-demo-");
  try {
    const ddlPath = path.join(tmpDir, "pg_schema.sql");
    const res = runNode(PG_SCRIPT, ["--demo", "--out-ddl", ddlPath]);
    assert.equal(res.status, 0, `stderr: ${res.stderr}`);
    const report = JSON.parse(res.stdout);

    assert.equal(report.ok, true);
    assert.equal(report.mode, "demo");
    assert.equal(report.referential_integrity.in_memory_fk_violations, 0);
    assert.equal(report.referential_integrity.disposable_fk_violations, 0);
    assert.equal(report.disposable_copy_check.integrity, "ok");
    assert.equal(report.disposable_copy_check.fk_violations, 0);
    assert.equal(report.disposable_copy_check.row_parity, true);
    assert.deepEqual(report.disposable_copy_check.mismatches, []);
    assert.equal(report.disposable_copy_check.rollback_preserved, true);
    assert.ok(report.tables_count >= 20);
    assert.ok(report.total_rows_exported > 0);

    // Topological ordering: parent tables appear before dependent child tables.
    const idxOf = (tbl) => report.topological_order.indexOf(tbl);
    assert.ok(idxOf("users") >= 0);
    assert.ok(idxOf("users") < idxOf("api_keys"));
    assert.ok(idxOf("users") < idxOf("tasks"));
    assert.ok(idxOf("tasks") < idxOf("findings"));
    assert.ok(idxOf("tasks") < idxOf("task_events"));
    assert.ok(idxOf("finding_groups") < idxOf("findings"));
    assert.ok(idxOf("findings") < idxOf("sniper_runs"));

    assert.ok(
      report.cyclic_back_edges.some(
        (e) => e.table === "tasks" && e.column === "sniper_run_id",
      ),
      "expected cyclic back-edge record for tasks.sniper_run_id",
    );

    const ddl = readFileSync(ddlPath, "utf8");
    assert.match(ddl, /\bBIGSERIAL\b/);
    assert.match(ddl, /\bTIMESTAMPTZ\b/);
    assert.match(ddl, /\bBOOLEAN\b/);
    assert.match(ddl, /\bDEFERRABLE INITIALLY DEFERRED\b/);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("pg_migration_check.mjs validates populated disposable DB under /tmp", () => {
  const tmpDir = mkdtempSync("/tmp/secuscan-pg-live-");
  try {
    const dbPath = path.join(tmpDir, "source.db");
    const ddlPath = path.join(tmpDir, "pg_schema_live.sql");
    createPopulatedWalDb(dbPath);

    const res = runNode(PG_SCRIPT, ["--db", dbPath, "--out-ddl", ddlPath]);
    assert.equal(res.status, 0, `stderr: ${res.stderr}`);
    const report = JSON.parse(res.stdout);

    assert.equal(report.ok, true);
    assert.equal(report.mode, "live");
    assert.equal(report.referential_integrity.in_memory_fk_violations, 0);
    assert.equal(report.referential_integrity.disposable_fk_violations, 0);
    assert.equal(report.disposable_copy_check.integrity, "ok");
    assert.equal(report.disposable_copy_check.row_parity, true);
    assert.equal(report.disposable_copy_check.rollback_preserved, true);
    assert.equal(report.table_row_counts.users, 2);
    assert.equal(report.table_row_counts.api_keys, 1);
    assert.equal(report.table_row_counts.tasks, 2);
    assert.equal(report.table_row_counts.findings, 2);
    assert.equal(report.table_row_counts.finding_groups, 2);
    assert.equal(report.table_row_counts.task_events, 5);
    assert.equal(report.table_row_counts.fp_memory, 1);
    assert.equal(report.table_row_counts.sniper_runs, 1);

    const ddl = readFileSync(ddlPath, "utf8");
    assert.match(ddl, /\bBIGSERIAL\b/);
    assert.match(ddl, /\bTIMESTAMPTZ\b/);
    assert.match(ddl, /\bBOOLEAN\b/);
    assert.match(ddl, /\bDEFERRABLE INITIALLY DEFERRED\b/);

    const missingRes = runNode(PG_SCRIPT, [
      "--db",
      path.join(tmpDir, "missing.db"),
    ]);
    assert.notEqual(missingRes.status, 0);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("db_saturation_bench.mjs supports --help and rejects invalid CLI arguments", () => {
  const helpRes = runNode(BENCH_SCRIPT, ["--help"]);
  assert.equal(helpRes.status, 0, helpRes.stderr);
  for (const flag of [
    "--concurrency",
    "--tasks",
    "--events-per-task",
    "--api-keys",
    "--server-bin",
    "--db-max-connections",
    "--db-busy-timeout-ms",
    "--keep-temp",
  ]) {
    assert.ok(helpRes.stdout.includes(flag), `expected ${flag} in --help output`);
  }

  const unknownFlag = runNode(BENCH_SCRIPT, ["--not-a-real-flag"]);
  assert.notEqual(unknownFlag.status, 0);
  assert.match(unknownFlag.stderr, /unknown argument/i);

  const missingVal = runNode(BENCH_SCRIPT, ["--concurrency"]);
  assert.notEqual(missingVal.status, 0);
  assert.match(missingVal.stderr, /missing value/i);

  const badNum = runNode(BENCH_SCRIPT, ["--concurrency", "not-a-number"]);
  assert.notEqual(badNum.status, 0);
  assert.match(badNum.stderr, /invalid numeric value/i);

  const badServerBin = runNode(BENCH_SCRIPT, [
    "--server-bin",
    "/tmp/nonexistent-secuscan-server-bin-45",
  ]);
  assert.notEqual(badServerBin.status, 0);
  assert.match(badServerBin.stderr, /server binary not found/i);
});

test("pg_migration_check.mjs and db_backup_restore.mjs handle >2 MiB chunked exports without ENOBUFS (#45)", () => {
  const tmpDir = mkdtempSync("/tmp/secuscan-db-scaling-large-");
  try {
    const dbPath = path.join(tmpDir, "large.db");
    const backupPath = path.join(tmpDir, "large.bak");
    createPopulatedWalDb(dbPath);

    // Insert 5,500 additional task_events (~459 B payload_json each => >2.5 MiB
    // serialized JSON across 11+ 500-row export chunks, exceeding Node's 1 MiB
    // default spawnSync maxBuffer).
    const extraEvents = 5500;
    const expectedEvents = 5 + extraEvents;
    execSqliteScript(
      dbPath,
      `
PRAGMA foreign_keys=ON;
BEGIN;
WITH RECURSIVE cnt(n) AS (
  SELECT 1
  UNION ALL
  SELECT n + 1 FROM cnt WHERE n < ${extraEvents}
)
INSERT INTO task_events (task_id, ts, level, payload_json, seq)
SELECT
  't-1',
  '2026-12-03T12:05:00.000Z',
  'log',
  '{"LogLine":{"stream":"stdout","line":"' || printf('%05d', n) || '-' || replace(hex(zeroblob(205)), '00', 'ab') || '"}}',
  n + 10
FROM cnt;
COMMIT;
PRAGMA wal_checkpoint(TRUNCATE);
`,
    );

    assert.ok(
      statSync(dbPath).size > 2 * 1024 * 1024,
      `expected populated DB > 2 MiB, got ${statSync(dbPath).size} bytes`,
    );

    const backends = [];
    if (hasCommand("sqlite3", ["-version"])) backends.push("sqlite3");
    if (hasCommand("python3", ["--version"])) backends.push("python3");
    assert.ok(backends.length > 0, "expected sqlite3 or python3 backend in PATH");

    for (const backend of backends) {
      const pgRes = runNode(PG_SCRIPT, ["--db", dbPath, "--backend", backend]);
      assert.equal(pgRes.status, 0, `pg_migration_check (${backend}) stderr: ${pgRes.stderr}`);
      const pgReport = JSON.parse(pgRes.stdout);

      assert.equal(pgReport.ok, true, `expected ok=true for backend ${backend}`);
      assert.equal(pgReport.backend, backend);
      assert.ok(pgReport.table_row_counts.task_events >= 5000);
      assert.equal(pgReport.table_row_counts.task_events, expectedEvents);
      assert.equal(pgReport.referential_integrity.in_memory_fk_violations, 0);
      assert.equal(pgReport.referential_integrity.disposable_fk_violations, 0);
      assert.equal(pgReport.disposable_copy_check.integrity, "ok");
      assert.equal(pgReport.disposable_copy_check.fk_violations, 0);
      assert.equal(pgReport.disposable_copy_check.row_parity, true);
      assert.deepEqual(pgReport.disposable_copy_check.mismatches, []);
      assert.equal(pgReport.disposable_copy_check.rollback_preserved, true);
    }

    const bakRes = runNode(BACKUP_SCRIPT, [
      "--db",
      dbPath,
      "--backup",
      backupPath,
    ]);
    assert.equal(bakRes.status, 0, `db_backup_restore stderr: ${bakRes.stderr}`);
    const bakReport = JSON.parse(bakRes.stdout);

    assert.equal(bakReport.ok, true);
    assert.equal(bakReport.integrity_check, "ok");
    assert.equal(bakReport.foreign_key_violations, 0);
    assert.equal(bakReport.row_counts.parity, true);
    assert.deepEqual(bakReport.row_counts.mismatches, []);
    assert.ok(bakReport.row_counts.backup_snapshot.task_events >= 5000);
    assert.equal(bakReport.row_counts.backup_snapshot.task_events, expectedEvents);
    assert.equal(bakReport.row_counts.restored.task_events, expectedEvents);
    assert.ok(existsSync(backupPath));
    assert.ok(statSync(backupPath).size > 2 * 1024 * 1024);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});
