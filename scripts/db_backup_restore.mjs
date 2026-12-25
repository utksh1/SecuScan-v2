#!/usr/bin/env node
/**
 * Live WAL-safe SQLite backup & restore verification script (issue #45).
 *
 * Uses `sqlite3` CLI (`VACUUM INTO` / `.backup`) with a `python3` stdlib
 * `sqlite3` fallback. Exits non-zero if neither tool is available or if any
 * integrity, foreign-key, or row-count parity check fails.
 *
 * Usage:
 *   node scripts/db_backup_restore.mjs --demo
 *   node scripts/db_backup_restore.mjs --db /path/to/secuscan.db --backup /tmp/secuscan.bak.db
 */
import { spawnSync } from "node:child_process";
import {
  copyFileSync,
  existsSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  unlinkSync,
} from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const MIGRATIONS_DIR = path.join(ROOT, "crates", "db", "migrations");
const SPAWN_MAX_BUFFER = 64 * 1024 * 1024;
const REQUIRED_TABLES = [
  "users",
  "tasks",
  "findings",
  "finding_groups",
  "task_events",
];
const OPTIONAL_TABLES = ["api_keys", "fp_memory"];

function parseArgs(argv) {
  const opts = {
    db: "",
    backup: "",
    restore: "",
    demo: false,
    keepTemp: false,
    backend: "auto",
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
      case "--db":
        opts.db = next();
        break;
      case "--backup":
        opts.backup = next();
        break;
      case "--restore":
        opts.restore = next();
        break;
      case "--demo":
        opts.demo = true;
        break;
      case "--keep-temp":
        opts.keepTemp = true;
        break;
      case "--backend":
        opts.backend = next();
        break;
      case "-h":
      case "--help":
        console.log(
          [
            "Usage: node scripts/db_backup_restore.mjs (--demo | --db <path> [--backup <path>])",
            "  --demo              Run self-contained backup/restore test on a populated WAL DB under /tmp",
            "  --db <path>         Source SQLite database path",
            "  --backup <path>     Backup output path (defaults to temp path if omitted)",
            "  --restore <path>    Restore verification path (defaults to temp path)",
            "  --backend <mode>    auto | sqlite3 | python3 (default: auto)",
            "  --keep-temp         Preserve /tmp verification artifacts",
          ].join("\n"),
        );
        process.exit(0);
      default:
        throw new Error(`unknown argument: ${arg}`);
    }
  }
  if (!opts.demo && !opts.db) {
    throw new Error("must specify either --demo or --db <path>");
  }
  if (!["auto", "sqlite3", "python3"].includes(opts.backend)) {
    throw new Error(`invalid --backend: ${opts.backend}`);
  }
  return opts;
}

function hasCommand(cmd, args = ["--version"]) {
  const res = spawnSync(cmd, args, {
    encoding: "utf8",
    maxBuffer: SPAWN_MAX_BUFFER,
  });
  return !res.error && res.status === 0;
}

function detectBackend(preferred) {
  const haveSqlite3 = hasCommand("sqlite3", ["-version"]);
  const havePython3 = hasCommand("python3", ["--version"]);
  if (preferred === "sqlite3") {
    if (!haveSqlite3) {
      throw new Error("requested --backend sqlite3, but `sqlite3` CLI is not installed");
    }
    return "sqlite3";
  }
  if (preferred === "python3") {
    if (!havePython3) {
      throw new Error("requested --backend python3, but `python3` is not installed");
    }
    return "python3";
  }
  if (haveSqlite3) return "sqlite3";
  if (havePython3) return "python3";
  throw new Error(
    "neither `sqlite3` CLI nor `python3` (stdlib sqlite3) is available in PATH",
  );
}

function runSqlite3Json(dbPath, sql) {
  const res = spawnSync("sqlite3", ["-json", dbPath, sql], {
    encoding: "utf8",
    maxBuffer: SPAWN_MAX_BUFFER,
  });
  if (res.error) throw res.error;
  if (res.status !== 0) {
    throw new Error(`sqlite3 failed (${res.status}): ${res.stderr || res.stdout}`);
  }
  const out = (res.stdout || "").trim();
  return out ? JSON.parse(out) : [];
}

function runPythonScript(script, args) {
  const res = spawnSync("python3", ["-c", script, ...args], {
    encoding: "utf8",
    maxBuffer: SPAWN_MAX_BUFFER,
  });
  if (res.error) throw res.error;
  if (res.status !== 0) {
    throw new Error(`python3 sqlite3 failed (${res.status}): ${res.stderr || res.stdout}`);
  }
  return (res.stdout || "").trim();
}

function execSql(backend, dbPath, sql) {
  if (backend === "sqlite3") {
    const res = spawnSync("sqlite3", [dbPath], {
      input: sql,
      encoding: "utf8",
      maxBuffer: SPAWN_MAX_BUFFER,
    });
    if (res.error) throw res.error;
    if (res.status !== 0) {
      throw new Error(`sqlite3 exec failed (${res.status}): ${res.stderr || res.stdout}`);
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
    maxBuffer: SPAWN_MAX_BUFFER,
  });
  if (res.error) throw res.error;
  if (res.status !== 0) {
    throw new Error(`python3 sqlite3 exec failed (${res.status}): ${res.stderr || res.stdout}`);
  }
}

function queryJson(backend, dbPath, sql) {
  if (backend === "sqlite3") {
    return runSqlite3Json(dbPath, sql);
  }
  const py = `
import json, sqlite3, sys
conn = sqlite3.connect(sys.argv[1])
conn.row_factory = sqlite3.Row
conn.execute("PRAGMA foreign_keys=ON;")
cur = conn.execute(sys.argv[2])
rows = [dict(r) for r in cur.fetchall()]
conn.close()
print(json.dumps(rows))
`;
  const out = runPythonScript(py, [dbPath, sql]);
  return out ? JSON.parse(out) : [];
}

function performOnlineBackup(backend, sourceDb, backupPath) {
  if (existsSync(backupPath)) {
    unlinkSync(backupPath);
  }
  if (backend === "sqlite3") {
    const escaped = backupPath.replace(/'/g, "''");
    const vacuum = spawnSync("sqlite3", [sourceDb, `VACUUM INTO '${escaped}';`], {
      encoding: "utf8",
      maxBuffer: SPAWN_MAX_BUFFER,
    });
    if (!vacuum.error && vacuum.status === 0 && existsSync(backupPath)) {
      return "sqlite3:VACUUM_INTO";
    }
    // Fallback to `.backup` dot-command if VACUUM INTO is unavailable.
    const dotBackup = spawnSync(
      "sqlite3",
      [sourceDb, `.backup '${escaped}'`],
      { encoding: "utf8", maxBuffer: SPAWN_MAX_BUFFER },
    );
    if (dotBackup.error) throw dotBackup.error;
    if (dotBackup.status !== 0) {
      throw new Error(
        `sqlite3 backup failed: ${dotBackup.stderr || vacuum.stderr || "unknown error"}`,
      );
    }
    return "sqlite3:.backup";
  }

  const py = `
import sqlite3, sys
src = sqlite3.connect(sys.argv[1], timeout=10.0)
dst = sqlite3.connect(sys.argv[2])
with dst:
    src.backup(dst)
dst.close()
src.close()
`;
  runPythonScript(py, [sourceDb, backupPath]);
  return "python3:sqlite3.Connection.backup";
}

function pathsAlias(a, b) {
  const resolvedA = path.resolve(a);
  const resolvedB = path.resolve(b);
  if (resolvedA === resolvedB) return true;

  const canonical = (p) => {
    if (existsSync(p)) return realpathSync(p);
    const parent = path.dirname(p);
    try {
      return path.join(realpathSync(parent), path.basename(p));
    } catch {
      return p;
    }
  };
  if (canonical(resolvedA) === canonical(resolvedB)) return true;

  // Distinct hard-link paths still refer to the same database file. Detect
  // them before the backup routine unlinks its destination.
  if (existsSync(resolvedA) && existsSync(resolvedB)) {
    const aStat = statSync(resolvedA);
    const bStat = statSync(resolvedB);
    if (aStat.isFile() && bStat.isFile()) {
      return aStat.ino !== 0 && aStat.dev === bStat.dev && aStat.ino === bStat.ino;
    }
  }
  return false;
}

function validateDistinctDbPaths(sourceDb, backupPath, restoredDb) {
  const paths = [
    ["source database", sourceDb],
    ["backup output", backupPath],
    ["restore output", restoredDb],
  ];
  for (let i = 0; i < paths.length; i++) {
    for (let j = i + 1; j < paths.length; j++) {
      const [nameA, pathA] = paths[i];
      const [nameB, pathB] = paths[j];
      if (pathsAlias(pathA, pathB)) {
        throw new Error(`${nameA} and ${nameB} must use distinct files`);
      }
    }
  }
}

function seedDemoDatabase(backend, dbPath) {
  const migrationFiles = readdirSync(MIGRATIONS_DIR)
    .filter((f) => f.endsWith(".sql"))
    .sort();
  if (migrationFiles.length === 0) {
    throw new Error(`no migrations found in ${MIGRATIONS_DIR}`);
  }
  const ddl = migrationFiles
    .map((f) => readFileSync(path.join(MIGRATIONS_DIR, f), "utf8"))
    .join("\n;\n");
  execSql(
    backend,
    dbPath,
    `PRAGMA journal_mode=WAL;\nPRAGMA foreign_keys=ON;\n${ddl}`,
  );

  // Populate representative relational rows and leave WAL frames active
  // (journal_mode=WAL, wal_autocheckpoint disabled) to exercise live WAL snapshot.
  const seedSql = `
PRAGMA journal_mode=WAL;
PRAGMA wal_autocheckpoint=0;
PRAGMA foreign_keys=ON;

INSERT INTO users (id, email, name, password_hash, role, created_at)
VALUES
  ('u-admin', 'admin@demo.local', 'Admin', 'hash1', 'admin', '2026-12-03T10:00:00.000Z'),
  ('u-scan', 'scanner@demo.local', 'Scanner', 'hash2', 'scanner', '2026-12-03T10:01:00.000Z');

INSERT INTO api_keys (id, user_id, name, prefix, key_hash, scope, issued_by, created_at, last_used_at)
VALUES
  ('k-1', 'u-scan', 'ci-key', 'scsk_demo1234', 'deadbeef01', 'full', NULL, '2026-12-03T10:02:00.000Z', '2026-12-03T10:03:00.000Z');

INSERT INTO tasks (id, user_id, plugin_id, plugin_name, target, status, inputs_json, options_json, output_truncated, created_at, started_at, finished_at)
VALUES
  ('t-1', 'u-scan', 'port-scanner', 'Port Scanner', '127.0.0.1', 'completed', '{"target":"127.0.0.1"}', '{}', 0, '2026-12-03T10:04:00.000Z', '2026-12-03T10:04:01.000Z', '2026-12-03T10:04:05.000Z'),
  ('t-2', 'u-scan', 'http-headers', 'HTTP Headers', 'https://example.test', 'completed', '{"target":"https://example.test"}', '{}', 0, '2026-12-03T10:05:00.000Z', '2026-12-03T10:05:01.000Z', '2026-12-03T10:05:04.000Z');

INSERT INTO finding_groups (id, workspace_id, plugin_id, title_norm, target_fingerprint, created_at)
VALUES
  ('fg-1', NULL, 'http-headers', 'missing csp header', 'example.test', '2026-12-03T10:05:04.000Z');

INSERT INTO fp_memory (id, workspace_id, plugin_id, title_norm, target_fingerprint, decided_by, decided_at, reason)
VALUES
  ('fp-1', NULL, 'port-scanner', 'open port 80', '127.0.0.1', 'u-admin', '2026-12-03T10:04:06.000Z', 'expected listener');

INSERT INTO findings (id, task_id, plugin_id, severity, kind, analyst_status, category, title, description, remediation, proof, url, metadata_json, created_at, group_id, cisa_kev, plugin_version, fingerprint)
VALUES
  ('f-1', 't-2', 'http-headers', 'medium', 'validated_issue', 'new', 'Headers', 'Missing CSP Header', 'CSP absent', 'Add CSP', 'HTTP/1.1 200 OK', 'https://example.test/', '{}', '2026-12-03T10:05:04.000Z', 'fg-1', 0, '1.0.0', 'fp-hash-1'),
  ('f-2', 't-1', 'port-scanner', 'info', 'observation', 'false_positive', 'Network', 'Open port 80', 'Port 80 open', '', '80/tcp open', NULL, '{}', '2026-12-03T10:04:05.000Z', NULL, 0, '1.0.0', 'fp-hash-2');

INSERT INTO task_events (task_id, ts, level, payload_json, seq)
VALUES
  ('t-1', '2026-12-03T10:04:01.000Z', 'phase', '{"Phase":"running"}', 1),
  ('t-1', '2026-12-03T10:04:02.000Z', 'log', '{"LogLine":{"stream":"stdout","line":"scanning 127.0.0.1"}}', 2),
  ('t-1', '2026-12-03T10:04:05.000Z', 'finished', '{"Finished":{"status":"completed","exit_code":0}}', 3),
  ('t-2', '2026-12-03T10:05:01.000Z', 'phase', '{"Phase":"running"}', 1),
  ('t-2', '2026-12-03T10:05:04.000Z', 'finished', '{"Finished":{"status":"completed","exit_code":0}}', 2);
`;
  execSql(backend, dbPath, seedSql);
}

function getExistingTables(backend, dbPath) {
  const rows = queryJson(
    backend,
    dbPath,
    "SELECT name FROM sqlite_master WHERE type='table'",
  );
  return new Set(rows.map((r) => r.name));
}

function getRowCounts(backend, dbPath, tables) {
  const counts = {};
  for (const t of tables) {
    const rows = queryJson(backend, dbPath, `SELECT COUNT(*) AS c FROM "${t}"`);
    counts[t] = Number(rows[0]?.c ?? 0);
  }
  return counts;
}

function main() {
  const t0 = Date.now();
  const opts = parseArgs(process.argv.slice(2));
  const backend = detectBackend(opts.backend);
  const tempDir = mkdtempSync("/tmp/secuscan-db-backup-");

  try {
    const sourceDb = opts.demo
      ? path.join(tempDir, "source.db")
      : path.resolve(opts.db);
    if (opts.demo) {
      seedDemoDatabase(backend, sourceDb);
    } else if (!existsSync(sourceDb)) {
      throw new Error(`source DB does not exist: ${sourceDb}`);
    }

    const backupPath = opts.backup
      ? path.resolve(opts.backup)
      : path.join(tempDir, "backup.db");
    const restoredDb = opts.restore
      ? path.resolve(opts.restore)
      : path.join(tempDir, "restored.db");

    validateDistinctDbPaths(sourceDb, backupPath, restoredDb);

    const backupMethod = performOnlineBackup(backend, sourceDb, backupPath);

    // Simulate restore into a clean target file and enable foreign_keys check.
    if (existsSync(restoredDb)) unlinkSync(restoredDb);
    copyFileSync(backupPath, restoredDb);

    const integrityRows = queryJson(backend, restoredDb, "PRAGMA integrity_check;");
    const integrityValue =
      integrityRows.length === 1
        ? Object.values(integrityRows[0])[0]
        : JSON.stringify(integrityRows);

    const fkRows = queryJson(
      backend,
      restoredDb,
      "PRAGMA foreign_key_check;",
    );

    // Verify against the immutable backup snapshot. Counting the live source
    // after backup races with ordinary writes and can reject a valid backup.
    const existing = getExistingTables(backend, backupPath);
    for (const reqTable of REQUIRED_TABLES) {
      if (!existing.has(reqTable)) {
        throw new Error(`required table missing in source DB: ${reqTable}`);
      }
    }
    const tablesToCheck = [
      ...REQUIRED_TABLES,
      ...OPTIONAL_TABLES.filter((t) => existing.has(t)),
    ];
    const snapshotCounts = getRowCounts(backend, backupPath, tablesToCheck);
    const restoredCounts = getRowCounts(backend, restoredDb, tablesToCheck);

    const mismatches = tablesToCheck.filter(
      (t) => snapshotCounts[t] !== restoredCounts[t],
    );
    const parity = mismatches.length === 0;
    const ok =
      integrityValue === "ok" && fkRows.length === 0 && parity;

    const report = {
      ok,
      mode: opts.demo ? "demo" : "live",
      backend: backupMethod,
      source_db: sourceDb,
      backup_path: backupPath,
      restored_db: restoredDb,
      backup_bytes: statSync(backupPath).size,
      integrity_check: integrityValue,
      foreign_key_violations: fkRows.length,
      row_counts: {
        tables: tablesToCheck,
        backup_snapshot: snapshotCounts,
        restored: restoredCounts,
        mismatches,
        parity,
      },
      temp_dir: opts.keepTemp ? tempDir : null,
      duration_ms: Date.now() - t0,
    };

    console.log(JSON.stringify(report, null, 2));
    console.error(
      `[backup_restore] ok=${ok} method=${backupMethod} integrity=${integrityValue} ` +
        `fk_violations=${fkRows.length} parity=${parity} tables=${tablesToCheck.length}`,
    );
    if (!ok) {
      process.exitCode = 1;
    }
  } finally {
    if (!opts.keepTemp) {
      try {
        rmSync(tempDir, { recursive: true, force: true });
      } catch {
        // best effort
      }
    }
  }
}

try {
  main();
} catch (err) {
  console.error(`[backup_restore] fatal: ${err?.message || err}`);
  process.exit(1);
}
