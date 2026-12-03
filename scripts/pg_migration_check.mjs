#!/usr/bin/env node
/**
 * PostgreSQL compatibility & disposable-copy migration validator (issue #45).
 *
 * Inspects `crates/db/migrations/` and a populated SQLite DB (either --demo
 * or --db <path>), generates PostgreSQL-compatible DDL, exports rows preserving
 * IDs, timestamps, booleans, and foreign keys in topological parent-before-child
 * order, verifies referential integrity + row-count parity + transactional
 * rollback on a disposable copy (offline, no live PostgreSQL server needed),
 * and emits a structured JSON report.
 *
 * Usage:
 *   node scripts/pg_migration_check.mjs --demo
 *   node scripts/pg_migration_check.mjs --db /path/to/secuscan.db [--out-ddl /tmp/pg_schema.sql]
 */
import { spawnSync } from "node:child_process";
import {
  existsSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const DEFAULT_MIGRATIONS_DIR = path.join(ROOT, "crates", "db", "migrations");

const BOOLEAN_COLUMNS = new Set([
  "plugin_states.enabled",
  "tasks.output_truncated",
  "schedules.enabled",
  "findings.cisa_kev",
  "findings.verified",
  "notification_rules.enabled",
]);

const TIMESTAMP_COLUMNS = new Set([
  "ts",
  "created_at",
  "updated_at",
  "started_at",
  "finished_at",
  "expires_at",
  "last_used_at",
  "revoked_at",
  "consumed_at",
  "claimed_at",
  "last_heartbeat",
  "first_seen_at",
  "last_seen_at",
  "read_at",
  "last_hit_at",
  "received_at",
  "decided_at",
  "sent_at",
  "connected_at",
  "last_run_at",
  "next_run_at",
  "triage_at",
  "added_at",
]);

const AUTOINCREMENT_COLUMNS = new Set(["task_events.id", "policy_audit.id"]);

function parseArgs(argv) {
  const opts = {
    db: "",
    demo: false,
    migrationsDir: DEFAULT_MIGRATIONS_DIR,
    outDdl: "",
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
      case "--demo":
        opts.demo = true;
        break;
      case "--migrations-dir":
        opts.migrationsDir = next();
        break;
      case "--out-ddl":
        opts.outDdl = next();
        break;
      case "--backend":
        opts.backend = next();
        break;
      case "--keep-temp":
        opts.keepTemp = true;
        break;
      case "-h":
      case "--help":
        console.log(
          [
            "Usage: node scripts/pg_migration_check.mjs (--demo | --db <path>) [options]",
            "  --demo                   Build and validate against a populated /tmp SQLite DB",
            "  --db <path>              Validate against an existing SQLite DB",
            "  --migrations-dir <dir>   Path to SQL migrations (default: crates/db/migrations)",
            "  --out-ddl <path>         Write generated PostgreSQL DDL to file",
            "  --backend <mode>         auto | sqlite3 | python3 (default: auto)",
            "  --keep-temp              Preserve /tmp disposable artifacts",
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
  const res = spawnSync(cmd, args, { encoding: "utf8" });
  return !res.error && res.status === 0;
}

function detectBackend(preferred) {
  const haveSqlite3 = hasCommand("sqlite3", ["-version"]);
  const havePython3 = hasCommand("python3", ["--version"]);
  if (preferred === "sqlite3") {
    if (!haveSqlite3) throw new Error("sqlite3 CLI not found");
    return "sqlite3";
  }
  if (preferred === "python3") {
    if (!havePython3) throw new Error("python3 not found");
    return "python3";
  }
  if (haveSqlite3) return "sqlite3";
  if (havePython3) return "python3";
  throw new Error(
    "neither `sqlite3` CLI nor `python3` (stdlib sqlite3) is available in PATH",
  );
}

function execSql(backend, dbPath, sql) {
  if (backend === "sqlite3") {
    const res = spawnSync("sqlite3", [dbPath], { input: sql, encoding: "utf8" });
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
  });
  if (res.error) throw res.error;
  if (res.status !== 0) {
    throw new Error(`python3 sqlite3 exec failed (${res.status}): ${res.stderr || res.stdout}`);
  }
}

function queryJson(backend, dbPath, sql) {
  if (backend === "sqlite3") {
    const res = spawnSync("sqlite3", ["-json", dbPath, sql], {
      encoding: "utf8",
    });
    if (res.error) throw res.error;
    if (res.status !== 0) {
      throw new Error(`sqlite3 query failed (${res.status}): ${res.stderr || res.stdout}`);
    }
    const out = (res.stdout || "").trim();
    return out ? JSON.parse(out) : [];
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
  const res = spawnSync("python3", ["-c", py, dbPath, sql], {
    encoding: "utf8",
  });
  if (res.error) throw res.error;
  if (res.status !== 0) {
    throw new Error(`python3 query failed (${res.status}): ${res.stderr || res.stdout}`);
  }
  const out = (res.stdout || "").trim();
  return out ? JSON.parse(out) : [];
}

function scanMigrationsConstructs(migrationsDir) {
  const files = readdirSync(migrationsDir)
    .filter((f) => f.endsWith(".sql"))
    .sort();
  const counts = {
    autoincrement: 0,
    coalesce_expression_index: 0,
    insert_or_ignore: 0,
    rowid_references: 0,
    partial_indexes: 0,
    strftime_calls: 0,
    integer_booleans: 0,
    text_timestamps: 0,
  };
  const combinedSql = [];
  for (const file of files) {
    const sql = readFileSync(path.join(migrationsDir, file), "utf8");
    combinedSql.push(sql);
    counts.autoincrement += (sql.match(/\bAUTOINCREMENT\b/gi) || []).length;
    counts.coalesce_expression_index += (
      sql.match(/CREATE\s+UNIQUE\s+INDEX[\s\S]*?COALESCE\s*\(/gi) || []
    ).length;
    counts.insert_or_ignore += (sql.match(/\bINSERT\s+OR\s+IGNORE\b/gi) || []).length;
    counts.rowid_references += (sql.match(/\browid\b/gi) || []).length;
    counts.partial_indexes += (
      sql.match(/CREATE\s+(?:UNIQUE\s+)?INDEX[^;]*\bWHERE\b/gi) || []
    ).length;
    counts.strftime_calls += (sql.match(/\bstrftime\s*\(/gi) || []).length;
  }
  return { files, counts, combinedSql: combinedSql.join("\n;\n") };
}

function seedDemoDb(backend, dbPath, combinedMigrationsSql) {
  execSql(
    backend,
    dbPath,
    `PRAGMA journal_mode=WAL;\nPRAGMA foreign_keys=ON;\n${combinedMigrationsSql}`,
  );
  // Seed parent -> child -> cyclic (tasks <-> findings <-> sniper_runs) rows.
  const seed = `
PRAGMA foreign_keys=ON;

INSERT INTO users (id, email, name, password_hash, role, created_at)
VALUES
  ('u-1', 'admin@pgcheck.local', 'Admin', 'hash1', 'admin', '2026-12-03T11:00:00.000Z'),
  ('u-2', 'analyst@pgcheck.local', 'Analyst', 'hash2', 'scanner', '2026-12-03T11:01:00.000Z');

INSERT INTO workspaces (id, name, description, created_by, created_at, access_mode)
VALUES
  ('ws-1', 'Lab Workspace', 'PG migration check', 'u-1', '2026-12-03T11:02:00.000Z', 'private');

INSERT INTO workspace_members (workspace_id, user_id, role, added_at, added_by)
VALUES
  ('ws-1', 'u-2', 'editor', '2026-12-03T11:02:30.000Z', 'u-1');

INSERT INTO api_keys (id, user_id, name, prefix, key_hash, scope, issued_by, created_at, last_used_at)
VALUES
  ('ak-1', 'u-2', 'ci', 'scsk_pgcheck1', 'hash_ak_1', 'full', 'u-1', '2026-12-03T11:03:00.000Z', '2026-12-03T11:04:00.000Z');

INSERT INTO plugin_states (plugin_id, enabled)
VALUES ('port-scanner', 1), ('nuclei', 0);

INSERT INTO schedules (id, user_id, workspace_id, name, plugin_id, inputs_json, interval_seconds, enabled, next_run_at, created_at, frequency)
VALUES ('sch-1', 'u-1', 'ws-1', 'Nightly', 'port-scanner', '{"target":"127.0.0.1"}', 86400, 1, '2026-12-04T11:00:00.000Z', '2026-12-03T11:04:00.000Z', 'daily');

INSERT INTO tasks (id, user_id, plugin_id, plugin_name, target, status, inputs_json, options_json, output_truncated, created_at, started_at, finished_at, workspace_id, schedule_id)
VALUES
  ('t-1', 'u-2', 'http-headers', 'HTTP Headers', 'https://app.test', 'completed', '{"target":"https://app.test"}', '{}', 0, '2026-12-03T11:05:00.000Z', '2026-12-03T11:05:01.000Z', '2026-12-03T11:05:05.000Z', 'ws-1', 'sch-1'),
  ('t-2', 'u-2', 'port-scanner', 'Port Scanner', '127.0.0.1', 'completed', '{"target":"127.0.0.1"}', '{}', 1, '2026-12-03T11:06:00.000Z', '2026-12-03T11:06:01.000Z', '2026-12-03T11:06:05.000Z', NULL, NULL);

INSERT INTO finding_groups (id, workspace_id, plugin_id, title_norm, target_fingerprint, created_at)
VALUES
  ('fg-ws', 'ws-1', 'http-headers', 'missing hsts', 'app.test', '2026-12-03T11:05:05.000Z'),
  ('fg-personal', NULL, 'port-scanner', 'open port 80', '127.0.0.1', '2026-12-03T11:06:05.000Z');

INSERT INTO fp_memory (id, workspace_id, plugin_id, title_norm, target_fingerprint, decided_by, decided_at, reason)
VALUES
  ('fp-1', NULL, 'port-scanner', 'open port 80', '127.0.0.1', 'u-1', '2026-12-03T11:06:10.000Z', 'expected');

INSERT INTO findings (id, task_id, plugin_id, severity, kind, analyst_status, category, title, description, remediation, proof, url, metadata_json, created_at, group_id, cisa_kev, verified, plugin_version, fingerprint)
VALUES
  ('f-1', 't-1', 'http-headers', 'high', 'validated_issue', 'confirmed', 'Headers', 'Missing HSTS', 'desc', 'rem', 'proof', 'https://app.test/', '{}', '2026-12-03T11:05:05.000Z', 'fg-ws', 1, 1, '1.0.0', 'fp-hsts'),
  ('f-2', 't-2', 'port-scanner', 'info', 'observation', 'false_positive', 'Network', 'Open port 80', 'desc', '', '80/tcp', NULL, '{}', '2026-12-03T11:06:05.000Z', 'fg-personal', 0, NULL, '1.0.0', 'fp-p80');

INSERT INTO sniper_runs (id, finding_id, workspace_id, category, target, status, state_json, outcome, created_by, created_at, finished_at)
VALUES
  ('sr-1', 'f-1', 'ws-1', 'Headers', 'https://app.test/', 'completed', '[]', 'proven', 'u-2', '2026-12-03T11:07:00.000Z', '2026-12-03T11:07:10.000Z');

UPDATE tasks SET sniper_run_id = 'sr-1' WHERE id = 't-1';

INSERT INTO task_events (task_id, ts, level, payload_json, seq)
VALUES
  ('t-1', '2026-12-03T11:05:01.000Z', 'phase', '{"Phase":"running"}', 1),
  ('t-1', '2026-12-03T11:05:05.000Z', 'finished', '{"Finished":{"status":"completed","exit_code":0}}', 2),
  ('t-2', '2026-12-03T11:06:01.000Z', 'phase', '{"Phase":"running"}', 1),
  ('t-2', '2026-12-03T11:06:05.000Z', 'finished', '{"Finished":{"status":"completed","exit_code":0}}', 2);
`;
  execSql(backend, dbPath, seed);
}

function inspectSchema(backend, dbPath) {
  const tableRows = queryJson(
    backend,
    dbPath,
    "SELECT name, sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name != '_sqlx_migrations' ORDER BY name",
  );
  const indexRows = queryJson(
    backend,
    dbPath,
    "SELECT name, tbl_name, sql FROM sqlite_master WHERE type='index' AND sql IS NOT NULL AND tbl_name != '_sqlx_migrations' ORDER BY tbl_name, name",
  );

  const tables = {};
  for (const row of tableRows) {
    const cols = queryJson(backend, dbPath, `PRAGMA table_info("${row.name}")`);
    const fks = queryJson(backend, dbPath, `PRAGMA foreign_key_list("${row.name}")`);
    tables[row.name] = {
      name: row.name,
      sqliteSql: row.sql,
      columns: cols.map((c) => ({
        name: c.name,
        sqliteType: (c.type || "TEXT").toUpperCase(),
        notnull: Number(c.notnull) === 1,
        dflt_value: c.dflt_value,
        pk: Number(c.pk),
      })),
      foreignKeys: fks.map((f) => ({
        id: f.id,
        seq: f.seq,
        table: f.table,
        from: f.from,
        to: f.to,
        on_delete: f.on_delete,
      })),
    };
  }
  return { tables, indexes: indexRows };
}

function mapPgColumnType(tableName, col) {
  const fq = `${tableName}.${col.name}`;
  if (AUTOINCREMENT_COLUMNS.has(fq)) {
    return { pgType: "BIGSERIAL", isBoolean: false, isTimestamp: false, isSerial: true };
  }
  if (BOOLEAN_COLUMNS.has(fq)) {
    return { pgType: "BOOLEAN", isBoolean: true, isTimestamp: false, isSerial: false };
  }
  if (TIMESTAMP_COLUMNS.has(col.name)) {
    return { pgType: "TIMESTAMPTZ", isBoolean: false, isTimestamp: true, isSerial: false };
  }
  switch (col.sqliteType) {
    case "INTEGER":
      return { pgType: "INTEGER", isBoolean: false, isTimestamp: false, isSerial: false };
    case "REAL":
      return { pgType: "DOUBLE PRECISION", isBoolean: false, isTimestamp: false, isSerial: false };
    case "BLOB":
      return { pgType: "BYTEA", isBoolean: false, isTimestamp: false, isSerial: false };
    default:
      return { pgType: "TEXT", isBoolean: false, isTimestamp: false, isSerial: false };
  }
}

function mapPgDefault(dflt, isBoolean) {
  if (dflt === null || dflt === undefined) return null;
  const s = String(dflt).trim();
  if (isBoolean) {
    if (s === "0" || s.toLowerCase() === "false") return "false";
    if (s === "1" || s.toLowerCase() === "true") return "true";
  }
  return s;
}

function topologicalTableOrder(tables) {
  const names = Object.keys(tables).sort();
  const deps = new Map();
  const rdeps = new Map();
  const cyclicBackEdges = [];

  for (const name of names) {
    deps.set(name, new Set());
    rdeps.set(name, new Set());
  }
  for (const name of names) {
    for (const fk of tables[name].foreignKeys) {
      if (fk.table === name || !deps.has(fk.table)) continue;
      // Break the known tasks <-> findings <-> sniper_runs cycle on the nullable
      // tasks.sniper_run_id (ON DELETE SET NULL) edge so two-pass backfill works.
      if (name === "tasks" && fk.from === "sniper_run_id" && fk.table === "sniper_runs") {
        cyclicBackEdges.push({
          table: name,
          column: fk.from,
          references: `${fk.table}(${fk.to})`,
          strategy: "load tasks with sniper_run_id = NULL, then UPDATE after sniper_runs",
        });
        continue;
      }
      deps.get(name).add(fk.table);
      rdeps.get(fk.table).add(name);
    }
  }

  const inDegree = new Map();
  const queue = [];
  for (const name of names) {
    const deg = deps.get(name).size;
    inDegree.set(name, deg);
    if (deg === 0) queue.push(name);
  }
  queue.sort();

  const order = [];
  while (queue.length > 0) {
    const cur = queue.shift();
    order.push(cur);
    for (const child of [...rdeps.get(cur)].sort()) {
      const nextDeg = inDegree.get(child) - 1;
      inDegree.set(child, nextDeg);
      if (nextDeg === 0) {
        queue.push(child);
        queue.sort();
      }
    }
  }

  // Fallback for any unexpected cycle (append deterministic remaining names)
  const remaining = names.filter((n) => !order.includes(n));
  if (remaining.length > 0) {
    throw new Error(`unexpected FK cycle remaining among tables: ${remaining.join(", ")}`);
  }

  return { order, cyclicBackEdges };
}

function generatePostgresDdl(schema, order) {
  const lines = [
    "-- Auto-generated PostgreSQL DDL prototype from SQLite migrations (issue #45)",
    "-- Nullable cycle edge (tasks.sniper_run_id -> sniper_runs.id) is DEFERRABLE INITIALLY DEFERRED",
    "-- so bulk migration can load in topological order inside a single transaction.",
    "",
  ];

  for (const tableName of order) {
    const t = schema.tables[tableName];
    const pkCols = t.columns
      .filter((c) => c.pk > 0)
      .sort((a, b) => a.pk - b.pk)
      .map((c) => c.name);
    const fkByCol = new Map();
    for (const fk of t.foreignKeys) {
      fkByCol.set(fk.from, fk);
    }

    const colDefs = [];
    for (const col of t.columns) {
      const mapped = mapPgColumnType(tableName, col);
      let def = `    ${col.name} ${mapped.pgType}`;
      if (mapped.isSerial) {
        def += " PRIMARY KEY";
      } else if (col.pk === 1 && pkCols.length === 1) {
        def += " PRIMARY KEY";
      }
      if (col.notnull && !mapped.isSerial && !(col.pk > 0 && pkCols.length === 1)) {
        def += " NOT NULL";
      }
      const dflt = mapPgDefault(col.dflt_value, mapped.isBoolean);
      if (dflt !== null && !mapped.isSerial) {
        def += ` DEFAULT ${dflt}`;
      }
      const fk = fkByCol.get(col.name);
      if (fk) {
        const onDel =
          fk.on_delete && fk.on_delete !== "NO ACTION"
            ? ` ON DELETE ${fk.on_delete}`
            : "";
        const defer =
          tableName === "tasks" && col.name === "sniper_run_id"
            ? " DEFERRABLE INITIALLY DEFERRED"
            : "";
        def += ` REFERENCES ${fk.table}(${fk.to})${onDel}${defer}`;
      }
      colDefs.push(def);
    }
    if (pkCols.length > 1) {
      colDefs.push(`    PRIMARY KEY (${pkCols.join(", ")})`);
    }

    lines.push(`CREATE TABLE IF NOT EXISTS ${tableName} (`);
    lines.push(colDefs.join(",\n"));
    lines.push(");");
    lines.push("");
  }

  for (const idx of schema.indexes) {
    if (!idx.sql) continue;
    let pgIdx = idx.sql.trim().replace(/^CREATE\s+(UNIQUE\s+)?INDEX\s+(?!IF\s+NOT\s+EXISTS)/i, "CREATE $1INDEX IF NOT EXISTS ");
    if (!pgIdx.endsWith(";")) pgIdx += ";";
    lines.push(pgIdx);
  }

  return lines.join("\n");
}

function convertRowForPostgres(tableName, row, columns) {
  const out = {};
  for (const col of columns) {
    const val = row[col.name];
    const mapped = mapPgColumnType(tableName, col);
    if (val === null || val === undefined) {
      out[col.name] = null;
      continue;
    }
    if (mapped.isBoolean) {
      out[col.name] = Number(val) !== 0;
    } else if (mapped.isTimestamp) {
      const parsed = Date.parse(String(val));
      if (Number.isNaN(parsed)) {
        throw new Error(`invalid timestamp in ${tableName}.${col.name}: ${val}`);
      }
      out[col.name] = String(val);
    } else {
      out[col.name] = val;
    }
  }
  return out;
}

function validateForeignKeysInMemory(schema, exportedRowsByTable) {
  const violations = [];
  for (const [tableName, t] of Object.entries(schema.tables)) {
    const rows = exportedRowsByTable[tableName] || [];
    for (const fk of t.foreignKeys) {
      const parentRows = exportedRowsByTable[fk.table] || [];
      const parentSet = new Set(parentRows.map((r) => r[fk.to]));
      for (const r of rows) {
        const val = r[fk.from];
        if (val === null || val === undefined) continue;
        if (!parentSet.has(val)) {
          violations.push({
            table: tableName,
            column: fk.from,
            value: val,
            references: `${fk.table}(${fk.to})`,
          });
        }
      }
    }
  }
  return violations;
}

function escapeSqlLiteral(v) {
  if (v === null || v === undefined) return "NULL";
  if (Buffer.isBuffer(v) || v instanceof Uint8Array) {
    return `X'${Buffer.from(v).toString("hex")}'`;
  }
  if (typeof v === "number") return Number.isFinite(v) ? String(v) : "NULL";
  if (typeof v === "boolean") return v ? "1" : "0";
  return `'${String(v).replace(/'/g, "''")}'`;
}

function verifyDisposableCopyAndRollback(backend, disposableDb, schema, order, rawRowsByTable, combinedMigrationsSql) {
  execSql(
    backend,
    disposableDb,
    `PRAGMA journal_mode=WAL;\nPRAGMA foreign_keys=ON;\n${combinedMigrationsSql}`,
  );

  // Two-pass bulk import inside one transaction: clear migration-seeded defaults
  // (e.g. branding id=1), load in topological order with cyclic tasks.sniper_run_id
  // cleared, then restore tasks.sniper_run_id after sniper_runs is loaded.
  const statements = ["PRAGMA foreign_keys=ON;", "BEGIN;", "DELETE FROM branding;"];
  const deferredSniperLinks = [];

  for (const tableName of order) {
    const t = schema.tables[tableName];
    const rows = rawRowsByTable[tableName] || [];
    if (rows.length === 0) continue;
    const colNames = t.columns.map((c) => c.name);
    for (const row of rows) {
      const vals = colNames.map((col) => {
        if (tableName === "tasks" && col === "sniper_run_id" && row[col] != null) {
          deferredSniperLinks.push({ id: row.id, sniper_run_id: row[col] });
          return "NULL";
        }
        return escapeSqlLiteral(row[col]);
      });
      statements.push(
        `INSERT INTO "${tableName}" (${colNames.map((c) => `"${c}"`).join(", ")}) VALUES (${vals.join(", ")});`,
      );
    }
  }
  for (const link of deferredSniperLinks) {
    statements.push(
      `UPDATE tasks SET sniper_run_id = ${escapeSqlLiteral(link.sniper_run_id)} WHERE id = ${escapeSqlLiteral(link.id)};`,
    );
  }
  statements.push("COMMIT;");
  execSql(backend, disposableDb, statements.join("\n"));

  const fkViolations = queryJson(
    backend,
    disposableDb,
    "PRAGMA foreign_key_check;",
  );
  const integrityRows = queryJson(backend, disposableDb, "PRAGMA integrity_check;");
  const integrity =
    integrityRows.length === 1
      ? Object.values(integrityRows[0])[0]
      : JSON.stringify(integrityRows);

  const countParity = {};
  const mismatches = [];
  for (const tableName of order) {
    const srcCount = (rawRowsByTable[tableName] || []).length;
    const dstCount = Number(
      queryJson(backend, disposableDb, `SELECT COUNT(*) AS c FROM "${tableName}"`)[0]?.c ?? 0,
    );
    countParity[tableName] = { source: srcCount, disposable_copy: dstCount };
    if (srcCount !== dstCount) mismatches.push(tableName);
  }

  // Simulated rollback test on the disposable copy: insert a synthetic user,
  // verify it exists inside tx, then ROLLBACK and prove count is unchanged.
  const preUsers = Number(
    queryJson(backend, disposableDb, "SELECT COUNT(*) AS c FROM users")[0]?.c ?? 0,
  );
  execSql(
    backend,
    disposableDb,
    `BEGIN;
INSERT INTO users (id, email, name, password_hash, role, created_at)
VALUES ('rollback-probe', 'rollback@probe.local', 'Probe', 'h', 'viewer', '2026-12-03T12:00:00.000Z');
DELETE FROM task_events;
ROLLBACK;`,
  );
  const postUsers = Number(
    queryJson(backend, disposableDb, "SELECT COUNT(*) AS c FROM users")[0]?.c ?? 0,
  );
  const postEvents = Number(
    queryJson(backend, disposableDb, "SELECT COUNT(*) AS c FROM task_events")[0]?.c ?? 0,
  );
  const rollbackPreserved =
    preUsers === postUsers && postEvents === (rawRowsByTable.task_events || []).length;

  return {
    integrity,
    fk_violations: fkViolations.length,
    mismatches,
    row_parity: mismatches.length === 0,
    rollback_preserved: rollbackPreserved,
  };
}

function main() {
  const t0 = Date.now();
  const opts = parseArgs(process.argv.slice(2));
  const backend = detectBackend(opts.backend);
  const tempDir = mkdtempSync("/tmp/secuscan-pg-check-");

  try {
    const scan = scanMigrationsConstructs(opts.migrationsDir);
    const sourceDb = opts.demo
      ? path.join(tempDir, "source.db")
      : path.resolve(opts.db);
    if (opts.demo) {
      seedDemoDb(backend, sourceDb, scan.combinedSql);
    } else if (!existsSync(sourceDb)) {
      throw new Error(`source DB not found: ${sourceDb}`);
    }

    const schema = inspectSchema(backend, sourceDb);
    let integerBooleans = 0;
    let textTimestamps = 0;
    for (const [tableName, t] of Object.entries(schema.tables)) {
      for (const col of t.columns) {
        const mapped = mapPgColumnType(tableName, col);
        if (mapped.isBoolean) integerBooleans++;
        if (mapped.isTimestamp) textTimestamps++;
      }
    }
    scan.counts.integer_booleans = integerBooleans;
    scan.counts.text_timestamps = textTimestamps;
    const { order, cyclicBackEdges } = topologicalTableOrder(schema.tables);
    const pgDdl = generatePostgresDdl(schema, order);
    if (opts.outDdl) {
      writeFileSync(path.resolve(opts.outDdl), pgDdl + "\n", "utf8");
    }

    const rawRowsByTable = {};
    const pgRowsByTable = {};
    const tableExportSummary = {};
    let totalRows = 0;

    for (const tableName of order) {
      const t = schema.tables[tableName];
      const rows = queryJson(backend, sourceDb, `SELECT * FROM "${tableName}"`);
      rawRowsByTable[tableName] = rows;
      pgRowsByTable[tableName] = rows.map((r) =>
        convertRowForPostgres(tableName, r, t.columns),
      );
      tableExportSummary[tableName] = rows.length;
      totalRows += rows.length;
    }

    const memoryFkViolations = validateForeignKeysInMemory(schema, pgRowsByTable);
    const disposableDb = path.join(tempDir, "disposable.db");
    const disposableCheck = verifyDisposableCopyAndRollback(
      backend,
      disposableDb,
      schema,
      order,
      rawRowsByTable,
      scan.combinedSql,
    );

    const ok =
      memoryFkViolations.length === 0 &&
      disposableCheck.integrity === "ok" &&
      disposableCheck.fk_violations === 0 &&
      disposableCheck.row_parity &&
      disposableCheck.rollback_preserved;

    const report = {
      ok,
      mode: opts.demo ? "demo" : "live",
      backend,
      migrations_count: scan.files.length,
      tables_count: order.length,
      indexes_count: schema.indexes.length,
      total_rows_exported: totalRows,
      topological_order: order,
      cyclic_back_edges: cyclicBackEdges,
      sqlite_constructs_in_migrations: scan.counts,
      table_row_counts: tableExportSummary,
      referential_integrity: {
        in_memory_fk_violations: memoryFkViolations.length,
        disposable_fk_violations: disposableCheck.fk_violations,
      },
      disposable_copy_check: disposableCheck,
      pg_ddl_bytes: Buffer.byteLength(pgDdl, "utf8"),
      pg_ddl_preview: pgDdl.split("\n").slice(0, 40).join("\n"),
      temp_dir: opts.keepTemp ? tempDir : null,
      duration_ms: Date.now() - t0,
    };

    console.log(JSON.stringify(report, null, 2));
    console.error(
      `[pg_migration_check] ok=${ok} tables=${order.length} indexes=${schema.indexes.length} ` +
        `rows=${totalRows} fk_violations=${memoryFkViolations.length + disposableCheck.fk_violations} ` +
        `rollback_ok=${disposableCheck.rollback_preserved}`,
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
  console.error(`[pg_migration_check] fatal: ${err?.message || err}`);
  process.exit(1);
}
