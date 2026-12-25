# Database Scaling Path & Deployment Limits (`#45`)

SecuScan v2 uses **SQLite (WAL mode)** as its default persistence engine for single-node and self-hosted deployments. This document defines the explicit support boundary, documents the hot-path optimizations and saturation benchmark results, establishes the live WAL backup/restore procedure, and specifies the PostgreSQL migration plan and `#34` distributed-execution coordination boundary.

---

## 1. Supported Topology vs Unsupported Setups

### Supported SQLite Topology

- **Single API instance (`secuscan-server`)** writing to a **local filesystem** (`SECUSCAN_DB_URL=sqlite://./data/secuscan.db?mode=rwc`).
- Optional **local `secuscan-worker` and `secuscan-oob-dns` processes** on the **same host** sharing the local SQLite database (`SECUSCAN_EXEC_MODE=workers`), coordinating task claims via `BEGIN IMMEDIATE` transactions.

SQLite remains the default zero-dependency configuration for single-node and self-hosted deployments.

### Explicitly Unsupported SQLite Setups

1. **Multiple `secuscan-server` API replicas sharing one SQLite file** (even on the same host or via shared storage).
2. **SQLite files placed on network/distributed filesystems** (**NFS, SMB/CIFS, AWS EFS, GlusterFS, CephFS**).

### What Breaks in Unsupported Setups

| Failure Mode | Mechanism | Impact |
|---|---|---|
| **WAL `-shm` shared memory** | SQLite WAL mode uses a memory-mapped `-shm` index file (`mmap` + POSIX/fcntl advisory locks) that requires coherent single-kernel page cache and local locking. | Network filesystems (NFS/SMB/EFS) cause stale locks, silent WAL corruption, or `SQLITE_BUSY` / `SQLITE_IOERR` crashes. |
| **Process-local `TaskManager` SSE streams** | Live task output streams (`GET /api/v1/tasks/:id/stream`) are fanned out via in-memory `tokio::sync::mpsc` (`4096`) and `broadcast` (`1024`) channels inside `TaskManager`. | With 2+ API replicas, an SSE client routed to Replica B never receives live frames for a scan executing on Replica A. |
| **Process-local rate limiters** | `RateLimiter` (`SECUSCAN_RATE_LIMIT_GET`, `SECUSCAN_RATE_LIMIT_WRITE`) and `LoginLimiter` store sliding/fixed-window counters in process-local `Mutex<HashMap<...>>`. | Replicas do not share API quotas or brute-force login lockouts; effective limits multiply by replica count. |
| **SQLite single-writer lock contention** | SQLite permits at most one active write transaction at a time across all connections/processes. | High concurrent write volume across multiple API processes triggers `SQLITE_BUSY` timeouts once write queue latency exceeds `busy_timeout`. |

---

## 2. Persistence Initialization & Pool Configuration

Defined in `crates/db/src/lib.rs` and wired into `crates/api/src/config.rs` / `crates/api/src/main.rs`:

- **`DbConfig`** (`crates/db/src/lib.rs`):
  - `max_connections: u32` (default `5`)
  - `busy_timeout_ms: u64` (default `5000`)
- **`open(url)` / `open_with_config(url, cfg)`**:
  - `secuscan-worker`, `secuscan-oob-dns`, CLI, and tests call `secuscan_db::open(&url)` which delegates to `open_with_config(url, DbConfig::default())`, inheriting `busy_timeout(5000ms)` automatically.
  - `secuscan-server` calls `open_with_config` with:
    - `SECUSCAN_DB_MAX_CONNECTIONS` (default `5`, clamped `>= 1`)
    - `SECUSCAN_DB_BUSY_TIMEOUT_MS` (default `5000`, clamped `>= 100`)
  - Applied SQLite PRAGMAs on every connection in the pool:
    - `PRAGMA journal_mode = WAL`
    - `PRAGMA synchronous = NORMAL`
    - `PRAGMA busy_timeout = <cfg.busy_timeout_ms>`
    - `PRAGMA foreign_keys = ON`
  - Pool `acquire_timeout`: `10s`.

---

## 3. Hot-Path Review, Transaction Boundaries & Query Plans

### Write Hot Paths

1. **Task Outcome & Findings Batching (PR `#50`, `crates/db/src/repo/tasks.rs`)**:
   - `persist_task_outcome` and `persist_claimed_task_outcome` wrap terminal task `UPDATE`, FP-memory checks, `finding_groups` expression-index upserts (`ON CONFLICT`), triage inheritance, and `findings` bulk inserts inside **one `BEGIN IMMEDIATE` transaction**, rolling back cleanly on any failure or lost worker claim.
   - This eliminates partial terminal states and reduces per-finding commit overhead to a single WAL transaction per finished scan.
2. **API Key Verification Throttle (PR `#50`, `crates/db/src/repo/api_keys.rs`)**:
   - `repo::api_keys::verify` resolves keys via the unique index on `key_hash` and throttles `UPDATE api_keys SET last_used_at = ?1 WHERE key_hash = ?2` to **once every 60 seconds** per key.
   - Steady-state `X-API-Key` authenticated reads perform zero SQLite writes once `last_used_at` is within 60 s.
3. **Task-Event Recorder Micro-Batching (`#46` + `#45`, `crates/api/src/manager.rs`)**:
   - `recorder_with_cap` receives `EventEnvelope` items from the bounded `4096`-slot `mpsc` channel.
   - When backlog exists, it drains up to **64 ready envelopes** (`try_recv()`) and flushes consecutive normal events in **one transaction** via `repo::misc::insert_events_seq` (falling back to single-row `insert_event_seq` when `len == 1` to avoid extra `BEGIN`/`COMMIT` roundtrips when idle, and falling back per-event on non-busy batch errors so one deleted task never poisons sibling tasks' events).
   - Preserves exact 1-based per-task `seq`, `MAX_PERSISTED_EVENTS_PER_TASK = 10_000` cap enforcement, `history_truncated` markers, immediate `Finished` persistence, live-only SSE fallback (`persisted: false, db_id: None`) on DB errors, and `event_write_latency_ms` / `db_write_latency_ms` / `db_busy_errors_total` metrics.

### Retention & Bounding

- **`task_events`**: capped at `MAX_PERSISTED_EVENTS_PER_TASK = 10_000` rows per task (9,998 normal events + 1 `history_truncated` marker + 1 terminal `finished` row) identically in both `crates/api/src/manager.rs` and `crates/worker/src/main.rs`.
- **Log lines & raw output**: single log lines are capped at 64 KiB and total task `output` at `max_output_bytes` (default 8 MiB).
- **`workers` & `refresh_tokens`**: dead workers are pruned after `WORKER_HEARTBEAT_TIMEOUT_SECS = 120s`, and expired refresh tokens can be purged via `cleanup_expired_tokens`.

### Verified `EXPLAIN QUERY PLAN` Observations

Inspected against the compiled 20-migration schema:

| Query | Plan | Notes |
|---|---|---|
| `api_keys::verify` (`WHERE key_hash = ?1 AND revoked_at IS NULL`) | `SEARCH api_keys USING INDEX sqlite_autoindex_api_keys_2 (key_hash=?)` | O(1) unique index lookup. |
| `api_keys::last_used_at` (`UPDATE ... WHERE key_hash = ?2`) | `SEARCH api_keys USING INDEX sqlite_autoindex_api_keys_2 (key_hash=?)` | Throttled to 1 write / 60s / key. |
| `tasks::claim_next` (`WHERE status = 'queued' AND claimed_by IS NULL ORDER BY created_at ASC LIMIT 1`) | `SEARCH tasks USING INDEX idx_tasks_claimable (status=? AND claimed_by=?)` + `USE TEMP B-TREE FOR ORDER BY` | Partial index keeps queued set tiny; sort only touches currently queued rows. |
| `tasks::mark_running` (`WHERE id = ?2`) | `SEARCH tasks USING INDEX sqlite_autoindex_tasks_1 (id=?)` | Primary key lookup. |
| `tasks::list` (`WHERE workspace_id IS NULL AND user_id = ?1 ORDER BY created_at DESC`) | `SEARCH tasks USING INDEX idx_tasks_user (user_id=?)` | Covering `(user_id, created_at DESC)` index. |
| `task_events::list_events` / `last_persisted_seq_at_or_before` | `SEARCH task_events USING INDEX idx_task_events_task (task_id=? AND id>?)` | Composite index serves both forward replay (`?after=`) and backward seq lookup. |
| `finding_dedup` (`finding_groups` / `fp_memory` upsert & lookup) | `SEARCH ... USING INDEX idx_fg_unique_scope` / `idx_fp_memory_unique_scope` | `COALESCE(workspace_id, '')` expression unique indexes cover both workspace and personal scopes. |
| `tasks::find_previous_run` (`WHERE plugin_id=?1 AND target IS ?2 AND status='completed' ... ORDER BY created_at DESC`) | `SEARCH t USING INDEX idx_tasks_status (status=?)` + `USE TEMP B-TREE FOR ORDER BY` | Candidate future index `(plugin_id, status, created_at DESC)` if diff queries grow large. |

---

## 4. Reproducible SQLite Saturation Benchmark

`scripts/db_saturation_bench.mjs` boots a release `secuscan-server` against an isolated `/tmp` SQLite DB (`SECUSCAN_RATE_LIMIT_GET=0`, `SECUSCAN_RATE_LIMIT_WRITE=0`), creates an admin user + API keys, drives concurrent `bench-burst` scans emitting deterministic event bursts alongside concurrent `X-API-Key` authenticated reads, polls `#46`'s `GET /api/v1/metrics`, and reports latency, throughput, pool saturation, and DB/WAL bytes.

### Measured Local Results

Measured on Apple Silicon macOS (`secuscan-server` `--release`, `SECUSCAN_DB_MAX_CONNECTIONS=5`, `SECUSCAN_DB_BUSY_TIMEOUT_MS=5000`, `SECUSCAN_MAX_CONCURRENT_TASKS=max(concurrency, 8)`):

| Metric | Run 1 (`--concurrency 8 --tasks 20 --events-per-task 100 --api-keys 4`) | Run 2 (`--concurrency 16 --tasks 40 --events-per-task 200 --api-keys 4`) |
|---|---|---|
| **Wall Time** | `0.55 s` | `1.42 s` |
| **Tasks Completed / Failed** | `20 / 0` (`36.36 tasks/s`) | `40 / 0` (`28.17 tasks/s`) |
| **Task Latency (p50 / p95 / max)** | `159 ms / 345 ms / 345 ms` | `457 ms / 642 ms / 765 ms` |
| **Events Enqueued / Persisted / Dropped** | `2,100 / 2,100 / 0` (`3,818.18 events/s`) | `8,200 / 8,200 / 0` (`5,774.65 events/s`) |
| **Event DB Write Calls (Micro-Batched)** | `77` writes (~27.3 events/tx) | `207` writes (~39.6 events/tx) |
| **Event Write Latency (avg / max)** | `5.31 ms / 46.61 ms` | `5.06 ms / 136.04 ms` |
| **Max Observed Queue Depth (`cap=4096`)** | `1,240` | `4,096` (absorbed via backpressure, 0 dropped) |
| **Concurrent `X-API-Key` Reads (ok / err)** | `81 / 0` (`147.27 req/s`) | `205 / 0` (`144.37 req/s`) |
| **Total DB Write Calls (`db.write_latency_ms`)** | `97` (`avg 8.48 ms`, `max 75.97 ms`) | `247` (`avg 11.04 ms`, `max 358.39 ms`) |
| **`db.busy_errors_total`** | `0` | `0` |
| **Pool Size / Min Observed Idle** | `5 / 0` | `5 / 0` |
| **DB / WAL / SHM Size** | `860,160 B / 4,157,112 B / 32,768 B` (`5.05 MB`) | `2,621,440 B / 4,185,952 B / 32,768 B` (`6.84 MB`) |

Reproduce locally:

```bash
cargo build --locked --release --bin secuscan-server
node scripts/db_saturation_bench.mjs --concurrency 8 --tasks 20 --events-per-task 100
node scripts/db_saturation_bench.mjs --concurrency 16 --tasks 40 --events-per-task 200
```

### Practical Scaling Guidance

- **Healthy single-node envelope**: up to ~10–16 concurrent tasks and ~5,000 events/s burst on local SSD with `max_connections=5` and `busy_timeout=5000ms` (`0` busy errors, `0` dropped events).
- **Signals to migrate to PostgreSQL**:
  - Requirement for **>1 API replica** (HA / horizontal scale-out).
  - Sustained multi-host worker fleets or write latency consistently exceeding `100 ms` avg / frequent `db.busy_errors_total > 0` after raising `SECUSCAN_DB_BUSY_TIMEOUT_MS`.
  - Event queue depth consistently pinned at `4096` with `events.dropped_total > 0`.

---

## 5. Live WAL Backup & Restore SOP

Because SQLite runs in WAL mode, uncommitted/uncheckpointed transactions live in `secuscan.db-wal`. **Copying `secuscan.db` alone with `cp` risks missing WAL frames or capturing a torn snapshot.**

### Online Backup & Verification Command

Use `scripts/db_backup_restore.mjs` (uses `sqlite3` `VACUUM INTO` / `.backup`, with a `python3` stdlib `sqlite3.Connection.backup` fallback). Source, backup, and restore paths must name distinct files; the verifier rejects identical paths, symlink aliases, and existing hard-link aliases before it removes any output file. Row-count parity is checked against the immutable backup snapshot, so concurrent live writes after the snapshot do not invalidate a sound backup:

```bash
# Backup a live database and verify integrity + FKs + row-count parity on a restored copy:
node scripts/db_backup_restore.mjs \
  --db ./data/secuscan.db \
  --backup /var/backups/secuscan-$(date +%Y%m%dT%H%M%SZ).db

# Self-contained CI / smoke test against a populated WAL database:
node scripts/db_backup_restore.mjs --demo
```

### Restore Procedure

1. Stop `secuscan-server`, any `secuscan-worker` processes, and `secuscan-oob-dns`.
2. Move aside the corrupted/old `secuscan.db`, `secuscan.db-wal`, and `secuscan.db-shm` files.
3. Copy the verified backup file to `data/secuscan.db`.
4. Verify before starting:
   ```bash
   sqlite3 data/secuscan.db "PRAGMA integrity_check;"        # must return: ok
   sqlite3 data/secuscan.db "PRAGMA foreign_keys=ON; PRAGMA foreign_key_check;"  # must return empty
   ```
5. Start `secuscan-server` (startup automatically reconciles orphaned tasks/VPN profiles and applies any pending migrations).

---

## 6. PostgreSQL Compatibility Plan & Migration Tooling

### Complete SQLite-Specific Inventory

Across all 20 migration files (`crates/db/migrations/*.sql`, 38 tables, 58 indexes) and `crates/db/src/repo/*.rs`:

| SQLite Construct | Locations | PostgreSQL Equivalent / Action |
|---|---|---|
| `PRAGMA journal_mode=WAL`, `synchronous=NORMAL`, `busy_timeout`, `foreign_keys=ON` | `crates/db/src/lib.rs` | SQLite-only connection setup; omitted on `PgPool` (PostgreSQL enforces FKs and MVCC natively). |
| `BEGIN IMMEDIATE` | `crates/db/src/repo/tasks.rs` (`persist_task_outcome`, `claim_next`, `persist_claimed_task_outcome`), `users.rs` (`rotate_refresh_token`, `consume_mcp_approval`) | Standard `BEGIN` + `SELECT ... FOR UPDATE SKIP LOCKED` (for `claim_next`), `UPDATE ... WHERE ... RETURNING` (for token/approval consumption), or `SERIALIZABLE` / row locks. |
| `INTEGER PRIMARY KEY AUTOINCREMENT` | `0001_init.sql` (`task_events.id`, `policy_audit.id`) | `BIGSERIAL PRIMARY KEY`; after bulk data import run `SELECT setval(pg_get_serial_sequence(...), COALESCE(MAX(id), 1))`. |
| `last_insert_rowid()` | `crates/db/src/repo/misc.rs` (`insert_event_seq`, `insert_events_seq`) | `INSERT INTO task_events (...) VALUES (...) RETURNING id`. |
| `INSERT OR IGNORE` | `0011_workspace_access_mode.sql`, `crates/db/src/repo/v300_misc.rs` (`scan_group_members`) | `INSERT INTO ... VALUES (...) ON CONFLICT DO NOTHING`. |
| `IS ?N` (null-safe equality) | `crates/db/src/repo/tasks.rs` (`find_previous_run`: `t.target IS ?2`, `t.workspace_id IS ?6`) | `t.target IS NOT DISTINCT FROM $2` / `t.workspace_id IS NOT DISTINCT FROM $6`. |
| `rowid` | `0019_dedup_null_uniqueness.sql`, `crates/db/src/repo/v300_misc.rs` (`ORDER BY rowid` on `scan_group_members`) | Add explicit `created_at` / `position` column on `scan_group_members`; `0019` dedup cleanup is SQLite-historical. |
| `COALESCE(workspace_id, '')` expression unique indexes + `ON CONFLICT(COALESCE(...))` | `0019_dedup_null_uniqueness.sql`, `crates/db/src/repo/finding_dedup.rs` | Supported directly in PostgreSQL (`CREATE UNIQUE INDEX ... ON ... (COALESCE(workspace_id, ''), ...)` and matching `ON CONFLICT`). |
| Partial index (`WHERE status = 'queued'`) | `0018_worker_fleet.sql` (`idx_tasks_claimable`) | Supported natively in PostgreSQL. |
| `?1, ?2, ...` / `?` parameter syntax | All files in `crates/db/src/repo/` | PostgreSQL requires `$1, $2, ...` placeholders (requires a repository abstraction or `sqlx` backend module). |
| `TEXT` RFC 3339 timestamps (`66` columns) | All tables (`created_at`, `ts`, `expires_at`, `last_heartbeat`, etc.) | Map to `TIMESTAMPTZ` (bind `chrono::DateTime<Utc>` or parse RFC 3339 strings consistently). |
| `INTEGER` boolean flags (`6` columns) | `plugin_states.enabled`, `tasks.output_truncated`, `schedules.enabled`, `findings.cisa_kev`, `findings.verified`, `notification_rules.enabled` | Map to `BOOLEAN` (`0`/`1` converted to `false`/`true`, preserving `NULL` on `findings.verified`). |
| `BLOB` | `0005_v260_features.sql` (`branding.logo_png`) | Map to `BYTEA`. |
| `strftime('%Y-%m-%dT%H:%M:%SZ','now')` | `0005_v260_features.sql` (branding seed row) | `to_char(NOW() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')` or `NOW()` with `TIMESTAMPTZ`. |

### Topological Migration Order & Cyclic FK Resolution

All 38 tables form a DAG **except for one nullable cycle**:
`tasks` (`sniper_run_id` nullable `ON DELETE SET NULL`) -> `sniper_runs` (`finding_id`) -> `findings` (`task_id`) -> `tasks`.

Migration order therefore:
1. Creates all 38 tables and 58 indexes in PostgreSQL DDL, marking `tasks.sniper_run_id REFERENCES sniper_runs(id) ON DELETE SET NULL DEFERRABLE INITIALLY DEFERRED`.
2. Loads parent tables before child tables in topological order (`users`, `workspaces`, ..., `tasks` with `sniper_run_id = NULL`, `findings`, `sniper_runs`, `task_events`, ...), then updates `tasks.sniper_run_id` inside the same transaction (or uses deferred constraints).
3. Resets `BIGSERIAL` sequences on `task_events` and `policy_audit` and verifies row counts and FK integrity.

### Prototype Migration Check Tool

Validate schema translation, topological order, FK integrity, row-count parity, and transactional rollback on a disposable copy offline (no live PostgreSQL server required):

```bash
node scripts/pg_migration_check.mjs --demo
# Or against an existing SQLite DB and emit PostgreSQL DDL:
node scripts/pg_migration_check.mjs --db ./data/secuscan.db --out-ddl /tmp/secuscan_pg.sql
```

---

## 7. Coordination Assumptions with Distributed Workers (`#34`)

`#34` (`secuscan-worker`) currently relies on **shared single-host SQLite** (`BEGIN IMMEDIATE` task claims in `tasks::claim_next`). Running multiple API instances or cross-host worker fleets has a strict two-part dependency boundary:

1. **Database layer (`#45` -> PostgreSQL backend)**:
   - Replace SQLite pool + `BEGIN IMMEDIATE` + `?N` SQL queries with a PostgreSQL-compatible repository layer (`PgPool`, `FOR UPDATE SKIP LOCKED`, `$1` params, `RETURNING id`, `BOOLEAN`/`TIMESTAMPTZ`).
2. **Distributed coordination & fanout (`#34` -> Redis / external broker)**:
   - **Task queue & heartbeats**: cross-host workers claim jobs via Redis queue/streams or PostgreSQL `SKIP LOCKED` without relying on local disk.
   - **Cross-replica SSE fanout**: replace/bridge process-local `TaskManager` `broadcast::Sender<SseFrame>` with Redis Pub/Sub (or Streams) so an SSE client on any API replica receives live events from any worker/API replica, while `task_events` in PostgreSQL continues to power `?after=` replay.
   - **Shared rate limiting & login lockouts**: move `RateLimiter` and `LoginLimiter` buckets from process-local `Mutex<HashMap>` to Redis (or an atomic DB/store) so quotas apply globally across replicas.

**Hard policy**: Do **not** advertise or deploy multi-replica `secuscan-server` configurations until **both** the PostgreSQL persistence backend and `#34`'s distributed queue/pub-sub/rate-limit coordination are implemented.
