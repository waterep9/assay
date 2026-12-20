"""SQLite 持久层。

约定：
- WAL 是库级设置，只在初始化连接时设置一次；`synchronous=NORMAL` / `busy_timeout` 是每连接设置。
- 进程级 `RLock` + `BEGIN IMMEDIATE` 把写事务串行化；`write()` 可嵌套，内层加入外层事务。
- 每个线程持有独立连接（thread-local），读走自动提交，不额外开事务。
- 时间一律由调用方传入，数据库层不取系统时间。
"""

from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS api_keys (
  id              TEXT PRIMARY KEY,
  name            TEXT NOT NULL,
  prefix          TEXT NOT NULL,
  key_hash        TEXT NOT NULL UNIQUE,
  scopes_json     TEXT NOT NULL,
  rate_capacity   REAL NOT NULL,
  rate_refill     REAL NOT NULL,
  max_concurrency INTEGER NOT NULL DEFAULT 4,
  active          INTEGER NOT NULL DEFAULT 1,
  created_at      REAL NOT NULL,
  last_used_at    REAL
);

CREATE TABLE IF NOT EXISTS profiles (
  id          TEXT PRIMARY KEY,
  name        TEXT NOT NULL UNIQUE,
  description TEXT NOT NULL DEFAULT '',
  created_at  REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS profile_versions (
  id          TEXT PRIMARY KEY,
  profile_id  TEXT NOT NULL,
  version     INTEGER NOT NULL,
  spec_json   TEXT NOT NULL,
  spec_sha256 TEXT NOT NULL,
  created_by  TEXT NOT NULL,
  created_at  REAL NOT NULL,
  UNIQUE (profile_id, version),
  UNIQUE (profile_id, spec_sha256)
);

CREATE TABLE IF NOT EXISTS jobs (
  id                TEXT PRIMARY KEY,
  key_id            TEXT NOT NULL,
  profile_id        TEXT NOT NULL,
  profile_name      TEXT NOT NULL,
  profile_version   INTEGER NOT NULL,
  request_sha256    TEXT NOT NULL,
  idempotency_key   TEXT,
  code              TEXT NOT NULL,
  stdin             TEXT NOT NULL DEFAULT '',
  args_json         TEXT NOT NULL DEFAULT '[]',
  inputs_json       TEXT NOT NULL DEFAULT '[]',
  policy_json       TEXT NOT NULL DEFAULT '{}',
  timeout_ms        INTEGER NOT NULL,
  memory_mb         INTEGER NOT NULL,
  max_output_bytes  INTEGER NOT NULL,
  max_artifacts     INTEGER NOT NULL,
  max_artifact_bytes INTEGER NOT NULL,
  max_attempts      INTEGER NOT NULL,
  status            TEXT NOT NULL,
  cancel_requested  INTEGER NOT NULL DEFAULT 0,
  lease_owner       TEXT,
  lease_token       INTEGER NOT NULL DEFAULT 0,
  lease_until       REAL,
  attempts          INTEGER NOT NULL DEFAULT 0,
  visible_at        REAL NOT NULL,
  exit_code         INTEGER,
  stdout            TEXT NOT NULL DEFAULT '',
  stderr            TEXT NOT NULL DEFAULT '',
  stdout_truncated  INTEGER NOT NULL DEFAULT 0,
  stderr_truncated  INTEGER NOT NULL DEFAULT 0,
  duration_ms       REAL,
  queue_ms          REAL,
  peak_memory_bytes INTEGER,
  verdict_reason    TEXT,
  violation_json    TEXT NOT NULL DEFAULT '[]',
  created_at        REAL NOT NULL,
  started_at        REAL,
  finished_at       REAL,
  updated_at        REAL NOT NULL,
  revision          INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_jobs_queue ON jobs(status, visible_at);
CREATE INDEX IF NOT EXISTS idx_jobs_key_status ON jobs(key_id, status);
CREATE INDEX IF NOT EXISTS idx_jobs_created ON jobs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_jobs_profile ON jobs(profile_name, profile_version);

CREATE TABLE IF NOT EXISTS idempotency (
  key_id         TEXT NOT NULL,
  idem_key       TEXT NOT NULL,
  request_sha256 TEXT NOT NULL,
  job_id         TEXT NOT NULL,
  status_code    INTEGER NOT NULL,
  created_at     REAL NOT NULL,
  PRIMARY KEY (key_id, idem_key)
);

CREATE TABLE IF NOT EXISTS artifacts (
  id           TEXT PRIMARY KEY,
  job_id       TEXT NOT NULL,
  name         TEXT NOT NULL,
  sha256       TEXT NOT NULL,
  size         INTEGER NOT NULL,
  content_type TEXT NOT NULL,
  created_at   REAL NOT NULL,
  UNIQUE (job_id, name)
);
CREATE INDEX IF NOT EXISTS idx_artifacts_job ON artifacts(job_id);
CREATE INDEX IF NOT EXISTS idx_artifacts_sha ON artifacts(sha256);

CREATE TABLE IF NOT EXISTS audit (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  ts          REAL NOT NULL,
  actor       TEXT NOT NULL,
  action      TEXT NOT NULL,
  target      TEXT NOT NULL,
  detail_json TEXT NOT NULL,
  prev_hash   TEXT NOT NULL,
  hash        TEXT NOT NULL
);
"""


class Database:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._local = threading.local()
        self._write_lock = threading.RLock()
        self._all_conns: list[sqlite3.Connection] = []
        self._conns_lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            str(self.path),
            timeout=5.0,
            isolation_level=None,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _init_schema(self) -> None:
        conn = self._connect()
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript(SCHEMA)
        conn.close()

    def conn(self) -> sqlite3.Connection:
        c = getattr(self._local, "conn", None)
        if c is None:
            c = self._connect()
            self._local.conn = c
            with self._conns_lock:
                self._all_conns.append(c)
        return c

    @contextmanager
    def write(self) -> Iterator[sqlite3.Connection]:
        depth = getattr(self._local, "depth", 0)
        if depth:
            self._local.depth = depth + 1
            try:
                yield self.conn()
            finally:
                self._local.depth = depth
            return
        with self._write_lock:
            conn = self.conn()
            conn.execute("BEGIN IMMEDIATE")
            self._local.depth = 1
            try:
                yield conn
            except BaseException:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            else:
                conn.execute("COMMIT")
            finally:
                self._local.depth = 0

    def get_meta(self, key: str) -> str | None:
        row = self.conn().execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else None

    def set_meta(self, conn: sqlite3.Connection, key: str, value: str) -> None:
        conn.execute(
            "INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )

    def close(self) -> None:
        c = getattr(self._local, "conn", None)
        if c is not None:
            try:
                c.close()
            except sqlite3.Error:
                pass
            self._local.conn = None
