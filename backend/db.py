"""Database abstraction supporting Neon PostgreSQL (production) and SQLite (offline dev/tests)."""
import json
import os
import queue
import sqlite3
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

OVERHEAD = 28

PG_SCHEMA = """
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE TABLE IF NOT EXISTS users (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name                VARCHAR(120) NOT NULL,
    email               VARCHAR(255) NOT NULL,
    password_hash       TEXT NOT NULL,
    role                VARCHAR(20) NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
    storage_quota_bytes BIGINT NOT NULL DEFAULT 1073741824 CHECK (storage_quota_bytes >= 0),
    is_active           BOOLEAN NOT NULL DEFAULT TRUE,
    last_login_at       TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_unique_lower ON users (LOWER(email));

CREATE TABLE IF NOT EXISTS pending_uploads (
    file_id             CHAR(32) PRIMARY KEY,
    user_id             UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    file_name           VARCHAR(255) NOT NULL,
    file_size           BIGINT NOT NULL CHECK (file_size > 0),
    segment_size        INTEGER NOT NULL CHECK (segment_size > 0),
    segment_count       INTEGER NOT NULL CHECK (segment_count > 0),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at          TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pending_user ON pending_uploads (user_id, expires_at);

CREATE TABLE IF NOT EXISTS files (
    file_id              CHAR(32) PRIMARY KEY,
    user_id              UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    file_name            VARCHAR(255) NOT NULL,
    file_size            BIGINT NOT NULL CHECK (file_size > 0),
    file_type            VARCHAR(100) NOT NULL,
    segment_size         INTEGER NOT NULL CHECK (segment_size > 0),
    segment_count        INTEGER NOT NULL CHECK (segment_count > 0),
    total_encrypted_size BIGINT NOT NULL CHECK (total_encrypted_size > 0),
    storage_prefix       TEXT NOT NULL,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_files_user_created ON files (user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS user_sessions (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id             UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash          CHAR(64) NOT NULL UNIQUE,
    user_agent          VARCHAR(255),
    ip_address          VARCHAR(64),
    expires_at          TIMESTAMPTZ NOT NULL,
    revoked_at          TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON user_sessions (user_id, expires_at);

CREATE TABLE IF NOT EXISTS activity (
    id        BIGSERIAL PRIMARY KEY,
    user_id   UUID REFERENCES users(id) ON DELETE CASCADE,
    ts        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    kind      VARCHAR(20) NOT NULL CHECK (kind IN ('upload', 'download', 'delete', 'login')),
    status    VARCHAR(20) NOT NULL CHECK (status IN ('success', 'failed')),
    file_id   CHAR(32),
    file_name VARCHAR(255),
    file_size BIGINT DEFAULT 0,
    segments  INTEGER DEFAULT 0,
    metrics   JSONB NOT NULL DEFAULT '{}'::jsonb,
    detail    VARCHAR(300) DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_activity_user_id ON activity (user_id, id DESC);
"""

SQLITE_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id                  TEXT PRIMARY KEY,
    name                TEXT NOT NULL,
    email               TEXT NOT NULL UNIQUE,
    password_hash       TEXT NOT NULL,
    role                TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
    storage_quota_bytes INTEGER NOT NULL DEFAULT 1073741824 CHECK (storage_quota_bytes >= 0),
    is_active           INTEGER NOT NULL DEFAULT 1,
    last_login_at       TEXT,
    created_at          TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_unique_lower ON users (LOWER(email));

CREATE TABLE IF NOT EXISTS pending_uploads (
    file_id             TEXT PRIMARY KEY,
    user_id             TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    file_name           TEXT NOT NULL,
    file_size           INTEGER NOT NULL CHECK (file_size > 0),
    segment_size        INTEGER NOT NULL CHECK (segment_size > 0),
    segment_count       INTEGER NOT NULL CHECK (segment_count > 0),
    created_at          TEXT NOT NULL,
    expires_at          TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pending_user ON pending_uploads (user_id, expires_at);

CREATE TABLE IF NOT EXISTS files (
    file_id              TEXT PRIMARY KEY,
    user_id              TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    file_name            TEXT NOT NULL,
    file_size            INTEGER NOT NULL CHECK (file_size > 0),
    file_type            TEXT NOT NULL,
    segment_size         INTEGER NOT NULL CHECK (segment_size > 0),
    segment_count        INTEGER NOT NULL CHECK (segment_count > 0),
    total_encrypted_size INTEGER NOT NULL CHECK (total_encrypted_size > 0),
    storage_prefix       TEXT NOT NULL,
    created_at           TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_files_user_created ON files (user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS user_sessions (
    id                  TEXT PRIMARY KEY,
    user_id             TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash          TEXT NOT NULL UNIQUE,
    user_agent          TEXT,
    ip_address          TEXT,
    expires_at          TEXT NOT NULL,
    revoked_at          TEXT,
    created_at          TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON user_sessions (user_id, expires_at);

CREATE TABLE IF NOT EXISTS activity (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id   TEXT REFERENCES users(id) ON DELETE CASCADE,
    ts        TEXT NOT NULL,
    kind      TEXT NOT NULL,
    status    TEXT NOT NULL,
    file_id   TEXT,
    file_name TEXT,
    file_size INTEGER DEFAULT 0,
    segments  INTEGER DEFAULT 0,
    metrics   TEXT DEFAULT '{}',
    detail    TEXT DEFAULT ''
);
"""


def _now():
    return datetime.now(timezone.utc)


def _iso(dt):
    if dt is None:
        return None
    if isinstance(dt, datetime):
        return dt.astimezone(timezone.utc).isoformat(timespec="seconds")
    return str(dt)


def _norm_row(r):
    if r is None:
        return None
    d = dict(r)
    for k in ("id", "user_id"):
        if k in d and d[k] is not None and not isinstance(d[k], int):
            d[k] = str(d[k])
    for k in ("created_at", "expires_at", "revoked_at", "last_login_at", "ts"):
        if k in d and d[k] is not None:
            d[k] = _iso(d[k])
    if "is_active" in d and d["is_active"] is not None:
        d["is_active"] = bool(d["is_active"])
    if "metrics" in d:
        m = d["metrics"]
        d["metrics"] = m if isinstance(m, dict) else json.loads(m or "{}")
    return d


class Database:
    """Unified database adapter for Neon PostgreSQL (pooled app queries + direct migrations) and local SQLite."""

    def __init__(self, database_url="", sqlite_path=None, database_url_unpooled=""):
        self.database_url = (database_url or "").strip()
        self.database_url_unpooled = (database_url_unpooled or "").strip()
        self.is_pg = bool(self.database_url or self.database_url_unpooled)
        self.sqlite_path = Path(sqlite_path) if sqlite_path else None
        self._pg_pool = queue.LifoQueue(maxsize=10) if (self.is_pg and not os.getenv("VERCEL")) else None

    def _pg_connect(self, dsn):
        import psycopg
        from psycopg.rows import dict_row

        return psycopg.connect(dsn, row_factory=dict_row, prepare_threshold=None, autocommit=True)

    def _pg_acquire(self, dsn):
        while self._pg_pool is not None:
            try:
                c = self._pg_pool.get_nowait()
            except queue.Empty:
                break
            if not c.closed and not c.broken:
                return c
            try:
                c.close()
            except Exception:
                pass
        return self._pg_connect(dsn)

    def _pg_release(self, c):
        if c is None:
            return
        if self._pg_pool is not None and not c.closed and not c.broken:
            try:
                self._pg_pool.put_nowait(c)
                return
            except queue.Full:
                pass
        try:
            c.close()
        except Exception:
            pass

    def release_request_conn(self):
        """Return any request-scoped Postgres connection to the pool on Flask teardown."""
        if not self.is_pg:
            return
        from flask import g, has_request_context

        if has_request_context():
            c = g.pop("_pg_conn", None)
            if c is not None:
                self._pg_release(c)

    def warm_pool(self, count=2):
        """Pre-open pooled Neon connections in parallel so early requests avoid cold TLS/SCRAM setup."""
        if not self.is_pg or self._pg_pool is None or count <= 0:
            return
        dsn = self.database_url or self.database_url_unpooled

        def _open_one():
            try:
                self._pg_release(self._pg_connect(dsn))
            except Exception:
                pass

        with ThreadPoolExecutor(max_workers=count) as ex:
            list(ex.map(lambda _: _open_one(), range(count)))

    @contextmanager
    def conn(self, direct=False, transactional=False):
        if self.is_pg:
            import psycopg
            from flask import g, has_request_context

            dsn = (self.database_url_unpooled or self.database_url) if direct else (self.database_url or self.database_url_unpooled)
            use_pool = (not direct) and (self._pg_pool is not None)
            in_req = use_pool and has_request_context()
            c = getattr(g, "_pg_conn", None) if in_req else None
            if c is not None and (c.closed or c.broken):
                try:
                    c.close()
                except Exception:
                    pass
                c = None
                g._pg_conn = None
            if c is None:
                c = self._pg_acquire(dsn) if use_pool else self._pg_connect(dsn)
                if in_req:
                    g._pg_conn = c
            try:
                if transactional:
                    with c.transaction():
                        yield c
                else:
                    yield c
            except (psycopg.OperationalError, psycopg.InterfaceError):
                try:
                    c.close()
                except Exception:
                    pass
                if in_req and getattr(g, "_pg_conn", None) is c:
                    g._pg_conn = None
                raise
            finally:
                if not in_req:
                    if use_pool:
                        self._pg_release(c)
                    else:
                        try:
                            c.close()
                        except Exception:
                            pass
        else:
            self.sqlite_path.parent.mkdir(parents=True, exist_ok=True)
            c = sqlite3.connect(self.sqlite_path)
            c.row_factory = sqlite3.Row
            c.execute("PRAGMA foreign_keys = ON")
            try:
                yield c
                c.commit()
            except Exception:
                c.rollback()
                raise
            finally:
                c.close()

    def _sql(self, query):
        return query.replace("?", "%s") if self.is_pg else query

    def _exec(self, c, query, params=()):
        return c.execute(self._sql(query), params)

    def _one(self, c, query, params=()):
        return _norm_row(self._exec(c, query, params).fetchone())

    def _all(self, c, query, params=()):
        return [_norm_row(r) for r in self._exec(c, query, params).fetchall()]

    def init(self):
        """Create tables and indexes idempotently (uses direct unpooled URL on Neon)."""
        if self.is_pg:
            with self.conn(direct=True, transactional=True) as c:
                for stmt in (s.strip() for s in PG_SCHEMA.split(";") if s.strip()):
                    c.execute(stmt)
            return

        with self.conn() as c:
            c.executescript(SQLITE_SCHEMA)
            cols = {r["name"] for r in c.execute("PRAGMA table_info(activity)").fetchall()}
            if "user_id" not in cols:
                c.execute("ALTER TABLE activity ADD COLUMN user_id TEXT REFERENCES users(id) ON DELETE CASCADE")
            c.execute("CREATE INDEX IF NOT EXISTS idx_activity_user_id ON activity (user_id, id DESC)")

    # ---- Users ----
    def create_user(self, name, email, password_hash, role="user", quota_bytes=1073741824):
        uid = str(uuid.uuid4())
        now = _iso(_now())
        norm_email = email.strip().lower()
        with self.conn(transactional=True) as c:
            self._exec(
                c,
                "INSERT INTO users(id,name,email,password_hash,role,storage_quota_bytes,is_active,created_at) VALUES(?,?,?,?,?,?,?,?)",
                (uid, name.strip(), norm_email, password_hash, role, quota_bytes, True, now),
            )
            return self._one(c, "SELECT id,name,email,role,storage_quota_bytes,is_active,last_login_at,created_at FROM users WHERE id = ?", (uid,))

    def get_user_by_email(self, email):
        norm_email = (email or "").strip().lower()
        with self.conn() as c:
            return self._one(
                c,
                "SELECT id,name,email,password_hash,role,storage_quota_bytes,is_active,last_login_at,created_at FROM users WHERE LOWER(email) = ?",
                (norm_email,),
            )

    def get_user_by_id(self, user_id):
        with self.conn() as c:
            return self._one(c, "SELECT id,name,email,role,storage_quota_bytes,is_active,last_login_at,created_at FROM users WHERE id = ?", (str(user_id),))

    def touch_last_login(self, user_id):
        with self.conn() as c:
            self._exec(c, "UPDATE users SET last_login_at = ? WHERE id = ?", (_iso(_now()), str(user_id)))

    def list_users(self):
        with self.conn() as c:
            return self._all(
                c,
                """SELECT u.id, u.name, u.email, u.role, u.storage_quota_bytes, u.is_active, u.last_login_at, u.created_at,
                          COALESCE(SUM(f.total_encrypted_size), 0) AS storage_used_bytes, COUNT(f.file_id) AS file_count
                   FROM users u LEFT JOIN files f ON u.id = f.user_id
                   GROUP BY u.id ORDER BY u.created_at DESC""",
            )

    def update_user(self, user_id, is_active=None, storage_quota_bytes=None, role=None):
        updates, params = [], []
        if is_active is not None:
            updates.append("is_active = ?")
            params.append(bool(is_active))
        if storage_quota_bytes is not None:
            updates.append("storage_quota_bytes = ?")
            params.append(int(storage_quota_bytes))
        if role is not None:
            updates.append("role = ?")
            params.append(role)
        if not updates:
            return self.get_user_by_id(user_id)
        params.append(str(user_id))
        with self.conn(transactional=True) as c:
            self._exec(c, f"UPDATE users SET {', '.join(updates)} WHERE id = ?", tuple(params))
            return self._one(c, "SELECT id,name,email,role,storage_quota_bytes,is_active,last_login_at,created_at FROM users WHERE id = ?", (str(user_id),))

    # ---- Sessions ----
    def create_session(self, user_id, token_hash, ttl_seconds, user_agent="", ip_address=""):
        sid = str(uuid.uuid4())
        now = _now()
        exp = now + timedelta(seconds=ttl_seconds)
        with self.conn() as c:
            self._exec(
                c,
                "INSERT INTO user_sessions(id,user_id,token_hash,user_agent,ip_address,expires_at,created_at) VALUES(?,?,?,?,?,?,?)",
                (sid, str(user_id), token_hash, (user_agent or "")[:255], (ip_address or "")[:64], _iso(exp), _iso(now)),
            )
        return sid

    def get_active_session_user(self, token_hash, include_usage=False):
        now = _iso(_now())
        if include_usage:
            with self.conn() as c:
                row = self._one(
                    c,
                    """SELECT u.id, u.name, u.email, u.role, u.storage_quota_bytes, u.is_active, u.last_login_at, u.created_at,
                              (SELECT COALESCE(SUM(total_encrypted_size), 0) FROM files WHERE user_id = u.id) AS storage_used_bytes,
                              (SELECT COALESCE(SUM(file_size + segment_count * ?), 0) FROM pending_uploads WHERE user_id = u.id AND expires_at > ?) AS storage_pending_bytes
                       FROM user_sessions s
                       JOIN users u ON u.id = s.user_id
                       WHERE s.token_hash = ? AND s.revoked_at IS NULL AND s.expires_at > ?""",
                    (OVERHEAD, now, token_hash, now),
                )
                return row
        with self.conn() as c:
            return self._one(
                c,
                """SELECT u.id, u.name, u.email, u.role, u.storage_quota_bytes, u.is_active, u.last_login_at, u.created_at
                   FROM user_sessions s
                   JOIN users u ON u.id = s.user_id
                   WHERE s.token_hash = ? AND s.revoked_at IS NULL AND s.expires_at > ?""",
                (token_hash, now),
            )

    def complete_login(self, user_id, token_hash, ttl_seconds, user_agent="", ip_address=""):
        """Update last_login_at, log login activity, create session, and return (used, pending) in one DB round-trip."""
        sid = str(uuid.uuid4())
        now = _now()
        now_iso = _iso(now)
        exp_iso = _iso(now + timedelta(seconds=ttl_seconds))
        ua = (user_agent or "")[:255]
        ip = (ip_address or "")[:64]
        uid = str(user_id)
        if self.is_pg:
            q = """
                WITH u AS (
                    UPDATE users SET last_login_at = %s WHERE id = %s
                ),
                a AS (
                    INSERT INTO activity(user_id,ts,kind,status,file_id,file_name,file_size,segments,metrics,detail)
                    VALUES(%s,%s,'login','success',NULL,'',0,0,'{}'::jsonb,'')
                ),
                s AS (
                    INSERT INTO user_sessions(id,user_id,token_hash,user_agent,ip_address,expires_at,created_at)
                    VALUES(%s,%s,%s,%s,%s,%s,%s)
                )
                SELECT
                    (SELECT COALESCE(SUM(total_encrypted_size), 0) FROM files WHERE user_id = %s) AS used,
                    (SELECT COALESCE(SUM(file_size + segment_count * %s), 0) FROM pending_uploads WHERE user_id = %s AND expires_at > %s) AS pending
            """
            with self.conn() as c:
                row = c.execute(q, (now_iso, uid, uid, now_iso, sid, uid, token_hash, ua, ip, exp_iso, now_iso, uid, OVERHEAD, uid, now_iso)).fetchone()
                return int(row["used"]), int(row["pending"])
        with self.conn() as c:
            self._exec(c, "UPDATE users SET last_login_at = ? WHERE id = ?", (now_iso, uid))
            self._exec(
                c,
                "INSERT INTO activity(user_id,ts,kind,status,file_id,file_name,file_size,segments,metrics,detail) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (uid, now_iso, "login", "success", None, "", 0, 0, "{}", ""),
            )
            self._exec(
                c,
                "INSERT INTO user_sessions(id,user_id,token_hash,user_agent,ip_address,expires_at,created_at) VALUES(?,?,?,?,?,?,?)",
                (sid, uid, token_hash, ua, ip, exp_iso, now_iso),
            )
            row = self._one(
                c,
                """SELECT (SELECT COALESCE(SUM(total_encrypted_size), 0) FROM files WHERE user_id = ?) AS used,
                          (SELECT COALESCE(SUM(file_size + segment_count * ?), 0) FROM pending_uploads WHERE user_id = ? AND expires_at > ?) AS pending""",
                (uid, OVERHEAD, uid, now_iso),
            )
            return int(row["used"]), int(row["pending"])

    def revoke_session(self, token_hash):
        with self.conn() as c:
            self._exec(c, "UPDATE user_sessions SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL", (_iso(_now()), token_hash))

    def revoke_all_user_sessions(self, user_id):
        with self.conn() as c:
            self._exec(c, "UPDATE user_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL", (_iso(_now()), str(user_id)))

    # ---- Files & Quotas ----
    def get_user_storage_usage(self, user_id):
        now = _iso(_now())
        uid = str(user_id)
        with self.conn() as c:
            row = self._one(
                c,
                """SELECT (SELECT COALESCE(SUM(total_encrypted_size), 0) FROM files WHERE user_id = ?) AS used,
                          (SELECT COALESCE(SUM(file_size + segment_count * ?), 0) FROM pending_uploads WHERE user_id = ? AND expires_at > ?) AS pending""",
                (uid, OVERHEAD, uid, now),
            )
            return int(row["used"]), int(row["pending"])

    def reserve_upload(self, user_id, file_id, file_name, file_size, segment_size, segment_count, ttl_seconds, quota_bytes):
        now = _now()
        exp = now + timedelta(seconds=ttl_seconds)
        incoming = file_size + segment_count * OVERHEAD
        uid = str(user_id)
        with self.conn(transactional=True) as c:
            self._exec(c, "DELETE FROM pending_uploads WHERE user_id = ? AND expires_at <= ?", (uid, _iso(now)))
            row = self._one(
                c,
                """SELECT (SELECT COALESCE(SUM(total_encrypted_size), 0) FROM files WHERE user_id = ?) AS used,
                          (SELECT COALESCE(SUM(file_size + segment_count * ?), 0) FROM pending_uploads WHERE user_id = ?) AS pending""",
                (uid, OVERHEAD, uid),
            )
            used = int(row["used"]) + int(row["pending"])
            if used + incoming > quota_bytes:
                return False, used
            self._exec(
                c,
                "INSERT INTO pending_uploads(file_id,user_id,file_name,file_size,segment_size,segment_count,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?)",
                (file_id, uid, file_name, file_size, segment_size, segment_count, _iso(now), _iso(exp)),
            )
            return True, used

    def get_pending_upload(self, file_id, user_id):
        with self.conn() as c:
            return self._one(
                c,
                "SELECT file_id,user_id,file_name,file_size,segment_size,segment_count,created_at,expires_at FROM pending_uploads WHERE file_id = ? AND user_id = ?",
                (file_id, str(user_id)),
            )

    def delete_pending_upload(self, file_id, user_id):
        with self.conn() as c:
            cur = self._exec(c, "DELETE FROM pending_uploads WHERE file_id = ? AND user_id = ?", (file_id, str(user_id)))
            return cur.rowcount > 0

    def complete_upload(self, user_id, file_id, file_name, file_size, file_type, segment_size, segment_count, total_encrypted_size, storage_prefix, created_at):
        with self.conn(transactional=True) as c:
            self._exec(
                c,
                """INSERT INTO files(file_id,user_id,file_name,file_size,file_type,segment_size,segment_count,total_encrypted_size,storage_prefix,created_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?)""",
                (file_id, str(user_id), file_name, file_size, file_type, segment_size, segment_count, total_encrypted_size, storage_prefix, created_at),
            )
            self._exec(c, "DELETE FROM pending_uploads WHERE file_id = ? AND user_id = ?", (file_id, str(user_id)))

    def list_user_files(self, user_id):
        with self.conn() as c:
            return self._all(
                c,
                """SELECT file_id,file_name,file_size,file_type,segment_size,segment_count,total_encrypted_size,storage_prefix,created_at
                   FROM files WHERE user_id = ? ORDER BY created_at DESC""",
                (str(user_id),),
            )

    def get_user_file(self, file_id, user_id):
        with self.conn() as c:
            return self._one(
                c,
                "SELECT file_id,user_id,file_name,file_size,file_type,segment_size,segment_count,total_encrypted_size,storage_prefix,created_at FROM files WHERE file_id = ? AND user_id = ?",
                (file_id, str(user_id)),
            )

    def delete_user_file(self, file_id, user_id):
        with self.conn(transactional=True) as c:
            f = self._one(
                c,
                "SELECT file_id,user_id,file_name,file_size,file_type,segment_size,segment_count,total_encrypted_size,storage_prefix,created_at FROM files WHERE file_id = ? AND user_id = ?",
                (file_id, str(user_id)),
            )
            if not f:
                return None
            self._exec(c, "DELETE FROM files WHERE file_id = ? AND user_id = ?", (file_id, str(user_id)))
            return f

    def get_user_file_stats(self, user_id):
        with self.conn() as c:
            row = self._one(
                c,
                """SELECT COUNT(*) AS total_files,
                          COALESCE(SUM(segment_count), 0) AS total_segments,
                          COALESCE(SUM(total_encrypted_size), 0) AS storage_bytes,
                          COALESCE(SUM(file_size), 0) AS original_bytes
                   FROM files WHERE user_id = ?""",
                (str(user_id),),
            )
            return {k: int(row[k]) for k in ("total_files", "total_segments", "storage_bytes", "original_bytes")}

    # ---- Activity & Telemetry ----
    def log_activity(self, user_id, kind, status, file_id="", file_name="", file_size=0, segments=0, metrics=None, detail=""):
        metrics_json = json.dumps(metrics or {})
        with self.conn() as c:
            self._exec(
                c,
                "INSERT INTO activity(user_id,ts,kind,status,file_id,file_name,file_size,segments,metrics,detail) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (str(user_id) if user_id else None, _iso(_now()), kind, status, file_id or None, file_name, int(file_size or 0), int(segments or 0), metrics_json, detail[:300]),
            )

    def recent_activity(self, user_id, limit=10):
        with self.conn() as c:
            return self._all(
                c,
                "SELECT id,user_id,ts,kind,status,file_id,file_name,file_size,segments,metrics,detail FROM activity WHERE user_id = ? ORDER BY id DESC LIMIT ?",
                (str(user_id), limit),
            )

    def activity_counts(self, user_id):
        with self.conn() as c:
            rows = self._all(
                c,
                "SELECT kind, status, COUNT(*) AS n FROM activity WHERE user_id = ? AND kind IN ('upload', 'download') GROUP BY kind, status",
                (str(user_id),),
            )
        out = {"uploads_ok": 0, "uploads_failed": 0, "downloads_ok": 0, "downloads_failed": 0}
        for r in rows:
            out[f"{r['kind']}s_{'ok' if r['status'] == 'success' else 'failed'}"] = int(r["n"])
        return out

    def get_user_stats_summary(self, user_id):
        """Fetch file stats and activity counts in one single SQL round-trip."""
        uid = str(user_id)
        with self.conn() as c:
            row = self._one(
                c,
                """SELECT
                       (SELECT COUNT(*) FROM files WHERE user_id = ?) AS total_files,
                       (SELECT COALESCE(SUM(segment_count), 0) FROM files WHERE user_id = ?) AS total_segments,
                       (SELECT COALESCE(SUM(total_encrypted_size), 0) FROM files WHERE user_id = ?) AS storage_bytes,
                       (SELECT COALESCE(SUM(file_size), 0) FROM files WHERE user_id = ?) AS original_bytes,
                       (SELECT COUNT(*) FROM activity WHERE user_id = ? AND kind = 'upload' AND status = 'success') AS uploads_ok,
                       (SELECT COUNT(*) FROM activity WHERE user_id = ? AND kind = 'upload' AND status = 'failed') AS uploads_failed,
                       (SELECT COUNT(*) FROM activity WHERE user_id = ? AND kind = 'download' AND status = 'success') AS downloads_ok,
                       (SELECT COUNT(*) FROM activity WHERE user_id = ? AND kind = 'download' AND status = 'failed') AS downloads_failed""",
                (uid, uid, uid, uid, uid, uid, uid, uid),
            )
            return {k: int(row[k]) for k in (
                "total_files", "total_segments", "storage_bytes", "original_bytes",
                "uploads_ok", "uploads_failed", "downloads_ok", "downloads_failed",
            )}

    def get_dashboard_data(self, user_id, activity_limit=8):
        """Fetch stats, recent activity, and files together (1 SQL round-trip on Postgres)."""
        uid = str(user_id)
        if self.is_pg:
            q = """
                SELECT
                    (SELECT COUNT(*) FROM files WHERE user_id = %s) AS total_files,
                    (SELECT COALESCE(SUM(segment_count), 0) FROM files WHERE user_id = %s) AS total_segments,
                    (SELECT COALESCE(SUM(total_encrypted_size), 0) FROM files WHERE user_id = %s) AS storage_bytes,
                    (SELECT COALESCE(SUM(file_size), 0) FROM files WHERE user_id = %s) AS original_bytes,
                    (SELECT COUNT(*) FROM activity WHERE user_id = %s AND kind = 'upload' AND status = 'success') AS uploads_ok,
                    (SELECT COUNT(*) FROM activity WHERE user_id = %s AND kind = 'upload' AND status = 'failed') AS uploads_failed,
                    (SELECT COUNT(*) FROM activity WHERE user_id = %s AND kind = 'download' AND status = 'success') AS downloads_ok,
                    (SELECT COUNT(*) FROM activity WHERE user_id = %s AND kind = 'download' AND status = 'failed') AS downloads_failed,
                    COALESCE((
                        SELECT json_agg(row_to_json(a_sub)) FROM (
                            SELECT id, user_id, ts, kind, status, file_id, file_name, file_size, segments, metrics, detail
                            FROM activity WHERE user_id = %s ORDER BY id DESC LIMIT %s
                        ) a_sub
                    ), '[]'::json) AS activity_rows,
                    COALESCE((
                        SELECT json_agg(row_to_json(f_sub)) FROM (
                            SELECT file_id, file_name, file_size, file_type, segment_size, segment_count, total_encrypted_size, created_at
                            FROM files WHERE user_id = %s ORDER BY created_at DESC
                        ) f_sub
                    ), '[]'::json) AS file_rows
            """
            with self.conn() as c:
                row = c.execute(q, (uid, uid, uid, uid, uid, uid, uid, uid, uid, activity_limit, uid)).fetchone()
                stats = {k: int(row[k]) for k in (
                    "total_files", "total_segments", "storage_bytes", "original_bytes",
                    "uploads_ok", "uploads_failed", "downloads_ok", "downloads_failed",
                )}
                act_rows = [_norm_row(r) for r in (row["activity_rows"] or [])]
                file_rows = [_norm_row(r) for r in (row["file_rows"] or [])]
                return stats, act_rows, file_rows

        stats = self.get_user_stats_summary(uid)
        act_rows = self.recent_activity(uid, activity_limit)
        file_rows = self.list_user_files(uid)
        return stats, act_rows, file_rows

    def performance_records(self, user_id, limit=30):
        if self.is_pg:
            q = "SELECT id,user_id,ts,kind,status,file_id,file_name,file_size,segments,metrics,detail FROM activity WHERE user_id = ? AND status = 'success' AND metrics != '{}'::jsonb ORDER BY id DESC LIMIT ?"
        else:
            q = "SELECT id,user_id,ts,kind,status,file_id,file_name,file_size,segments,metrics,detail FROM activity WHERE user_id = ? AND status = 'success' AND metrics != '{}' ORDER BY id DESC LIMIT ?"
        with self.conn() as c:
            return self._all(c, q, (str(user_id), limit))

