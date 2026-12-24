import crypto from "node:crypto";
import { mkdirSync } from "node:fs";
import path from "node:path";
import { DatabaseSync, type SQLInputValue } from "node:sqlite";
import { Pool, type PoolClient } from "@neondatabase/serverless";
import { OVERHEAD } from "./config.js";

const PG_SCHEMA = `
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
`;

const SQLITE_SCHEMA = `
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
`;

export interface UserRow {
  id: string;
  name: string;
  email: string;
  password_hash?: string;
  role: "user" | "admin";
  storage_quota_bytes: number;
  is_active: boolean;
  last_login_at: string | null;
  created_at: string;
  storage_used_bytes?: number;
  storage_pending_bytes?: number;
  file_count?: number;
}

export interface FileRow {
  file_id: string;
  user_id?: string;
  file_name: string;
  file_size: number;
  file_type: string;
  segment_size: number;
  segment_count: number;
  total_encrypted_size: number;
  storage_prefix: string;
  created_at: string;
}

export interface PendingUploadRow {
  file_id: string;
  user_id: string;
  file_name: string;
  file_size: number;
  segment_size: number;
  segment_count: number;
  created_at: string;
  expires_at: string;
}

export interface ActivityRow {
  id: number;
  user_id: string | null;
  ts: string;
  kind: string;
  status: string;
  file_id: string | null;
  file_name: string;
  file_size: number;
  segments: number;
  metrics: Record<string, number>;
  detail: string;
}

export interface DashboardStats {
  total_files: number;
  total_segments: number;
  storage_bytes: number;
  original_bytes: number;
  uploads_ok: number;
  uploads_failed: number;
  downloads_ok: number;
  downloads_failed: number;
}

function nowIso(offsetSeconds = 0): string {
  return new Date(Date.now() + offsetSeconds * 1000).toISOString().replace(/\.\d{3}Z$/, "+00:00");
}

function toIso(val: unknown): string | null {
  if (val === null || val === undefined) return null;
  if (val instanceof Date) return val.toISOString().replace(/\.\d{3}Z$/, "+00:00");
  return String(val);
}

function toInt(val: unknown): number {
  if (typeof val === "bigint") return Number(val);
  if (typeof val === "number") return val;
  return Number.parseInt(String(val ?? 0), 10) || 0;
}

function normRow<T extends object>(r: Record<string, unknown> | undefined | null): T | null {
  if (!r) return null;
  const d: Record<string, unknown> = { ...r };
  for (const k of ["id", "user_id"] as const) {
    if (k in d && d[k] !== null && d[k] !== undefined && typeof d[k] !== "number") {
      d[k] = String(d[k]);
    }
  }
  for (const k of ["created_at", "expires_at", "revoked_at", "last_login_at", "ts"] as const) {
    if (k in d && d[k] !== null && d[k] !== undefined) {
      d[k] = toIso(d[k]);
    }
  }
  for (const k of [
    "storage_quota_bytes",
    "storage_used_bytes",
    "storage_pending_bytes",
    "file_size",
    "segment_size",
    "segment_count",
    "total_encrypted_size",
    "segments",
    "file_count",
    "id",
  ] as const) {
    if (k in d && d[k] !== null && d[k] !== undefined && k !== "id") {
      d[k] = toInt(d[k]);
    } else if (k === "id" && typeof d[k] === "bigint") {
      d[k] = Number(d[k]);
    }
  }
  if ("is_active" in d && d.is_active !== null && d.is_active !== undefined) {
    d.is_active = Boolean(d.is_active);
  }
  if ("metrics" in d) {
    const m = d.metrics;
    d.metrics = typeof m === "string" ? JSON.parse(m || "{}") : (m ?? {});
  }
  return d as T;
}

function toPgSql(query: string): string {
  let idx = 0;
  return query.replace(/\?/g, () => `$${++idx}`);
}

function toSqliteParams(params: unknown[]): SQLInputValue[] {
  return params.map((p) => {
    if (typeof p === "boolean") return p ? 1 : 0;
    if (p === undefined) return null;
    return p as SQLInputValue;
  });
}

export class Database {
  readonly isPg: boolean;
  readonly sqlitePath: string | null;
  private readonly databaseUrl: string;
  private readonly databaseUrlUnpooled: string;
  private pool: Pool | null = null;
  private sqlite: DatabaseSync | null = null;

  constructor(databaseUrl = "", sqlitePath: string | null = null, databaseUrlUnpooled = "") {
    this.databaseUrl = databaseUrl.trim();
    this.databaseUrlUnpooled = databaseUrlUnpooled.trim();
    this.isPg = Boolean(this.databaseUrl || this.databaseUrlUnpooled);
    this.sqlitePath = sqlitePath;
  }

  private getPool(): Pool {
    if (!this.pool) {
      this.pool = new Pool({
        connectionString: this.databaseUrl || this.databaseUrlUnpooled,
        max: 8,
        idleTimeoutMillis: 30000,
      });
      // Prevent idle WebSocket/Neon scale-to-zero disconnects from crashing the Node process
      this.pool.on("error", (err: Error) => {
        console.warn("[db] idle pool client error:", err?.message ?? err);
      });
    }
    return this.pool;
  }

  private getSqlite(): DatabaseSync {
    if (!this.sqlite) {
      if (!this.sqlitePath) throw new Error("SQLite path is not configured");
      mkdirSync(path.dirname(this.sqlitePath), { recursive: true });
      this.sqlite = new DatabaseSync(this.sqlitePath);
      this.sqlite.exec("PRAGMA foreign_keys = ON;");
    }
    return this.sqlite;
  }

  private async queryAll<T extends object>(sql: string, params: unknown[] = []): Promise<T[]> {
    if (this.isPg) {
      const res = await this.getPool().query(toPgSql(sql), params);
      return res.rows.map((r) => normRow<T>(r)!);
    }
    const stmt = this.getSqlite().prepare(sql);
    const rows = stmt.all(...toSqliteParams(params)) as Record<string, unknown>[];
    return rows.map((r) => normRow<T>(r)!);
  }

  private async queryOne<T extends object>(sql: string, params: unknown[] = []): Promise<T | null> {
    if (this.isPg) {
      const res = await this.getPool().query(toPgSql(sql), params);
      return normRow<T>(res.rows[0]);
    }
    const stmt = this.getSqlite().prepare(sql);
    const row = stmt.get(...toSqliteParams(params)) as Record<string, unknown> | undefined;
    return normRow<T>(row);
  }

  private async exec(sql: string, params: unknown[] = []): Promise<number> {
    if (this.isPg) {
      const res = await this.getPool().query(toPgSql(sql), params);
      return res.rowCount ?? 0;
    }
    const stmt = this.getSqlite().prepare(sql);
    const info = stmt.run(...toSqliteParams(params));
    return Number(info.changes);
  }

  private async withTx<T>(fn: (tx: {
    one: <R extends object>(sql: string, params?: unknown[]) => Promise<R | null>;
    exec: (sql: string, params?: unknown[]) => Promise<number>;
  }) => Promise<T>): Promise<T> {
    if (this.isPg) {
      const client: PoolClient = await this.getPool().connect();
      try {
        await client.query("BEGIN");
        const result = await fn({
          one: async <R extends object>(sql: string, params: unknown[] = []) => {
            const res = await client.query(toPgSql(sql), params);
            return normRow<R>(res.rows[0]);
          },
          exec: async (sql: string, params: unknown[] = []) => {
            const res = await client.query(toPgSql(sql), params);
            return res.rowCount ?? 0;
          },
        });
        await client.query("COMMIT");
        return result;
      } catch (err) {
        try {
          await client.query("ROLLBACK");
        } catch {
          // ignore rollback error
        }
        throw err;
      } finally {
        client.release();
      }
    }

    const db = this.getSqlite();
    db.exec("BEGIN;");
    try {
      const result = await fn({
        one: async <R extends object>(sql: string, params: unknown[] = []) => {
          const row = db.prepare(sql).get(...toSqliteParams(params)) as Record<string, unknown> | undefined;
          return normRow<R>(row);
        },
        exec: async (sql: string, params: unknown[] = []) => {
          const info = db.prepare(sql).run(...toSqliteParams(params));
          return Number(info.changes);
        },
      });
      db.exec("COMMIT;");
      return result;
    } catch (err) {
      try {
        db.exec("ROLLBACK;");
      } catch {
        // ignore rollback error
      }
      throw err;
    }
  }

  async warmPool(count = 2): Promise<void> {
    if (!this.isPg || count <= 0) return;
    await Promise.all(
      Array.from({ length: count }, async () => {
        try {
          await this.getPool().query("SELECT 1");
        } catch {
          // ignore warmup error
        }
      }),
    );
  }

  async close(): Promise<void> {
    if (this.pool) {
      await this.pool.end();
      this.pool = null;
    }
    if (this.sqlite) {
      this.sqlite.close();
      this.sqlite = null;
    }
  }

  async init(): Promise<void> {
    if (this.isPg) {
      const dsn = this.databaseUrlUnpooled || this.databaseUrl;
      const directPool = new Pool({ connectionString: dsn, max: 1 });
      directPool.on("error", (err: Error) => {
        console.warn("[db] init pool client error:", err?.message ?? err);
      });
      try {
        const stmts = PG_SCHEMA.split(";")
          .map((s) => s.trim())
          .filter(Boolean);
        for (const stmt of stmts) {
          await directPool.query(stmt);
        }
      } finally {
        await directPool.end();
      }
      return;
    }

    const db = this.getSqlite();
    db.exec(SQLITE_SCHEMA);
    const cols = db.prepare("PRAGMA table_info(activity)").all() as Array<{ name: string }>;
    if (!cols.some((c) => c.name === "user_id")) {
      db.exec("ALTER TABLE activity ADD COLUMN user_id TEXT REFERENCES users(id) ON DELETE CASCADE;");
    }
    db.exec("CREATE INDEX IF NOT EXISTS idx_activity_user_id ON activity (user_id, id DESC);");
  }

  // ---- Users ----
  async createUser(name: string, email: string, passwordHash: string, role: "user" | "admin" = "user", quotaBytes = 1073741824): Promise<UserRow> {
    const uid = crypto.randomUUID();
    const now = nowIso();
    const normEmail = email.trim().toLowerCase();
    return this.withTx(async (tx) => {
      await tx.exec(
        "INSERT INTO users(id,name,email,password_hash,role,storage_quota_bytes,is_active,created_at) VALUES(?,?,?,?,?,?,?,?)",
        [uid, name.trim(), normEmail, passwordHash, role, quotaBytes, true, now],
      );
      const user = await tx.one<UserRow>(
        "SELECT id,name,email,role,storage_quota_bytes,is_active,last_login_at,created_at FROM users WHERE id = ?",
        [uid],
      );
      if (!user) throw new Error("Failed to create user");
      return user;
    });
  }

  async getUserByEmail(email: string): Promise<UserRow | null> {
    const normEmail = (email || "").trim().toLowerCase();
    return this.queryOne<UserRow>(
      "SELECT id,name,email,password_hash,role,storage_quota_bytes,is_active,last_login_at,created_at FROM users WHERE LOWER(email) = ?",
      [normEmail],
    );
  }

  async getUserById(userId: string): Promise<UserRow | null> {
    return this.queryOne<UserRow>(
      "SELECT id,name,email,role,storage_quota_bytes,is_active,last_login_at,created_at FROM users WHERE id = ?",
      [String(userId)],
    );
  }

  async listUsers(): Promise<UserRow[]> {
    return this.queryAll<UserRow>(
      `SELECT u.id, u.name, u.email, u.role, u.storage_quota_bytes, u.is_active, u.last_login_at, u.created_at,
              COALESCE(SUM(f.total_encrypted_size), 0) AS storage_used_bytes, COUNT(f.file_id) AS file_count
       FROM users u LEFT JOIN files f ON u.id = f.user_id
       GROUP BY u.id ORDER BY u.created_at DESC`,
    );
  }

  async updateUser(userId: string, fields: { isActive?: boolean; storageQuotaBytes?: number; role?: "user" | "admin" }): Promise<UserRow | null> {
    const updates: string[] = [];
    const params: unknown[] = [];
    if (fields.isActive !== undefined) {
      updates.push("is_active = ?");
      params.push(fields.isActive);
    }
    if (fields.storageQuotaBytes !== undefined) {
      updates.push("storage_quota_bytes = ?");
      params.push(Math.trunc(fields.storageQuotaBytes));
    }
    if (fields.role !== undefined) {
      updates.push("role = ?");
      params.push(fields.role);
    }
    if (updates.length === 0) return this.getUserById(userId);
    params.push(String(userId));
    return this.withTx(async (tx) => {
      await tx.exec(`UPDATE users SET ${updates.join(", ")} WHERE id = ?`, params);
      return tx.one<UserRow>(
        "SELECT id,name,email,role,storage_quota_bytes,is_active,last_login_at,created_at FROM users WHERE id = ?",
        [String(userId)],
      );
    });
  }

  // ---- Sessions ----
  async createSession(userId: string, tokenHash: string, ttlSeconds: number, userAgent = "", ipAddress = ""): Promise<string> {
    const sid = crypto.randomUUID();
    const now = nowIso();
    const exp = nowIso(ttlSeconds);
    await this.exec(
      "INSERT INTO user_sessions(id,user_id,token_hash,user_agent,ip_address,expires_at,created_at) VALUES(?,?,?,?,?,?,?)",
      [sid, String(userId), tokenHash, userAgent.slice(0, 255), ipAddress.slice(0, 64), exp, now],
    );
    return sid;
  }

  async getActiveSessionUser(tokenHash: string, includeUsage = false): Promise<UserRow | null> {
    const now = nowIso();
    if (includeUsage) {
      return this.queryOne<UserRow>(
        `SELECT u.id, u.name, u.email, u.role, u.storage_quota_bytes, u.is_active, u.last_login_at, u.created_at,
                (SELECT COALESCE(SUM(total_encrypted_size), 0) FROM files WHERE user_id = u.id) AS storage_used_bytes,
                (SELECT COALESCE(SUM(file_size + segment_count * ?), 0) FROM pending_uploads WHERE user_id = u.id AND expires_at > ?) AS storage_pending_bytes
         FROM user_sessions s
         JOIN users u ON u.id = s.user_id
         WHERE s.token_hash = ? AND s.revoked_at IS NULL AND s.expires_at > ?`,
        [OVERHEAD, now, tokenHash, now],
      );
    }
    return this.queryOne<UserRow>(
      `SELECT u.id, u.name, u.email, u.role, u.storage_quota_bytes, u.is_active, u.last_login_at, u.created_at
       FROM user_sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = ? AND s.revoked_at IS NULL AND s.expires_at > ?`,
      [tokenHash, now],
    );
  }

  async completeLogin(userId: string, tokenHash: string, ttlSeconds: number, userAgent = "", ipAddress = ""): Promise<[number, number]> {
    const sid = crypto.randomUUID();
    const now = nowIso();
    const exp = nowIso(ttlSeconds);
    const ua = userAgent.slice(0, 255);
    const ip = ipAddress.slice(0, 64);
    const uid = String(userId);

    if (this.isPg) {
      const q = `
        WITH u AS (
            UPDATE users SET last_login_at = $1 WHERE id = $2
        ),
        a AS (
            INSERT INTO activity(user_id,ts,kind,status,file_id,file_name,file_size,segments,metrics,detail)
            VALUES($3,$4,'login','success',NULL,'',0,0,'{}'::jsonb,'')
        ),
        s AS (
            INSERT INTO user_sessions(id,user_id,token_hash,user_agent,ip_address,expires_at,created_at)
            VALUES($5,$6,$7,$8,$9,$10,$11)
        )
        SELECT
            (SELECT COALESCE(SUM(total_encrypted_size), 0) FROM files WHERE user_id = $12) AS used,
            (SELECT COALESCE(SUM(file_size + segment_count * $13), 0) FROM pending_uploads WHERE user_id = $14 AND expires_at > $15) AS pending
      `;
      const res = await this.getPool().query(q, [now, uid, uid, now, sid, uid, tokenHash, ua, ip, exp, now, uid, OVERHEAD, uid, now]);
      const row = res.rows[0];
      return [toInt(row.used), toInt(row.pending)];
    }

    return this.withTx(async (tx) => {
      await tx.exec("UPDATE users SET last_login_at = ? WHERE id = ?", [now, uid]);
      await tx.exec(
        "INSERT INTO activity(user_id,ts,kind,status,file_id,file_name,file_size,segments,metrics,detail) VALUES(?,?,?,?,?,?,?,?,?,?)",
        [uid, now, "login", "success", null, "", 0, 0, "{}", ""],
      );
      await tx.exec(
        "INSERT INTO user_sessions(id,user_id,token_hash,user_agent,ip_address,expires_at,created_at) VALUES(?,?,?,?,?,?,?)",
        [sid, uid, tokenHash, ua, ip, exp, now],
      );
      const row = await tx.one<{ used: number; pending: number }>(
        `SELECT (SELECT COALESCE(SUM(total_encrypted_size), 0) FROM files WHERE user_id = ?) AS used,
                (SELECT COALESCE(SUM(file_size + segment_count * ?), 0) FROM pending_uploads WHERE user_id = ? AND expires_at > ?) AS pending`,
        [uid, OVERHEAD, uid, now],
      );
      return [toInt(row?.used), toInt(row?.pending)];
    });
  }

  async revokeSession(tokenHash: string): Promise<void> {
    await this.exec("UPDATE user_sessions SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL", [nowIso(), tokenHash]);
  }

  async revokeAllUserSessions(userId: string): Promise<void> {
    await this.exec("UPDATE user_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL", [nowIso(), String(userId)]);
  }

  // ---- Files & Quotas ----
  async getUserStorageUsage(userId: string): Promise<[number, number]> {
    const now = nowIso();
    const uid = String(userId);
    const row = await this.queryOne<{ used: number; pending: number }>(
      `SELECT (SELECT COALESCE(SUM(total_encrypted_size), 0) FROM files WHERE user_id = ?) AS used,
              (SELECT COALESCE(SUM(file_size + segment_count * ?), 0) FROM pending_uploads WHERE user_id = ? AND expires_at > ?) AS pending`,
      [uid, OVERHEAD, uid, now],
    );
    return [toInt(row?.used), toInt(row?.pending)];
  }

  async reserveUpload(
    userId: string,
    fileId: string,
    fileName: string,
    fileSize: number,
    segmentSize: number,
    segmentCount: number,
    ttlSeconds: number,
    quotaBytes: number,
  ): Promise<[boolean, number]> {
    const now = nowIso();
    const exp = nowIso(ttlSeconds);
    const incoming = fileSize + segmentCount * OVERHEAD;
    const uid = String(userId);
    return this.withTx(async (tx) => {
      await tx.exec("DELETE FROM pending_uploads WHERE user_id = ? AND expires_at <= ?", [uid, now]);
      const row = await tx.one<{ used: number; pending: number }>(
        `SELECT (SELECT COALESCE(SUM(total_encrypted_size), 0) FROM files WHERE user_id = ?) AS used,
                (SELECT COALESCE(SUM(file_size + segment_count * ?), 0) FROM pending_uploads WHERE user_id = ?) AS pending`,
        [uid, OVERHEAD, uid],
      );
      const used = toInt(row?.used) + toInt(row?.pending);
      if (used + incoming > quotaBytes) return [false, used];
      await tx.exec(
        "INSERT INTO pending_uploads(file_id,user_id,file_name,file_size,segment_size,segment_count,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?)",
        [fileId, uid, fileName, fileSize, segmentSize, segmentCount, now, exp],
      );
      return [true, used];
    });
  }

  async getPendingUpload(fileId: string, userId: string): Promise<PendingUploadRow | null> {
    return this.queryOne<PendingUploadRow>(
      "SELECT file_id,user_id,file_name,file_size,segment_size,segment_count,created_at,expires_at FROM pending_uploads WHERE file_id = ? AND user_id = ?",
      [fileId, String(userId)],
    );
  }

  async deletePendingUpload(fileId: string, userId: string): Promise<boolean> {
    return (await this.exec("DELETE FROM pending_uploads WHERE file_id = ? AND user_id = ?", [fileId, String(userId)])) > 0;
  }

  async completeUpload(
    userId: string,
    fileId: string,
    fileName: string,
    fileSize: number,
    fileType: string,
    segmentSize: number,
    segmentCount: number,
    totalEncryptedSize: number,
    storagePrefix: string,
    createdAt: string,
  ): Promise<void> {
    await this.withTx(async (tx) => {
      await tx.exec(
        `INSERT INTO files(file_id,user_id,file_name,file_size,file_type,segment_size,segment_count,total_encrypted_size,storage_prefix,created_at)
         VALUES(?,?,?,?,?,?,?,?,?,?)`,
        [fileId, String(userId), fileName, fileSize, fileType, segmentSize, segmentCount, totalEncryptedSize, storagePrefix, createdAt],
      );
      await tx.exec("DELETE FROM pending_uploads WHERE file_id = ? AND user_id = ?", [fileId, String(userId)]);
    });
  }

  async listUserFiles(userId: string): Promise<FileRow[]> {
    return this.queryAll<FileRow>(
      `SELECT file_id,file_name,file_size,file_type,segment_size,segment_count,total_encrypted_size,storage_prefix,created_at
       FROM files WHERE user_id = ? ORDER BY created_at DESC`,
      [String(userId)],
    );
  }

  async getUserFile(fileId: string, userId: string): Promise<FileRow | null> {
    return this.queryOne<FileRow>(
      "SELECT file_id,user_id,file_name,file_size,file_type,segment_size,segment_count,total_encrypted_size,storage_prefix,created_at FROM files WHERE file_id = ? AND user_id = ?",
      [fileId, String(userId)],
    );
  }

  async deleteUserFile(fileId: string, userId: string): Promise<FileRow | null> {
    return this.withTx(async (tx) => {
      const f = await tx.one<FileRow>(
        "SELECT file_id,user_id,file_name,file_size,file_type,segment_size,segment_count,total_encrypted_size,storage_prefix,created_at FROM files WHERE file_id = ? AND user_id = ?",
        [fileId, String(userId)],
      );
      if (!f) return null;
      await tx.exec("DELETE FROM files WHERE file_id = ? AND user_id = ?", [fileId, String(userId)]);
      return f;
    });
  }

  // ---- Activity & Telemetry ----
  async logActivity(
    userId: string | null,
    kind: string,
    status: string,
    fileId = "",
    fileName = "",
    fileSize = 0,
    segments = 0,
    metrics: Record<string, number> = {},
    detail = "",
  ): Promise<void> {
    await this.exec(
      "INSERT INTO activity(user_id,ts,kind,status,file_id,file_name,file_size,segments,metrics,detail) VALUES(?,?,?,?,?,?,?,?,?,?)",
      [
        userId ? String(userId) : null,
        nowIso(),
        kind,
        status,
        fileId || null,
        fileName,
        Math.trunc(fileSize || 0),
        Math.trunc(segments || 0),
        JSON.stringify(metrics),
        detail.slice(0, 300),
      ],
    );
  }

  async recentActivity(userId: string, limit = 10): Promise<ActivityRow[]> {
    return this.queryAll<ActivityRow>(
      "SELECT id,user_id,ts,kind,status,file_id,file_name,file_size,segments,metrics,detail FROM activity WHERE user_id = ? ORDER BY id DESC LIMIT ?",
      [String(userId), limit],
    );
  }

  async getUserStatsSummary(userId: string): Promise<DashboardStats> {
    const uid = String(userId);
    const row = await this.queryOne<Record<string, unknown>>(
      `SELECT
           (SELECT COUNT(*) FROM files WHERE user_id = ?) AS total_files,
           (SELECT COALESCE(SUM(segment_count), 0) FROM files WHERE user_id = ?) AS total_segments,
           (SELECT COALESCE(SUM(total_encrypted_size), 0) FROM files WHERE user_id = ?) AS storage_bytes,
           (SELECT COALESCE(SUM(file_size), 0) FROM files WHERE user_id = ?) AS original_bytes,
           (SELECT COUNT(*) FROM activity WHERE user_id = ? AND kind = 'upload' AND status = 'success') AS uploads_ok,
           (SELECT COUNT(*) FROM activity WHERE user_id = ? AND kind = 'upload' AND status = 'failed') AS uploads_failed,
           (SELECT COUNT(*) FROM activity WHERE user_id = ? AND kind = 'download' AND status = 'success') AS downloads_ok,
           (SELECT COUNT(*) FROM activity WHERE user_id = ? AND kind = 'download' AND status = 'failed') AS downloads_failed`,
      [uid, uid, uid, uid, uid, uid, uid, uid],
    );
    return {
      total_files: toInt(row?.total_files),
      total_segments: toInt(row?.total_segments),
      storage_bytes: toInt(row?.storage_bytes),
      original_bytes: toInt(row?.original_bytes),
      uploads_ok: toInt(row?.uploads_ok),
      uploads_failed: toInt(row?.uploads_failed),
      downloads_ok: toInt(row?.downloads_ok),
      downloads_failed: toInt(row?.downloads_failed),
    };
  }

  async getDashboardData(userId: string, activityLimit = 8): Promise<[DashboardStats, ActivityRow[], FileRow[]]> {
    const uid = String(userId);
    if (this.isPg) {
      const q = `
        SELECT
            (SELECT COUNT(*) FROM files WHERE user_id = $1) AS total_files,
            (SELECT COALESCE(SUM(segment_count), 0) FROM files WHERE user_id = $2) AS total_segments,
            (SELECT COALESCE(SUM(total_encrypted_size), 0) FROM files WHERE user_id = $3) AS storage_bytes,
            (SELECT COALESCE(SUM(file_size), 0) FROM files WHERE user_id = $4) AS original_bytes,
            (SELECT COUNT(*) FROM activity WHERE user_id = $5 AND kind = 'upload' AND status = 'success') AS uploads_ok,
            (SELECT COUNT(*) FROM activity WHERE user_id = $6 AND kind = 'upload' AND status = 'failed') AS uploads_failed,
            (SELECT COUNT(*) FROM activity WHERE user_id = $7 AND kind = 'download' AND status = 'success') AS downloads_ok,
            (SELECT COUNT(*) FROM activity WHERE user_id = $8 AND kind = 'download' AND status = 'failed') AS downloads_failed,
            COALESCE((
                SELECT json_agg(row_to_json(a_sub)) FROM (
                    SELECT id, user_id, ts, kind, status, file_id, file_name, file_size, segments, metrics, detail
                    FROM activity WHERE user_id = $9 ORDER BY id DESC LIMIT $10
                ) a_sub
            ), '[]'::json) AS activity_rows,
            COALESCE((
                SELECT json_agg(row_to_json(f_sub)) FROM (
                    SELECT file_id, file_name, file_size, file_type, segment_size, segment_count, total_encrypted_size, created_at
                    FROM files WHERE user_id = $11 ORDER BY created_at DESC
                ) f_sub
            ), '[]'::json) AS file_rows
      `;
      const res = await this.getPool().query(q, [uid, uid, uid, uid, uid, uid, uid, uid, uid, activityLimit, uid]);
      const row = res.rows[0];
      const stats: DashboardStats = {
        total_files: toInt(row.total_files),
        total_segments: toInt(row.total_segments),
        storage_bytes: toInt(row.storage_bytes),
        original_bytes: toInt(row.original_bytes),
        uploads_ok: toInt(row.uploads_ok),
        uploads_failed: toInt(row.uploads_failed),
        downloads_ok: toInt(row.downloads_ok),
        downloads_failed: toInt(row.downloads_failed),
      };
      const actRows = ((row.activity_rows as Record<string, unknown>[]) || []).map((r) => normRow<ActivityRow>(r)!);
      const fileRows = ((row.file_rows as Record<string, unknown>[]) || []).map((r) => normRow<FileRow>(r)!);
      return [stats, actRows, fileRows];
    }

    const stats = await this.getUserStatsSummary(uid);
    const actRows = await this.recentActivity(uid, activityLimit);
    const fileRows = await this.listUserFiles(uid);
    return [stats, actRows, fileRows];
  }

  async performanceRecords(userId: string, limit = 30): Promise<ActivityRow[]> {
    const q = this.isPg
      ? "SELECT id,user_id,ts,kind,status,file_id,file_name,file_size,segments,metrics,detail FROM activity WHERE user_id = ? AND status = 'success' AND metrics != '{}'::jsonb ORDER BY id DESC LIMIT ?"
      : "SELECT id,user_id,ts,kind,status,file_id,file_name,file_size,segments,metrics,detail FROM activity WHERE user_id = ? AND status = 'success' AND metrics != '{}' ORDER BY id DESC LIMIT ?";
    return this.queryAll<ActivityRow>(q, [String(userId), limit]);
  }
}
