import crypto from "node:crypto";
import path from "node:path";
import type { Hono } from "hono";
import { adminRequired, type AppDeps, type AppEnv, getCurrentUser, loginRequired } from "./auth.js";
import { MB, OVERHEAD, type Settings } from "./config.js";
import type { FileRow } from "./db.js";
import { OCTET, type ObjectStorage } from "./storage.js";

const ID_RE = /^[0-9a-f]{32}$/;
const METRIC_KEYS = ["segment_ms", "encrypt_ms", "upload_ms", "download_ms", "decrypt_ms", "reconstruct_ms", "total_ms"] as const;

export interface ApiDeps extends AppDeps {
  storage: ObjectStorage;
}

function prefix(userId: string, fid: string): string {
  return `users/${userId}/uploads/${fid}/`;
}

function segName(i: number): string {
  return `part${String(i).padStart(5, "0")}.enc`;
}

function cleanName(name: unknown): string {
  const base = path.posix.basename(String(name ?? "").replace(/\\/g, "/"));
  return base.replace(/[\x00-\x1f\x7f]/g, "").trim().slice(0, 255);
}

function parseParams(d: Record<string, unknown>, cfg: Settings) {
  const name = cleanName(d.filename);
  const size = d.size;
  const seg = d.segment_size !== undefined ? d.segment_size : cfg.segmentSize;
  if (!name) throw new Error("Invalid file name");
  if (typeof size !== "number" || !Number.isInteger(size) || size < 1) {
    throw new Error("The file is empty or its size is invalid");
  }
  if (size > cfg.maxFileSize) {
    throw new Error(`File is larger than the ${Math.floor(cfg.maxFileSize / MB)} MB limit`);
  }
  if (typeof seg !== "number" || !Number.isInteger(seg) || seg < cfg.minSegmentSize || seg > cfg.maxSegmentSize) {
    throw new Error("Segment size is outside the allowed range");
  }
  const count = Math.ceil(size / seg);
  if (count > cfg.maxSegments) {
    throw new Error("Too many segments; choose a larger segment size");
  }
  return {
    name,
    size,
    seg,
    count,
    ctype: String(d.content_type || OCTET).slice(0, 100),
  };
}

function cleanMetrics(m: unknown): Record<string, number> {
  if (!m || typeof m !== "object" || Array.isArray(m)) return {};
  const src = m as Record<string, unknown>;
  const out: Record<string, number> = {};
  for (const k of METRIC_KEYS) {
    const v = src[k];
    if (typeof v === "number" && Number.isFinite(v)) {
      out[k] = Math.round(v * 100) / 100;
    }
  }
  return out;
}

function summary(f: FileRow) {
  return {
    file_id: f.file_id,
    file_name: f.file_name,
    file_size: f.file_size,
    file_type: f.file_type,
    segment_size: f.segment_size,
    segment_count: f.segment_count,
    total_encrypted_size: f.total_encrypted_size,
    created_at: f.created_at,
  };
}

function requestBaseUrl(reqUrl: string, hostHeader?: string): string {
  const u = new URL(reqUrl);
  if (hostHeader) return `${u.protocol}//${hostHeader}`;
  return u.origin;
}

async function healthPayload(deps: ApiDeps, includeLimits: boolean, includeInfra: boolean) {
  const [ok, detail] = await deps.storage.check();
  const payload: Record<string, unknown> = { status: "ok", cloud_ok: ok };
  if (includeLimits) {
    payload.segment_size = deps.cfg.segmentSize;
    payload.max_file_size = deps.cfg.maxFileSize;
    payload.presign_expiry = deps.cfg.presignExpiry;
  }
  if (includeInfra) {
    payload.detail = detail;
    payload.storage_mode = deps.storage.mode;
    payload.db_mode = deps.db.isPg ? "postgres" : "sqlite";
    payload.bucket = deps.storage.mode === "s3" ? deps.cfg.dataBucket : null;
    payload.region = deps.cfg.awsRegion;
    payload.cloudfront_domain = deps.cfg.cloudfrontDomain || null;
  }
  return payload;
}

export function registerApiRoutes(app: Hono<AppEnv>, deps: ApiDeps): void {
  const auth = loginRequired(deps);
  const admin = adminRequired();

  app.get("/api/health", async (c) => {
    const user = await getCurrentUser(c, deps, false);
    if (!user) return c.json(await healthPayload(deps, false, false));
    return c.json(await healthPayload(deps, true, user.role === "admin"));
  });

  app.get("/api/admin/health", auth, admin, async (c) => {
    return c.json(await healthPayload(deps, true, true));
  });

  app.post("/api/upload/init", auth, async (c) => {
    const d = (await c.req.json().catch(() => ({}))) as Record<string, unknown>;
    let parsed;
    try {
      parsed = parseParams(d, deps.cfg);
    } catch (err) {
      return c.json({ error: (err as Error).message }, 400);
    }

    const user = c.get("currentUser")!;
    const fid = crypto.randomBytes(16).toString("hex");
    const [ok, used] = await deps.db.reserveUpload(
      user.id,
      fid,
      parsed.name,
      parsed.size,
      parsed.seg,
      parsed.count,
      deps.cfg.presignExpiry,
      user.storage_quota_bytes,
    );
    if (!ok) {
      const quotaMb = Math.floor(user.storage_quota_bytes / MB);
      const usedMb = Math.round((used / MB) * 10) / 10;
      return c.json({ error: `Storage quota exceeded (${usedMb} MB used of ${quotaMb} MB limit)` }, 413);
    }

    const pfx = prefix(user.id, fid);
    const baseUrl = requestBaseUrl(c.req.url, c.req.header("host"));
    const uploads = await Promise.all(
      Array.from({ length: parsed.count }, async (_, i) => ({
        index: i,
        name: segName(i),
        url: await deps.storage.presign("PUT", pfx + segName(i), baseUrl),
      })),
    );
    return c.json({
      file_id: fid,
      segment_size: parsed.seg,
      segment_count: parsed.count,
      expires_in: deps.cfg.presignExpiry,
      upload_headers: { "Content-Type": OCTET },
      uploads,
    });
  });

  app.post("/api/upload/complete", auth, async (c) => {
    const d = (await c.req.json().catch(() => ({}))) as Record<string, unknown>;
    const fid = String(d.file_id ?? "");
    if (!ID_RE.test(fid)) return c.json({ error: "Invalid file id" }, 400);

    let parsed;
    try {
      parsed = parseParams(d, deps.cfg);
    } catch (err) {
      return c.json({ error: (err as Error).message }, 400);
    }

    const user = c.get("currentUser")!;
    if (await deps.db.getUserFile(fid, user.id)) {
      return c.json({ error: "This upload was already completed" }, 409);
    }
    const pend = await deps.db.getPendingUpload(fid, user.id);
    if (!pend) {
      return c.json({ error: "Upload session not found for your account" }, 404);
    }
    if (pend.file_size !== parsed.size || pend.segment_size !== parsed.seg || pend.segment_count !== parsed.count) {
      return c.json({ error: "Upload parameters do not match initialized upload" }, 400);
    }

    const pfx = prefix(user.id, fid);
    const found = new Map(await deps.storage.list(pfx));
    const segments: Array<{ index: number; name: string; plain_size: number; encrypted_size: number }> = [];
    const problems: string[] = [];

    for (let i = 0; i < parsed.count; i++) {
      const plain = Math.min(parsed.seg, parsed.size - i * parsed.seg);
      const key = pfx + segName(i);
      const expected = plain + OVERHEAD;
      const actual = found.get(key);
      if (actual === undefined) {
        problems.push(`${segName(i)} is missing`);
      } else if (actual !== expected) {
        problems.push(`${segName(i)} has ${actual} bytes, expected ${expected}`);
      }
      segments.push({ index: i, name: segName(i), plain_size: plain, encrypted_size: expected });
    }

    if (problems.length > 0) {
      await deps.storage.deletePrefix(pfx);
      await deps.db.deletePendingUpload(fid, user.id);
      await deps.db.logActivity(user.id, "upload", "failed", fid, parsed.name, parsed.size, parsed.count, {}, problems.slice(0, 3).join("; "));
      return c.json({ error: "Upload verification failed: " + problems.slice(0, 3).join("; ") }, 422);
    }

    const createdAt = new Date().toISOString().replace(/\.\d{3}Z$/, "+00:00");
    const totalEnc = parsed.size + parsed.count * OVERHEAD;
    const manifest = {
      version: 1,
      file_id: fid,
      file_name: parsed.name,
      file_size: parsed.size,
      file_type: parsed.ctype,
      segment_size: parsed.seg,
      segment_count: parsed.count,
      total_encrypted_size: totalEnc,
      encryption: {
        algorithm: "AES-256-GCM",
        nonce_bytes: 12,
        tag_bytes: 16,
        aad: "segment index as decimal ASCII text",
        layout: "nonce || ciphertext || tag",
      },
      created_at: createdAt,
      segments,
    };

    await deps.storage.putObject(pfx + "manifest.json", Buffer.from(JSON.stringify(manifest), "utf8"), "application/json");
    await deps.db.completeUpload(user.id, fid, parsed.name, parsed.size, parsed.ctype, parsed.seg, parsed.count, totalEnc, pfx, createdAt);
    await deps.db.logActivity(user.id, "upload", "success", fid, parsed.name, parsed.size, parsed.count, cleanMetrics(d.metrics));
    return c.json(manifest, 201);
  });

  app.post("/api/upload/fail", auth, async (c) => {
    const d = (await c.req.json().catch(() => ({}))) as Record<string, unknown>;
    const fid = String(d.file_id ?? "");
    const user = c.get("currentUser")!;
    if (ID_RE.test(fid) && (await deps.db.deletePendingUpload(fid, user.id))) {
      await deps.storage.deletePrefix(prefix(user.id, fid));
    }
    await deps.db.logActivity(
      user.id,
      "upload",
      "failed",
      fid,
      cleanName(d.filename),
      Number(d.size || 0),
      0,
      {},
      String(d.error ?? "").slice(0, 300),
    );
    return c.json({ ok: true });
  });

  app.get("/api/files", auth, async (c) => {
    const user = c.get("currentUser")!;
    const rows = await deps.db.listUserFiles(user.id);
    return c.json({ files: rows.map(summary) });
  });

  app.get("/api/files/:fid", auth, async (c) => {
    const fid = c.req.param("fid");
    if (!ID_RE.test(fid)) return c.json({ error: "File not found" }, 404);
    const user = c.get("currentUser")!;
    const f = await deps.db.getUserFile(fid, user.id);
    if (!f) return c.json({ error: "File not found" }, 404);

    const manifestKey = f.storage_prefix + "manifest.json";
    if ((await deps.storage.head(manifestKey)) === null) {
      return c.json({ error: "File not found" }, 404);
    }
    const manifestBytes = await deps.storage.getObject(manifestKey);
    const manifest = JSON.parse(Buffer.from(manifestBytes).toString("utf8")) as {
      segments: Array<{ index: number; name: string }>;
    };

    const baseUrl = requestBaseUrl(c.req.url, c.req.header("host"));
    const downloads = await Promise.all(
      manifest.segments.map(async (s) => ({
        index: s.index,
        url: await deps.storage.presign("GET", f.storage_prefix + s.name, baseUrl),
      })),
    );
    return c.json({ manifest, downloads, expires_in: deps.cfg.presignExpiry });
  });

  app.post("/api/files/:fid/download-result", auth, async (c) => {
    const fid = c.req.param("fid");
    if (!ID_RE.test(fid)) return c.json({ error: "File not found" }, 404);
    const user = c.get("currentUser")!;
    const f = await deps.db.getUserFile(fid, user.id);
    if (!f) return c.json({ error: "File not found" }, 404);

    const d = (await c.req.json().catch(() => ({}))) as Record<string, unknown>;
    const ok = d.status === "success";
    await deps.db.logActivity(
      user.id,
      "download",
      ok ? "success" : "failed",
      fid,
      f.file_name,
      f.file_size,
      f.segment_count,
      ok ? cleanMetrics(d.metrics) : {},
      String(d.error ?? ""),
    );
    return c.json({ ok: true });
  });

  app.delete("/api/files/:fid", auth, async (c) => {
    const fid = c.req.param("fid");
    if (!ID_RE.test(fid)) return c.json({ error: "File not found" }, 404);
    const user = c.get("currentUser")!;
    const f = await deps.db.deleteUserFile(fid, user.id);
    if (!f) return c.json({ error: "File not found" }, 404);
    await deps.storage.deletePrefix(f.storage_prefix);
    await deps.db.logActivity(user.id, "delete", "success", fid, f.file_name, f.file_size, f.segment_count);
    return c.json({ ok: true });
  });

  app.get("/api/stats", auth, async (c) => {
    const user = c.get("currentUser")!;
    const st = await deps.db.getUserStatsSummary(user.id);
    return c.json({ ...st, storage_quota_bytes: Number(user.storage_quota_bytes) });
  });

  app.get("/api/dashboard", auth, async (c) => {
    const user = c.get("currentUser")!;
    const rawLimit = Number.parseInt(c.req.query("limit") ?? "8", 10);
    const limit = Math.max(1, Math.min(Number.isFinite(rawLimit) ? rawLimit : 8, 100));
    const [st, act, files] = await deps.db.getDashboardData(user.id, limit);
    return c.json({
      stats: { ...st, storage_quota_bytes: Number(user.storage_quota_bytes) },
      activity: act,
      files: files.map(summary),
    });
  });

  app.get("/api/activity", auth, async (c) => {
    const user = c.get("currentUser")!;
    const rawLimit = Number.parseInt(c.req.query("limit") ?? "10", 10);
    const limit = Math.max(1, Math.min(Number.isFinite(rawLimit) ? rawLimit : 10, 100));
    return c.json({ activity: await deps.db.recentActivity(user.id, limit) });
  });

  app.get("/api/performance", auth, async (c) => {
    const user = c.get("currentUser")!;
    return c.json({ records: await deps.db.performanceRecords(user.id) });
  });
}
