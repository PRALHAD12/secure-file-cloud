import assert from "node:assert/strict";
import crypto from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, it } from "node:test";
import { createApp, type CreatedApp } from "../server/app.js";
import { hashPassword, verifyPassword } from "../server/auth.js";
import { MB } from "../server/config.js";

class CookieClient {
  private cookies = new Map<string, string>();
  constructor(private readonly app: CreatedApp["app"]) {}

  private cookieHeader(): string {
    return Array.from(this.cookies.entries())
      .map(([k, v]) => `${k}=${v}`)
      .join("; ");
  }

  private captureCookies(res: Response): void {
    const setCookies = res.headers.getSetCookie ? res.headers.getSetCookie() : [];
    for (const raw of setCookies) {
      const [pair, ...attrs] = raw.split(";");
      const eq = pair.indexOf("=");
      if (eq <= 0) continue;
      const name = pair.slice(0, eq).trim();
      const val = pair.slice(eq + 1).trim();
      const isDeleted = val === "" || attrs.some((a) => a.trim().toLowerCase().startsWith("max-age=0"));
      if (isDeleted) {
        this.cookies.delete(name);
      } else {
        this.cookies.set(name, val);
      }
    }
  }

  async req(
    method: string,
    reqPath: string,
    opts: { json?: unknown; body?: Uint8Array | string; headers?: Record<string, string> } = {},
  ): Promise<Response> {
    const headers = new Headers(opts.headers ?? {});
    const cookie = this.cookieHeader();
    if (cookie) headers.set("Cookie", cookie);
    let body: BodyInit | undefined;
    if (opts.json !== undefined) {
      headers.set("Content-Type", "application/json");
      body = JSON.stringify(opts.json);
    } else if (opts.body !== undefined) {
      body = opts.body as BodyInit;
    }
    const res = await this.app.request(`http://localhost${reqPath}`, { method, headers, body });
    this.captureCookies(res);
    return res;
  }

  get(p: string, headers?: Record<string, string>) {
    return this.req("GET", p, { headers });
  }
  post(p: string, json?: unknown, headers?: Record<string, string>) {
    return this.req("POST", p, { json, headers });
  }
  patch(p: string, json?: unknown, headers?: Record<string, string>) {
    return this.req("PATCH", p, { json, headers });
  }
  put(p: string, body: Uint8Array | string, headers?: Record<string, string>) {
    return this.req("PUT", p, { body, headers });
  }
  del(p: string, headers?: Record<string, string>) {
    return this.req("DELETE", p, { headers });
  }
}

describe("BackendTests (TS/Hono)", () => {
  let tmp: string;
  let created: CreatedApp;
  let c: CookieClient;
  let user: Record<string, unknown>;

  async function registerUser(client: CookieClient, name: string, email: string, password: string) {
    const r = await client.post("/api/auth/register", { name, email, password });
    const body = (await r.json()) as { user: Record<string, unknown> };
    assert.equal(r.status, 201, JSON.stringify(body));
    return body.user;
  }

  async function initUpload(size = 2500, seg = 65536, name = "a.txt", client = c) {
    return client.post("/api/upload/init", { filename: name, size, segment_size: seg });
  }

  async function putPresigned(url: string, data: Uint8Array, client = c) {
    const u = new URL(url);
    return client.put(u.pathname + u.search, data);
  }

  async function fullUpload(size = 200000, seg = 65536, client = c) {
    const initRes = await initUpload(size, seg, "a.txt", client);
    const j = (await initRes.json()) as { file_id: string; uploads: Array<{ index: number; url: string }> };
    for (const u of j.uploads) {
      const plain = Math.min(seg, size - u.index * seg);
      const putRes = await putPresigned(u.url, crypto.randomBytes(plain + 28), client);
      assert.equal(putRes.status, 200);
    }
    const compRes = await client.post("/api/upload/complete", {
      file_id: j.file_id,
      filename: "a.txt",
      size,
      segment_size: seg,
      metrics: { upload_ms: 12.5, evil: 1 },
    });
    return { j, r: compRes };
  }

  beforeEach(async () => {
    tmp = mkdtempSync(path.join(os.tmpdir(), "sfc-ts-test-"));
    created = await createApp({
      storageBackend: "local",
      dataDir: tmp,
      databaseUrl: "",
      databaseUrlUnpooled: "",
      segmentSize: MB,
      allowedOrigins: ["http://localhost:5000", "http://127.0.0.1:5000"],
      authSecret: "test-secret-key-for-unit-tests",
    });
    c = new CookieClient(created.app);
    user = await registerUser(c, "Alice", "alice@example.com", "StrongPass123!");
  });

  afterEach(async () => {
    await created.db.close();
    rmSync(tmp, { recursive: true, force: true });
  });

  it("rejects unauthenticated requests", async () => {
    const anon = new CookieClient(created.app);
    const routes: Array<[string, string]> = [
      ["GET", "/api/auth/me"],
      ["GET", "/api/files"],
      ["GET", "/api/stats"],
      ["GET", "/api/dashboard"],
      ["GET", "/api/activity"],
      ["GET", "/api/performance"],
      ["POST", "/api/upload/init"],
      ["POST", "/api/upload/complete"],
    ];
    for (const [method, p] of routes) {
      const res = await anon.req(method, p, method === "POST" ? { json: {} } : {});
      assert.equal(res.status, 401, `${method} ${p} returned ${res.status}`);
    }
  });

  it("registers, logs in, logs out, and revokes sessions", async () => {
    const c2 = new CookieClient(created.app);
    assert.equal((await c2.post("/api/auth/register", { name: "A", email: "bad", password: "123" })).status, 400);
    assert.equal((await c2.post("/api/auth/register", { name: "Alice", email: "ALICE@example.com", password: "StrongPass123!" })).status, 409);
    assert.equal((await c2.post("/api/auth/login", { email: "alice@example.com", password: "wrong" })).status, 401);

    const loginRes = await c2.post("/api/auth/login", { email: "alice@example.com", password: "StrongPass123!" });
    assert.equal(loginRes.status, 200);
    assert.equal((await c2.get("/api/auth/me")).status, 200);

    assert.equal((await c2.post("/api/auth/logout")).status, 200);
    assert.equal((await c2.get("/api/auth/me")).status, 401);
  });

  it("supports verifying scrypt and pbkdf2 password hashes", () => {
    const h = hashPassword("StrongPass123!");
    assert.equal(verifyPassword(h, "StrongPass123!"), true);
    assert.equal(verifyPassword(h, "wrong"), false);

    // Simulate legacy Werkzeug pbkdf2:sha256 hash
    const salt = "legacySalt1234";
    const derived = crypto.pbkdf2Sync("LegacyPass!1", salt, 600000, 32, "sha256").toString("hex");
    assert.equal(verifyPassword(`pbkdf2:sha256:600000$${salt}$${derived}`, "LegacyPass!1"), true);
    assert.equal(verifyPassword(`pbkdf2:sha256:600000$${salt}$${derived}`, "nope"), false);
  });

  it("enforces cross-user isolation and IDOR protection", async () => {
    const { j, r } = await fullUpload();
    assert.equal(r.status, 201);
    const fid = j.file_id;

    const bob = new CookieClient(created.app);
    await registerUser(bob, "Bob", "bob@example.com", "BobSecret123!");

    assert.deepEqual(((await (await bob.get("/api/files")).json()) as { files: unknown[] }).files, []);
    assert.equal(((await (await bob.get("/api/stats")).json()) as { total_files: number }).total_files, 0);
    assert.equal((await bob.get(`/api/files/${fid}`)).status, 404);
    assert.equal((await bob.del(`/api/files/${fid}`)).status, 404);
    assert.equal((await bob.post(`/api/files/${fid}/download-result`, { json: { status: "success" } })).status, 404);

    // Bob cannot hijack Alice's pending upload
    const pend = (await (await initUpload(1000, 65536)).json()) as { file_id: string };
    const hijack = await bob.post("/api/upload/complete", {
      file_id: pend.file_id,
      filename: "a.txt",
      size: 1000,
      segment_size: 65536,
    });
    assert.equal(hijack.status, 404);
    assert.equal(((await (await c.get("/api/files")).json()) as { files: unknown[] }).files.length, 1);
  });

  it("enforces per-user storage quota", async () => {
    await created.db.updateUser(String(user.id), { storageQuotaBytes: 250000 });
    const { r: r1 } = await fullUpload(200000, 65536);
    assert.equal(r1.status, 201);
    const r2 = await initUpload(100000, 65536);
    assert.equal(r2.status, 413);
  });

  it("enforces admin RBAC and account disabling", async () => {
    const bobClient = new CookieClient(created.app);
    const bob = await registerUser(bobClient, "Bob", "bob@example.com", "BobSecret123!");
    assert.equal((await c.get("/api/admin/users")).status, 403);

    await created.db.updateUser(String(user.id), { role: "admin" });
    const usersRes = await c.get("/api/admin/users");
    assert.equal(usersRes.status, 200);
    assert.equal(((await usersRes.json()) as { users: unknown[] }).users.length, 2);

    const patchRes = await c.patch(`/api/admin/users/${bob.id}`, { is_active: false });
    assert.equal(patchRes.status, 200);
    assert.equal((await bobClient.get("/api/auth/me")).status, 401);
    assert.equal((await bobClient.post("/api/auth/login", { email: "bob@example.com", password: "BobSecret123!" })).status, 403);
  });

  it("validates upload init parameters", async () => {
    assert.equal((await c.post("/api/upload/init", { filename: "a", size: 0 })).status, 400);
    assert.equal((await c.post("/api/upload/init", { filename: "a", size: 10 ** 12 })).status, 400);
    assert.equal((await c.post("/api/upload/init", { filename: "", size: 10 })).status, 400);
    assert.equal((await c.post("/api/upload/init", { filename: "a", size: 10, segment_size: 5 })).status, 400);
    assert.equal((await c.post("/api/upload/init", { filename: "a", size: true })).status, 400);
  });

  it("generates sequential segment names and counts", async () => {
    const j = (await (await initUpload(200000, 65536)).json()) as {
      segment_count: number;
      uploads: Array<{ name: string }>;
    };
    assert.equal(j.segment_count, 4);
    assert.deepEqual(
      j.uploads.map((u) => u.name),
      ["part00000.enc", "part00001.enc", "part00002.enc", "part00003.enc"],
    );
  });

  it("sanitizes filenames", async () => {
    const j = (await (await initUpload(2500, 65536, "../../etc/pass\\wd.txt")).json()) as Record<string, unknown>;
    assert.ok("file_id" in j);
    const { r } = await fullUpload();
    assert.equal(r.status, 201);
  });

  it("runs full upload, list, stats, dashboard, download, and delete flow", async () => {
    const { r } = await fullUpload();
    assert.equal(r.status, 201);
    const m = (await r.json()) as { file_id: string; segment_count: number; total_encrypted_size: number };
    assert.equal(m.segment_count, 4);
    assert.equal(m.total_encrypted_size, 200000 + 4 * 28);
    assert.equal(((await (await c.get("/api/files")).json()) as { files: unknown[] }).files.length, 1);

    const st = (await (await c.get("/api/stats")).json()) as { total_files: number; total_segments: number; uploads_ok: number; downloads_ok: number; downloads_failed: number };
    assert.deepEqual([st.total_files, st.total_segments, st.uploads_ok], [1, 4, 1]);

    const dash = (await (await c.get("/api/dashboard")).json()) as { stats: { total_files: number }; files: unknown[]; activity: unknown[] };
    assert.equal(dash.stats.total_files, 1);
    assert.equal(dash.files.length, 1);
    assert.ok(dash.activity.length >= 1);

    const d = (await (await c.get(`/api/files/${m.file_id}`)).json()) as { downloads: Array<{ url: string }> };
    const dlUrl = new URL(d.downloads[0].url);
    assert.equal((await c.get(dlUrl.pathname + dlUrl.search)).status, 200);

    await c.post(`/api/files/${m.file_id}/download-result`, { status: "success", metrics: { decrypt_ms: 3 } });
    await c.post(`/api/files/${m.file_id}/download-result`, { status: "failed", error: "bad key" });
    const st2 = (await (await c.get("/api/stats")).json()) as { downloads_ok: number; downloads_failed: number };
    assert.deepEqual([st2.downloads_ok, st2.downloads_failed], [1, 1]);

    assert.equal((await c.del(`/api/files/${m.file_id}`)).status, 200);
    assert.equal(((await (await c.get("/api/stats")).json()) as { total_files: number }).total_files, 0);
  });

  it("whitelists telemetry metrics", async () => {
    await fullUpload();
    const rec = ((await (await c.get("/api/performance")).json()) as { records: Array<{ metrics: Record<string, number> }> }).records[0];
    assert.deepEqual(rec.metrics, { upload_ms: 12.5 });
  });

  it("rejects wrong segment size and cleans up", async () => {
    const j = (await (await initUpload(100000, 65536)).json()) as { file_id: string; uploads: Array<{ url: string }> };
    await putPresigned(j.uploads[0].url, crypto.randomBytes(65536 + 28));
    await putPresigned(j.uploads[1].url, crypto.randomBytes(10));
    const r = await c.post("/api/upload/complete", { file_id: j.file_id, filename: "a", size: 100000, segment_size: 65536 });
    assert.equal(r.status, 422);
    assert.deepEqual(await created.storage.list(`users/${user.id}/uploads/${j.file_id}/`), []);
    assert.equal(((await (await c.get("/api/stats")).json()) as { uploads_failed: number }).uploads_failed, 1);
  });

  it("rejects missing segments and duplicate completion", async () => {
    const j = (await (await initUpload(100000, 65536)).json()) as { file_id: string; uploads: Array<{ url: string }> };
    await putPresigned(j.uploads[0].url, crypto.randomBytes(65536 + 28));
    const r = await c.post("/api/upload/complete", { file_id: j.file_id, filename: "a", size: 100000, segment_size: 65536 });
    assert.equal(r.status, 422);

    const { j: j2 } = await fullUpload();
    const r2 = await c.post("/api/upload/complete", { file_id: j2.file_id, filename: "a.txt", size: 200000, segment_size: 65536 });
    assert.equal(r2.status, 409);
  });

  it("enforces signed local storage URLs", async () => {
    const j = (await (await initUpload()).json()) as { uploads: Array<{ url: string }> };
    const u = new URL(j.uploads[0].url);
    const p = u.pathname + u.search;
    assert.equal((await c.put(p.split("sig=")[0] + "sig=bad", "x")).status, 403);
    assert.equal((await c.put("/local-storage/uploads/x/y.enc", "x")).status, 403);
    assert.equal((await c.put(p.replace("exp=", "exp=1"), "x")).status, 403);
  });

  it("handles bad IDs and unknown routes", async () => {
    assert.equal((await c.get("/api/files/../../etc")).status, 404);
    assert.equal((await c.get(`/api/files/${"g".repeat(32)}`)).status, 404);
    assert.equal((await c.post("/api/upload/complete", { file_id: "nope" })).status, 400);
  });

  it("sets CORS headers only for allowed origins", async () => {
    const ok = await c.get("/api/health", { Origin: "http://localhost:5000" });
    const bad = await c.get("/api/health", { Origin: "http://evil.example" });
    assert.equal(ok.headers.get("Access-Control-Allow-Origin"), "http://localhost:5000");
    assert.equal(ok.headers.get("Access-Control-Allow-Credentials"), "true");
    assert.equal(bad.headers.get("Access-Control-Allow-Origin"), null);
  });

  it("never returns key material fields in API responses", async () => {
    const { j, r } = await fullUpload();
    const details = await (await c.get(`/api/files/${j.file_id}`)).json();
    const text = (JSON.stringify(await r.json()) + JSON.stringify(details)).toLowerCase();
    assert.ok(!text.includes('"key"'));
  });

  it("redacts infra details for non-admins and sets security headers", async () => {
    const anon = new CookieClient(created.app);
    const rAnon = await anon.get("/api/health");
    assert.equal(rAnon.status, 200);
    assert.deepEqual(Object.keys((await rAnon.json()) as Record<string, unknown>).sort(), ["cloud_ok", "status"]);
    assert.equal(rAnon.headers.get("X-Frame-Options"), "DENY");
    assert.ok((rAnon.headers.get("Content-Security-Policy") ?? "").includes("default-src 'self'"));

    const rUser = (await (await c.get("/api/health")).json()) as Record<string, unknown>;
    assert.ok("max_file_size" in rUser);
    for (const secretKey of ["bucket", "region", "db_mode", "storage_mode", "detail", "cloudfront_domain"]) {
      assert.ok(!(secretKey in rUser));
    }
    assert.equal((await c.get("/api/admin/health")).status, 403);

    await created.db.updateUser(String(user.id), { role: "admin" });
    const rAdmin = await c.get("/api/admin/health");
    assert.equal(rAdmin.status, 200);
    assert.ok("storage_mode" in ((await rAdmin.json()) as Record<string, unknown>));
  });

  it("rate limits repeated failed login attempts", async () => {
    const c2 = new CookieClient(created.app);
    for (let i = 0; i < 10; i++) {
      const r = await c2.post("/api/auth/login", { email: "alice@example.com", password: "wrong" });
      assert.equal(r.status, 401);
    }
    const blocked = await c2.post("/api/auth/login", { email: "alice@example.com", password: "wrong" });
    assert.equal(blocked.status, 429);
    assert.ok(blocked.headers.get("Retry-After"));
  });
});
