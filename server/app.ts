import { existsSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { Hono } from "hono";
import { HTTPException } from "hono/http-exception";
import { registerApiRoutes } from "./api.js";
import { type AppEnv, registerAuthRoutes } from "./auth.js";
import { loadSettings, MB, OVERHEAD, type Settings } from "./config.js";
import { Database } from "./db.js";
import { LocalStorage, makeStorage, type ObjectStorage, OCTET, StorageError } from "./storage.js";

const MIME_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".ico": "image/x-icon",
  ".txt": "text/plain; charset=utf-8",
};

const CSP_HEADER = [
  "default-src 'self'",
  "script-src 'self' 'unsafe-inline'",
  "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net",
  "font-src 'self' https://cdn.jsdelivr.net",
  "img-src 'self' data: blob:",
  "connect-src 'self' https: http://127.0.0.1:* http://localhost:*",
  "frame-ancestors 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "object-src 'none'",
].join("; ");

export interface CreatedApp {
  app: Hono<AppEnv>;
  cfg: Settings;
  db: Database;
  storage: ObjectStorage;
}

export async function createApp(overrides: Partial<Settings> = {}): Promise<CreatedApp> {
  const cfg = loadSettings(overrides);
  if (["dev-only-auth-secret", "dev-only-secret", "secure-file-cloud-local-dev-secret-key-12345"].includes(cfg.authSecret)) {
    console.warn("[sfs] WARNING: Using default AUTH_SECRET; set a strong random AUTH_SECRET in production.");
  }

  const db = new Database(cfg.databaseUrl, path.join(cfg.dataDir, "activity.db"), cfg.databaseUrlUnpooled);
  await db.init();
  const storage = makeStorage(cfg);
  const rateBuckets = new Map<string, number[]>();

  const app = new Hono<AppEnv>();

  // Global CORS + security headers
  app.use("*", async (c, next) => {
    const origin = c.req.header("Origin");
    const allowOrigin = origin && (cfg.allowedOrigins.includes("*") || cfg.allowedOrigins.includes(origin));

    if (c.req.method === "OPTIONS") {
      if (allowOrigin) {
        c.header("Access-Control-Allow-Origin", origin);
        c.header("Access-Control-Allow-Credentials", "true");
        c.header("Access-Control-Allow-Methods", "GET,POST,PUT,PATCH,DELETE,OPTIONS");
        c.header("Access-Control-Allow-Headers", "Content-Type,Authorization");
        c.header("Vary", "Origin");
      }
      return c.body(null, 204);
    }

    await next();

    if (allowOrigin) {
      c.header("Access-Control-Allow-Origin", origin);
      c.header("Access-Control-Allow-Credentials", "true");
      c.header("Access-Control-Allow-Methods", "GET,POST,PUT,PATCH,DELETE,OPTIONS");
      c.header("Access-Control-Allow-Headers", "Content-Type,Authorization");
      c.header("Vary", "Origin");
    }

    c.header("X-Content-Type-Options", "nosniff");
    c.header("Referrer-Policy", "no-referrer");
    c.header("X-Frame-Options", "DENY");
    c.header("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
    c.header("Content-Security-Policy", CSP_HEADER);
    if (cfg.cookieSecure || c.req.url.startsWith("https://") || c.req.header("x-forwarded-proto") === "https") {
      c.header("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
    }
    if (c.req.path.startsWith("/api/")) {
      c.header("Cache-Control", "no-store");
    } else if (c.req.method === "GET") {
      c.header("Cache-Control", "no-cache");
    }
  });

  // Error handling
  app.onError((err, c) => {
    if (err instanceof HTTPException) {
      if (err.status === 404 && !c.req.path.startsWith("/api/") && !c.req.path.startsWith("/local-storage/")) {
        const errHtml = path.join(cfg.frontendDir, "error.html");
        if (existsSync(errHtml)) {
          return c.html(readFileSync(errHtml, "utf8"), 404);
        }
      }
      if (c.req.path.startsWith("/api/")) {
        return c.json({ error: err.message }, err.status);
      }
      return c.text(err.message, err.status);
    }
    console.error("Unhandled error:", err);
    const msg =
      err instanceof StorageError
        ? "Storage error"
        : `Cloud storage error (${err.constructor.name}). Check AWS credentials, region and bucket name.`;
    return c.json({ error: msg }, 502);
  });

  const deps = { cfg, db, storage, rateBuckets };
  registerAuthRoutes(app, deps);
  registerApiRoutes(app, deps);

  // Local development storage endpoint (only active when STORAGE_BACKEND=local)
  app.on(["GET", "PUT"], "/local-storage/*", async (c) => {
    if (!(storage instanceof LocalStorage)) {
      return c.notFound();
    }
    const prefix = "/local-storage/";
    const key = decodeURIComponent(c.req.path.slice(prefix.length));
    if (!storage.verify(c.req.method, key, c.req.query("exp"), c.req.query("sig"))) {
      return c.text("Invalid or expired URL", 403);
    }
    if (c.req.method === "PUT") {
      const buf = new Uint8Array(await c.req.arrayBuffer());
      if (buf.byteLength > cfg.maxSegmentSize + OVERHEAD + MB) {
        return c.text("Too large", 413);
      }
      await storage.putObject(key, buf);
      return c.body("", 200);
    }
    if ((await storage.head(key)) === null) {
      return c.text("Not found", 404);
    }
    const data = await storage.getObject(key);
    return c.body(data as unknown as Uint8Array<ArrayBuffer>, 200, { "Content-Type": OCTET });
  });

  // Static frontend serving
  app.get("/*", (c) => {
    if (c.req.path.startsWith("/api/") || c.req.path.startsWith("/local-storage/")) {
      return c.json({ error: "Not found" }, 404);
    }
    const rel = c.req.path === "/" ? "index.html" : c.req.path.replace(/^\/+/, "");
    const resolved = path.resolve(cfg.frontendDir, rel);
    if (!resolved.startsWith(cfg.frontendDir + path.sep) && resolved !== path.join(cfg.frontendDir, "index.html")) {
      const errHtml = path.join(cfg.frontendDir, "error.html");
      return existsSync(errHtml) ? c.html(readFileSync(errHtml, "utf8"), 404) : c.text("Not found", 404);
    }
    try {
      const st = statSync(resolved);
      if (st.isFile()) {
        const ext = path.extname(resolved).toLowerCase();
        const mime = MIME_TYPES[ext] ?? OCTET;
        return c.body(readFileSync(resolved), 200, { "Content-Type": mime });
      }
    } catch {
      // fall through to 404
    }
    const errHtml = path.join(cfg.frontendDir, "error.html");
    return existsSync(errHtml) ? c.html(readFileSync(errHtml, "utf8"), 404) : c.text("Not found", 404);
  });

  app.notFound((c) => {
    if (c.req.path.startsWith("/api/")) {
      return c.json({ error: "Not found" }, 404);
    }
    const errHtml = path.join(cfg.frontendDir, "error.html");
    return existsSync(errHtml) ? c.html(readFileSync(errHtml, "utf8"), 404) : c.text("Not found", 404);
  });

  return { app, cfg, db, storage };
}
