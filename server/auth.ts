import crypto from "node:crypto";
import type { Context, MiddlewareHandler } from "hono";
import { deleteCookie, getCookie, setCookie } from "hono/cookie";
import type { Settings } from "./config.js";
import type { Database, UserRow } from "./db.js";

export const COOKIE_NAME = "sfc_session";
const EMAIL_RE = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;
const SCRYPT_MAXMEM = 64 * 1024 * 1024;
const SCRYPT_CHARS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

export interface AppVariables {
  currentUser?: UserRow;
}

export interface AppEnv {
  Variables: AppVariables;
}

export interface AppDeps {
  cfg: Settings;
  db: Database;
  rateBuckets: Map<string, number[]>;
}

function randomSalt(len = 16): string {
  const bytes = crypto.randomBytes(len);
  let out = "";
  for (let i = 0; i < len; i++) {
    out += SCRYPT_CHARS[bytes[i] % SCRYPT_CHARS.length];
  }
  return out;
}

export function hashPassword(password: string): string {
  const n = 32768;
  const r = 8;
  const p = 1;
  const salt = randomSalt(16);
  const derived = crypto.scryptSync(password, salt, 64, { N: n, r, p, maxmem: SCRYPT_MAXMEM });
  return `scrypt:${n}:${r}:${p}$${salt}$${derived.toString("hex")}`;
}

export function verifyPassword(storedHash: string, password: string): boolean {
  const parts = String(storedHash || "").split("$");
  if (parts.length !== 3) return false;
  const [method, salt, expectedHex] = parts;
  const expected = Buffer.from(expectedHex, "hex");
  if (expected.length === 0) return false;

  try {
    if (method.startsWith("scrypt:")) {
      const [, nStr, rStr, pStr] = method.split(":");
      const n = Number.parseInt(nStr, 10);
      const r = Number.parseInt(rStr, 10);
      const p = Number.parseInt(pStr, 10);
      const derived = crypto.scryptSync(password, salt, expected.length, { N: n, r, p, maxmem: SCRYPT_MAXMEM });
      return derived.length === expected.length && crypto.timingSafeEqual(derived, expected);
    }
    if (method.startsWith("pbkdf2:")) {
      const [, alg, iterStr] = method.split(":");
      const iters = Number.parseInt(iterStr, 10);
      const derived = crypto.pbkdf2Sync(password, salt, iters, expected.length, alg);
      return derived.length === expected.length && crypto.timingSafeEqual(derived, expected);
    }
  } catch {
    return false;
  }
  return false;
}

function hashToken(token: string): string {
  return crypto.createHash("sha256").update(token, "utf8").digest("hex");
}

function signSessionToken(uid: string, ttlSeconds: number, secret: string): string {
  const payload = Buffer.from(
    JSON.stringify({
      uid,
      jti: crypto.randomBytes(16).toString("hex"),
      exp: Math.floor(Date.now() / 1000) + ttlSeconds,
    }),
    "utf8",
  ).toString("base64url");
  const sig = crypto.createHmac("sha256", secret).update(`sfc-session-v1:${payload}`).digest("base64url");
  return `${payload}.${sig}`;
}

function verifySessionToken(token: string, secret: string): { uid: string } | null {
  const dot = token.indexOf(".");
  if (dot <= 0) return null;
  const payload = token.slice(0, dot);
  const sig = token.slice(dot + 1);
  const expectedSig = crypto.createHmac("sha256", secret).update(`sfc-session-v1:${payload}`).digest("base64url");
  const sigBuf = Buffer.from(sig, "utf8");
  const expBuf = Buffer.from(expectedSig, "utf8");
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as { uid?: string; exp?: number };
    if (!parsed.uid || typeof parsed.exp !== "number" || parsed.exp < Math.floor(Date.now() / 1000)) {
      return null;
    }
    return { uid: parsed.uid };
  } catch {
    return null;
  }
}

export function safeUser(u: UserRow, used?: number, pending?: number) {
  const out: Record<string, unknown> = {
    id: u.id,
    name: u.name,
    email: u.email,
    role: u.role,
    storage_quota_bytes: Number(u.storage_quota_bytes),
    is_active: Boolean(u.is_active),
    created_at: u.created_at,
  };
  if (used !== undefined) out.storage_used_bytes = Number(used);
  if (pending !== undefined) out.storage_pending_bytes = Number(pending);
  return out;
}

function extractToken(c: Context<AppEnv>): string | null {
  const cookie = getCookie(c, COOKIE_NAME);
  if (cookie) return cookie;
  const authHdr = c.req.header("Authorization") ?? "";
  if (authHdr.startsWith("Bearer ")) return authHdr.slice(7).trim();
  return null;
}

function isRequestSecure(c: Context<AppEnv>, cfg: Settings): boolean {
  if (cfg.cookieSecure) return true;
  const proto = c.req.header("x-forwarded-proto") ?? "";
  if (proto.toLowerCase().startsWith("https")) return true;
  return c.req.url.startsWith("https://");
}

function setSessionCookie(c: Context<AppEnv>, cfg: Settings, token: string): void {
  setCookie(c, COOKIE_NAME, token, {
    maxAge: cfg.sessionTtl,
    httpOnly: true,
    sameSite: "Lax",
    secure: isRequestSecure(c, cfg),
    path: "/",
  });
}

function clientIp(c: Context<AppEnv>): string {
  const fwd = (c.req.header("x-forwarded-for") ?? "").split(",")[0].trim();
  return fwd || "local";
}

function checkRateLimit(buckets: Map<string, number[]>, key: string, limit: number, windowSec: number): number {
  const now = Date.now() / 1000;
  const q = buckets.get(key) ?? [];
  while (q.length > 0 && now - q[0] >= windowSec) {
    q.shift();
  }
  if (q.length >= limit) {
    buckets.set(key, q);
    return Math.max(1, Math.trunc(windowSec - (now - q[0])));
  }
  q.push(now);
  buckets.set(key, q);
  return 0;
}

export async function getCurrentUser(c: Context<AppEnv>, deps: AppDeps, includeUsage = false): Promise<UserRow | null> {
  const token = extractToken(c);
  if (!token) return null;
  const verified = verifySessionToken(token, deps.cfg.authSecret);
  if (!verified) return null;
  const user = await deps.db.getActiveSessionUser(hashToken(token), includeUsage);
  if (!user || !user.is_active || user.id !== verified.uid) return null;
  return user;
}

export function loginRequired(deps: AppDeps): MiddlewareHandler<AppEnv> {
  return async (c, next) => {
    const user = await getCurrentUser(c, deps, false);
    if (!user) return c.json({ error: "Authentication required" }, 401);
    c.set("currentUser", user);
    await next();
  };
}

export function adminRequired(): MiddlewareHandler<AppEnv> {
  return async (c, next) => {
    const user = c.get("currentUser");
    if (!user || user.role !== "admin") {
      return c.json({ error: "Admin access required" }, 403);
    }
    await next();
  };
}

export function registerAuthRoutes(app: import("hono").Hono<AppEnv>, deps: AppDeps): void {
  const auth = loginRequired(deps);
  const admin = adminRequired();

  app.post("/api/auth/register", async (c) => {
    const retry = checkRateLimit(deps.rateBuckets, `register:${clientIp(c)}`, 10, 600);
    if (retry) {
      c.header("Retry-After", String(retry));
      return c.json({ error: "Too many registration attempts. Please try again later." }, 429);
    }
    const d = (await c.req.json().catch(() => ({}))) as Record<string, unknown>;
    const name = String(d.name ?? "").trim();
    const email = String(d.email ?? "").trim().toLowerCase();
    const password = String(d.password ?? "");

    if (name.length < 2 || name.length > 120) {
      return c.json({ error: "Name must be between 2 and 120 characters" }, 400);
    }
    if (!EMAIL_RE.test(email) || email.length > 255) {
      return c.json({ error: "Please enter a valid email address" }, 400);
    }
    if (password.length < 8 || password.length > 128) {
      return c.json({ error: "Password must be between 8 and 128 characters" }, 400);
    }
    if (await deps.db.getUserByEmail(email)) {
      return c.json({ error: "An account with this email already exists" }, 409);
    }

    const user = await deps.db.createUser(name, email, hashPassword(password), "user", deps.cfg.defaultQuotaBytes);
    const token = signSessionToken(user.id, deps.cfg.sessionTtl, deps.cfg.authSecret);
    await deps.db.createSession(user.id, hashToken(token), deps.cfg.sessionTtl, c.req.header("user-agent") ?? "", clientIp(c));
    setSessionCookie(c, deps.cfg, token);
    return c.json({ user: safeUser(user, 0, 0) }, 201);
  });

  app.post("/api/auth/login", async (c) => {
    const d = (await c.req.json().catch(() => ({}))) as Record<string, unknown>;
    const email = String(d.email ?? "").trim().toLowerCase();
    const password = String(d.password ?? "");
    const ip = clientIp(c);
    const retry =
      checkRateLimit(deps.rateBuckets, `login:${ip}:${email.slice(0, 120)}`, 10, 300) ||
      checkRateLimit(deps.rateBuckets, `login_ip:${ip}`, 30, 300);
    if (retry) {
      c.header("Retry-After", String(retry));
      return c.json({ error: "Too many login attempts. Please wait a few minutes and try again." }, 429);
    }
    if (!email || !password) {
      return c.json({ error: "Email and password are required" }, 400);
    }

    const user = await deps.db.getUserByEmail(email);
    if (!user || !user.password_hash || !verifyPassword(user.password_hash, password)) {
      if (user) {
        await deps.db.logActivity(user.id, "login", "failed", "", "", 0, 0, {}, "Invalid password");
      }
      return c.json({ error: "Invalid email or password" }, 401);
    }
    if (!user.is_active) {
      return c.json({ error: "This account has been disabled" }, 403);
    }

    const token = signSessionToken(user.id, deps.cfg.sessionTtl, deps.cfg.authSecret);
    const [used, pending] = await deps.db.completeLogin(
      user.id,
      hashToken(token),
      deps.cfg.sessionTtl,
      c.req.header("user-agent") ?? "",
      ip,
    );
    setSessionCookie(c, deps.cfg, token);
    return c.json({ user: safeUser(user, used, pending) });
  });

  app.post("/api/auth/logout", async (c) => {
    const token = extractToken(c);
    if (token) {
      await deps.db.revokeSession(hashToken(token));
    }
    deleteCookie(c, COOKIE_NAME, { path: "/" });
    return c.json({ ok: true });
  });

  app.get("/api/auth/me", async (c) => {
    const user = await getCurrentUser(c, deps, true);
    if (!user) return c.json({ error: "Authentication required" }, 401);
    return c.json({ user: safeUser(user, user.storage_used_bytes ?? 0, user.storage_pending_bytes ?? 0) });
  });

  app.get("/api/admin/users", auth, admin, async (c) => {
    return c.json({ users: await deps.db.listUsers() });
  });

  app.patch("/api/admin/users/:userId", auth, admin, async (c) => {
    const userId = c.req.param("userId");
    const d = (await c.req.json().catch(() => ({}))) as Record<string, unknown>;
    const target = await deps.db.getUserById(userId);
    if (!target) return c.json({ error: "User not found" }, 404);

    const me = c.get("currentUser")!;
    if (String(userId) === me.id && d.is_active === false) {
      return c.json({ error: "You cannot disable your own admin account" }, 400);
    }

    const role = d.role as "user" | "admin" | undefined;
    if (role !== undefined && role !== "user" && role !== "admin") {
      return c.json({ error: "Invalid role" }, 400);
    }
    const quota = d.storage_quota_bytes;
    if (quota !== undefined && (typeof quota !== "number" || !Number.isInteger(quota) || quota < 0)) {
      return c.json({ error: "Invalid quota" }, 400);
    }
    const isActive = d.is_active;
    if (isActive !== undefined && typeof isActive !== "boolean") {
      return c.json({ error: "Invalid is_active flag" }, 400);
    }

    const updated = await deps.db.updateUser(userId, {
      isActive: isActive as boolean | undefined,
      storageQuotaBytes: quota as number | undefined,
      role,
    });
    if (isActive === false) {
      await deps.db.revokeAllUserSessions(userId);
    }
    return c.json({ user: updated ? safeUser(updated) : null });
  });
}
