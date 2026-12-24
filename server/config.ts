import { existsSync } from "node:fs";
import path from "node:path";
import dotenv from "dotenv";

dotenv.config({ quiet: true });

export const MB = 1024 * 1024;
export const OVERHEAD = 28; // 12-byte nonce + 16-byte GCM tag added to every segment

function findRoot(): string {
  let dir = import.meta.dirname;
  for (let i = 0; i < 5; i++) {
    if (existsSync(path.join(dir, "frontend"))) return dir;
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return process.cwd();
}

export const ROOT = findRoot();

function envInt(name: string, fallback: number): number {
  const raw = process.env[name];
  if (raw === undefined || raw === "") return fallback;
  const parsed = Number.parseInt(raw, 10);
  return Number.isFinite(parsed) ? parsed : fallback;
}

export interface Settings {
  storageBackend: string;
  awsRegion: string;
  dataBucket: string;
  cloudfrontDomain: string;
  presignExpiry: number;
  segmentSize: number;
  maxFileSize: number;
  allowedOrigins: string[];
  signingSecret: string;
  databaseUrl: string;
  databaseUrlUnpooled: string;
  authSecret: string;
  sessionTtl: number;
  defaultQuotaBytes: number;
  cookieSecure: boolean;
  dataDir: string;
  frontendDir: string;
  minSegmentSize: number;
  maxSegmentSize: number;
  maxSegments: number;
}

export function loadSettings(overrides: Partial<Settings> = {}): Settings {
  const isVercel = Boolean(process.env.VERCEL);
  const signingSecret = process.env.LOCAL_SIGNING_SECRET ?? "dev-only-secret";
  const allowedRaw = process.env.ALLOWED_ORIGINS ?? "http://localhost:5000,http://127.0.0.1:5000";
  const cookieSecureEnv = process.env.COOKIE_SECURE ?? (isVercel ? "1" : "0");

  return {
    storageBackend: (process.env.STORAGE_BACKEND ?? "s3").toLowerCase(),
    awsRegion: process.env.AWS_REGION ?? "ap-south-1",
    dataBucket: process.env.S3_DATA_BUCKET ?? "",
    cloudfrontDomain: process.env.CLOUDFRONT_DOMAIN ?? "",
    presignExpiry: envInt("PRESIGN_EXPIRY_SECONDS", 600),
    segmentSize: envInt("SEGMENT_SIZE_MB", 5) * MB,
    maxFileSize: envInt("MAX_FILE_MB", 500) * MB,
    allowedOrigins: allowedRaw
      .split(",")
      .map((o) => o.trim())
      .filter(Boolean),
    signingSecret,
    databaseUrl: (process.env.DATABASE_URL ?? "").trim(),
    databaseUrlUnpooled: (process.env.DATABASE_URL_UNPOOLED ?? "").trim(),
    authSecret: process.env.AUTH_SECRET || process.env.LOCAL_SIGNING_SECRET || "dev-only-auth-secret",
    sessionTtl: envInt("SESSION_TTL_SECONDS", 86400),
    defaultQuotaBytes: envInt("DEFAULT_QUOTA_MB", 1024) * MB,
    cookieSecure: ["1", "true", "yes"].includes(cookieSecureEnv.toLowerCase()),
    dataDir: process.env.DATA_DIR || (isVercel ? "/tmp" : path.join(ROOT, "data")),
    frontendDir: path.join(ROOT, "frontend"),
    minSegmentSize: 64 * 1024,
    maxSegmentSize: 64 * MB,
    maxSegments: 10000,
    ...overrides,
  };
}
