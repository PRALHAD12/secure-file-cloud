import crypto from "node:crypto";
import { mkdirSync, readdirSync, readFileSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import path from "node:path";
import {
  DeleteObjectsCommand,
  GetObjectCommand,
  HeadBucketCommand,
  HeadObjectCommand,
  paginateListObjectsV2,
  PutObjectCommand,
  S3Client,
} from "@aws-sdk/client-s3";
import { getSignedUrl } from "@aws-sdk/s3-request-presigner";
import type { Settings } from "./config.js";

export const OCTET = "application/octet-stream";

export class StorageError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "StorageError";
  }
}

export interface ObjectStorage {
  readonly mode: "s3" | "local";
  presign(method: "PUT" | "GET", key: string, baseUrl?: string): Promise<string>;
  putObject(key: string, data: Uint8Array | Buffer, contentType?: string): Promise<void>;
  getObject(key: string): Promise<Uint8Array>;
  head(key: string): Promise<number | null>;
  list(prefix: string): Promise<Array<[string, number]>>;
  deletePrefix(prefix: string): Promise<number>;
  check(): Promise<[boolean, string]>;
}

export class S3Storage implements ObjectStorage {
  readonly mode = "s3" as const;
  private static readonly CHECK_CACHE_TTL_MS = 20_000;

  private readonly bucket: string;
  private readonly region: string;
  private readonly expiry: number;
  private readonly client: S3Client;
  private checkCache: { ts: number; detail: string } | null = null;

  constructor(bucket: string, region: string, expiry: number) {
    if (!bucket) {
      throw new StorageError("S3_DATA_BUCKET is not set. Edit your .env file.");
    }
    this.bucket = bucket;
    this.region = region;
    this.expiry = expiry;
    this.client = new S3Client({ region });
  }

  async presign(method: "PUT" | "GET", key: string): Promise<string> {
    const command =
      method === "PUT"
        ? new PutObjectCommand({ Bucket: this.bucket, Key: key, ContentType: OCTET })
        : new GetObjectCommand({ Bucket: this.bucket, Key: key });
    return getSignedUrl(this.client, command, { expiresIn: this.expiry });
  }

  async putObject(key: string, data: Uint8Array | Buffer, contentType = OCTET): Promise<void> {
    await this.client.send(
      new PutObjectCommand({
        Bucket: this.bucket,
        Key: key,
        Body: data,
        ContentType: contentType,
      }),
    );
  }

  async getObject(key: string): Promise<Uint8Array> {
    const res = await this.client.send(new GetObjectCommand({ Bucket: this.bucket, Key: key }));
    if (!res.Body) return new Uint8Array(0);
    return res.Body.transformToByteArray();
  }

  async head(key: string): Promise<number | null> {
    try {
      const res = await this.client.send(new HeadObjectCommand({ Bucket: this.bucket, Key: key }));
      return res.ContentLength ?? 0;
    } catch (err: unknown) {
      const status = (err as { $metadata?: { httpStatusCode?: number }; name?: string })?.$metadata?.httpStatusCode;
      const name = (err as { name?: string })?.name;
      if (status === 404 || name === "NotFound" || name === "NoSuchKey") {
        return null;
      }
      throw err;
    }
  }

  async list(prefix: string): Promise<Array<[string, number]>> {
    const out: Array<[string, number]> = [];
    for await (const page of paginateListObjectsV2({ client: this.client }, { Bucket: this.bucket, Prefix: prefix })) {
      for (const obj of page.Contents ?? []) {
        if (obj.Key !== undefined) {
          out.push([obj.Key, obj.Size ?? 0]);
        }
      }
    }
    return out;
  }

  async deletePrefix(prefix: string): Promise<number> {
    const items = await this.list(prefix);
    for (let i = 0; i < items.length; i += 1000) {
      const batch = items.slice(i, i + 1000).map(([Key]) => ({ Key }));
      await this.client.send(
        new DeleteObjectsCommand({
          Bucket: this.bucket,
          Delete: { Objects: batch },
        }),
      );
    }
    return items.length;
  }

  async check(): Promise<[boolean, string]> {
    if (this.checkCache && Date.now() - this.checkCache.ts < S3Storage.CHECK_CACHE_TTL_MS) {
      return [true, this.checkCache.detail];
    }
    try {
      await this.client.send(new HeadBucketCommand({ Bucket: this.bucket }));
      const detail = `Connected to S3 bucket '${this.bucket}' (${this.region})`;
      this.checkCache = { ts: Date.now(), detail };
      return [true, detail];
    } catch (err: unknown) {
      this.checkCache = null;
      const name = err instanceof Error ? err.constructor.name : "Error";
      return [false, `Cannot reach bucket '${this.bucket}': ${name}`];
    }
  }
}

export class LocalStorage implements ObjectStorage {
  readonly mode = "local" as const;
  private readonly root: string;
  private readonly secret: Buffer;
  private readonly expiry: number;

  constructor(root: string, secret: string, expiry: number) {
    this.root = path.resolve(root);
    mkdirSync(this.root, { recursive: true });
    this.secret = Buffer.from(secret, "utf8");
    this.expiry = expiry;
  }

  private resolvePath(key: string): string {
    const resolved = path.resolve(this.root, key);
    if (resolved !== this.root && !resolved.startsWith(this.root + path.sep)) {
      throw new StorageError("Invalid object key");
    }
    return resolved;
  }

  private sign(method: string, key: string, exp: number): string {
    return crypto.createHmac("sha256", this.secret).update(`${method}\n${key}\n${exp}`).digest("hex");
  }

  async presign(method: "PUT" | "GET", key: string, baseUrl = ""): Promise<string> {
    const exp = Math.floor(Date.now() / 1000) + this.expiry;
    const encodedKey = key
      .split("/")
      .map((part) => encodeURIComponent(part))
      .join("/");
    return `${baseUrl.replace(/\/$/, "")}/local-storage/${encodedKey}?exp=${exp}&sig=${this.sign(method, key, exp)}`;
  }

  verify(method: string, key: string, expRaw: string | undefined, sig: string | undefined): boolean {
    if (!expRaw || !sig) return false;
    const exp = Number.parseInt(expRaw, 10);
    if (!Number.isFinite(exp) || String(exp) !== String(expRaw).trim()) return false;
    if (exp < Date.now() / 1000) return false;
    const expected = Buffer.from(this.sign(method, key, exp), "utf8");
    const actual = Buffer.from(sig, "utf8");
    return expected.length === actual.length && crypto.timingSafeEqual(actual, expected);
  }

  async putObject(key: string, data: Uint8Array | Buffer): Promise<void> {
    const filePath = this.resolvePath(key);
    mkdirSync(path.dirname(filePath), { recursive: true });
    writeFileSync(filePath, data);
  }

  async getObject(key: string): Promise<Uint8Array> {
    return readFileSync(this.resolvePath(key));
  }

  async head(key: string): Promise<number | null> {
    const filePath = this.resolvePath(key);
    try {
      const st = statSync(filePath);
      return st.isFile() ? st.size : null;
    } catch {
      return null;
    }
  }

  async list(prefix: string): Promise<Array<[string, number]>> {
    const out: Array<[string, number]> = [];
    const walk = (dir: string) => {
      let entries;
      try {
        entries = readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
      } catch {
        return;
      }
      for (const entry of entries) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          walk(full);
        } else if (entry.isFile()) {
          const rel = path.relative(this.root, full).split(path.sep).join("/");
          if (rel.startsWith(prefix)) {
            out.push([rel, statSync(full).size]);
          }
        }
      }
    };
    walk(this.root);
    return out;
  }

  async deletePrefix(prefix: string): Promise<number> {
    const items = await this.list(prefix);
    for (const [k] of items) {
      try {
        unlinkSync(this.resolvePath(k));
      } catch {
        // ignore missing
      }
    }
    return items.length;
  }

  async check(): Promise<[boolean, string]> {
    return [true, "Local development storage (not AWS)"];
  }
}

export function makeStorage(cfg: Settings): ObjectStorage {
  if (cfg.storageBackend === "local") {
    return new LocalStorage(path.join(cfg.dataDir, "local_storage"), cfg.signingSecret, cfg.presignExpiry);
  }
  return new S3Storage(cfg.dataBucket, cfg.awsRegion, cfg.presignExpiry);
}
