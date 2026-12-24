/* Uploads the frontend/ folder to the private website bucket and (optionally) clears the CloudFront cache.
 *
 * Usage:
 *   npx tsx scripts/deploy_site.ts --api-base http://localhost:5000 --invalidate
 */
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { parseArgs } from "node:util";
import { CloudFrontClient, CreateInvalidationCommand } from "@aws-sdk/client-cloudfront";
import { DeleteObjectCommand, paginateListObjectsV2, PutObjectCommand, S3Client } from "@aws-sdk/client-s3";
import dotenv from "dotenv";
import { ROOT } from "../server/config.js";

dotenv.config({ quiet: true });

const SITE = path.join(ROOT, "frontend");
const TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".json": "application/json",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".ico": "image/x-icon",
};

function collectFiles(dir: string, out: Map<string, Buffer> = new Map()): Map<string, Buffer> {
  const entries = readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      collectFiles(full, out);
    } else if (entry.isFile()) {
      const rel = path.relative(SITE, full).split(path.sep).join("/");
      out.set(rel, readFileSync(full));
    }
  }
  return out;
}

async function main() {
  const { values } = parseArgs({
    options: {
      bucket: { type: "string", default: process.env.S3_SITE_BUCKET ?? "" },
      distribution: { type: "string", default: process.env.CLOUDFRONT_DISTRIBUTION_ID ?? "" },
      "api-base": { type: "string" },
      invalidate: { type: "boolean", default: false },
      delete: { type: "boolean", default: false },
      "dry-run": { type: "boolean", default: false },
    },
  });

  if (!values.bucket) {
    console.error("Set S3_SITE_BUCKET in .env or pass --bucket");
    process.exit(1);
  }

  const files = collectFiles(SITE);
  if (values["api-base"] !== undefined && files.has("config.js")) {
    files.set("config.js", Buffer.from(`window.SFS_CONFIG = { API_BASE: ${JSON.stringify(values["api-base"])} };\n`, "utf8"));
  }
  for (const need of ["index.html", "error.html"]) {
    if (!files.has(need)) {
      console.error(`${need} is missing from frontend/`);
      process.exit(1);
    }
  }

  const region = process.env.AWS_REGION || "ap-south-1";
  const s3 = new S3Client({ region });

  for (const [key, body] of files.entries()) {
    const ext = path.extname(key).toLowerCase();
    const ctype = TYPES[ext] ?? "application/octet-stream";
    const cache = key.endsWith(".html") || key === "config.js" ? "public, max-age=300" : "public, max-age=86400";
    console.log(`${values["dry-run"] ? "would upload" : "upload"}  ${key}  (${ctype}, ${cache})`);
    if (!values["dry-run"]) {
      await s3.send(
        new PutObjectCommand({
          Bucket: values.bucket,
          Key: key,
          Body: body,
          ContentType: ctype,
          CacheControl: cache,
        }),
      );
    }
  }

  if (values.delete && !values["dry-run"]) {
    for await (const page of paginateListObjectsV2({ client: s3 }, { Bucket: values.bucket })) {
      for (const obj of page.Contents ?? []) {
        if (obj.Key && !files.has(obj.Key)) {
          await s3.send(new DeleteObjectCommand({ Bucket: values.bucket, Key: obj.Key }));
          console.log("deleted", obj.Key);
        }
      }
    }
  }

  if (values.invalidate && !values["dry-run"]) {
    if (!values.distribution) {
      console.error("Set CLOUDFRONT_DISTRIBUTION_ID in .env or pass --distribution");
      process.exit(1);
    }
    const cf = new CloudFrontClient({ region });
    const r = await cf.send(
      new CreateInvalidationCommand({
        DistributionId: values.distribution,
        InvalidationBatch: {
          Paths: { Quantity: 1, Items: ["/*"] },
          CallerReference: String(Date.now()),
        },
      }),
    );
    console.log("invalidation started:", r.Invalidation?.Id);
  }

  console.log("Done.");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
