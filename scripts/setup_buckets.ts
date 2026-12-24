/* Creates the two PRIVATE S3 buckets (data + website) with safe settings.
 *
 * Usage:
 *   npx tsx scripts/setup_buckets.ts [--origin https://dxxxx.cloudfront.net]
 */
import { parseArgs } from "node:util";
import {
  CreateBucketCommand,
  PutBucketCorsCommand,
  PutBucketEncryptionCommand,
  PutBucketPolicyCommand,
  PutPublicAccessBlockCommand,
  S3Client,
  type BucketLocationConstraint,
} from "@aws-sdk/client-s3";
import dotenv from "dotenv";

dotenv.config({ quiet: true });

async function makeBucket(s3: S3Client, name: string, region: string) {
  try {
    await s3.send(
      new CreateBucketCommand({
        Bucket: name,
        ...(region === "us-east-1"
          ? {}
          : { CreateBucketConfiguration: { LocationConstraint: region as BucketLocationConstraint } }),
      }),
    );
    console.log(`created bucket ${name}`);
  } catch (err: unknown) {
    const code = (err as { name?: string; Code?: string })?.name ?? (err as { Code?: string })?.Code;
    if (code !== "BucketAlreadyOwnedByYou") {
      console.error(`Could not create ${name}: ${(err as Error).message}`);
      process.exit(1);
    }
    console.log(`bucket ${name} already exists (kept)`);
  }

  await s3.send(
    new PutPublicAccessBlockCommand({
      Bucket: name,
      PublicAccessBlockConfiguration: {
        BlockPublicAcls: true,
        IgnorePublicAcls: true,
        BlockPublicPolicy: true,
        RestrictPublicBuckets: true,
      },
    }),
  );

  await s3.send(
    new PutBucketEncryptionCommand({
      Bucket: name,
      ServerSideEncryptionConfiguration: {
        Rules: [{ ApplyServerSideEncryptionByDefault: { SSEAlgorithm: "AES256" } }],
      },
    }),
  );

  await s3.send(
    new PutBucketPolicyCommand({
      Bucket: name,
      Policy: JSON.stringify({
        Version: "2012-10-17",
        Statement: [
          {
            Sid: "DenyInsecureTransport",
            Effect: "Deny",
            Principal: "*",
            Action: "s3:*",
            Resource: [`arn:aws:s3:::${name}`, `arn:aws:s3:::${name}/*`],
            Condition: { Bool: { "aws:SecureTransport": "false" } },
          },
        ],
      }),
    }),
  );
}

async function main() {
  const { values } = parseArgs({
    options: {
      origin: { type: "string", multiple: true, default: [] },
    },
  });

  const region = process.env.AWS_REGION || "ap-south-1";
  const dataBucket = process.env.S3_DATA_BUCKET;
  const siteBucket = process.env.S3_SITE_BUCKET;
  if (!dataBucket || !siteBucket) {
    console.error("Set S3_DATA_BUCKET and S3_SITE_BUCKET in your .env file first.");
    process.exit(1);
  }

  const s3 = new S3Client({ region });
  await makeBucket(s3, dataBucket, region);
  await makeBucket(s3, siteBucket, region);

  const envOrigins = (process.env.ALLOWED_ORIGINS || "")
    .split(",")
    .map((o) => o.trim())
    .filter(Boolean);
  const origins = Array.from(new Set([...envOrigins, ...(values.origin ?? [])])).sort();

  await s3.send(
    new PutBucketCorsCommand({
      Bucket: dataBucket,
      CORSConfiguration: {
        CORSRules: [
          {
            AllowedOrigins: origins,
            AllowedMethods: ["GET", "PUT"],
            AllowedHeaders: ["*"],
            ExposeHeaders: ["ETag"],
            MaxAgeSeconds: 3000,
          },
        ],
      },
    }),
  );

  console.log(`CORS set on ${dataBucket} for: ${origins.join(", ")}`);
  console.log("\nDone. Both buckets are private. Next: create the CloudFront distribution (README, step 7).");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
