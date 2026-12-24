/* Independent Node/TypeScript decryptor.
 *
 * Usage:
 *   npx tsx scripts/verify_segments.ts <folder with part00000.enc ...> <key file or base64 key> <output file>
 * Layout of each segment: nonce(12) || ciphertext || tag(16); AAD = segment index as decimal text.
 */
import crypto from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import path from "node:path";

function loadKey(arg: string): Buffer {
  let text = existsSync(arg) && statSync(arg).isFile() ? readFileSync(arg, "utf8").trim() : arg.trim();
  if (text.startsWith("{")) {
    text = (JSON.parse(text) as { key: string }).key;
  }
  return Buffer.from(text.replace(/-/g, "+").replace(/_/g, "/"), "base64");
}

function decryptMerge(folder: string, key: Buffer, outPath: string): number {
  const parts = readdirSync(folder)
    .filter((f) => /^part.*\.enc$/.test(f))
    .sort();
  if (parts.length === 0) {
    throw new Error("No part*.enc files found");
  }

  const chunks: Buffer[] = [];
  for (let i = 0; i < parts.length; i++) {
    const expectedName = `part${String(i).padStart(5, "0")}.enc`;
    if (parts[i] !== expectedName) {
      throw new Error(`Segment order problem: expected ${expectedName}, found ${parts[i]}`);
    }
    const data = readFileSync(path.join(folder, parts[i]));
    if (data.length < 28) {
      throw new Error(`FAILED: segment ${i} is too short`);
    }
    const nonce = data.subarray(0, 12);
    const ciphertext = data.subarray(12, data.length - 16);
    const tag = data.subarray(data.length - 16);
    try {
      const decipher = crypto.createDecipheriv("aes-256-gcm", key, nonce);
      decipher.setAAD(Buffer.from(String(i), "utf8"));
      decipher.setAuthTag(tag);
      chunks.push(Buffer.concat([decipher.update(ciphertext), decipher.final()]));
    } catch {
      throw new Error(`FAILED: segment ${i} did not authenticate (wrong key or modified data)`);
    }
  }
  writeFileSync(outPath, Buffer.concat(chunks));
  return parts.length;
}

const args = process.argv.slice(2);
if (args.length !== 3) {
  console.error("Usage: npx tsx scripts/verify_segments.ts <folder> <key file or base64 key> <output file>");
  process.exit(1);
}

try {
  const count = decryptMerge(args[0], loadKey(args[1]), args[2]);
  console.log(`OK: ${count} segments decrypted and merged into ${args[2]}`);
} catch (err) {
  console.error((err as Error).message);
  process.exit(1);
}
