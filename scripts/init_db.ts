/* Initialize or verify the database schema (Neon PostgreSQL or local SQLite).
 *
 * Usage:
 *   npx tsx scripts/init_db.ts
 */
import path from "node:path";
import { loadSettings } from "../server/config.js";
import { Database } from "../server/db.js";

async function main() {
  const cfg = loadSettings();
  const db = new Database(cfg.databaseUrl, path.join(cfg.dataDir, "activity.db"), cfg.databaseUrlUnpooled);
  try {
    await db.init();
    const mode = db.isPg ? "PostgreSQL (Neon)" : `SQLite (${db.sqlitePath})`;
    console.log(`Database initialized successfully: ${mode}`);
  } finally {
    await db.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
