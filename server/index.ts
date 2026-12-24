import { serve } from "@hono/node-server";
import { createApp } from "./app.js";
import { StorageError } from "./storage.js";

async function main() {
  let created;
  try {
    created = await createApp();
  } catch (err) {
    if (err instanceof StorageError) {
      console.error(`\nStartup error: ${err.message}\nFix your .env file (see .env.example) and try again.\n`);
      process.exit(1);
    }
    throw err;
  }

  const host = process.env.HOST ?? "127.0.0.1";
  const port = Number.parseInt(process.env.PORT ?? "5000", 10);
  const mode = created.storage.mode;
  await created.db.warmPool(2);

  console.log(`\n  Secure File Cloud (TS/Hono)  |  storage: ${mode.toUpperCase()}  |  http://${host}:${port}\n`);
  if (mode === "local") {
    console.log("  NOTE: local mode is for development only. Files are NOT going to AWS.\n");
  }

  serve({
    fetch: created.app.fetch,
    hostname: host,
    port,
  });
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
