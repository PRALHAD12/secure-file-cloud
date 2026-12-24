import { spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { setTimeout as delay } from "node:timers/promises";

function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      if (!addr || typeof addr === "string") {
        srv.close();
        reject(new Error("Failed to get ephemeral port"));
        return;
      }
      const { port } = addr;
      srv.close(() => resolve(port));
    });
  });
}

async function main() {
  const root = path.resolve(import.meta.dirname, "..");
  const tmp = mkdtempSync(path.join(os.tmpdir(), "sfc-e2e-ts-"));
  const port = await getFreePort();
  const baseUrl = `http://127.0.0.1:${port}`;

  const env = {
    ...process.env,
    STORAGE_BACKEND: "local",
    DATA_DIR: tmp,
    DATABASE_URL: "",
    DATABASE_URL_UNPOOLED: "",
    HOST: "127.0.0.1",
    PORT: String(port),
    AUTH_SECRET: "e2e-test-auth-secret",
  };

  const server = spawn("npx", ["tsx", "server/index.ts"], {
    cwd: root,
    env,
    stdio: ["ignore", "pipe", "pipe"],
  });

  try {
    let ready = false;
    for (let i = 0; i < 40; i++) {
      try {
        const res = await fetch(`${baseUrl}/api/health`);
        if (res.ok) {
          ready = true;
          break;
        }
      } catch {
        // waiting
      }
      await delay(250);
    }
    if (!ready) {
      throw new Error("TS server failed to start for E2E tests");
    }

    const e2e = spawn("node", ["tests/e2e.mjs"], {
      cwd: root,
      env: { ...env, SFS_URL: baseUrl, SFS_DATA_DIR: tmp },
      stdio: "inherit",
    });

    const code = await new Promise<number>((resolve) => {
      e2e.on("close", (c) => resolve(c ?? 1));
    });
    process.exitCode = code;
  } finally {
    server.kill("SIGTERM");
    rmSync(tmp, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
