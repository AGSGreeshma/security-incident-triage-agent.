import { readFileSync } from "node:fs";
import { defineConfig, devices } from "@playwright/test";

/**
 * Load `.env.e2e` if it is there, without adding a dependency.
 *
 * The run needs live credentials, which belong in a gitignored file and not
 * in a shell history. Anything already in the environment wins, so CI can
 * pass them in instead.
 */
function loadEnvFile(path: string): void {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch {
    return;
  }
  for (const line of text.split(/\r?\n/)) {
    const match = /^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/.exec(line);
    if (!match || line.trimStart().startsWith("#")) continue;
    const value = match[2].trim().replace(/^(["'])(.*)\1$/, "$2");
    if (process.env[match[1]] === undefined) process.env[match[1]] = value;
  }
}

loadEnvFile(".env.e2e");

/**
 * End-to-end against the live stack.
 *
 * Nothing is mocked: the console talks to the real FastAPI, which talks to
 * the real Postgres and the real sandbox. The run needs the API up with
 * CAPABILITY_SECRET set, and the credentials in `.env.e2e` (see the README).
 */
export default defineConfig({
  testDir: "./e2e",
  timeout: 60_000,
  expect: { timeout: 10_000 },
  fullyParallel: false,
  workers: 1,
  retries: 0,
  reporter: [["list"], ["html", { open: "never" }]],
  use: {
    baseURL: process.env.CONSOLE_URL ?? "http://127.0.0.1:3001",
    viewport: { width: 1280, height: 900 },
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
});
