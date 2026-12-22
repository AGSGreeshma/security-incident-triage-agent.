/**
 * Load `.env.e2e` into the environment, without adding a dependency.
 *
 * The capture scripts need the same live credentials the Playwright run
 * needs, and those belong in a gitignored file rather than a shell history.
 * Anything already set wins, so CI can pass them in instead.
 *
 * `playwright.config.ts` keeps its own typed copy of this: a TypeScript
 * config importing an .mjs helper costs more than fifteen duplicated lines.
 * Change one, change the other.
 */

import { readFileSync } from "node:fs";

export function loadEnvFile(path = ".env.e2e") {
  let text;
  try {
    text = readFileSync(path, "utf8");
  } catch {
    return;
  }
  for (const line of text.split(/\r?\n/)) {
    if (line.trimStart().startsWith("#")) continue;
    const match = /^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/.exec(line);
    if (!match) continue;
    const value = match[2].trim().replace(/^(["'])(.*)\1$/, "$2");
    if (process.env[match[1]] === undefined) process.env[match[1]] = value;
  }
}
