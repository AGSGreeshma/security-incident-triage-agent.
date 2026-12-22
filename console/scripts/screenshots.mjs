/**
 * Screenshots of every screen, against the running console.
 *
 * Read-only by design apart from one deliberate refusal: it signs in, walks
 * the screens, and tries to approve with the read credential so the refusal
 * state is a real one rather than a mock. Nothing is approved or executed.
 *
 *   node scripts/screenshots.mjs
 *
 * Needs CONSOLE_URL, E2E_ANALYST_TOKEN and E2E_INCIDENT_A, which it reads
 * from `console/.env.e2e` when they are not already in the environment.
 */

import { chromium } from "@playwright/test";
import { mkdir } from "node:fs/promises";

import { loadEnvFile } from "./load-env.mjs";

loadEnvFile(".env.e2e");

const BASE = process.env.CONSOLE_URL ?? "http://127.0.0.1:3001";
const TOKEN = process.env.E2E_ANALYST_TOKEN ?? "";
const INCIDENT = process.env.E2E_INCIDENT_A ?? "";
const OUT = process.env.SHOT_DIR ?? "../docs/screenshots";

if (!TOKEN || !INCIDENT) {
  console.error(
    "set E2E_ANALYST_TOKEN and E2E_INCIDENT_A, in the environment or in console/.env.e2e",
  );
  process.exit(2);
}

await mkdir(OUT, { recursive: true });

const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });

/**
 * Which captures to write, as a comma-separated list of leading numbers.
 *
 * The clean screens and the degraded one cannot come from the same state:
 * 09 needs `make demo-intel-down` to have run, which also puts the badge on
 * the queue and a penalty on the dashboard that steps 2 and 8 should not
 * show. So the set is captured in two passes.
 *
 *   SHOTS=01,02,03,04,06,07,08  node scripts/screenshots.mjs   # clean
 *   SHOTS=09                    node scripts/screenshots.mjs   # degraded
 */
const ONLY = (process.env.SHOTS ?? "")
  .split(",")
  .map((part) => part.trim())
  .filter(Boolean);

const wanted = (name) => ONLY.length === 0 || ONLY.includes(name.split("-")[0]);

async function shot(name, { full = false } = {}) {
  if (!wanted(name)) {
    console.log(`skipped ${name}.png`);
    return;
  }
  await page.waitForTimeout(400);
  await page.screenshot({ path: `${OUT}/${name}.png`, fullPage: full });
  console.log(`wrote ${OUT}/${name}.png`);
}

// 1. Login
await page.goto(`${BASE}/login`);
await page.waitForSelector("[data-testid=token]");
await shot("01-login");

// 2. Queue
await page.getByTestId("token").fill(TOKEN);
await page.getByTestId("sign-in").click();
await page.waitForURL(/\/queue/);
await page.waitForSelector("[data-testid=queue-row]");
await shot("02-queue");

// 3. Incident detail
await page.goto(`${BASE}/incidents/${encodeURIComponent(INCIDENT)}`);
await page.waitForSelector("[data-testid=plan-hash]");
await page.getByTestId("evidence-row").first().getByRole("button").click();
await page.waitForTimeout(300);
await shot("03-incident", { full: true });

// 4. The containment plan, with the confirm step open
await page.getByTestId("open-approve").click();
await page.waitForSelector("[role=dialog]");
await shot("04-plan-confirm");
await page.keyboard.press("Escape");

// 5. The failure path, as the console shows it. The terminal half of this
// one is `make demo-intel-down`; the capture of that lives beside these as
// 05-failure-intel.png and is taken by tools/demo_failure.py's output.
//
// 6. A failure state: the read credential trying to approve.
await page.getByTestId("open-approve").click();
await page.waitForSelector("[role=dialog]");
await page.getByTestId("confirm-credential").fill(TOKEN);
await page.getByTestId("confirm-approve").click();
await page.waitForSelector("text=the server refused this action");
await shot("06-failure-refused");

// 7. Audit, verified
await page.goto(`${BASE}/audit`);
await page.waitForSelector("[data-testid=audit-row]");
await page.getByTestId("verify").click();
await page.waitForSelector("[data-testid=verify-result]");
await shot("07-audit-verify");

// 8. The dashboard
await page.goto(`${BASE}/metrics`);
await page.waitForSelector("[data-testid=stat-auto-closed]");
await page.waitForTimeout(600);
await shot("08-metrics", { full: true });

// 9. The queue with an "enrichment incomplete" badge on it, if one is there.
// Run `make demo-intel-down` first and this is the shot the fallback deck
// needs; without it the queue is simply clean, which is also worth having.
await page.goto(`${BASE}/queue`);
await page.waitForSelector("[data-testid=queue-row]");
const degraded = await page.getByText("enrichment incomplete").count();
console.log(
  degraded > 0
    ? `queue shows ${degraded} degraded incident(s)`
    : "queue is clean: run `make demo-intel-down` first for the degraded shot",
);
await shot("09-queue-degraded");

await browser.close();
