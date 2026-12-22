/**
 * Screenshots of every screen, against the running console.
 *
 * Read-only by design apart from one deliberate refusal: it signs in, walks
 * the screens, and tries to approve with the read credential so the refusal
 * state is a real one rather than a mock. Nothing is approved or executed.
 *
 *   node scripts/screenshots.mjs
 *
 * Needs CONSOLE_URL, E2E_ANALYST_TOKEN and E2E_INCIDENT_A in the environment.
 */

import { chromium } from "@playwright/test";
import { mkdir } from "node:fs/promises";

const BASE = process.env.CONSOLE_URL ?? "http://127.0.0.1:3001";
const TOKEN = process.env.E2E_ANALYST_TOKEN ?? "";
const INCIDENT = process.env.E2E_INCIDENT_A ?? "";
const OUT = process.env.SHOT_DIR ?? "../docs/screenshots";

if (!TOKEN || !INCIDENT) {
  console.error("set E2E_ANALYST_TOKEN and E2E_INCIDENT_A");
  process.exit(2);
}

await mkdir(OUT, { recursive: true });

const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });

async function shot(name, { full = false } = {}) {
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

// 5. Audit, verified
await page.goto(`${BASE}/audit`);
await page.waitForSelector("[data-testid=audit-row]");
await page.getByTestId("verify").click();
await page.waitForSelector("[data-testid=verify-result]");
await shot("05-audit-verify");

// 6. A failure state: the read credential trying to approve.
await page.goto(`${BASE}/incidents/${encodeURIComponent(INCIDENT)}`);
await page.waitForSelector("[data-testid=open-approve]");
await page.getByTestId("open-approve").click();
await page.getByTestId("confirm-credential").fill(TOKEN);
await page.getByTestId("confirm-approve").click();
await page.waitForSelector("text=the server refused this action");
await shot("06-failure-refused");

await browser.close();
