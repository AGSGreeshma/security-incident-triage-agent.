/**
 * axe-core over every screen, at the width the brief names.
 *
 * The bar is the brief's: no serious or critical violations. Moderate and
 * minor ones are reported in the test output rather than silently allowed, so
 * a regression is visible even when it does not fail the run.
 *
 * Two things this cannot check, and which the component tests cover instead:
 * that severity is never colour alone (there is a glyph and a word in every
 * badge), and that untrusted text is inert.
 */

import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

import { ANALYST_TOKEN, INCIDENT_A, openIncident, signIn } from "./helpers";

/** WCAG 2.1 AA, which is the standard the brief's wording points at. */
const TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"];

type Violation = {
  id: string;
  impact?: string | null;
  help: string;
  nodes: { target: unknown[] }[];
};

async function audit(page: Page, label: string): Promise<void> {
  const results = await new AxeBuilder({ page }).withTags(TAGS).analyze();
  const violations = results.violations as Violation[];

  for (const violation of violations) {
    const where = violation.nodes
      .slice(0, 3)
      .map((node) => JSON.stringify(node.target))
      .join(", ");
    console.log(
      `[axe] ${label}: ${violation.impact ?? "unknown"} - ${violation.id} - ` +
        `${violation.help} (${violation.nodes.length} node(s): ${where})`,
    );
  }

  const blocking = violations.filter(
    (violation) => violation.impact === "serious" || violation.impact === "critical",
  );
  expect(
    blocking.map((violation) => `${violation.id}: ${violation.help}`),
    `serious or critical accessibility violations on ${label}`,
  ).toEqual([]);
}

test.describe("accessibility", () => {
  test.skip(!ANALYST_TOKEN, "E2E_ANALYST_TOKEN is not set");

  test("the login screen", async ({ page }) => {
    await page.goto("/login");
    await audit(page, "login");
  });

  test("the queue", async ({ page }) => {
    await signIn(page);
    await expect(page.getByTestId("queue-row").first()).toBeVisible();
    await audit(page, "queue");
  });

  test("the metrics dashboard", async ({ page }) => {
    await signIn(page);
    await page.goto("/metrics");
    await expect(page.getByTestId("stat-auto-closed")).toBeVisible();
    await audit(page, "metrics");
  });

  test("the audit viewer, before and after verifying", async ({ page }) => {
    await signIn(page);
    await page.goto("/audit");
    await expect(page.getByTestId("audit-row").first()).toBeVisible();
    await audit(page, "audit");

    await page.getByTestId("verify").click();
    await expect(page.getByText("INTACT")).toBeVisible();
    await audit(page, "audit (verified)");
  });

  test("an incident, and its confirm dialog", async ({ page }) => {
    test.skip(!INCIDENT_A, "E2E_INCIDENT_A is not set");
    await signIn(page);
    await openIncident(page, INCIDENT_A);
    await audit(page, "incident");

    // The dialog is the one place a keyboard trap would really hurt: it is
    // what stands between an analyst and a containment action.
    await page.getByTestId("open-approve").click();
    await expect(page.getByRole("dialog")).toBeVisible();
    await audit(page, "confirm dialog");
  });
});
