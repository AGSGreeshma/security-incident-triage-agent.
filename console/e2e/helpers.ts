import { expect, type Page } from "@playwright/test";

export const ANALYST_TOKEN = process.env.E2E_ANALYST_TOKEN ?? "";
export const APPROVAL_TOKEN = process.env.E2E_APPROVAL_TOKEN ?? "";
export const SENIOR_TOKEN = process.env.E2E_SENIOR_TOKEN ?? "";

/** The incident the whole flow runs against. It needs an unapproved plan. */
export const INCIDENT_A = process.env.E2E_INCIDENT_A ?? "";

export async function signIn(page: Page, token = ANALYST_TOKEN): Promise<void> {
  // Without a credential the sign-in button stays disabled and the failure
  // reads like a hydration bug. Say what is actually missing.
  expect(token, "E2E_ANALYST_TOKEN is not set: see the README").not.toBe("");
  await page.goto("/login");
  await page.getByTestId("token").fill(token);
  await page.getByTestId("sign-in").click();
  await expect(page).toHaveURL(/\/queue/);
}

/**
 * Fail the run loudly if a dialog opens.
 *
 * `alert()` from injected markup is the thing the XSS test is looking for,
 * and a browser dialog would otherwise just hang the test with a timeout that
 * says nothing.
 */
export function failOnDialog(page: Page): string[] {
  const seen: string[] = [];
  page.on("dialog", async (dialog) => {
    seen.push(dialog.message());
    await dialog.dismiss();
  });
  return seen;
}

export async function openIncident(page: Page, incidentId: string): Promise<void> {
  await page.goto(`/incidents/${encodeURIComponent(incidentId)}`);
  await expect(page.getByRole("heading", { name: incidentId })).toBeVisible();
}

export async function confirm(
  page: Page,
  verb: "approve" | "reject" | "execute",
  credential: string,
  reason?: string,
): Promise<void> {
  await page.getByTestId(`open-${verb}`).click();
  await expect(page.getByRole("dialog")).toBeVisible();
  if (reason !== undefined) {
    await page.getByTestId("confirm-reason").fill(reason);
  }
  await page.getByTestId("confirm-credential").fill(credential);
  await page.getByTestId(`confirm-${verb}`).click();
}
