/**
 * The whole flow, against the live stack.
 *
 * Nothing is stubbed: the console talks to the real API, which talks to the
 * real Postgres, the real plan repository and the real sandbox. The one
 * exception is marked in the XSS test, and only there.
 *
 * Before running, see the README: the API needs to be up with
 * CAPABILITY_SECRET set, and E2E_INCIDENT_A / E2E_INCIDENT_B must name
 * incidents with a fresh, unapproved plan.
 */

import { expect, test } from "@playwright/test";

import {
  ANALYST_TOKEN,
  APPROVAL_TOKEN,
  INCIDENT_A,
  SENIOR_TOKEN,
  confirm,
  failOnDialog,
  openIncident,
  signIn,
} from "./helpers";

test.describe("signing in", () => {
  test.skip(!ANALYST_TOKEN, "E2E_ANALYST_TOKEN is not set");

  test("an unknown token is refused and no session is created", async ({ page }) => {
    await page.goto("/login");
    await page.getByTestId("token").fill("not-a-real-token");
    await page.getByTestId("sign-in").click();
    await expect(page.getByText("that token was refused")).toBeVisible();
    await expect(page).toHaveURL(/\/login/);
  });

  test("an analyst token opens the queue", async ({ page }) => {
    await signIn(page);
    await expect(page.getByRole("heading", { name: "Incident queue" })).toBeVisible();
    await expect(page.getByTestId("queue-row").first()).toBeVisible();
  });

  test("the session cookie is httpOnly, so no script can read it", async ({ page, context }) => {
    await signIn(page);
    const cookie = (await context.cookies()).find((c) => c.name === "triage_analyst");
    expect(cookie?.httpOnly).toBe(true);
    expect(cookie?.sameSite).toBe("Strict");
    const readable = await page.evaluate(() => document.cookie);
    expect(readable).not.toContain(ANALYST_TOKEN);
  });

  test("signing out ends the session", async ({ page }) => {
    await signIn(page);
    await page.getByRole("button", { name: "Sign out" }).click();
    await expect(page).toHaveURL(/\/login/);
    await page.goto("/queue");
    await expect(page).toHaveURL(/\/login/);
  });
});

test.describe("the queue", () => {
  test.skip(!ANALYST_TOKEN, "E2E_ANALYST_TOKEN is not set");

  test.beforeEach(async ({ page }) => {
    await signIn(page);
  });

  test("filters by decision", async ({ page }) => {
    await page.getByRole("button", { name: "auto closed" }).click();
    const rows = page.getByTestId("queue-row");
    await expect(rows.first()).toBeVisible();
    await expect(rows.first()).toContainText("auto closed");
  });

  test("links through to an incident", async ({ page }) => {
    await page.getByRole("button", { name: "needs action" }).click();
    await page.getByTestId("queue-row").first().getByRole("link").click();
    await expect(page.getByRole("heading", { name: "Containment plan" })).toBeVisible();
  });
});

test.describe("an incident", () => {
  test.skip(!INCIDENT_A, "E2E_INCIDENT_A is not set");

  test.beforeEach(async ({ page }) => {
    await signIn(page);
  });

  test("shows the timeline, the evidence and the plan hash", async ({ page }) => {
    await openIncident(page, INCIDENT_A);
    await expect(page.getByTestId("timeline-row").first()).toBeVisible();
    await expect(page.getByTestId("evidence-row").first()).toBeVisible();
    await expect(page.getByTestId("plan-hash")).toHaveText(/^[0-9a-f]{64}$/);
  });

  test("a timeline row opens the alert behind it", async ({ page }) => {
    await openIncident(page, INCIDENT_A);
    await page.getByTestId("timeline-alert-link").first().click();
    await expect(page.getByTestId("alert-card").first()).toBeVisible();
  });

  test("a citation resolves to what it cites", async ({ page }) => {
    await openIncident(page, INCIDENT_A);
    await page.getByTestId("evidence-row").first().getByRole("button").click();
    await expect(
      page.getByTestId("alert-card").or(page.getByTestId("enrichment-card")).first(),
    ).toBeVisible();
  });

  test("untrusted alert text is rendered inert", async ({ page }) => {
    // The one place anything is intercepted. The live dataset holds no
    // attacker-controlled markup, and contaminating it (or fabricating a
    // verdict that cites one) would be worse than substituting the field
    // here. Everything else about this test is real: the real console, the
    // real browser, the real rendering path.
    const payload = "<img src=x onerror=\"window.__pwned=true\"><script>window.__pwned=true</script>";
    await page.route("**/api/triage/incidents/*/evidence", async (route) => {
      const response = await route.fetch();
      const body = await response.json();
      if (Array.isArray(body.evidence)) {
        for (const row of body.evidence) {
          if (row.alert) {
            row.alert.message = payload;
            row.alert.rule = payload;
          }
          row.note = payload;
        }
      }
      await route.fulfill({ response, json: body });
    });

    const dialogs = failOnDialog(page);
    await openIncident(page, INCIDENT_A);
    await expect(page.getByTestId("evidence-row").first()).toBeVisible();
    await page.getByTestId("evidence-row").first().getByRole("button").click();

    // The text is shown...
    await expect(page.getByText(payload).first()).toBeVisible();
    // ...and nothing was built from it.
    expect(await page.locator("img[src='x']").count()).toBe(0);
    expect(await page.evaluate(() => (window as Record<string, unknown>).__pwned)).toBeUndefined();
    expect(dialogs).toEqual([]);
  });
});

/**
 * One incident, the whole gate, in order.
 *
 * Serial by necessity: each step depends on the state the one before it left
 * on the server. The API for this run is started with
 * APPROVAL_TTL_MINUTES=1 so the window can be watched closing - see the
 * README.
 */
test.describe.serial("the approval gate", () => {
  test.skip(!INCIDENT_A, "E2E_INCIDENT_A is not set");

  /** The credential this plan needs: senior when a protected asset is in scope. */
  async function credentialFor(page: import("@playwright/test").Page): Promise<string> {
    const senior = await page.getByText("senior approval required").count();
    return senior > 0 ? SENIOR_TOKEN || APPROVAL_TOKEN : APPROVAL_TOKEN;
  }

  test("the read credential cannot approve", async ({ page }) => {
    await signIn(page);
    await openIncident(page, INCIDENT_A);
    // What matters is that the refusal creates nothing - not that the
    // incident happened to start with no approval on it. An earlier run may
    // have left one, and a test that only passes from a clean slate would be
    // testing the slate.
    const before = await page.getByTestId("approval-live").count();

    await confirm(page, "approve", ANALYST_TOKEN);
    await expect(page.getByText("the server refused this action")).toBeVisible();
    await expect(page.getByText(/separate analyst credential/)).toBeVisible();
    await expect(page.getByTestId("approval-live")).toHaveCount(before);
  });

  test("a protected asset needs a senior credential", async ({ page }) => {
    await signIn(page);
    await openIncident(page, INCIDENT_A);
    test.skip(
      (await page.getByText("senior approval required").count()) === 0,
      "this plan touches no protected asset",
    );
    await confirm(page, "approve", APPROVAL_TOKEN);
    await expect(page.getByText("the server refused this action")).toBeVisible();
    await expect(page.getByText(/senior/i).first()).toBeVisible();
  });

  test("execution without an approval is refused", async ({ page }) => {
    await signIn(page);
    await openIncident(page, INCIDENT_A);

    // An approval left over from an earlier run is single-use: spend it, so
    // that what the next execute meets is the gate and not the slate.
    if ((await page.getByTestId("approval-live").count()) > 0) {
      await confirm(page, "execute", await credentialFor(page));
      await expect(page.getByTestId("approval-live")).toHaveCount(0);
    }

    await confirm(page, "execute", await credentialFor(page));
    await expect(page.getByText(/the server refused this action/)).toBeVisible();
    await expect(page.getByTestId("execution-row").first()).toContainText("refused");
  });

  test("an approval that runs out stops working", async ({ page }) => {
    test.setTimeout(180_000);
    await signIn(page);
    await openIncident(page, INCIDENT_A);

    await confirm(page, "approve", await credentialFor(page));
    await expect(page.getByTestId("approval-live")).toBeVisible();
    await expect(page.getByTestId("countdown")).toContainText(/left/);

    // Watching a 15-minute window close is not a test, it is a wait. The API
    // has to be started with APPROVAL_TTL_MINUTES=1 for this one; if it was
    // not, say so rather than failing on something that is configured, not
    // broken.
    const remaining = (await page.getByTestId("countdown").textContent()) ?? "";
    const [minutes = "0"] = remaining.split(":");
    test.skip(
      Number(minutes) > 2,
      `the approval window is ${remaining.trim()}: restart the API with ` +
        "APPROVAL_TTL_MINUTES=1 to exercise expiry",
    );

    // The console counts down and, at zero, reloads from the server rather
    // than deciding for itself that the approval is gone. Both halves are
    // polled together: an older refusal on this incident may already quote an
    // expiry, so the live panel disappearing is what says this approval went.
    await expect
      .poll(
        async () => {
          const live = await page.getByTestId("approval-live").count();
          const lapsed = await page.getByTestId("approval-expired").count();
          return live === 0 && lapsed > 0;
        },
        { timeout: 150_000, intervals: [2_000] },
      )
      .toBe(true);

    // And the server refuses, which is the part that matters. Which refusal
    // it gives depends on what else is on this plan's history - an approval
    // an earlier test spent is also a reason to refuse - so the assertion is
    // that no usable approval was found and nothing ran, not which sentence
    // came back.
    await confirm(page, "execute", await credentialFor(page));
    await expect(page.getByTestId("refusal").first()).toBeVisible();
    await expect(page.getByTestId("refusal").first()).toContainText(
      /expired|no approval exists|already used/,
    );
    await expect(page.getByTestId("execution-row").first()).toContainText("refused");
  });

  test("approve, then execute, then verify the chain", async ({ page }) => {
    await signIn(page);
    await openIncident(page, INCIDENT_A);

    const planHash = (await page.getByTestId("plan-hash").textContent())?.trim() ?? "";
    expect(planHash).toMatch(/^[0-9a-f]{64}$/);
    const credential = await credentialFor(page);

    // The confirm step shows the hash being approved, and the targets.
    await page.getByTestId("open-approve").click();
    await expect(page.getByTestId("confirm-plan-hash")).toHaveText(planHash);
    await expect(page.getByTestId("confirm-target").first()).toBeVisible();
    await page.getByTestId("confirm-credential").fill(credential);
    await page.getByTestId("confirm-approve").click();

    await expect(page.getByTestId("approval-live")).toBeVisible();

    await confirm(page, "execute", credential);
    await expect(page.getByTestId("execution-row").first()).toContainText("completed");
    await expect(page.getByText("[EXECUTED]").first()).toBeVisible();

    // Single use: the same approval cannot run it again.
    await confirm(page, "execute", credential);
    await expect(page.getByTestId("refusal").first()).toBeVisible();
    await expect(page.getByTestId("refusal").first()).toContainText(
      /already used|no approval exists|expired/,
    );

    await page.goto("/audit");
    await page.getByTestId("verify").click();
    await expect(page.getByText("INTACT")).toBeVisible();

    await page.getByTestId("audit-filter").fill(INCIDENT_A);
    await expect(page.getByTestId("audit-row").first()).toBeVisible();
    await expect(page.getByText("execution_completed").first()).toBeVisible();
  });
});
