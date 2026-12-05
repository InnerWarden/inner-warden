import { readFileSync } from "node:fs";
import { expect, test, type Page } from "@playwright/test";

const fixture = (name: string) => JSON.parse(readFileSync(
  new URL(`../fixtures/enterprise/${name}.json`, import.meta.url),
  "utf8",
));

// The shape a host served with live data: Response controls protecting,
// the Execution Gate set to watch first, Host visibility working, the Secret
// Read Guard not turned on and the DNS Guard unreadable, with the host's
// verdict {protecting 1, containing_unproven 0, working 2, not_enabled 1,
// cannot_verify 1, needs_operator 0, waiting 1, softened []}. The bootstrap
// pins no assurance matrix, so this page's own veto can prove nothing.
const posture = fixture("posture-verdict-waiting");
const verdict = posture.verdict as { protecting: number; containing_unproven: number; waiting: number };

async function host(page: Page, body: unknown) {
  await page.clock.setFixedTime(new Date("2026-09-27T12:00:00Z"));
  await page.route("**/api/dashboard/v1/bootstrap", (route) => route.fulfill({ json: fixture("cases-bootstrap") }));
  await page.route("**/api/dashboard/v1/posture", (route) => route.fulfill({ json: body }));
}

/** The number a chip leads with, or 0 when there is no such chip. */
async function chip(page: Page, state: string): Promise<number> {
  const found = page.getByRole("list", { name: "Host controls" }).locator(`[data-state="${state}"]`);
  if (await found.count() === 0) return 0;
  return Number(/\d+/.exec((await found.textContent()) ?? "")?.[0] ?? "0");
}

/**
 * The Protection screen counts what the host counted, from the same answer
 * the Overview reads: what waits on a person is the host's `waiting`, a guard
 * the host calls protecting is not "Containing, not proven", and the "Your
 * step" badges are the controls the host waits on (`required_next_step`):
 * the Secret Read Guard, off until its command runs, and not the Execution
 * Gate, which watches on purpose and only offers to block.
 * FAILS ON REVERT: it read 0 Need you, 1 Containing not proven, 0 Protecting
 * and two "Your step" badges, one of them "Missing: Configured"; then one
 * badge, on the Execution Gate's offer.
 */
test("the Protection screen gives the host's numbers", async ({ page }) => {
  await host(page, posture);
  await page.goto("/?view=posture");
  await expect(page.getByRole("list", { name: "Host controls" }).locator('[data-state="needs_operator"]')).toBeVisible();
  expect({
    needYou: await chip(page, "needs_operator"),
    protecting: await chip(page, "proven"),
    softened: await chip(page, "softened"),
    yourStep: await page.locator('[data-last-step-owner="you"]').count(),
  }).toEqual({
    needYou: verdict.waiting,
    protecting: verdict.protecting,
    softened: verdict.containing_unproven,
    yourStep: verdict.waiting,
  });
  await expect(page.locator("[data-last-step]")).toContainText("1 step is yours.");
  const yours = page.locator('[data-last-step-owner="you"]');
  await expect(yours).toHaveCount(1);
  await expect(yours).toContainText("Secret Read Guard");
  await expect(yours).toContainText("innerwarden-config-sign secret-guard arm --apply");
  const offer = page.locator('[data-last-step-owner="offer"]');
  await expect(offer).toContainText("Execution Gate");
  await expect(offer).toContainText("When you are ready for it to block");
  await expect(offer).not.toContainText("Your step");
  await expect(page.getByText("Missing: Configured", { exact: false })).toHaveCount(0);
  await expect(page.getByText("Containing, not proven", { exact: false })).toHaveCount(0);
});

/** A host with no verdict is counted as before: the page's own veto, and the needs-operator count. */
test("a host with no verdict keeps the page's own count", async ({ page }) => {
  const { verdict: _dropped, ...older } = posture;
  await host(page, older);
  await page.goto("/?view=posture");
  await expect(page.getByRole("list", { name: "Host controls" }).locator('[data-state="needs_operator"]')).toBeVisible();
  expect({
    needYou: await chip(page, "needs_operator"),
    protecting: await chip(page, "proven"),
    softened: await chip(page, "softened"),
  }).toEqual({ needYou: 0, protecting: 0, softened: 1 });
});
