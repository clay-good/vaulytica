/**
 * add-deadline-computation — the tab's deadline-profile picker, the
 * `--deadline-profile` / `--service-method` counterpart.
 *
 * Until it existed, every court-day or business-day deadline stayed "verify
 * manually" in the tab: the browser pipeline built the critical-dates register
 * with no profile and nothing could supply one. The document below has one such
 * deadline — 10 business days after March 2, 2026 — which FRCP 6 counts to
 * March 16, 2026 (the date the CLI computes for the same text).
 */
import { test, expect, type Page } from "@playwright/test";

const CURE = [
  "SUPPLY AGREEMENT",
  "",
  'This Supply Agreement is entered into as of March 2, 2026 (the "Effective Date") between Acme Corp. and Beta LLC.',
  "",
  "1. Cure. The breaching party shall cure within 10 business days after the Effective Date.",
  "",
].join("\n");

async function paste(page: Page): Promise<void> {
  await page.locator('[data-role="paste-open"]').click();
  await page.locator("#paste-text").fill(CURE);
  await page.locator('[data-role="paste-submit"]').click();
  await page
    .locator('[data-role="results-headline"]')
    .waitFor({ state: "visible", timeout: 60_000 });
}

const dates = (page: Page) => page.locator('[data-role="critical-dates"]');

test("a business-day deadline is counted under FRCP 6, and shows how", async ({ page }) => {
  await page.goto("/");
  await page.locator("#deadline-panel summary").click();
  await page.locator('[data-role="deadline-profile"]').selectOption("frcp-6");
  await paste(page);
  await page.locator('[data-role="dates-fold"] > summary').click();
  await expect(dates(page)).toContainText("2026-03-16");
  await expect(dates(page).locator('[data-role="cd-steps"]')).toContainText(
    "landed on the 10th court day: 2026-03-16",
  );
  await expect(dates(page)).not.toContainText("Verify manually");
});

test("without a rule the same deadline says verify manually", async ({ page }) => {
  await page.goto("/");
  await paste(page);
  await page.locator('[data-role="dates-fold"] > summary').click();
  await expect(dates(page)).toContainText("Verify manually");
  await expect(dates(page).locator('[data-role="cd-steps"]')).toHaveCount(0);
});
