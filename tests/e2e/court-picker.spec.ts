/**
 * add-filing-format-lint — the tab's court picker, the `--court` counterpart.
 *
 * Until this picker existed the FILE-### pack was reachable only from the CLI:
 * `PipelineOptions.filing` was wired into the browser pipeline and nothing in
 * the tab could set it. The two profiles below carry different word limits
 * (FRAP 32(a)(7)(B) 13,000; Ninth Circuit Rule 32-1 14,000), so the limit the
 * page names proves which profile reached the run, not merely that one did.
 *
 * Every FILE result on this brief is an info ("within the limit", "found"), and
 * the results page lists only what to raise — so the answer lives in the
 * "Court filing rules" block of the "What this review covered" fold, which is
 * what these tests open and read.
 */
import { test, expect, type Page } from "@playwright/test";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const SPECIMENS = join(__dirname, "..", "fixtures", "specimens");
const BRIEF = readFileSync(join(SPECIMENS, "appellate-brief.txt"), "utf8");
const NDA = readFileSync(join(SPECIMENS, "mutual-nda-complete.txt"), "utf8");

async function chooseCourt(page: Page, id: string): Promise<void> {
  await page.locator("#court-panel summary").click();
  await page.locator('[data-role="court-profile"]').selectOption(id);
}

async function paste(page: Page, text: string): Promise<void> {
  await page.locator('[data-role="paste-open"]').click();
  await page.locator("#paste-text").fill(text);
  await page.locator('[data-role="paste-submit"]').click();
  await page
    .locator('[data-role="results-headline"]')
    .waitFor({ state: "visible", timeout: 60_000 });
  await page.locator('[data-role="covered-fold"] > summary').click();
}

const block = (page: Page) => page.locator('[data-role="filing-checks"]');

test("a brief held to the Ninth Circuit's rules is measured against its 14,000-word limit", async ({
  page,
}) => {
  await page.goto("/");
  await chooseCourt(page, "ca9-appellate");
  await paste(page, BRIEF);
  await expect(block(page)).toBeVisible();
  await expect(block(page)).toContainText("Ninth Circuit");
  await expect(block(page)).toContainText("Word count within the 14,000-word limit");
  await expect(block(page)).toContainText("certificate of compliance — found");
  await expect(block(page)).not.toContainText("13,000");
});

test("a court chosen for a document that is not a brief says the checks did not run", async ({
  page,
}) => {
  await page.goto("/");
  await chooseCourt(page, "frap-default");
  await paste(page, NDA);
  await expect(block(page)).toBeVisible();
  await expect(block(page)).toContainText("not a brief, so the court's format checks did not run");
});

test("with no court chosen, the court block stays hidden", async ({ page }) => {
  await page.goto("/");
  await paste(page, BRIEF);
  await expect(block(page)).toBeHidden();
});
