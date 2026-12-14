/**
 * The whole review with the keyboard alone: Tab to the drop zone, Enter to
 * pick a file, Tab to the Download section, Enter to open it, Tab to the Word
 * report, Enter to save it.
 *
 * `v3/a11y-keyboard.spec.ts` proves the file input is reachable by Tab and that
 * single controls respond to a key once `focus()` has put the caret on them.
 * Nothing walked the flow end to end with Tab alone, so a control taken out of
 * the tab order (a `tabindex="-1"`, a `<div>` with a click handler, a fold
 * whose summary is not focusable) would pass every existing spec.
 */
import { test, expect, type Locator, type Page } from "@playwright/test";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const SINGLE = join(__dirname, "sample-docs", "single", "clean-mutual-nda.docx");
const MAX_TABS = 80;

/** Press Tab until `target` has focus; fail naming the target if it never does. */
async function tabTo(page: Page, target: Locator, what: string): Promise<void> {
  for (let i = 0; i < MAX_TABS; i++) {
    if (await target.evaluate((el) => el === document.activeElement)) return;
    await page.keyboard.press("Tab");
  }
  const focused = await page.evaluate(() => document.activeElement?.outerHTML.slice(0, 120));
  throw new Error(`${what} never took focus in ${MAX_TABS} Tab presses; focus is on ${focused}`);
}

test("drop zone → results → Word report, with the keyboard alone", async ({ page }) => {
  await page.addInitScript(() => {
    delete (window as { showSaveFilePicker?: unknown }).showSaveFilePicker;
  });
  await page.goto("/");

  const input = page.locator('#dropzone input[type="file"]:not([webkitdirectory])');
  await tabTo(page, input, "the drop zone's file input");
  const [chooser] = await Promise.all([
    page.waitForEvent("filechooser"),
    page.keyboard.press("Enter"),
  ]);
  await chooser.setFiles(SINGLE);
  await expect(page.locator("#dropzone")).toHaveAttribute("data-state", "complete", {
    timeout: 60_000,
  });

  const fold = page.locator('[data-role="download-fold"]');
  await tabTo(page, fold.locator("> summary"), "the Download section's header");
  await page.keyboard.press("Enter");
  await expect(fold).toHaveAttribute("open", "");

  const report = page.locator('[data-role="docx-download"]');
  await tabTo(page, report, "the Word report button");
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    page.keyboard.press("Enter"),
  ]);
  expect(download.suggestedFilename()).toBe("clean-mutual-nda - review.docx");
  const bytes = readFileSync((await download.path())!);
  expect(bytes.subarray(0, 4).toString("latin1"), "the report is a Word (zip) file").toBe(
    "PK\u0003\u0004",
  );
  await expect(page.locator('[data-role="download-status"]')).toContainText(
    "clean-mutual-nda - review.docx",
  );
});
