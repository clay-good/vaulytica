/**
 * The two ways in that every other spec skips: dragging a file onto the drop
 * zone, and "choose a folder…".
 *
 * Every other e2e spec sets files on the hidden `<input type="file">`, which
 * runs `onInputChange`. A real drag fires `dragenter` / `drop` on the drop
 * zone and reaches the pipeline through `onDrop` and `dataTransfer` — a
 * different handler that nothing in the browser exercised. The folder picker
 * goes through a third input (`webkitdirectory`) and a filter that drops
 * files a folder carries but the tab cannot read (`.DS_Store`, images).
 */
import { test, expect, type Page } from "@playwright/test";
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const SINGLE = join(__dirname, "sample-docs", "single", "clean-mutual-nda.docx");
const BUNDLE = join(__dirname, "sample-docs", "bundle");
const DOCX_MIME = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";

/** Drag `files` over the drop zone and release them, the way a browser does. */
async function dragAndDrop(page: Page, files: Array<{ name: string; path: string }>) {
  const payload = files.map((f) => ({
    name: f.name,
    base64: readFileSync(f.path).toString("base64"),
  }));
  const dataTransfer = await page.evaluateHandle(
    ({ payload, mime }) => {
      const dt = new DataTransfer();
      for (const f of payload) {
        const bytes = Uint8Array.from(atob(f.base64), (c) => c.charCodeAt(0));
        dt.items.add(new File([bytes], f.name, { type: mime }));
      }
      return dt;
    },
    { payload, mime: DOCX_MIME },
  );
  const dz = page.locator("#dropzone");
  await dz.dispatchEvent("dragenter", { dataTransfer });
  await expect(dz, "a drag over the drop zone highlights it").toHaveClass(/\bis-dragging\b/);
  await dz.dispatchEvent("dragover", { dataTransfer });
  await dz.dispatchEvent("drop", { dataTransfer });
  await expect(dz, "the highlight clears on drop").not.toHaveClass(/\bis-dragging\b/);
}

test.beforeEach(async ({ page }) => {
  await page.goto("/");
  await expect(page.locator("#dropzone")).toHaveAttribute("data-state", "empty");
});

test("a Word file dragged onto the drop zone is reviewed", async ({ page }) => {
  await dragAndDrop(page, [{ name: "clean-mutual-nda.docx", path: SINGLE }]);
  const dz = page.locator("#dropzone");
  await expect(dz).toHaveAttribute("data-state", "complete", { timeout: 60_000 });
  await expect(page.locator('[data-role="complete-filename"]')).toHaveText("clean-mutual-nda.docx");
  await expect(page.locator('[data-role="results-headline"]')).toBeVisible();
});

test("two Word files dragged together are reviewed as one bundle", async ({ page }) => {
  await dragAndDrop(page, [
    {
      name: "master-services-agreement.docx",
      path: join(BUNDLE, "master-services-agreement.docx"),
    },
    { name: "statement-of-work.docx", path: join(BUNDLE, "statement-of-work.docx") },
  ]);
  await expect(page.locator("#dropzone")).toHaveAttribute("data-state", "bundle-complete", {
    timeout: 60_000,
  });
  await expect(page.locator('[data-role="results-headline"]')).toContainText("across 2 documents");
});

test("choose a folder: its documents are reviewed, its other files are left out", async ({
  page,
}, testInfo) => {
  // Under the test's own output directory, which Playwright clears.
  const folder = testInfo.outputPath("deal-room");
  mkdirSync(folder, { recursive: true });
  copyFileSync(
    join(BUNDLE, "master-services-agreement.docx"),
    join(folder, "master-services-agreement.docx"),
  );
  copyFileSync(join(BUNDLE, "statement-of-work.docx"), join(folder, "statement-of-work.docx"));
  writeFileSync(join(folder, ".DS_Store"), Buffer.from([0, 0, 0, 1, 0x42, 0x75, 0x64, 0x31]));
  writeFileSync(join(folder, "logo.png"), Buffer.from([0x89, 0x50, 0x4e, 0x47]));

  const [chooser] = await Promise.all([
    page.waitForEvent("filechooser"),
    page.locator('[data-role="folder-pick"]').click(),
  ]);
  expect(
    await chooser.element().evaluate((el) => (el as HTMLInputElement).webkitdirectory),
    "choose a folder… opens the directory picker",
  ).toBe(true);
  await chooser.setFiles(folder);

  await expect(page.locator("#dropzone")).toHaveAttribute("data-state", "bundle-complete", {
    timeout: 60_000,
  });
  await expect(page.locator('[data-role="results-headline"]')).toContainText("across 2 documents");
  // The folder's other files were filtered before the bundle, not reported as skipped.
  await page.locator('[data-role="covered-fold"] > summary').click();
  await expect(page.locator('[data-role="bundle-rejected-list"] li')).toHaveCount(0);
});
