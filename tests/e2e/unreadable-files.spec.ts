/**
 * A file the tab cannot read ends in the error state, says why, and the user
 * can go on to the next file — in the real tab, through the real file input.
 *
 * `responsiveness-states.spec.ts` renders the error state from a hand-built
 * state object; nothing drove a bad file through `bindDropzone` → the
 * pipeline → `setState`. A rejected extension, a zero-byte or corrupt Word
 * file and a zero-byte or corrupt PDF must each stop in "error" (never a
 * spinner that never ends, never a results page about nothing).
 *
 * The error template replaces the drop zone's markup, which removes the
 * hidden file input `bindDropzone` injected, so "Try another file" is the
 * only way a keyboard user can pick the next file. Its test drives it with
 * the keyboard; it failed until `bindDropzone` routed the button to the picker.
 */
import { test, expect, type Page } from "@playwright/test";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { zipSync } from "fflate";

const __dirname = dirname(fileURLToPath(import.meta.url));
const GOOD = join(__dirname, "sample-docs", "single", "clean-mutual-nda.docx");
const BUNDLE = join(__dirname, "sample-docs", "bundle");
const singleFileInput = '#dropzone input[type="file"]:not([webkitdirectory])';
const PNG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

const dropzone = (page: Page) => page.locator("#dropzone");

async function drop(page: Page, name: string, bytes: Buffer): Promise<void> {
  await page
    .locator(singleFileInput)
    .setInputFiles({ name, mimeType: "application/octet-stream", buffer: bytes });
}

test.beforeEach(async ({ page }) => {
  await page.goto("/");
  await expect(dropzone(page)).toHaveAttribute("data-state", "empty");
});

test("a .doc is refused with how to fix it, and the next file is reviewed", async ({ page }) => {
  await drop(page, "old-contract.doc", Buffer.from("legacy word binary"));
  await expect(dropzone(page)).toHaveAttribute("data-state", "error");
  await expect(page.locator('[data-role="error-message"]')).toHaveText(
    "Open it in Word or Google Docs and save it as .docx, then come back.",
  );

  // The error state is not a dead end: a click on the drop zone opens the
  // picker, and the file chosen there is reviewed.
  const [chooser] = await Promise.all([
    page.waitForEvent("filechooser"),
    page.locator('[data-role="error-message"]').click(),
  ]);
  await chooser.setFiles(GOOD);
  await expect(dropzone(page)).toHaveAttribute("data-state", "complete", { timeout: 60_000 });
  await expect(page.locator('[data-role="results-headline"]')).toBeVisible();
});

test("an unsupported type is refused by name", async ({ page }) => {
  await drop(page, "scan.png", PNG);
  await expect(dropzone(page)).toHaveAttribute("data-state", "error");
  await expect(page.locator('[data-role="error-message"]')).toContainText('not "scan.png"');
});

for (const [name, bytes] of [
  ["empty.docx", Buffer.alloc(0)],
  ["not-really.docx", Buffer.from("this is plain text wearing a .docx name")],
  ["empty.pdf", Buffer.alloc(0)],
  ["not-really.pdf", Buffer.from("this is plain text wearing a .pdf name")],
] as const) {
  test(`${name} ends in the error state, not a results page`, async ({ page }) => {
    await drop(page, name, bytes);
    await expect(dropzone(page)).toHaveAttribute("data-state", "error", { timeout: 30_000 });
    const message = page.locator('[data-role="error-message"]');
    // The reader's words, not the zip library's or pdf.js's: those used to
    // show through ("Can't find end of central directory : is this a zip
    // file ?", with a link to the library's documentation).
    await expect(message).toContainText(
      name.endsWith(".pdf") ? "This PDF could not be opened" : "This Word file could not be opened",
    );
    await expect(message).not.toContainText("http");
    await expect(page.locator('[data-role="download-fold"]')).toHaveCount(0);
  });
}

test('the error state\'s "Try another file" opens the file picker', async ({ page }) => {
  await drop(page, "old-contract.doc", Buffer.from("legacy word binary"));
  const reset = page.locator('[data-role="error-reset"]');
  await expect(reset).toBeVisible();
  await reset.focus();
  await Promise.all([
    page.waitForEvent("filechooser", { timeout: 5_000 }),
    page.keyboard.press("Enter"),
  ]);
});

test("an empty .txt is reviewed, and the page says the document was empty", async ({ page }) => {
  await drop(page, "empty.txt", Buffer.alloc(0));
  await expect(dropzone(page)).toHaveAttribute("data-state", "complete", { timeout: 60_000 });
  await expect(page.locator('[data-role="input-notice"]')).toContainText(
    "No readable text was found in this file.",
  );
});

test("a .zip bundle reviews its documents and lists the image beside them as skipped", async ({
  page,
}) => {
  const zip = zipSync({
    "master-services-agreement.docx": readFileSync(join(BUNDLE, "master-services-agreement.docx")),
    "statement-of-work.docx": readFileSync(join(BUNDLE, "statement-of-work.docx")),
    "logo.png": PNG,
  });
  await drop(page, "deal-room.zip", Buffer.from(zip));
  await expect(dropzone(page)).toHaveAttribute("data-state", "bundle-complete", {
    timeout: 60_000,
  });
  await expect(page.locator('[data-role="results-headline"]')).toContainText("across 2 documents");
  // One card per reviewed document, named for the zip's members.
  const cards = page.locator('[data-role="multi-doc-card"]');
  await expect(cards).toHaveCount(2);
  await expect(cards.filter({ hasText: "master-services-agreement.docx" })).toHaveCount(1);
  await expect(cards.filter({ hasText: "statement-of-work.docx" })).toHaveCount(1);
  await expect(cards.filter({ hasText: "logo.png" })).toHaveCount(0);
  // Left out, but not silently: the "Skipped" list names it and says why.
  await expect(page.locator('[data-role="bundle-rejected-list"]')).toContainText("logo.png");
});
