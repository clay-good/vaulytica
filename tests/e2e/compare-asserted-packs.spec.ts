/**
 * A revised draft is analyzed under the SAME assertions as the base.
 *
 * 🚨 THE GAP THIS GUARDS. The tab's revised-draft comparison re-ran the revised
 * file with only the custom playbook, dropping every asserted pack the base had
 * run under — privacy regimes, estate checks, a readability statute, a court,
 * a deadline rule. A finding those packs produced on the base then had no
 * counterpart in the revision, so the comparison reported it "resolved" though
 * the revision changed nothing. Here the data-processing addendum, held to
 * Florida's readability statute, scores 22.2 and draws READ-001; compared
 * against ITSELF it must report nothing added and nothing resolved. Before the
 * fix the headline read "resolved 1". The second case is the same gap for a
 * toggled compliance frame.
 */
import { test, expect } from "@playwright/test";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const DPA = join(__dirname, "sample-docs", "bundle", "data-processing-addendum.docx");
const singleFileInput = '#dropzone input[type="file"]:not([webkitdirectory])';

const countIn = (text: string | null): number => {
  const m = /^(\d+)/.exec(text ?? "");
  expect(m, `no leading count in "${text}"`).not.toBeNull();
  return Number(m![1]);
};

test("a document held to a statute, compared against itself, resolves nothing", async ({
  page,
}) => {
  await page.goto("/");
  await page.locator("#readability-panel summary").click();
  await page.locator('[data-role="readability-standard"]').selectOption("fl");
  await page.locator(singleFileInput).setInputFiles(DPA);
  const headline = page.locator('[data-role="results-headline"]');
  await headline.waitFor({ state: "visible", timeout: 60_000 });
  // The assertion took: the base run carries the statute's finding.
  await expect(page.locator('[data-role="results-page"]')).toContainText(
    /Reading ease 22\.2 is below the 45 Fla\. Stat\. § 627\.4145 requires/,
  );
  const alone = countIn(await headline.textContent());

  await page.locator('[data-role="compare-input"]').setInputFiles(DPA);
  await expect(page.locator("#dropzone")).toHaveAttribute("data-state", "comparison-complete", {
    timeout: 60_000,
  });
  await expect(headline).toHaveText(`The revision added 0, resolved 0, left ${alone} open`);
});

test("a frame toggled off, then compared against itself, adds and resolves nothing", async ({
  page,
}) => {
  // The same gap for compliance frames. The rendered base is the frame-filtered
  // re-run; the revision was re-run UNFILTERED, so every finding the toggled
  // frame had removed came back as "added" — 39 on this document.
  await page.goto("/");
  await page.locator(singleFileInput).setInputFiles(DPA);
  const headline = page.locator('[data-role="results-headline"]');
  await headline.waitFor({ state: "visible", timeout: 60_000 });
  const before = await headline.textContent();

  await page.locator('[data-role="covered-fold"] > summary').click();
  await page
    .locator('[data-role="compliance-frame-chips"] [data-frame="GDPR"][aria-checked="true"]')
    .click();
  // The re-run is done when the headline changes (GDPR findings fold away).
  await expect(headline).not.toHaveText(before ?? "", { timeout: 60_000 });
  const filtered = countIn(await headline.textContent());

  await page.locator('[data-role="compare-input"]').setInputFiles(DPA);
  await expect(page.locator("#dropzone")).toHaveAttribute("data-state", "comparison-complete", {
    timeout: 60_000,
  });
  await expect(headline).toHaveText(`The revision added 0, resolved 0, left ${filtered} open`);
});
