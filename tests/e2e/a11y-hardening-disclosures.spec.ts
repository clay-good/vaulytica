/**
 * The tab with every disclosure OPEN is responsive and WCAG 2.2 AA.
 *
 * The other a11y / responsive specs scan the page as it loads, with its
 * `<details>` closed. axe skips hidden content and a closed panel cannot
 * overflow, so the option panels under the drop zone (privacy regimes,
 * estate, readability, deadline rule, court, SEC exhibit) and the "What it
 * does not do" list were never measured open. Opened, three defects showed:
 *   - the readability `<select>` forced its fieldset to ~600 px (a fieldset's
 *     default `min-inline-size` is `min-content`), scrolling a 320 px phone
 *     sideways by 280 px;
 *   - the bare "Reply brief" and "SEC exhibit" checkboxes were 13 px targets
 *     crowded by the controls around them (WCAG 2.5.8 target-size);
 *   - the "Where it is known to be wrong" link was told apart from its list
 *     text by color alone (WCAG 1.4.1 link-in-text-block).
 * This spec drives the live app (the JS-mounted panels only exist there).
 */

import { test, expect, type Page } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

async function openEveryDisclosure(page: Page): Promise<void> {
  await page.goto("/");
  await page.locator("#dropzone[data-state]").first().waitFor({ state: "attached" });
  // The JS-mounted panels (regime, estate, readability) render their own <details>.
  await page.locator("#readability-panel details").waitFor({ state: "attached" });
  await page
    .locator("details")
    .evaluateAll((ds) => ds.forEach((d) => ((d as HTMLDetailsElement).open = true)));
}

for (const width of [320, 375, 768]) {
  test(`open option panels scroll vertically only at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 800 });
    await openEveryDisclosure(page);
    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
    );
    expect(
      overflow,
      `page overflows horizontally by ${overflow}px at ${width}px`,
    ).toBeLessThanOrEqual(1);
  });
}

test("open disclosures have zero axe violations (WCAG 2.2 AA)", async ({ page }) => {
  await openEveryDisclosure(page);
  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
    .analyze();
  expect(
    results.violations,
    results.violations
      .map((v) => `${v.id} (${v.nodes.map((n) => n.target).join(", ")})`)
      .join("; "),
  ).toEqual([]);
});
