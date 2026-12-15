/**
 * `/sample-report` is a public, indexed page built by
 * `tools/site/sample-report.ts`, and no axe spec opened it: the landing and
 * tab specs never navigate there. It shipped with no <h1>, its banner outside
 * any landmark, and a link told apart from its sentence by color alone.
 */
import { test, expect } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

test("the sample report has zero axe violations (WCAG 2.2 AA) and one <h1>", async ({ page }) => {
  await page.goto("/sample-report.html");
  await expect(page.locator("h1")).toHaveCount(1);
  await expect(page.locator("header h1")).toHaveText("Sample contract review");
  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"])
    .analyze();
  expect(
    results.violations,
    results.violations
      .map((v) => `${v.id} (${v.nodes.map((n) => n.target).join(", ")})`)
      .join("; "),
  ).toEqual([]);
});
