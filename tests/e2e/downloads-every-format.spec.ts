/**
 * Every download the tab offers produces a real file of the type it names.
 *
 * `smoke.spec.ts` proves one button (the Word report) yields a zip. The tab
 * offers seventeen-odd more for one document and a dozen for a bundle; a
 * button wired to the wrong blob, an empty blob, or a format whose writer
 * regressed would still render and still "start a download". This spec clicks
 * every visible button in the Download section and checks the saved bytes:
 * the extension the filename carries, and a content check for that format
 * (Word → OOXML zip with `word/document.xml`, JSON parses, CSV has its header,
 * .ics is a VCALENDAR, HTML is a document, Markdown opens with a heading).
 *
 * A visible button this spec has no check for fails the test, so a new export
 * must be added here to ship.
 */
import { test, expect, type BrowserContext, type Locator, type Page } from "@playwright/test";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const SINGLE = join(__dirname, "sample-docs", "single", "vendor-saas-agreement.docx");
const BUNDLE_DIR = join(__dirname, "sample-docs", "bundle");
const BUNDLE = [
  "data-processing-addendum.docx",
  "master-services-agreement.docx",
  "statement-of-work.docx",
].map((f) => join(BUNDLE_DIR, f));
const singleFileInput = '#dropzone input[type="file"]:not([webkitdirectory])';

type Check = (bytes: Buffer, filename: string) => void;
type Format = { ext: string; check: Check };

const isZipWith =
  (entry: string): Check =>
  (bytes, filename) => {
    expect(bytes.subarray(0, 4).toString("latin1"), `${filename}: zip magic`).toBe(
      "PK\u0003\u0004",
    );
    expect(bytes.includes(entry), `${filename}: zip holds ${entry}`).toBe(true);
  };
const docx: Format = { ext: ".docx", check: isZipWith("word/document.xml") };
const isJson: Check = (bytes, filename) => {
  let parsed: unknown;
  expect(
    () => (parsed = JSON.parse(bytes.toString("utf8"))),
    `${filename}: valid JSON`,
  ).not.toThrow();
  expect(typeof parsed, `${filename}: a JSON object or array`).toBe("object");
};
const json: Format = { ext: ".json", check: isJson };
const csvWithHeader = (firstColumn: string): Format => ({
  ext: ".csv",
  check: (bytes, filename) => {
    const header = bytes.toString("utf8").split(/\r?\n/)[0] ?? "";
    expect(header.split(",")[0], `${filename}: header's first column`).toBe(firstColumn);
    expect(header.split(",").length, `${filename}: header has several columns`).toBeGreaterThan(1);
  },
});
const ics: Format = {
  ext: ".ics",
  check: (bytes, filename) => {
    const text = bytes.toString("utf8");
    expect(text.startsWith("BEGIN:VCALENDAR"), `${filename}: opens a VCALENDAR`).toBe(true);
    expect(text.trimEnd().endsWith("END:VCALENDAR"), `${filename}: closes the VCALENDAR`).toBe(
      true,
    );
  },
};
const html: Format = {
  ext: ".html",
  check: (bytes, filename) => {
    const text = bytes.toString("utf8");
    expect(text.slice(0, 15).toLowerCase(), `${filename}: an HTML document`).toBe(
      "<!doctype html>",
    );
    expect(text.includes("</html>"), `${filename}: a complete HTML document`).toBe(true);
  },
};
const markdown: Format = {
  ext: ".md",
  check: (bytes, filename) => {
    expect(bytes.toString("utf8").startsWith("# "), `${filename}: opens with a heading`).toBe(true);
  },
};

/** What each download button must produce, by its `data-role`. */
const FORMATS: Record<string, Format> = {
  // One document.
  "docx-download": docx,
  "export-reviewed-docx": docx,
  "export-certificate-docx": docx,
  "json-download": json,
  "export-certificate-json": json,
  "export-definitions-json": json,
  "export-abstract-json": json,
  "export-sarif": {
    ext: ".json",
    check: (bytes, filename) => {
      isJson(bytes, filename);
      const sarif = JSON.parse(bytes.toString("utf8")) as { version?: string; runs?: unknown[] };
      expect(sarif.version, `${filename}: SARIF version`).toBe("2.1.0");
      expect(Array.isArray(sarif.runs), `${filename}: SARIF runs`).toBe(true);
    },
  },
  "export-fixlist-csv": csvWithHeader("severity"),
  "export-obligations-csv": csvWithHeader("obligor"),
  "export-definitions-csv": csvWithHeader("bucket"),
  "export-abstract-csv": csvWithHeader("file"),
  "export-deadlines-ics": ics,
  "export-critical-dates-ics": ics,
  "export-html": html,
  "export-negotiation-sheet": html,
  "export-fixlist-md": markdown,
  "export-critical-dates-md": markdown,
  "export-closing-checklist-md": markdown,
  "export-negotiation-md": markdown,
  // A bundle.
  "bundle-download": docx,
  "card-docx-download": docx,
  "bundle-zip-download": { ext: ".zip", check: isZipWith("bundle.json") },
  "bundle-inventory-download": csvWithHeader("file"),
  "bundle-json-download": json,
  "bundle-inventory-json-download": json,
  "card-json-download": json,
};

/**
 * Downloads one page takes before the next batch moves to a fresh page. Under
 * load, headless Chromium intermittently drops the eleventh download from one
 * tab (the app's status line still says "Download started"), so no page is
 * asked for more than this.
 */
const DOWNLOADS_PER_PAGE = 8;

/** Open the Download section and its "Other formats" fold; return its buttons. */
async function openDownloads(page: Page): Promise<Locator> {
  const fold = page.locator('[data-role="download-fold"] > summary');
  await fold.waitFor({ state: "visible", timeout: 60_000 });
  await fold.click();
  await page.locator('[data-role="other-formats"] > summary').click();
  return page.locator('[data-role="download-fold"] button:visible');
}

/**
 * Review the files `drop` sets, then click every visible button in the
 * Download section and check what each one saved. Each batch of
 * {@link DOWNLOADS_PER_PAGE} runs on a fresh page with a fresh review of the
 * same files. Returns the roles seen, in page order.
 */
async function downloadEverything(
  context: BrowserContext,
  drop: (page: Page) => Promise<void>,
): Promise<string[]> {
  const roles: string[] = [];
  let total = Infinity;
  for (let start = 0; start < total; start += DOWNLOADS_PER_PAGE) {
    const page = await context.newPage();
    await page.goto("/");
    await drop(page);
    const buttons = await openDownloads(page);
    const count = await buttons.count();
    if (total === Infinity) total = count;
    expect(count, "the same review offers the same downloads every time").toBe(total);
    for (let i = start; i < Math.min(total, start + DOWNLOADS_PER_PAGE); i++) {
      const button = buttons.nth(i);
      const role = (await button.getAttribute("data-role")) ?? "(no data-role)";
      const format = FORMATS[role];
      if (!format) throw new Error(`visible download "${role}" has no format check in this spec`);
      const [download] = await Promise.all([
        page.waitForEvent("download", { timeout: 10_000 }).catch(async () => {
          const status = await page.locator('[data-role="download-status"]').textContent();
          throw new Error(`"${role}" started no download in 10 s; status line: "${status}"`);
        }),
        button.click(),
      ]);
      const filename = download.suggestedFilename();
      expect(
        filename.endsWith(format.ext),
        `${role} saved "${filename}", not a ${format.ext}`,
      ).toBe(true);
      const bytes = readFileSync((await download.path())!);
      expect(bytes.byteLength, `${role} saved an empty ${filename}`).toBeGreaterThan(0);
      format.check(bytes, filename);
      roles.push(role);
    }
    await page.close();
  }
  return roles;
}

test.beforeEach(async ({ context }) => {
  // Take the plain download path so the saved bytes can be read (the file
  // picker never fires a `download` event in headless Chromium).
  await context.addInitScript(() => {
    delete (window as { showSaveFilePicker?: unknown }).showSaveFilePicker;
  });
});

test("one Word document: every download is a non-empty file of its stated type", async ({
  context,
}) => {
  const roles = await downloadEverything(context, (page) =>
    page.locator(singleFileInput).setInputFiles(SINGLE),
  );
  // The downloads every single-document review must offer.
  for (const required of [
    "docx-download",
    "export-reviewed-docx",
    "json-download",
    "export-html",
    "export-sarif",
    "export-fixlist-csv",
    "export-fixlist-md",
    "export-obligations-csv",
    "export-deadlines-ics",
    "export-certificate-docx",
  ]) {
    expect(roles, `"${required}" was not offered`).toContain(required);
  }
});

test("a three-document bundle: every download is a non-empty file of its stated type", async ({
  context,
}) => {
  const roles = await downloadEverything(context, async (page) => {
    await page.locator(singleFileInput).setInputFiles(BUNDLE);
    await expect(page.locator("#dropzone")).toHaveAttribute("data-state", "bundle-complete", {
      timeout: 60_000,
    });
  });
  for (const required of [
    "bundle-download",
    "bundle-zip-download",
    "bundle-json-download",
    "bundle-inventory-download",
  ]) {
    expect(roles, `"${required}" was not offered`).toContain(required);
  }
  // One Word report and one JSON per member document.
  expect(roles.filter((r) => r === "card-docx-download")).toHaveLength(BUNDLE.length);
  expect(roles.filter((r) => r === "card-json-download")).toHaveLength(BUNDLE.length);
});
