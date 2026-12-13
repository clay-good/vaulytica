/**
 * The tab's SEC-exhibit assertion (the CLI's `--sec-exhibit`) reaches the
 * delivery scan on both of the tab's paths: one document, and every member of
 * a dropped folder.
 *
 * HANDOFF-008 reads an exhibit's omission markers ("[***]") against the
 * first-page statement Reg. S-K Item 601(b)(10)(iv) asks for. It runs on its
 * own for the types EDGAR files as exhibits; for any other document the user
 * has to say it is one. The CLI could, the tab could not: a residential lease
 * filed as an exhibit with its rent redacted drew nothing in the tab.
 *
 * The panel's markup is static in `site/index.html`, so the last case pins the
 * control the binder in `main.ts` looks for.
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { Document, Packer, Paragraph, TextRun } from "docx";

import { prepareBundle, runPipeline } from "../../src/ui/pipeline.js";
import { resolveDkbDir } from "../../tools/dkb/resolve.js";

const DKB_DIR = resolveDkbDir();
const PLAYBOOK_DIR = join(process.cwd(), "playbooks");

const realFetch = globalThis.fetch;
globalThis.fetch = ((input: RequestInfo | URL, init?: RequestInit) => {
  const url = String(input);
  const serve = (dir: string, name: string): Response => {
    try {
      return new Response(readFileSync(join(dir, name)), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    } catch {
      return new Response("not found", { status: 404 });
    }
  };
  if (url.startsWith("/x-dkb/"))
    return Promise.resolve(serve(DKB_DIR, url.slice("/x-dkb/".length)));
  if (url.startsWith("/x-playbooks/")) {
    return Promise.resolve(serve(PLAYBOOK_DIR, url.slice("/x-playbooks/".length)));
  }
  return realFetch(input, init);
}) as typeof fetch;
afterAll(() => {
  globalThis.fetch = realFetch;
});

const CONFIG = { dkb_base: "/x-dkb", playbook_base: "/x-playbooks" };

/** A residential lease, a type EDGAR does not file as an exhibit, with its rent redacted. */
const LEASE = [
  "RESIDENTIAL LEASE AGREEMENT",
  "This Residential Lease Agreement is made between Harbor Properties LLC (Landlord) and Dana Reyes (Tenant) for the premises at 14 Elm Street, Springfield.",
  "1. Term. The lease term is twelve months beginning on the commencement date.",
  "2. Rent. Tenant shall pay monthly rent of [***] on the first day of each month.",
  "3. Security Deposit. Tenant shall pay a security deposit of [***] before taking possession.",
];

const cached = new Map<string, File>();
async function lease(name = "lease.docx"): Promise<File> {
  // Built once per name: `Packer.toBuffer` stamps a creation time into every .docx.
  const hit = cached.get(name);
  if (hit) return hit;
  const file = new File(
    [
      new Uint8Array(
        await Packer.toBuffer(
          new Document({
            sections: [
              {
                children: LEASE.map((t) => new Paragraph({ children: [new TextRun(t)] })),
              },
            ],
          }),
        ),
      ),
    ],
    name,
  );
  cached.set(name, file);
  return file;
}

const has008 = (findings: ReadonlyArray<{ rule_id: string }> | undefined): boolean =>
  (findings ?? []).some((f) => f.rule_id === "HANDOFF-008");

describe("the tab's SEC-exhibit assertion", () => {
  it("adds the omission-legend check to one document only when asserted", async () => {
    const plain = await runPipeline(await lease(), "docx", {}, CONFIG);
    expect(has008(plain.prepared.delivery?.findings)).toBe(false);
    const asserted = await runPipeline(await lease(), "docx", {}, CONFIG, { sec_exhibit: true });
    expect(has008(asserted.prepared.delivery?.findings)).toBe(true);
  }, 120_000);

  it("holds every member of a dropped folder to it", async () => {
    const folder = [await lease("unit-1.docx"), await lease("unit-2.docx")];
    const plain = await prepareBundle(folder, {}, CONFIG, {});
    expect(plain.documents.some((d) => has008(d.delivery?.findings))).toBe(false);
    const asserted = await prepareBundle(folder, {}, CONFIG, { sec_exhibit: true });
    expect(asserted.documents).toHaveLength(2);
    expect(asserted.documents.every((d) => has008(d.delivery?.findings))).toBe(true);
  }, 120_000);

  it("ships the control the binder reads", () => {
    const html = readFileSync(join(process.cwd(), "site", "index.html"), "utf8");
    expect(html).toMatch(/id="sec-exhibit-panel"[\s\S]{0,600}data-role="sec-exhibit"/);
    const main = readFileSync(join(process.cwd(), "src", "ui", "main.ts"), "utf8");
    expect(main).toContain('document.getElementById("sec-exhibit-panel")');
    expect(main).toContain('[data-role="sec-exhibit"]');
  });
});
