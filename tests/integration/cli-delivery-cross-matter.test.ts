/**
 * `--delivery` on the command line reads the document's parties.
 *
 * HANDOFF-004 raises a critical when an identity field in the container's
 * metadata (the Word "Company" property, the template path) names an entity
 * that is not one of the document's parties: the prior client's name left in a
 * reused file. It needs the party list to tell the two apart, and with none it
 * deliberately does not adjudicate.
 *
 * The tab passed the parties; the command line and the API never did, so on
 * those surfaces the leak was reported as ordinary metadata at `warning`,
 * the same as a document whose Company field names its own party.
 */
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { buildDocx, documentXml } from "../../src/delivery/_fixtures.js";
import { analyzeFile } from "../../tools/cli/api.js";

const BODY = [
  "MASTER SERVICES AGREEMENT",
  "This Master Services Agreement is entered into by Acme Robotics LLC (&quot;Customer&quot;) and Northwind Data Inc. (&quot;Provider&quot;).",
  "1. Services. Provider shall perform the services described in each statement of work.",
  "2. Governing Law. This Agreement is governed by the laws of the State of Delaware.",
]
  .map((t) => `<w:p><w:r><w:t xml:space="preserve">${t}</w:t></w:r></w:p>`)
  .join("");

const dir = mkdtempSync(join(tmpdir(), "vaulytica-cross-matter-"));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

function withCompany(name: string, company: string): string {
  const app = `<?xml version="1.0"?><Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"><Company>${company}</Company></Properties>`;
  const path = join(dir, name);
  writeFileSync(path, Buffer.from(buildDocx({ document: documentXml(BODY), app })));
  return path;
}

async function handoff004(path: string) {
  const r = await analyzeFile(path, { delivery: true });
  return r.delivery?.findings.find((f) => f.rule_id === "HANDOFF-004");
}

describe("analyzeFile --delivery: the cross-matter check", () => {
  it("raises the leak when the metadata names a company that is not a party", async () => {
    const h4 = await handoff004(withCompany("leak.docx", "Globex Corporation"));
    expect(h4?.severity).toBe("critical");
    expect(h4?.evidence).toContain("company: Globex Corporation ⚠ not a named party");
  });

  it("does not when the metadata names one of the parties", async () => {
    const h4 = await handoff004(withCompany("own.docx", "Acme Robotics LLC"));
    expect(h4).toBeDefined();
    expect(h4?.severity).not.toBe("critical");
    expect(h4?.evidence.join(" ")).not.toContain("not a named party");
  }, 60_000);
}, 60_000);
