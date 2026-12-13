/**
 * The definitions report's bundle mode (add-defined-terms-report task 2) had
 * a model, `buildBundleDefinitionsReport`, and no surface: only its unit test
 * called it. A dropped folder's "everything" ZIP now carries it.
 */
import { join } from "node:path";
import { readFileSync } from "node:fs";
import { afterAll, describe, expect, it } from "vitest";
import { strFromU8, unzipSync } from "fflate";

import { prepareBundle, runBundleReport } from "../../src/ui/pipeline.js";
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

const doc = (title: string, meaning: string): string =>
  [
    title,
    "",
    `1. Definitions. "Confidential Information" means ${meaning}.`,
    "",
    "2. Obligations. Each party shall protect the Confidential Information of the other party.",
    "",
  ].join("\n");

describe("browser bundle + the definitions report", () => {
  it("writes each member's definitions and the terms two members define differently", async () => {
    const prepared = await prepareBundle(
      [
        new File(
          [doc("MASTER SERVICES AGREEMENT", "all non-public information of a party")],
          "msa.txt",
        ),
        new File([doc("STATEMENT OF WORK", "only information marked confidential")], "sow.txt"),
      ],
      {},
      CONFIG,
    );
    const result = await runBundleReport(prepared);
    const zip = unzipSync(new Uint8Array(await result.bundle_zip_blob.arrayBuffer()));
    const names = Object.keys(zip);

    const report = JSON.parse(strFromU8(zip["definitions.json"]!)) as {
      schema: string;
      documents: { document: string }[];
      cross_document_redefinitions: {
        term: string;
        a: { document: string };
        b: { document: string };
      }[];
      definitions_hash: string;
    };
    expect(report.schema).toBe("vaulytica.definitions-report.bundle.v1");
    expect(report.documents.map((d) => d.document)).toEqual(["msa.txt", "sow.txt"]);
    const redefined = report.cross_document_redefinitions.find(
      (c) => c.term.toLowerCase() === "confidential information",
    );
    expect(redefined, JSON.stringify(report.cross_document_redefinitions)).toBeDefined();
    expect([redefined!.a.document, redefined!.b.document]).toEqual(["msa.txt", "sow.txt"]);
    expect(report.definitions_hash).toMatch(/^[0-9a-f]{64}$/);
    // The same comparison as CROSS-DEFTERM-001, so the archive and the
    // bundle's cross-document findings name the same terms.
    const bundle = JSON.parse(await result.bundle_json_blob.text()) as {
      cross_doc_findings: { rule_id: string }[];
    };
    expect(bundle.cross_doc_findings.filter((f) => f.rule_id === "CROSS-DEFTERM-001")).toHaveLength(
      report.cross_document_redefinitions.length,
    );

    for (const member of ["msa.txt", "sow.txt"]) {
      const csv = names.find((n) => n.includes(member) && n.endsWith(".definitions.csv"));
      expect(csv, `entries: ${names.join(", ")}`).toBeDefined();
      expect(strFromU8(zip[csv!]!)).toMatch(/^bucket,term,detail,locations\r\n/);
      expect(strFromU8(zip[csv!]!)).toContain("Confidential Information");
    }
  }, 60000);
});
