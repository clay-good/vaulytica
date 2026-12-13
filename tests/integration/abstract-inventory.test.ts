/**
 * The contract abstract and the inventory (add-contract-abstract-inventory).
 *
 * Each cell is a projection of what the extractor read, with the section it
 * was read from, and a blank where it read nothing. These tests hold that,
 * the CSV's two lines of context, the formula guard, and the determinism the
 * `inventory_hash` promises (no clock, no input order).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { analyzeText, loadAccuracyDeps } from "../../tools/cli/api.js";
import { titleCorpus } from "../../src/playbooks/matcher.js";
import {
  buildDocumentAbstract,
  buildInventory,
  buildInventoryCsv,
  buildInventoryJson,
} from "../../src/report/abstract.js";
import { ABSTRACT_STATEMENT } from "../../src/report/disclaimers.js";

const SUPPLY = `SUPPLY AGREEMENT

This Supply Agreement (this "Agreement") is made as of June 3, 2026 between Acme Components, Inc., a Delaware corporation ("Supplier"), and Beta Devices LLC, an Ohio limited liability company ("Buyer").

1. Supply. Supplier shall sell and Buyer shall purchase the Products listed in Schedule A.

12. Miscellaneous.

12.1 Governing Law. This Agreement is governed by the laws of the State of New York, without regard to its conflict of laws principles.

12.3 Assignment. Buyer may assign this Agreement to an affiliate on notice. Neither party may otherwise assign this Agreement without the other's prior written consent, except to a successor in a merger or a sale of substantially all of its assets.

12.2 Venue. Any dispute arising out of this Agreement shall be brought exclusively in the state or federal courts located in New York County, New York.
`;

async function abstractOf(text: string, file: string) {
  const deps = await loadAccuracyDeps({});
  const r = await analyzeText(text, file, { deps });
  return buildDocumentAbstract({
    file,
    tree: r.ingest.tree,
    run: r.run,
    playbookName: r.playbook.name,
    title: titleCorpus(r.ingest.tree, file).split("\n")[0]!.trim(),
  });
}

afterEach(() => {
  vi.useRealTimers();
});

describe("the abstract of one document", () => {
  it("projects the facts the extractor read, with where it read them", async () => {
    const a = await abstractOf(SUPPLY, "supply.txt");
    expect(a.title).toBe("SUPPLY AGREEMENT");
    expect(a.parties.map((p) => [p.name, p.role])).toEqual(
      expect.arrayContaining([
        ["Acme Components, Inc", "Supplier"],
        ["Beta Devices LLC", "Buyer"],
      ]),
    );
    // No defined Effective Date: the preamble's own "made as of" date.
    expect(a.effective_date).toEqual({ value: "2026-06-03" });
    expect(a.governing_law).toEqual({ value: "New York", section: "§ 12.1" });
    expect(a.forum?.section).toBe("§ 12.2");
    // The sentence that RESTRICTS assignment, quoted — not the one-sided
    // permission before it, and not a label.
    expect(a.assignment?.value).toMatch(/^Neither party may otherwise assign this Agreement/);
    expect(a.assignment?.section).toBe("§ 12.3");
    expect(a.change_of_control?.value).toBe("mentioned");
    expect(a.result_hash).toMatch(/^[0-9a-f]{64}$/);
  });

  it("leaves a cell blank when the document does not state the fact", async () => {
    const a = await abstractOf("SHORT NOTE\n\nThe parties met and talked.\n", "note.txt");
    expect(a.effective_date).toBeUndefined();
    expect(a.governing_law).toBeUndefined();
    expect(a.renewal).toBeUndefined();
    expect(a.assignment).toBeUndefined();
  });
});

describe("the inventory", () => {
  it("writes the header, then the statement with the coverage, then the rows", async () => {
    const inventory = await buildInventory(
      [await abstractOf(SUPPLY, "supply.txt")],
      [{ file: "scan.pdf", reason: "Invalid PDF structure." }],
    );
    const lines = buildInventoryCsv(inventory).trimEnd().split("\r\n");
    expect(lines[0]!.startsWith("file,document_type,")).toBe(true);
    expect(lines[1]!).toContain(ABSTRACT_STATEMENT);
    expect(lines[1]!).toContain("Filled, of 1:");
    expect(lines[2]!.startsWith("supply.txt,")).toBe(true);
    expect(lines[3]!).toMatch(/^scan\.pdf,not analyzed,,Invalid PDF structure\./);
    expect(inventory.coverage.governing_law).toBe(1);
    expect(JSON.parse(buildInventoryJson(inventory)).statement).toBe(ABSTRACT_STATEMENT);
  });

  it("guards a title that would run as a spreadsheet formula", async () => {
    const hostile = `=HYPERLINK("http://example.test","Open")\n\n${SUPPLY}`;
    const inventory = await buildInventory([await abstractOf(hostile, "hostile.txt")]);
    const row = buildInventoryCsv(inventory).split("\r\n")[2]!;
    expect(row).toContain(`"'=HYPERLINK(`);
  });

  it("is the same inventory whatever order the files arrive in, and whatever the date", async () => {
    const a = await abstractOf(SUPPLY, "a-supply.txt");
    const b = await abstractOf(SUPPLY.replace("SUPPLY AGREEMENT", "PURCHASE AGREEMENT"), "b.txt");
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-01-01T00:00:00Z"));
    const first = await buildInventory([a, b]);
    vi.setSystemTime(new Date("2031-07-15T12:00:00Z"));
    const second = await buildInventory([b, a]);
    expect(second.inventory_hash).toBe(first.inventory_hash);
    expect(buildInventoryCsv(second)).toBe(buildInventoryCsv(first));
    expect(first.rows.map((r) => r.title)).toEqual(["PURCHASE AGREEMENT", "SUPPLY AGREEMENT"]);
  });
});

describe("page_count", () => {
  // Only a PDF has fixed pages; the cell is blank for Word and pasted text,
  // never a guessed number. `abstractOf` is the CLI's own builder, so this
  // also asserts the ingest's count reaches the row there.
  it("carries a PDF's page count and leaves it blank otherwise", async () => {
    const { abstractOf: cliAbstractOf } = await import("../../tools/cli/artifacts.js");
    const deps = await loadAccuracyDeps({});
    const r = await analyzeText(SUPPLY, "supply.txt", { deps });
    const pasted = await cliAbstractOf("supply.txt", r);
    const pdf = await cliAbstractOf("supply.pdf", { ...r, ingest: { ...r.ingest, page_count: 7 } });
    expect(pasted.page_count).toBeUndefined();
    expect(pdf.page_count).toBe(7);
    const inv = await buildInventory([pasted, pdf]);
    expect(inv.coverage.page_count).toBe(1);
    const lines = buildInventoryCsv(inv).trim().split(/\r?\n/);
    // Second to last, before result_hash; quoted cells may hold commas, so
    // read it from the end.
    expect(lines[0]!.split(",").slice(-2)).toEqual(["page_count", "result_hash"]);
    const cells = lines.slice(2).map((l) => l.split(",").at(-2));
    expect(cells.sort()).toEqual(["", "7"]);
  });
});

describe("signatories", () => {
  it("counts conformed signatures and blank signature slots, and nothing else", async () => {
    const page = [
      SUPPLY,
      "Approved by: the Board of Directors",
      "ACME COMPONENTS, INC.\nBy: /s/ Dana Wu\nName: Dana Wu",
      "/s/ Ana Petrosyan",
      "WEXLEY FUND II, L.P.\nBy: Wexley GP II, LLC, its general partner\nBy: ______________________",
      "______________________\nPriya Raman",
      "_______________________________          ______________\nSignature                                Date",
      "_______________________________\nPrinted name",
      "______________________________          ______________________________\nWitness                                  Witness",
    ].join("\n\n");
    const a = await abstractOf(page, "signed.txt");
    // Dana Wu and Ana Petrosyan signed; the fund's slot, Priya Raman's, the
    // "Signature" over a date field, and two witnesses are blank. Not counted:
    // "Approved by:", the general partner it signs through, "Printed name", "Date".
    expect(a.signatories?.value).toBe("2 signed, 5 blank");
    const none = await abstractOf(SUPPLY, "unsigned.txt");
    expect(none.signatories).toBeUndefined();
  });
});

describe("indemnity_cap", () => {
  const read = async (clause: string) =>
    (await abstractOf(`${SUPPLY}\n13. Limitation.\n\n${clause}\n`, "cap.txt")).indemnity_cap?.value;

  it("quotes a cap, in dollars or not, and a carve-out from the liability cap", async () => {
    for (const clause of [
      "Each selling Investor shall indemnify the Company for a loss, limited to the net proceeds that Investor received.",
      "Indemnification for a breach of a Fundamental Representation is capped at the Purchase Price.",
      "Seller's aggregate liability for indemnification shall not exceed $1,800,000.",
      "These limits do not apply to a party's indemnity obligations under Section 10.",
    ]) {
      expect(await read(clause), clause).toBe(clause);
    }
  });

  it("reads nothing into a list idiom, a definition, a preserved right or a bare liability cap", async () => {
    for (const clause of [
      "The Borrower shall indemnify the Lender against any loss, including, but not limited to, legal fees.",
      '"Senior Debt" means all obligations, including fees and indemnities, in an amount not to exceed $85,000,000.',
      "Nothing here limits Buyer's indemnification rights under that agreement.",
      "Each party's aggregate liability shall not exceed the fees paid in the prior twelve months.",
    ]) {
      expect(await read(clause), clause).toBeUndefined();
    }
  });
});

describe("assignment reads the instrument by the name it calls itself", () => {
  const read = async (clause: string) =>
    (await abstractOf(`PURCHASE TERMS\n\n17. Assignment.\n\n${clause}\n`, "asg.txt")).assignment
      ?.value;

  it("quotes an order, a subcontract, a letter and the rights-under form", async () => {
    for (const clause of [
      "Seller shall not assign an Order or delegate its performance without Buyer's prior written consent.",
      "Subcontractor may not assign this Subcontract without Contractor's prior written consent.",
      "The Company may not assign this letter without the Investor's prior written consent.",
      "Neither party may assign its rights or obligations under this Agreement without the other's consent.",
    ]) {
      expect(await read(clause), clause).toBe(clause);
    }
  });

  it("does not read the deal's subject matter as the instrument", async () => {
    expect(
      await read("Schedule 6.1 lists each consent required to assign an Assigned Contract."),
    ).toBeUndefined();
  });
});

describe("notice_addresses", () => {
  const read = async (clause: string) =>
    (await abstractOf(`${SUPPLY}\n14. Notices.\n\n${clause}\n`, "notice.txt")).notice_addresses
      ?.value;

  it("quotes where notices go, including where they point elsewhere in the document", async () => {
    for (const clause of [
      "All notices shall be in writing and delivered by hand to the addresses stated beneath the signatures.",
      "Notices must be in writing and delivered to the addresses on Schedule B.",
      "I may revoke this authorization by giving written notice to the Privacy Officer at the address above.",
      "Notices to the Company shall be addressed to its General Counsel.",
    ]) {
      expect(await read(clause), clause).toBe(clause);
    }
  });

  it("does not read rent, a notice the document is named for, or notice of an event to strangers", async () => {
    for (const clause of [
      "Lessee shall pay the monthly rent in advance, without notice or demand, at the address Lessor designates.",
      "I declare that I served copies of this Preliminary Notice by certified mail to the address of the owner.",
      "The Company shall give notice of the dissolution to all persons having a claim against it at their last known address.",
    ]) {
      expect(await read(clause), clause).toBeUndefined();
    }
  });
});
