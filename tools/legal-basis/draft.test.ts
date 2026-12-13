/**
 * The ledger-entry drafting helper (add-attorney-review-ledger proposal: "a
 * CLI helper to draft entries"). Its one safety property: a draft is never a
 * valid, signed-looking entry until a reviewer writes the sign-off.
 */
import { describe, expect, it } from "vitest";

import { loadStarterDkbSync } from "../../src/engine/_test-fixtures.js";
import type { Rule } from "../../src/engine/index.js";
import { LegalBasisEntrySchema, type LegalBasisEntry } from "../accuracy/legal-basis.js";
import { draftLedgerEntry } from "./draft.js";

const dkb = loadStarterDkbSync();
const statute = dkb.statutes[0]!;

function rule(id: string, citations: string[]): Rule {
  return {
    id,
    version: "1.0.0",
    name: `Rule ${id}`,
    category: "test",
    default_severity: "warning",
    description: `What ${id} says the law requires.`,
    dkb_citations: citations,
    check: () => null,
  };
}

describe("draftLedgerEntry", () => {
  it("fills what the catalog knows and leaves the sign-off blank, so it cannot validate", () => {
    const r = draftLedgerEntry("T-1", [rule("T-1", [statute.id])], dkb, []);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.draft.claim).toBe("What T-1 says the law requires.");
    expect(r.draft.legal_basis).toEqual([
      { authority: statute.citation, pinpoint: "", dkb_node: statute.id },
    ]);
    expect(r.draft.notes).toBe("");
    expect(LegalBasisEntrySchema.safeParse(r.draft).success).toBe(false);

    // A reviewer's sign-off is all that stands between the draft and an entry.
    const signed = {
      ...r.draft,
      legal_basis: r.draft.legal_basis.map(({ authority, dkb_node }) => ({ authority, dkb_node })),
      review: {
        reviewer: "att-001",
        credential: "JD, licensed NY bar (number on file)",
        date: "2026-12-12",
        verdict: "sound",
        tier: "established",
      },
    };
    expect(LegalBasisEntrySchema.safeParse(signed).success).toBe(true);
  });

  it("names the rule's own citation ids, which the ledger accepts, and leaves their authority blank", () => {
    const r = draftLedgerEntry("T-2", [rule("T-2", ["usc-35-261"])], dkb, []);
    expect(r.ok && r.draft.legal_basis[0]!.authority).toBe("");
    expect(r.ok && r.draft.notes).toContain("own citation ids, not DKB nodes: usc-35-261.");
    expect(r.ok && r.draft.notes).toContain("The ledger accepts them for this rule");
  });

  it("says a rule that cites nothing needs a DKB node", () => {
    const r = draftLedgerEntry("T-4", [rule("T-4", [])], dkb, []);
    expect(r.ok && r.draft.legal_basis).toEqual([]);
    expect(r.ok && r.draft.notes).toContain("cites no source");
  });

  it("refuses an unknown rule and one already signed", () => {
    const rules = [rule("T-3", [statute.id])];
    expect(draftLedgerEntry("NOPE-1", rules, dkb, [])).toEqual({
      ok: false,
      error: "no rule NOPE-1 in the live catalog",
    });
    const entry = { rule_id: "T-3" } as LegalBasisEntry;
    expect(draftLedgerEntry("T-3", rules, dkb, [entry])).toEqual({
      ok: false,
      error: "T-3 is already signed in the ledger",
    });
  });
});
