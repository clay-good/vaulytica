/**
 * Legal-basis ledger machine-mirror (spec-v5 Part III, Step 75).
 *
 * The ledger (`docs/legal-basis/ledger.json`) is the attorney-signed record of
 * the legal authority each rule rests on (spec-v5 §12). This test is the
 * machine mirror §12 requires: it asserts the ledger stays internally
 * consistent and consistent with the live engine, so a surfaced `tier` badge
 * can never be author-asserted or cite a DKB node the engine does not carry.
 *
 * The ledger is honestly **empty** until attorney review (Steps 76/77,
 * human-gated) lands real sign-offs — so most assertions are guards that
 * activate on the first real entry. The coverage assertion runs today and
 * reports the honest 0-of-N state, the same posture the SCOREBOARD takes.
 */

import { describe, expect, it } from "vitest";

import {
  loadLegalBasisLedger,
  indexLedger,
  tierForRule,
  ledgerCoverage,
  LegalBasisEntrySchema,
  danglingAuthorities,
  type LegalBasisLedger,
} from "../../tools/accuracy/legal-basis.js";
import { loadStarterDkbSync } from "../../src/engine/_test-fixtures.js";
import {
  LAUNCH_RULES,
  V3_RULES,
  V4_RULES,
  V5_RULES,
  V6_RULES,
  V7_RULES,
} from "../../src/engine/index.js";
import { ALL_CONSISTENCY_RULES } from "../../src/engine/consistency/rules/index.js";
import type { RuleTier } from "../../src/engine/index.js";

/**
 * The live single-document catalog, every wave of it. It once listed only the
 * launch, v3 and v4 rules, so a signed v5/v6/v7 rule (817 of them) would have
 * been rejected as "not a real rule".
 */
const SINGLE_DOC_RULES = [
  ...LAUNCH_RULES,
  ...V3_RULES,
  ...V4_RULES,
  ...V5_RULES,
  ...V6_RULES,
  ...V7_RULES,
];
/** Each rule's own citation ids, which a legal_basis authority may pin to. */
// Cross-document rules carry no citation, so they sign against DKB nodes only.
const RULE_CITATIONS = new Map<string, readonly string[]>(
  SINGLE_DOC_RULES.map((r) => [r.id, r.dkb_citations]),
);
/** Every rule id the ledger may legitimately reference (single-doc + cross-doc). */
const ALL_RULE_IDS = new Set<string>([
  ...SINGLE_DOC_RULES.map((r) => r.id),
  ...ALL_CONSISTENCY_RULES.map((r) => r.id),
]);

/** Every DKB node id a `legal_basis` authority may pin to. */
function allDkbNodeIds(): Set<string> {
  const dkb = loadStarterDkbSync();
  const ids = new Set<string>();
  for (const c of dkb.clauses) ids.add(c.id);
  for (const j of dkb.jurisdictions) ids.add(j.id);
  for (const d of dkb.definitions) ids.add(d.id);
  for (const p of dkb.dark_patterns) ids.add(p.id);
  for (const s of dkb.statutes) ids.add(s.id);
  return ids;
}

describe("legal-basis ledger (spec-v5 §12–§15, Step 75)", () => {
  it("validates against the strict schema (no stray keys, non-empty legal_basis)", async () => {
    const ledger = await loadLegalBasisLedger();
    for (const entry of ledger) {
      expect(() => LegalBasisEntrySchema.parse(entry)).not.toThrow();
    }
  });

  it("has no duplicate rule_id (one record per rule)", async () => {
    const ledger = await loadLegalBasisLedger();
    // indexLedger throws on a duplicate.
    expect(() => indexLedger(ledger)).not.toThrow();
  });

  it("every signed rule_id names a real rule in the live catalog", async () => {
    const ledger = await loadLegalBasisLedger();
    const unknown = ledger.map((e) => e.rule_id).filter((id) => !ALL_RULE_IDS.has(id));
    expect(unknown, "ledger references rules that do not exist").toEqual([]);
  });

  it("every legal_basis authority pins to a DKB node or the rule's own citation", async () => {
    const ledger = await loadLegalBasisLedger();
    const dkbNodes = allDkbNodeIds();
    const dangling = ledger.flatMap((e) => danglingAuthorities(e, RULE_CITATIONS, dkbNodes));
    expect(dangling, "legal_basis cites nothing the engine carries").toEqual([]);
  });

  it("accepts a rule's own citation id, and refuses another rule's", () => {
    const v5 = V5_RULES.find(
      (r) => r.dkb_citations.length > 0 && !allDkbNodeIds().has(r.dkb_citations[0]!),
    )!;
    const other = V4_RULES.find(
      (r) => r.dkb_citations[0] && r.dkb_citations[0] !== v5.dkb_citations[0],
    )!;
    expect(ALL_RULE_IDS.has(v5.id)).toBe(true);
    const signed = (node: string): LegalBasisLedger[number] =>
      LegalBasisEntrySchema.parse({
        rule_id: v5.id,
        claim: v5.description,
        legal_basis: [{ authority: "Source as cited", dkb_node: node }],
        review: {
          reviewer: "att-000",
          credential: "JD, licensed (number on file)",
          date: "2026-12-13",
          verdict: "sound",
          tier: "established",
        },
      });
    const dkbNodes = allDkbNodeIds();
    expect(danglingAuthorities(signed(v5.dkb_citations[0]!), RULE_CITATIONS, dkbNodes)).toEqual([]);
    expect(danglingAuthorities(signed(other.dkb_citations[0]!), RULE_CITATIONS, dkbNodes)).toEqual([
      `${v5.id} → ${other.dkb_citations[0]}`,
    ]);
    expect(danglingAuthorities(signed("no-such-node"), RULE_CITATIONS, dkbNodes)).toHaveLength(1);
  });

  it("every Rule.tier set inline is backed by a matching signed ledger entry", async () => {
    const ledger = await loadLegalBasisLedger();
    const byRule = indexLedger(ledger);
    const violations: string[] = [];
    for (const rule of SINGLE_DOC_RULES) {
      const inlineTier = (rule as { tier?: RuleTier }).tier;
      if (inlineTier === undefined) continue; // unsigned rule — fine, field omitted
      const expected = tierForRule(byRule, rule.id);
      if (expected !== inlineTier) {
        violations.push(
          `${rule.id}: inline tier "${inlineTier}" but ledger derives "${expected ?? "none"}"`,
        );
      }
    }
    expect(
      violations,
      "a Rule.tier must never be author-asserted — every inline tier needs a signed ledger entry",
    ).toEqual([]);
  });

  it("reports honest coverage (signed of total) without fabricating verdicts", async () => {
    const ledger = await loadLegalBasisLedger();
    const coverage = ledgerCoverage(ledger, ALL_RULE_IDS.size);
    expect(coverage.total_rules).toBe(ALL_RULE_IDS.size);
    expect(coverage.signed).toBe(ledger.length);
    expect(coverage.signed).toBeLessThanOrEqual(coverage.total_rules);
    // Until attorney review (Steps 76/77) lands, the ledger is honestly empty.
    // This assertion documents the current state; when the first real entry is
    // signed, update it to the new count in the same commit as the sign-off.
    expect(coverage.signed).toBe(0);
  });
});
