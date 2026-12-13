/**
 * Draft a legal-basis ledger entry (add-attorney-review-ledger proposal: "a
 * CLI helper to draft entries").
 *
 * `npm run draft:legal -- <RULE-ID>` prints a ledger entry for one rule with
 * everything the catalog already knows filled in: the rule's description as
 * the claim to check, and one `legal_basis` row per DKB citation, carrying the
 * statute's standard citation where the node is a statute.
 *
 * A cited id the DKB does not carry is named in `notes`: the ledger check
 * rejects such an authority, and most rules cite one (1,816 of 1,945 when
 * this was written).
 *
 * The draft is deliberately NOT a valid entry. The sign-off block (reviewer,
 * credential, date, verdict, tier) is left blank, and so is any authority the
 * DKB cannot name, so `LegalBasisEntrySchema` rejects it until a reviewer
 * writes those fields. A helper that produced a valid entry would let an
 * unsigned rule into the ledger looking signed.
 *
 * Build-only, like the queue: never imported by `src/`.
 */

import { fileURLToPath } from "node:url";

import type { DKB } from "../../src/dkb/types.js";
import type { Rule } from "../../src/engine/index.js";
import { loadAccuracyDeps } from "../accuracy/pipeline.js";
import {
  indexLedger,
  loadLegalBasisLedger,
  type LegalBasisLedger,
} from "../accuracy/legal-basis.js";

/** The draft's shape: a ledger entry whose human-written fields are blank. */
export type LedgerDraft = {
  rule_id: string;
  claim: string;
  legal_basis: { authority: string; pinpoint: string; dkb_node: string }[];
  review: { reviewer: ""; credential: ""; date: ""; verdict: ""; tier: "" };
  notes: string;
};

/** Draft the entry for `ruleId`, or say why there is none to draft. */
export function draftLedgerEntry(
  ruleId: string,
  rules: readonly Rule[],
  dkb: DKB,
  ledger: LegalBasisLedger,
): { ok: true; draft: LedgerDraft } | { ok: false; error: string } {
  const rule = rules.find((r) => r.id === ruleId);
  if (!rule) return { ok: false, error: `no rule ${ruleId} in the live catalog` };
  if (indexLedger(ledger).has(ruleId)) {
    return { ok: false, error: `${ruleId} is already signed in the ledger` };
  }
  const statutes = new Map(dkb.statutes.map((s) => [s.id, s.citation]));
  const carried = new Set<string>(
    [dkb.clauses, dkb.jurisdictions, dkb.definitions, dkb.dark_patterns, dkb.statutes].flatMap(
      (nodes) => nodes.map((n) => n.id),
    ),
  );
  // Most rules cite an id derived from their citation text, not a node the
  // DKB carries, and the ledger check rejects such an authority. Say so in the
  // draft rather than let the reviewer find out from CI after signing.
  const missing = rule.dkb_citations.filter((node) => !carried.has(node));
  return {
    ok: true,
    draft: {
      rule_id: rule.id,
      claim: rule.description,
      legal_basis: rule.dkb_citations.map((node) => ({
        authority: statutes.get(node) ?? "",
        pinpoint: "",
        dkb_node: node,
      })),
      review: { reviewer: "", credential: "", date: "", verdict: "", tier: "" },
      notes:
        missing.length === 0
          ? ""
          : `Not DKB nodes: ${missing.join(", ")}. The ledger check rejects an authority whose dkb_node the DKB does not carry; add the node, or cite one it carries.`,
    },
  };
}

async function main(): Promise<void> {
  const ruleId = process.argv[2];
  if (!ruleId) {
    process.stderr.write("usage: npm run draft:legal -- <RULE-ID>\n");
    process.exitCode = 1;
    return;
  }
  const [deps, ledger] = await Promise.all([loadAccuracyDeps(), loadLegalBasisLedger()]);
  const result = draftLedgerEntry(ruleId, deps.rules, deps.dkb, ledger);
  if (!result.ok) {
    process.stderr.write(`${result.error}\n`);
    process.exitCode = 1;
    return;
  }
  process.stdout.write(JSON.stringify(result.draft, null, 2) + "\n");
}

const invokedDirectly = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];
if (invokedDirectly) {
  main().catch((err) => {
    process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
    process.exitCode = 1;
  });
}
