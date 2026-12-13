import type { Rule, RuleContext, Finding } from "../../finding.js";
import { allMatches, emit, expandSurvivalSectionRefs, hitExcerpt } from "../_helpers.js";
import type { ParagraphHit } from "../_helpers.js";
import { forEachParagraph, forEachSection } from "../../../extract/walk.js";
import { isLegendLine } from "../../../extract/legends.js";

const EXPECTED = [
  ["confidentiality", /confidential/i],
  ["indemnity", /indemnif/i],
  // A payment obligation, at a word start — "copayments" in a provider's
  // member-billing clause is not one — but a grant's "REPAYMENT" clause and a
  // royalty audit's "pay … the underpayment" are, and a survival list that
  // carries them carries a payment obligation. Not the bare verb: "no amount
  // advanced is REPAYABLE except out of Proceeds" disclaims one.
  ["payment", /\b(?:(?:re|under|over)?payments?|fees?\s+accrued)/i],
  ["governing law", /governing\s+law|governed\s+by\s+the\s+laws?\b/i],
] as const;

/**
 * The survival sentence this document states, and the typical categories it
 * leaves out — TEMP-007's whole test, factored out so TEMP-006 can defer to it
 * on the same computation rather than on a second guess at it.
 *
 * Returns `null` when there is no survival clause to audit; `missing` is empty
 * when the clause covers every category the document actually has.
 */
export function survivalListGaps(
  ctx: RuleContext,
): { survival: ParagraphHit; missing: string[] } | null {
  // Survival can be distributed across clauses, and a numbered list
  // ("Sections 2, 5, 7, and 9 survive") incorporates those sections
  // wholesale — check the categories against every survival sentence plus
  // the sections a numbered list names, not just the first sentence.
  const survivals = allMatches(
    ctx,
    /\b(?:survive|survives|surviving)\b[\s\S]{0,400}\btermination\b/i,
  );
  const survival = survivals[0];
  if (!survival) return null;
  // A survival clause that carries ANOTHER instrument's obligations past
  // termination ("obligations under the Restrictive Covenant Agreement …
  // are incorporated by reference and survive termination in accordance
  // with their terms") is not this document's survival LIST — auditing it
  // for confidentiality/indemnity/payment/governing-law categories demands
  // a list the clause never purported to state.
  if (
    survivals.every((sv) =>
      /\bincorporated\s+by\s+reference\b|\bin\s+accordance\s+with\s+(?:its|their)\s+terms\b/i.test(
        sv.text,
      ),
    )
  ) {
    return null;
  }
  const combined = expandSurvivalSectionRefs(ctx, survivals.map((s) => s.text).join("\n"));
  // An obligation the document does not HAVE cannot be missing from its
  // survival list. A charitable grant agreement with no confidentiality
  // clause and no indemnity was told its survival list omits both — a
  // defect with no answer short of adding two clauses the instrument does
  // not want. Only a category the document states somewhere is audited.
  const present = new Set<string>();
  forEachParagraph(ctx.tree, (p) => {
    // A LEGEND IS NOT AN OBLIGATION. A "CONFIDENTIAL" stamp above the title is
    // the same word this table looks for, and counting it made the document
    // "have" a confidentiality obligation — so its absence from the survival
    // list became a gap, and TEMP-006's plain "Survival clause present" was
    // replaced by TEMP-007's "may be missing categories". Six specimens, on a
    // stamp a great many executed agreements carry.
    if (isLegendLine(p.text)) return;
    for (const [name, re] of EXPECTED) if (re.test(p.text)) present.add(name);
  });
  // A HEADING says what the document has as plainly as a paragraph does.
  // "3. Fees and Payment." is the only place an enterprise SaaS agreement
  // writes the word; pasted, that line is a paragraph and the payment terms
  // counted, but as a DOCX it is a heading, the category vanished, and the
  // survival list's omission of §3 went unreported.
  forEachSection(ctx.tree, (s) => {
    for (const [name, re] of EXPECTED) if (re.test(s.heading ?? "")) present.add(name);
  });
  const missing = EXPECTED.filter(([name, re]) => present.has(name) && !re.test(combined)).map(
    ([name]) => name,
  );
  return { survival, missing };
}

/** TEMP-007 — Survival list completeness (info). */
export const rule: Rule = {
  id: "TEMP-007",
  version: "1.8.0",
  name: "Survival list completeness",
  category: "temporal",
  default_severity: "info",
  description: "Cross-checks the survival list against the typical surviving categories.",
  dkb_citations: [],
  check(ctx: RuleContext): Finding | null {
    const gaps = survivalListGaps(ctx);
    if (!gaps) return null;
    const { survival, missing } = gaps;
    if (missing.length === 0) return null;
    return emit(ctx, rule, {
      title: `Survival list may be missing categories: ${missing.join(", ")}`,
      description: `Survival clause does not appear to include: ${missing.join(", ")}.`,
      excerpt: hitExcerpt(survival, 240),
      explanation:
        "Typical surviving obligations include confidentiality, indemnity, accrued payment obligations, and governing law. Missing any of these is common and worth confirming.",
      recommendation:
        "Confirm whether each category named above is meant to survive termination, and add the ones that are to the survival clause.",
      position: survival.position,
    });
  },
};
