import type { Rule, RuleContext, Finding } from "../../finding.js";
import { DEFINITION_VERB } from "../../../extract/definition-lead.js";
import { emit, firstParagraphMatch, isPresenceDisclaimed, matchedSentence } from "../_helpers.js";
import { forEachParagraph } from "../../../extract/walk.js";

/**
 * OBLI-008 — Efforts-standard used without definition (info,
 * obligations).
 *
 * "Best efforts," "reasonable efforts," and "commercially reasonable
 * efforts" carry meaningfully different obligation strengths in
 * commercial drafting — and the case law on each is materially
 * different. *Bloor v. Falstaff* (2d Cir. 1979) treated "best
 * efforts" as the most demanding; *Bloor* progeny generally hold
 * "commercially reasonable efforts" as the middle term and
 * "reasonable efforts" the weakest. Without an explicit definition,
 * the parties can disagree about which standard applies and what
 * conduct satisfies it.
 *
 * The rule fires when one or more efforts-standard phrases appear
 * and the document does not contain a definition (`"best efforts"
 * means …`) for any of them.
 */
export const rule: Rule = {
  id: "OBLI-008",
  version: "1.5.0",
  name: "Efforts standard undefined",
  category: "obligations",
  default_severity: "info",
  description:
    "Surfaces uses of best / reasonable / commercially reasonable efforts that lack an explicit definition in the document.",
  dkb_citations: [],
  check(ctx: RuleContext): Finding | null {
    const hit = firstParagraphMatch(
      ctx,
      // The British "best endeavours" (also "endeavors") carries the identical
      // ambiguity and appears verbatim on English-law templates, and the middle
      // standard is written in either order — "commercially reasonable efforts"
      // and "reasonable commercial efforts". All were missed. Every standard
      // takes either noun: "reasonable endeavours" and "reasonable best
      // endeavours" were read as no standard at all, or as "best endeavours".
      /\b(best\s+(?:efforts|endeavou?rs)|reasonable\s+(?:best\s+)?(?:efforts|endeavou?rs)|reasonable\s+commercial\s+(?:efforts|endeavou?rs)|commercially\s+reasonable\s+(?:efforts|endeavou?rs)|good\s+faith\s+(?:efforts|endeavou?rs)|diligent\s+(?:efforts|endeavou?rs))\b/i,
    );
    if (!hit) return null;
    if (isPresenceDisclaimed(hit.text, hit.match.index)) return null;
    const phrase = hit.match[1] ?? hit.match[0];

    // Check the document for a definition of the matched phrase. Contracts
    // introduce a defined term in several standard ways — not only "means" /
    // "shall mean" / "is defined as", but also "has the meaning" / "shall have
    // the meaning" (a pointer to a definition section) and "refers to". The
    // narrower list falsely flagged "Best Efforts has the meaning set forth in
    // Section 1.1" as undefined.
    let defined = false;
    const defPattern = new RegExp(
      `["“”'’]?${phrase}["“”'’]?\\s+(?:${DEFINITION_VERB}|(?:(?:shall|will|must)\\s+have|has|have)\\s+the\\s+meaning)\\b`,
      "i",
    );
    forEachParagraph(ctx.tree, (p) => {
      if (defPattern.test(p.text)) defined = true;
    });
    if (defined) return null;

    return emit(ctx, rule, {
      title: `Efforts standard "${phrase}" undefined`,
      description: `The contract uses "${phrase}" without defining it.`,
      excerpt: matchedSentence(hit.text, hit.match),
      explanation:
        "Bloor v. Falstaff (2d Cir. 1979) construed one 'best efforts' clause and set no hierarchy; courts have often treated efforts standards as largely interchangeable (e.g., Williams Cos. v. Energy Transfer Equity (Del. 2017)). Without a definition, the standard a court applies is uncertain.",
      recommendation: `Either delete the qualifier (let the obligation be absolute) or add an explicit definition of "${phrase}" — typically a list of required actions ("including obtaining all consents, devoting professional staff, and absorbing reasonable costs") plus carve-outs ("but not requiring litigation, financial harm, etc.").`,
      position: hit.position,
    });
  },
};
