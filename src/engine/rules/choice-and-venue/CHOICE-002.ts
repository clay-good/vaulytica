import type { Rule, RuleContext, Finding } from "../../finding.js";
import { emit } from "../_helpers.js";

/**
 * Recorded values that name no place. The extractor records whatever sits where
 * a jurisdiction belongs, so "TBD" keeps CHOICE-001 quiet: a clause was found.
 */
const NAMES_NO_PLACE =
  /^(?:(?:the\s+)?(?:applicable|relevant|appropriate|respective)\s+(?:jurisdictions?|states?|countr(?:y|ies))|TBD|TBA|to\s+be\s+determined|(?:State\s+of\s+)?X{1,4})$/i;

/** CHOICE-002 — Governing law unspecified or ambiguous (warning). */
export const rule: Rule = {
  id: "CHOICE-002",
  version: "1.3.0",
  name: "Governing law unspecified state",
  category: "choice-and-venue",
  default_severity: "warning",
  description: "Flags governing-law clauses where the jurisdiction is missing or ambiguous.",
  dkb_citations: [],
  check(ctx: RuleContext): Finding | null {
    const gov = ctx.extracted.jurisdictions.find((j) => j.clause_kind === "governing-law");
    if (!gov) return null;
    const raw = gov.raw_text?.trim() ?? "";
    // Read the value, not its length. Until 1.3.0 this required fewer than
    // three characters, which no placeholder has, so the rule could not fire.
    if (!NAMES_NO_PLACE.test(raw)) return null;
    return emit(ctx, rule, {
      title: "Governing-law clause does not name a specific jurisdiction",
      description: `Extracted raw: '${gov.raw_text}'.`,
      excerpt: gov.raw_text || "(empty)",
      explanation:
        "A governing-law clause that does not specify a state or country is functionally absent.",
      recommendation:
        'Name the jurisdiction: "the laws of the State of Delaware" or "the laws of England and Wales". "Applicable law" or "the laws of the parties\' respective jurisdictions" leaves the question to a conflict-of-laws analysis at the worst possible moment.',
      position: gov.position,
    });
  },
};
