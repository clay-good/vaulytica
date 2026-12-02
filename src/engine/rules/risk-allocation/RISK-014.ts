import type { Rule, RuleContext, Finding } from "../../finding.js";
import { emit, firstParagraphMatch, matchedSentence } from "../_helpers.js";
import { PERIOD_COUNT } from "../../../extract/counts.js";
import { ABBREV_BEFORE_NUMBER } from "../../../extract/walk.js";
import { truncateQuote } from "../../text.js";

/**
 * A same-sentence span (`[^.;\n]`) that still steps over a period that is a
 * decimal or an abbreviation before a number, so "Sec. 5" / "$3.00" does not
 * read as a sentence end. Built from the shared ABBREV_BEFORE_NUMBER list.
 */
const ABBREV_SPAN = String.raw`(?:[^.;\n]|\.(?=\d)|(?<=\b(?:${ABBREV_BEFORE_NUMBER})\b)\.(?=\s+\d))`;

/** RISK-014 — Confidentiality term length (info). */
export const rule: Rule = {
  id: "RISK-014",
  version: "1.1.0",
  name: "Confidentiality term length",
  category: "risk-allocation",
  default_severity: "info",
  description: "Surfaces the post-termination confidentiality term length.",
  dkb_citations: [],
  check(ctx: RuleContext): Finding | null {
    const hit = firstParagraphMatch(
      ctx,
      // `[^.;\n]` so the survival term is tied to confidentiality in ONE
      // sentence — otherwise an unrelated survival clause in a later sentence
      // (e.g. indemnification surviving for 10 years) was reported as the
      // confidentiality term length. The anchor is `confidential(?:ity)?` (not
      // just the noun "confidentiality") and the duration verb includes "remain
      // confidential" / "(be) kept | held | maintained confidential" — the
      // dominant "Confidential Information shall remain confidential for five
      // (5) years" phrasing, which the survive/continue/remain-in-effect-only
      // list missed.
      //
      // The same-sentence span crosses a period that is a decimal or an
      // abbreviated cross-reference before a number ("the obligations in Sec. 5
      // survive for three (3) years"), rather than reading it as a sentence
      // boundary — the FIN-005 / ratification idiom, built on the shared
      // ABBREV_BEFORE_NUMBER list so the two windows cannot drift from it.
      new RegExp(
        String.raw`\bconfidential(?:ity)?${ABBREV_SPAN}{0,200}?(?:survive|continue|remain\s+in\s+effect|remain\s+confidential|(?:be\s+)?(?:kept|held|maintained)\s+(?:strictly\s+)?(?:in\s+)?confiden\w*)${ABBREV_SPAN}{0,40}?(?:for|until)\s+(?:a\s+period\s+of\s+)?(${PERIOD_COUNT})\s+(year|years|month|months)`,
        "i",
      ),
    );
    if (!hit) return null;
    return emit(ctx, rule, {
      title: "Confidentiality term length stated",
      description: matchedSentence(hit.text, hit.match),
      excerpt: truncateQuote(hit.text, 240),
      explanation:
        "Typical post-termination confidentiality terms run 3–5 years for general information, with a perpetual duty for trade secrets. Verify the term matches the sensitivity of the information.",
      position: hit.position,
    });
  },
};
