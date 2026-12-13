import type { Rule, RuleContext, Finding } from "../../finding.js";
import { makeFinding } from "../../finding.js";
import { noticeAddressGap } from "../../../extract/notices.js";

/**
 * STRUCT-020 — Notices sent to addresses the document does not state.
 *
 * A notices clause that sends notices "to the addresses stated beneath the
 * signatures", "on the signature page", "first written above" or "set out
 * below" delegates the address to another part of the document. When that
 * part states no address (no street address, email, post-office box, city
 * and ZIP, or filled "Address:" line), a notice given under the contract has
 * nowhere to go, and the clause that says how to give it is unperformable as
 * written.
 *
 * Internal consistency only, like STRUCT-019: the clause and the document
 * disagree. It does not say notice is legally required or what a notice must
 * contain. A clause that names its addresses itself, or points to a schedule
 * or account the document does not carry, is not checked.
 */
export const rule: Rule = {
  id: "STRUCT-020",
  version: "1.0.0",
  name: "Notices sent to addresses the document does not state",
  category: "structural",
  default_severity: "warning",
  description:
    "Where the notices clause sends notices to addresses stated elsewhere in the document (beneath the signatures, above, or below), checks that an address is stated there — internal-consistency only.",
  dkb_citations: [],

  check(ctx: RuleContext): Finding | null {
    const gap = noticeAddressGap(ctx.tree);
    if (!gap) return null;
    const where =
      gap.points_to === "the signatures"
        ? "beneath the signatures"
        : gap.points_to === "above"
          ? "above the notices clause"
          : "below the notices clause";
    return makeFinding({
      rule,
      title: "Notices go to addresses the document does not state",
      description: `The notices clause sends notices to addresses stated ${where}, but no address is stated there.`,
      excerptText: gap.sentence,
      explanation:
        "The notices clause delegates where notices go to another part of the document, and that part names no street address, email address, post-office box or filled address line. A notice of breach, termination or renewal given under the contract has no stated destination, so whether it was validly given becomes a dispute. This is an internal-consistency gap between the clause and the document; it does not assert what a notice must contain.",
      recommendation: `State each party's notice address ${where}, or name the addresses in the notices clause itself.`,
      position: {
        section_id: gap.paragraph.section.id,
        paragraph_id: gap.paragraph.paragraph.id,
        start: gap.start,
        end: gap.start + gap.sentence.length,
      },
      source_citations: [],
    });
  },
};
