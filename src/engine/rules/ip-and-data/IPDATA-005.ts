import type { Rule, RuleContext, Finding } from "../../finding.js";
import {
  allMatches,
  emit,
  firstParagraphMatch,
  hitExcerpt,
  isNonOperative,
  topPosition,
} from "../_helpers.js";

/** "contains no", "does not contain any", "will not include" — immediately before the mention. */
const DENIES_CONTAINING =
  /\b(?:contains?\s+no|(?:does|do|will|shall|must)\s+not\s+(?:contain|include|involve)(?:\s+any)?)\s+$/i;

/** IPDATA-005 — GDPR / CCPA / HIPAA reference (info). */
export const rule: Rule = {
  id: "IPDATA-005",
  version: "1.10.0",
  // The regime is as often cited by its NUMBER as by its acronym — a European
  // distribution agreement writes "shall comply with EU Regulation 2016/679"
  // and never says "GDPR" — so a contract that names the governing regime
  // precisely was reported as citing none.
  // 1.10.0 — and it is as often named by its own DOCUMENT TYPES, the way a
  // Notice of Privacy Practices names HIPAA by its terms of art. A Data
  // Protection Impact Assessment (Art. 35), a Record of Processing Activities
  // (Art. 30), and a Data Protection Officer (Arts. 37–39) are GDPR-exclusive
  // and each names the regime; a DPIA that spoke that vocabulary but never
  // wrote "GDPR" was told it cites no data regime.
  name: "Data regime reference (GDPR / CCPA / HIPAA)",
  category: "ip-and-data",
  default_severity: "info",
  description:
    "Flags data-heavy contracts that lack references to the applicable data-protection regime.",
  dkb_citations: ["stat-gdpr-art-28", "stat-ccpa-1798-140", "stat-45-cfr-164-504"],
  check(ctx: RuleContext): Finding | null {
    // A mention the document DENIES is not personal data in the contract: a
    // weather-data license that says "The Licensed Data contains no personal
    // information" was told it should cite GDPR, CCPA or HIPAA. Only a denial
    // that the data CONTAINS it — not the general absence test, which reads a
    // prohibition ("Vendor is not permitted to sell personal data") as a
    // denial, when a prohibition on handling personal data is the surest sign
    // that there is some.
    const personalData = allMatches(
      ctx,
      /\bpersonal\s+(?:data|information)\b|\bprotected\s+health\s+information\b|\bPHI\b/i,
    ).find(
      (h) =>
        !isNonOperative(h.text) &&
        !DENIES_CONTAINING.test(
          h.text.slice(Math.max(0, (h.match.index ?? 0) - 60), h.match.index),
        ),
    );
    if (!personalData) return null;
    if (
      firstParagraphMatch(
        ctx,
        // The regime list must track the current landscape: CPRA is now the
        // operative California law, and a Data Processing Agreement / the
        // Standard Contractual Clauses are themselves the governing instrument
        // (as a BAA is for HIPAA). LGPD / PIPEDA / PIPL cover non-US personal
        // data. "SCCs" (plural / spelled) is used, not the bare "SCC", which
        // also abbreviates the Stockholm Chamber of Commerce. Because this is an
        // ABSENCE detector, a regime it does not recognize is a FALSE POSITIVE
        // ("regime missing" over a contract that names one) — so the US sector
        // laws (GLBA, FERPA, COPPA), the leading state comprehensive laws
        // (VCDPA, Colorado Privacy Act), and the current EU→US transfer
        // instruments (Data Privacy Framework, Privacy Shield) are recognized.
        // All are unambiguous data-protection references (unlike a bare "CPA").
        // The other national comprehensive laws are named the same way: an
        // Australian services agreement that binds the supplier to "the
        // Privacy Act 1988 (Cth) and the Australian Privacy Principles" was
        // told it cites no data regime. New Zealand (Privacy Act 2020), Canada
        // (PIPEDA spelled out), South Africa (POPIA), Singapore and Malaysia
        // (PDPA), Japan (APPI), India (DPDP Act) and China (PIPL spelled out)
        // join for the same reason.
        // HIPAA is the one regime a document routinely names in FULL — an
        // estate instrument authorizing a successor trustee to receive medical
        // records writes "the Health Insurance Portability and Accountability
        // Act of 1996 and 45 C.F.R. Parts 160 and 164" and never the acronym.
        // The regulation citation is written the same way: as a Part range,
        // not as a bare "45 C.F.R. 164".
        //
        // A NOTICE OF PRIVACY PRACTICES names neither. It is the instrument
        // 45 C.F.R. § 164.520 requires, written for patients, and it speaks
        // HIPAA's regulatory vocabulary throughout — "designated record set",
        // "unsecured protected health information", "psychotherapy notes" —
        // without ever using the acronym or the Act's name. Each of those is a
        // term of art with no other home, so each names the regime. So is the
        // redisclosure warning 45 C.F.R. § 164.508(c)(2)(iii) requires an
        // authorization to carry: "may then no longer be protected by the
        // federal privacy regulations".
        /\b(?:GDPR|General\s+Data\s+Protection\s+Regulation|CCPA|California\s+Consumer\s+Privacy\s+Act|CPRA|California\s+Privacy\s+Rights\s+Act|HIPAA|Health\s+Insurance\s+Portability\s+and\s+Accountability\s+Act|Business\s+Associate\s+Agreement|BAA|Covered\s+Entit(?:y|ies)|45\s*C\.?\s*F\.?\s*R\.?(?:\s|§|\.|,|\d|Parts?|and|to|–|-){0,30}16[04]\b|GLBA|Gramm[- ]Leach[- ]Bliley|FERPA|COPPA|Children['’]?s?\s+Online\s+Privacy\s+Protection\s+Act|VCDPA|Virginia\s+Consumer\s+Data\s+Protection\s+Act|Colorado\s+Privacy\s+Act|Data\s+Privacy\s+Framework|Privacy\s+Shield|LGPD|PIPEDA|PIPL|Data\s+Processing\s+(?:Agreement|Addendum)|Standard\s+Contractual\s+Clauses|SCCs|Regulation\s*\(?:EU\s*\)?\s*2016\/679|EU\s+Regulation\s+2016\/679|Directive\s+2002\/58|e[- ]?Privacy\s+Directive|UK\s+GDPR|Data\s+Protection\s+Act\s+2018|Notice\s+of\s+Privacy\s+Practices|designated\s+record\s+set|unsecured\s+protected\s+health\s+information|psychotherapy\s+notes|federal\s+privacy\s+(?:regulations?|rules?)|Privacy\s+Act\s+1988|Australian\s+Privacy\s+Principles|Privacy\s+Act\s+2020|Personal\s+Information\s+Protection\s+and\s+Electronic\s+Documents\s+Act|POPIA|Protection\s+of\s+Personal\s+Information\s+Act|PDPA|Personal\s+Data\s+Protection\s+Act|APPI|Act\s+on\s+the\s+Protection\s+of\s+Personal\s+Information|Digital\s+Personal\s+Data\s+Protection\s+Act|Personal\s+Information\s+Protection\s+Law|data\s+protection\s+impact\s+assessment|record\s+of\s+processing\s+activities|data\s+protection\s+officer)\b/i,
      )
    )
      return null;
    return emit(ctx, rule, {
      title: "Data-regime references missing",
      description: "Contract references personal data but does not cite GDPR / CCPA / HIPAA.",
      excerpt: hitExcerpt(personalData, 240),
      explanation:
        "When a contract touches personal data, citing the governing regime (GDPR Art. 28, CCPA, HIPAA 45 CFR 164.504) makes obligations explicit and discoverable.",
      recommendation:
        "Name the data-protection regime that governs the personal data (for example the GDPR, the CCPA, or HIPAA), or attach the data-processing terms that do.",
      position: personalData.position ?? topPosition(ctx),
    });
  },
};
