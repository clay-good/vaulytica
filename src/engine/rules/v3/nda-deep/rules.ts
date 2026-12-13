/**
 * NDA-deep ruleset — 25 rules (spec-v3.md §32 / Step 27).
 *
 * Covers DTSA whistleblower-immunity notice (18 U.S.C. § 1833(b)),
 * confidentiality definition completeness, term separation, return /
 * attestation, injunctive relief, permitted-use scope, governing law,
 * non-solicitation carve-outs, residuals flagging, and the mutual /
 * unilateral symmetry checks called out in §32. Every rule scopes to
 * the NDA-deep playbooks via `applies_to_playbooks`.
 */

import { DEFINITION_VERB } from "../../../../extract/definition-lead.js";
import { expressDenial, RESIDUALS_REJECTED } from "../../_helpers.js";
import type { Rule } from "../../../finding.js";
import {
  buildNdaCompoundRule,
  buildNdaLanguageRule,
  buildNdaPresenceRule,
  dtsaCite,
  genericNdaCite,
  utsaCite,
  type NdaCompoundSpec,
  type NdaLanguageSpec,
  type NdaPresenceSpec,
} from "./_helpers.js";
import { PERIOD_COUNT } from "../../../../extract/counts.js";

/**
 * A party who is a natural person — an employee, or an individual contractor
 * or consultant, the "employee" of 18 U.S.C. § 1833(b)(4). A defined party
 * role, "an individual", or an employment / consulting relationship. Deliberately
 * NOT a bare "employees, contractors and advisors": that is the
 * representatives clause of nearly every business-to-business NDA.
 */
const INDIVIDUAL_PARTY =
  /\((?:the\s+|each\s+a\s+|hereinafter\s+)?["“](?:Employee|Consultant|Contractor|Executive|Advisor|Adviser|Intern|Worker|Individual)["”]\)|\ban\s+individual\b|\b(?:employment|consulting)\s+(?:agreement|relationship|engagement)\b|\bindependent\s+contractor\b/i;

const presence = (s: NdaPresenceSpec): Rule => buildNdaPresenceRule(s);
const language = (s: NdaLanguageSpec): Rule => buildNdaLanguageRule(s);
const compound = (s: NdaCompoundSpec): Rule => buildNdaCompoundRule(s);

export const NDA_DEEP_RULES: Rule[] = [
  // ────────────────────────────────────────────────────────────────
  // DTSA notice — 18 U.S.C. § 1833(b)
  // ────────────────────────────────────────────────────────────────
  presence({
    id: "NDA-D-001",
    version: "1.2.0",
    name: "DTSA whistleblower-immunity notice present",
    description:
      "NDAs with employees, contractors, or consultants must contain the DTSA notice of immunity for confidential disclosure of trade secrets to government or in court filings.",
    citation: dtsaCite(),
    missing_title: "DTSA whistleblower-immunity notice missing",
    missing_description: "No 18 U.S.C. § 1833(b) immunity notice was detected in the agreement.",
    explanation:
      "Under 18 U.S.C. § 1833(b), an employer that does not include the immunity notice in agreements with employees, contractors, or consultants cannot recover exemplary damages or attorneys' fees in a DTSA action against that individual.",
    recommendation:
      "Add the DTSA immunity notice (or cross-reference an HR policy that contains it) covering immunity for disclosure to government officials or in a sealed court filing.",
    present_patterns: [
      /18\s*U\.?S\.?C\.?\s*§?\s*1833/i,
      /(immunity|immune)\s+from\s+liability.{0,80}(trade\s+secret|disclosure)/is,
      /defend\s+trade\s+secrets\s+act/i,
    ],
    denied_if: expressDenial(
      String.raw`(?:dtsa|defend\s+trade\s+secrets\s+act)\s+(?:whistleblower\s+)?immunity|immunity[^.]{0,30}?1833\(b\)|whistleblower\s+immunity`,
    ),
    // "NDAs with employees, contractors, or consultants" — tested now. The
    // § 1833(b)(3) notice duty runs to a contract with an "employee", which
    // (b)(4) defines to include an individual contractor or consultant. It
    // fired at CRITICAL on every business-to-business NDA in the corpus —
    // including one governed by English law — and on none with an individual.
    applicable_if: [INDIVIDUAL_PARTY],
    denied_title: "DTSA whistleblower immunity expressly denied",
    denied_description:
      "The agreement states that no DTSA immunity is provided. 18 U.S.C. \u00a7 1833(b) confers the immunity by statute, and an employer that omits the notice forfeits exemplary damages and fees.",
  }),

  compound({
    id: "NDA-D-002",
    name: "DTSA notice substantively complete",
    description:
      "The DTSA notice must cover (a) immunity, (b) disclosure to a government official or attorney, and (c) sealed court filing — all three elements per § 1833(b).",
    citation: dtsaCite(),
    // The clause being judged: the DTSA notice itself. These are NDA-D-001's
    // own presence signals. A bare "trade secret" is deliberately NOT one of
    // them — an NDA names trade secrets in its perpetuity carve-out too, and
    // anchoring there would accuse a compliant agreement.
    // The last alternative catches a notice that PARAPHRASES § 1833(b) without
    // citing it, naming the Act, or using the word "immunity" — which is
    // ordinary drafting, and which the narrower anchor missed entirely,
    // silently. It requires trade-secret context within the same sentence so an
    // ordinary "shall not be held liable" limitation clause is not anchored:
    // that clause would otherwise become the best candidate in a document with
    // no notice at all and be reported as an incomplete one.
    anchor:
      /18\s*U\.?S\.?C\.?\s*§?\s*1833|defend\s+trade\s+secrets\s+act|(?:immunity|immune)\s+from\s+liability|not\s+be\s+held\s+(?:criminally\s+or\s+civilly\s+)?liable[^.]{0,160}trade\s+secret/i,
    required_patterns: [
      /(immunity|not\s+be\s+held\s+(criminally\s+or\s+civilly\s+)?liable)/i,
      /(government\s+official|federal,\s+state|attorney|law\s+enforcement)/i,
      /(under\s+seal|sealed\s+filing|sealed\s+court|sealed\s+complaint)/i,
    ],
    min_match: 3,
    missing_title: "DTSA notice is incomplete",
    missing_description:
      "A DTSA-style notice was detected but does not include all three required components (immunity, government / attorney disclosure, and sealed-filing carve-out).",
    explanation:
      "Without the full statutory recital, the employer loses the exemplary damages and attorneys' fees remedy under 18 U.S.C. § 1833(b)(3)(C). Vaulytica looks for: immunity language, a government-official-or-attorney prong, and a sealed-court-filing prong.",
    recommendation:
      "Use the full 18 U.S.C. § 1833(b)(3) statutory notice text verbatim, or paraphrase including all three elements explicitly.",
    default_severity: "critical",
  }),

  // ────────────────────────────────────────────────────────────────
  // Confidentiality term and term separation — §32
  // ────────────────────────────────────────────────────────────────
  presence({
    id: "NDA-D-003",
    version: "1.2.0",
    name: "Confidentiality term clause present",
    description:
      "NDA must state how long confidentiality obligations endure — either a definite term, perpetual for trade secrets, or both.",
    citation: utsaCite(),
    missing_title: "Confidentiality term clause missing",
    missing_description:
      "No clause was found defining the duration of confidentiality obligations.",
    explanation:
      "The Uniform Trade Secrets Act does not itself require a term, but courts in some states have declined to enforce a perpetual confidentiality obligation over information that is not a trade secret, and a silent agreement leaves the duration to argument. A stated term — with a longer or perpetual term for trade secrets — is standard practice.",
    recommendation:
      "Add a clause stating either a definite term (e.g., 5 years from disclosure) or, preferably, a definite term for confidential information plus a perpetual term for trade secrets.",
    present_patterns: [
      /\b(\d{1,2}|two|three|four|five|seven|ten)\s*\(?\d?\)?\s*years?\b.{0,80}(confidential|disclos)/is,
      /(confidential|disclos).{0,80}\b(\d{1,2}|two|three|four|five|seven|ten)\s*\(?\d?\)?\s*years?\b/is,
      new RegExp(String.raw`period\s+of\s+${PERIOD_COUNT}\s*years`, "i"),
      // The term stated by CROSS-REFERENCE, as an English NDA writes it: "the
      // obligations in clauses 2 to 4 continue for five years after it ends".
      // Nothing within 80 characters says "confidential", and a clean mutual
      // NDA was told at `critical` that it never says how long they last.
      new RegExp(
        String.raw`\bobligations?\b[^.]{0,80}?\b(?:continue|survive|remain\s+in\s+(?:force|effect)|last|endure)\s+for\s+(?:a\s+(?:period|term)\s+of\s+)?${PERIOD_COUNT}\s*(?:\(\d+\)\s*)?years?\b`,
        "i",
      ),
    ],
  }),

  presence({
    id: "NDA-D-004",
    version: "1.1.0",
    name: "Trade-secret perpetual carve-out present",
    description:
      "Best practice: trade-secret obligations should continue for as long as the information qualifies as a trade secret, not be cut off by a fixed term.",
    citation: utsaCite(),
    missing_title: "Trade-secret perpetual carve-out missing",
    missing_description:
      "No clause was found extending the confidentiality obligation for trade secrets beyond the fixed term.",
    explanation:
      "Some courts treat a fixed confidentiality term as evidence that the owner stopped taking reasonable secrecy measures after it expired, which can defeat trade-secret status; the risk is real but not automatic.",
    recommendation:
      "Add: 'With respect to trade secrets, the obligations of confidentiality shall continue for as long as the information qualifies as a trade secret under applicable law.'",
    // The carve-out is usually written as a TAIL on the term sentence, and the
    // adverb an NDA reaches for is "indefinitely": "Recipient's obligations
    // continue for three (3) years from disclosure, and indefinitely for any
    // trade secret." Neither branch read the adverb, and neither read the
    // carve-out stated BEFORE the noun in that compact form.
    present_patterns: [
      /trade\s+secret.{0,120}(as\s+long\s+as|so\s+long\s+as|in\s+perpetuity|perpetual|qualifies\s+as|indefinitely|without\s+(?:limit|expir))/is,
      /(perpetual|in\s+perpetuity|indefinitely).{0,80}trade\s+secret/is,
    ],
    default_severity: "warning",
  }),

  presence({
    id: "NDA-D-005",
    version: "1.1.0",
    name: "Confidential Information defined",
    description: "NDA must define 'Confidential Information' (or equivalent capitalized term).",
    citation: genericNdaCite(),
    missing_title: "Definition of Confidential Information missing",
    missing_description: "No defined-term definition for 'Confidential Information' was detected.",
    explanation:
      "Without an explicit definition, the scope of the obligation is ambiguous and may be construed narrowly against the disclosing party.",
    recommendation:
      "Add a 'Definitions' section defining 'Confidential Information' (or 'Proprietary Information') with the scope of marked, oral, and observable information.",
    present_patterns: [
      new RegExp(
        String.raw`confidential\s+information["”’']?\s*(?:${DEFINITION_VERB}|(?:shall|will|must)\s+have)`,
        "i",
      ),
      /["“]?confidential\s+information["”]?\s+is\s+defined/i,
      new RegExp(
        String.raw`proprietary\s+information["”’']?\s*(?:${DEFINITION_VERB}|(?:shall|will|must)\s+have)`,
        "i",
      ),
    ],
  }),

  presence({
    id: "NDA-D-006",
    version: "1.1.0",
    name: "Exclusion: publicly available information",
    description:
      "The Confidential Information definition should exclude information that is or becomes publicly available through no breach.",
    citation: genericNdaCite(),
    missing_title: "'Publicly available' exclusion missing",
    missing_description:
      "Confidential-Information definition lacks the standard 'publicly available' exclusion.",
    explanation:
      "All four standard NDA exclusions (public domain, prior knowledge, third-party-lawfully, independently developed) should appear. The 'publicly available' exclusion is the most common.",
    recommendation:
      "Add: 'Confidential Information does not include information that is or becomes generally available to the public other than as a result of a breach of this Agreement.'",
    present_patterns: [
      /(publicly|generally)\s+(available|known)/i,
      /(public\s+domain|in\s+the\s+public)/i,
      // The same exclusion is drafted "becomes public knowledge", "is available
      // to the public", "enters the public domain", or "is or becomes public
      // [other than through a breach]" — all standard, none matched by the two
      // patterns above, so a compliant NDA drafted that way was falsely flagged.
      /public\s+knowledge|available\s+to\s+the\s+public|enters?\s+the\s+public\s+domain|(?:is\s+or\s+)?becomes?\s+public\b/i,
    ],
  }),

  presence({
    id: "NDA-D-007",
    version: "1.2.0",
    name: "Exclusion: previously known to the recipient",
    description:
      "Confidential Information should exclude information already known to the receiving party prior to disclosure.",
    citation: genericNdaCite(),
    missing_title: "'Already known' exclusion missing",
    missing_description:
      "Confidential-Information definition lacks an exclusion for information previously known to the receiving party.",
    explanation:
      "Without a 'previously known' carve-out, the receiver risks breaching the NDA by using information they already possessed.",
    recommendation:
      "Add: 'Confidential Information does not include information already known to Receiving Party prior to disclosure, as evidenced by its written records.'",
    present_patterns: [
      // "BEFORE disclosure" is the English form of "prior to disclosure", and
      // an English NDA writes the exclusion as availability rather than
      // knowledge: "was available to the receiving party on a non-confidential
      // basis BEFORE DISCLOSURE".
      /(already\s+known|prior\s+to\s+disclos|before\s+disclos|previously\s+known|in\s+the\s+possession\s+of)/i,
      // "(rightfully) known to the Receiving Party before disclosure" — the
      // "known … before disclosure" order with "before" (not "prior to") is as
      // common as the forms above and was missed.
      // The window is 80 chars and stops at a SEMICOLON as well as a period.
      // The standard exclusion reads "was rightfully known to the Receiving
      // Party without restriction before disclosure" — 42 characters between
      // "known" and "before", two past the old cap, on the commonest wording
      // there is. The semicolon bound is what keeps the widened window from
      // pairing one lettered carve-out's "known" with the next one's "prior to
      // disclosure".
      /\bknown\b[^.;]{0,80}?\b(?:before|prior\s+to)\s+(?:its\s+|the\s+|such\s+)?disclos/i,
      // The carve-out is also framed on POSSESSION rather than knowledge —
      // "rightfully in its possession before disclosure" — with a possessive
      // ("its"/"the Receiving Party's") the "in the possession OF" pattern above
      // does not reach.
      /\bpossession\b[^.;]{0,80}?\b(?:before|prior\s+to)\s+(?:its\s+|the\s+|such\s+)?disclos/i,
    ],
  }),

  presence({
    id: "NDA-D-008",
    version: "1.1.0",
    name: "Exclusion: third party lawfully obtained",
    description:
      "Confidential Information should exclude information lawfully received from a third party without breach.",
    citation: genericNdaCite(),
    missing_title: "'Third party lawfully obtained' exclusion missing",
    missing_description:
      "Confidential-Information definition lacks a 'lawfully obtained from a third party' carve-out.",
    explanation:
      "Without this exclusion the receiver could be in breach for using identical information obtained legitimately from another source.",
    recommendation:
      "Add: 'Confidential Information does not include information received from a third party not under an obligation of confidentiality to Disclosing Party.'",
    present_patterns: [
      // English drafting says "a PERSON who is not under a confidentiality
      // obligation" where American drafting says "a third party". The noun is
      // bounded to the relative-clause forms so a bare "person" in prose
      // cannot trip it.
      /(third\s+part(?:y|ies)|(?:a|another|any)\s+person\s+who|persons?\s+who\s+(?:is|are)\s+not).{0,80}(without\s+(breach|restriction)|lawfully|not\s+(under|subject\s+to))/is,
      // The carve-out uses many receipt verbs and either "from a third party" or
      // "... to the Receiving Party BY a third party". The original verb list
      // (received/obtained) and required "from a" article missed disclosed /
      // provided / furnished / made-available and the "by a third party" order —
      // so a compliant NDA drafted that way was falsely flagged missing. The
      // direction is receipt (from/by a third party), not onward disclosure (TO a
      // third party), which stays unmatched.
      /(?:received|obtained|acquired|disclosed|provided|furnished|made\s+available)\b[^.]{0,40}?\b(?:from|by)\s+(?:a\s+)?third\s+party/i,
      // "lawfully obtained from a source other than the Disclosing Party" states
      // the same exclusion without the literal words "third party".
      /(?:source|party)\s+other\s+than\s+(?:the\s+)?disclos\w+/i,
    ],
  }),

  presence({
    id: "NDA-D-009",
    version: "1.2.0",
    name: "Exclusion: independently developed",
    description:
      "Confidential Information should exclude information independently developed by the receiver without reference to the Confidential Information.",
    citation: genericNdaCite(),
    missing_title: "'Independently developed' exclusion missing",
    missing_description:
      "Confidential-Information definition lacks an 'independently developed' carve-out.",
    explanation:
      "Without this exclusion, ordinary R&D by the receiver may incidentally be captured. Common Paper, ACC, and ABA practice notes all include this carve-out.",
    recommendation:
      "Add: 'Confidential Information does not include information independently developed by Receiving Party without use of or reference to Disclosing Party's Confidential Information.'",
    present_patterns: [
      // Every tense of the verb, not only the past participle. The exclusion is
      // as often drafted as a RELATIVE CLAUSE in the present — "information
      // that … the Receiving Party independently DEVELOPS without use of or
      // reference to the Disclosing Party's Confidential Information" — and the
      // participle-only list missed it, so a complete mutual NDA was told at
      // CRITICAL that it has no independent-development carve-out.
      /independently\s+(?:develop(?:s|ed|ing)?|deriv(?:e|es|ed|ing)|creat(?:e|es|ed|ing))\b/i,
      // The NOUN form "the result of independent DEVELOPMENT / derivation /
      // creation" carries the same carve-out and was missed by the adverb-verb
      // pattern above.
      /independent\s+(?:development|derivation|creation)/i,
      // "without use of OR REFERENCE TO the Confidential Information" states
      // both alternatives; the two-branch pattern read either one alone, and the
      // conjoined form — the commonest of the three — matched neither.
      /without\s+(?:use\s+of|reference\s+to)(?:\s+or\s+(?:use\s+of|reference\s+to))?\s+[^.]{0,40}?confidential/i,
    ],
  }),

  language({
    id: "NDA-D-010",
    version: "1.1.0",
    name: "Residuals clause flagged for awareness",
    description:
      "Residuals clauses permit the receiver to use general knowledge retained in memory. Not inherently wrong but consequential for the discloser.",
    citation: genericNdaCite(),
    bad_title: "Residuals clause present — review for the discloser's position",
    bad_description:
      "A 'residuals' clause was detected. Such clauses allow the receiver's personnel to use general knowledge retained in unaided memory.",
    explanation:
      "Residuals clauses are a known carve-out that materially weakens NDA protection for the disclosing party. Vaulytica flags presence so the discloser can make a deliberate choice; it does not assert wrongness.",
    recommendation:
      "If you are the disclosing party, consider deleting the residuals clause or narrowing it to non-trade-secret information explicitly.",
    bad_patterns: [/\bresiduals?\b/i, /(retained\s+in.{0,40}(unaided\s+)?memory)/is],
    // A clause that REJECTS residuals is the discloser-favourable drafting this
    // rule exists to ask for, and it names the same word. "Nothing in this
    // Agreement grants the Receiving Party any right to use the unaided memory
    // of its personnel …; the parties expressly reject any residuals right" was
    // reported as "Residuals clause present — review for the discloser's
    // position", with a recommendation to delete the clause that protects them.
    // The patterns live in `_helpers.ts` because OBLI-009 detects the same
    // clause and needs the same guard; `shared-vocabulary.test.ts` keeps a
    // second copy from being written.
    exclude_if: [...RESIDUALS_REJECTED],
    default_severity: "info",
  }),

  language({
    id: "NDA-D-011",
    version: "1.2.0",
    name: "Permitted-use scope is too broad",
    description:
      "Permitted use of Confidential Information should be limited to the specific Purpose; 'any business purpose' is overbroad.",
    citation: genericNdaCite(),
    bad_title: "Permitted-use scope is overbroad",
    bad_description:
      "The agreement permits use of Confidential Information for 'any business purpose' or similarly unbounded scope.",
    explanation:
      "A best-practice NDA limits use to a defined Purpose (e.g., 'to evaluate a potential business relationship'). 'Any business purpose' effectively allows the receiver to use the information for unrelated revenue lines.",
    recommendation:
      "Restate the permitted use as: 'solely for the Purpose described in Section [X], and for no other purpose.'",
    bad_patterns: [
      /(for\s+any\s+(business\s+)?purpose|any\s+lawful\s+purpose)/i,
      /(unrestricted\s+use|any\s+use)\s+of\s+(the\s+)?confidential/is,
      // v1.1.0 missed the "use the Confidential Information WITHOUT RESTRICTION"
      // grant — an equally unbounded permitted-use scope. Tie it to the
      // confidential-information object so the ubiquitous "including without
      // limitation" boilerplate is not swept in.
      /(?:use|utili[sz]\w*|exploit)[^.]{0,50}confidential[^.]{0,50}without\s+(?:any\s+)?restriction/is,
    ],
    // "for any purpose OTHER THAN the Purpose" is the narrow best-practice
    // framing NDA-D-012 checks for — the exact opposite of the unbounded grant
    // this rule targets. The "any use" bad_pattern also matched its own
    // inverse: the RESTRICTIVE "shall NOT make any use of the Confidential
    // Information other than / except for the Purpose" (a compliant clause).
    // Guard it two ways — a restrictive verb after the negation ("not make /
    // have / put any use"), and an "any use of confidential … [limiter]" form —
    // so a genuinely permissive grant ("does not restrict any use", "may make
    // any use … for any purpose") still fires.
    exclude_if: [
      /\bpurpose\s+other\s+than\b/i,
      /\bnot\s+(?:to\s+)?(?:make|have|put)\s+any\s+use\b/i,
      /\bany\s+use\s+of\s+(?:the\s+)?confidential[^.]{0,40}\b(?:other\s+than|solely|only\s+for|except|limited\s+to)\b/i,
    ],
  }),

  presence({
    id: "NDA-D-012",
    name: "Permitted-use 'to evaluate the Purpose' framing present",
    description:
      "Best practice: a narrow 'to evaluate the Purpose' (or equivalent) framing of permitted use.",
    citation: genericNdaCite(),
    missing_title: "Narrow 'to evaluate the Purpose' framing missing",
    missing_description:
      "No clause was found limiting use of Confidential Information to a defined Purpose.",
    explanation:
      "A defined Purpose narrows the field of permitted use and creates a contractual basis for objecting to unrelated downstream use.",
    recommendation: "Define 'Purpose' and require use 'solely for the Purpose.'",
    present_patterns: [
      /solely\s+(for|to)\s+(the\s+)?purpose/i,
      /to\s+(evaluate|assess|consider)\s+(a\s+)?(potential|the)\s+(business|transaction)/i,
      /\bpurpose\b.{0,40}(means|defined)/i,
      // The Purpose is as often defined by a PARENTHETICAL in the recitals —
      // "concerning the hosting of laboratory data (the 'Purpose')" — and used
      // as "shall not use it EXCEPT FOR THE PURPOSE". Both are the narrow
      // framing this check asks for.
      /\(\s*(?:the\s+)?["“”'’]?Purpose["“”'’]?\s*\)/,
      /\b(?:except|save|other\s+than)\s+for\s+the\s+Purpose\b/i,
    ],
    default_severity: "warning",
  }),

  // ────────────────────────────────────────────────────────────────
  // Return-or-destruction with attestation — §32
  // ────────────────────────────────────────────────────────────────
  presence({
    id: "NDA-D-013",
    version: "1.3.0",
    name: "Return-or-destruction clause present",
    description:
      "NDA should require return or destruction of Confidential Information upon request or termination.",
    citation: genericNdaCite(),
    missing_title: "Return-or-destruction clause missing",
    missing_description:
      "No clause was found requiring return or destruction of Confidential Information.",
    explanation:
      "Without this clause the discloser has no contractual hook to recover or wipe disclosed material once the relationship ends.",
    recommendation:
      "Add a return-or-destruction clause triggered by termination of the NDA or upon written request by Disclosing Party.",
    present_patterns: [
      // The obligation is drafted many ways: "return or/and destroy" in any
      // tense (incl. the object-first "Confidential Information shall be returned
      // or destroyed"), a single verb + the Confidential Information object
      // ("return all Confidential Information", "destroy the Confidential
      // Information", "delete or erase all Confidential Information"), or the
      // original "destruction of confidential" / "destroy all copies". The
      // narrow original matched only the exact "return or destroy" idiom and
      // "destroy all copies", so a compliant NDA drafted any other standard way
      // was falsely flagged missing.
      // The two verbs are routinely separated by the object or by the party
      // the material goes back to — "return TO THE DISCLOSING PARTY or
      // destroy", "returned to Discloser and destroyed" — and an adjacency-only
      // pattern read none of them. It matters more than it looks: the two
      // patterns below name "Confidential Information" literally, so on a
      // document that calls it Proprietary Information this idiom is the only
      // one left, and the rule reported a return-or-destruction clause missing
      // from a document that has one. Found by the defined-term rename
      // relation.
      /\breturn(?:ed|s|ing)?\b[^.]{0,60}?\b(?:or|and)\s+(?:promptly\s+)?destroy(?:ed|s|ing)?\b/i,
      /\b(?:return(?:s|ed|ing)?|destroy(?:s|ed|ing)?|delet(?:e|es|ed|ing)|eras(?:e|es|ed|ing))\b[^.]{0,40}?\b(?:all\s+|the\s+|such\s+|any\s+)?(?:copies\s+of\s+(?:the\s+)?)?confidential\s+information\b/i,
      /destruction\s+of\s+confidential|destroy\s+all\s+copies/i,
    ],
    denied_if: expressDenial(String.raw`return\s+or\s+destr\w*|destruction\s+of\s+confidential`),
    denied_title: "Return-or-destruction obligation expressly denied",
    denied_description:
      "The agreement states that confidential information need not be returned or destroyed, so the recipient keeps the material indefinitely after the relationship ends.",
  }),

  presence({
    id: "NDA-D-014",
    version: "1.1.0",
    name: "Return-or-destruction attestation requirement",
    description:
      "Return-or-destruction clauses should require a written certification or attestation of destruction.",
    citation: genericNdaCite(),
    missing_title: "Return-or-destruction attestation missing",
    missing_description:
      "Return-or-destruction language was detected but does not require written certification of destruction.",
    explanation:
      "Without an attestation requirement, the discloser has no proof that destruction actually occurred — a real-world enforcement gap.",
    recommendation:
      "Add: 'Receiving Party shall provide a written certification, signed by an officer, attesting to compliance with this Section within thirty (30) days.'",
    present_patterns: [
      /(certif(y|ication)|attest(ation)?|written\s+confirmation).{0,80}(destroy|destruction|return)/is,
      /(destroy|destruction|return).{0,80}(certif(y|ication)|attest(ation)?|written\s+confirmation)/is,
      // The canonical attestation clause refers BACK to the return/destruction
      // obligation with "has done so" / "such return or destruction" /
      // "compliance with this Section" rather than repeating the destroy verb —
      // and in a well-drafted clause the intervening object list ("all copies,
      // extracts, and summaries thereof") pushes the destroy verb well past the
      // 80-char window above. So a compliant "shall certify in writing that it
      // has done so" was falsely flagged missing.
      /(?:certif(?:y|ies|ied|ication)|attest(?:s|ed|ation)?|written\s+confirmation)\b[^.]{0,80}?\b(?:has\s+done\s+so|such\s+(?:return|destruction)|compliance\s+with\s+this\s+(?:section|paragraph|clause|agreement))/is,
    ],
    default_severity: "warning",
  }),

  // ────────────────────────────────────────────────────────────────
  // Injunctive relief — §32
  // ────────────────────────────────────────────────────────────────
  presence({
    id: "NDA-D-015",
    version: "1.1.0",
    name: "Injunctive-relief / irreparable-harm clause present",
    description:
      "NDA should acknowledge that breach causes irreparable harm and that injunctive relief is appropriate.",
    citation: genericNdaCite(),
    missing_title: "Injunctive-relief clause missing",
    missing_description:
      "No clause was found acknowledging irreparable harm or entitlement to injunctive relief.",
    explanation:
      "Courts generally still require a party seeking an injunction to show irreparable harm, and many treat a contractual stipulation as persuasive rather than binding. The clause strengthens an emergency motion after a leak; its absence does not bar equitable relief.",
    recommendation:
      "Add: 'The parties agree that monetary damages would be an inadequate remedy for any breach of this Agreement and that the non-breaching party shall be entitled to seek injunctive or other equitable relief, in addition to any other available remedies.'",
    present_patterns: [
      /irreparable\s+(harm|injury)/i,
      /injunctive\s+(relief|remedy)/i,
      /equitable\s+relief/i,
    ],
    default_severity: "warning",
  }),

  presence({
    id: "NDA-D-016",
    name: "Waiver-of-bond language present",
    description:
      "Best-practice NDAs waive the requirement to post a bond when seeking injunctive relief.",
    citation: genericNdaCite(),
    missing_title: "Waiver-of-bond language missing",
    missing_description: "Injunctive-relief clause does not include a waiver of bond.",
    explanation:
      "Many courts require a movant to post a bond as a condition of preliminary injunctive relief. A contractual waiver smooths the emergency-motion path.",
    recommendation:
      "Add: 'The party seeking injunctive relief shall be entitled to such relief without the need to post a bond or other security.'",
    present_patterns: [
      /(without|waive[sd]?).{0,40}(bond|security|surety)/is,
      /(no\s+bond|posting\s+of\s+a\s+bond.{0,40}waived)/is,
    ],
    default_severity: "warning",
  }),

  // ────────────────────────────────────────────────────────────────
  // Governing law — §32
  // ────────────────────────────────────────────────────────────────
  presence({
    id: "NDA-D-017",
    name: "Governing-law clause present",
    description: "NDA should specify the governing law of the agreement.",
    citation: genericNdaCite(),
    missing_title: "Governing-law clause missing",
    missing_description: "No governing-law clause was detected.",
    explanation:
      "Without a chosen governing law, default conflict-of-laws rules apply and may produce an unintended jurisdiction.",
    recommendation:
      "Add a governing-law clause naming a viable jurisdiction (Delaware, New York, California, Texas, England & Wales, etc.).",
    // The ADJECTIVAL forms an NDA actually uses. "New York law governs" and
    // "governed by Delaware law" name the jurisdiction as an adjective on the
    // word "law" rather than as "the laws OF X", and every pattern here wanted
    // the latter — so an NDA whose last sentence picks New York was told it
    // picks nothing, and NDA-D-018 then reported the jurisdiction it could not
    // read as unusual. The extractor has read both forms since v1; these rules
    // carried their own narrower copy.
    present_patterns: [
      // SINGULAR, and the place is not always a State or a country. "This
      // Agreement is governed by THE LAW OF ENGLAND AND WALES" is how every
      // English agreement says it — one law, and a jurisdiction that is
      // neither — and the plural-and-State-only branch reported a `critical`
      // for having no governing-law clause at all.
      // No `[A-Z]` anchor here: it is INERT under the `i` flag this pattern
      // needs for the case-varying heading. The place name is not tested at
      // all — "governed by the law of" is the whole signal, and NDA-D-018 is
      // the rule that asks WHICH law it is.
      /(governing\s+law|governed\s+by\s+the\s+laws?\s+of|laws?\s+of\s+(?:the\s+)?(?:State|Commonwealth|country|Republic)\s+of)/i,
      /\b[A-Z][A-Za-z]+(?:\s+[A-Z][A-Za-z]+)?\s+law\s+(?:governs?|applies|controls?|(?:shall|will|must)\s+(?:govern|apply|control))/,
      /\bgoverned\s+by\s+[A-Z][A-Za-z]+(?:\s+[A-Z][A-Za-z]+)?\s+law\b/,
    ],
  }),

  presence({
    id: "NDA-D-018",
    version: "1.1.0",
    name: "Governing law from a viable jurisdiction",
    description:
      "Governing law should be chosen from a list of generally viable jurisdictions (Delaware, New York, California, Texas, England & Wales, Massachusetts, Illinois, Washington).",
    citation: genericNdaCite(),
    missing_title: "Governing law not from a typical viable jurisdiction",
    missing_description:
      "Governing-law clause is present but the chosen jurisdiction is unusual; consider whether it was chosen deliberately.",
    explanation:
      "Unusual jurisdictions can produce unpredictable outcomes for NDA enforcement. Vaulytica only flags this as a soft warning; small-state choice may be deliberate.",
    recommendation:
      "Consider whether a more conventional jurisdiction (Delaware, New York, California, Texas) better serves the parties.",
    // "Governing-law clause is present but the chosen jurisdiction is unusual"
    // — its own description — and it fired on an NDA with NO governing-law
    // clause, beside NDA-D-017 and CHOICE-001 reporting that absence.
    applicable_if: [
      /(governing\s+law|governed\s+by\s+the\s+laws?\s+of|laws?\s+of\s+(?:the\s+)?(?:State|Commonwealth|country|Republic)\s+of)/i,
      /\b[A-Z][A-Za-z]+(?:\s+[A-Z][A-Za-z]+)?\s+law\s+(?:governs?|applies|controls?|(?:shall|will|must)\s+(?:govern|apply|control))/,
      /\bgoverned\s+by\s+[A-Z][A-Za-z]+(?:\s+[A-Z][A-Za-z]+)?\s+law\b/,
    ],
    present_patterns: [
      // SINGULAR. The list already names England, and an English agreement
      // says "the LAW of England and Wales" — one law — so the plural-only
      // branch reported the most conventional English choice of law as not
      // being from a viable jurisdiction.
      /laws?\s+of\s+(the\s+(State\s+of\s+)?)?(Delaware|New\s+York|California|Texas|Massachusetts|Illinois|Washington|England|United\s+Kingdom)/i,
      // The same jurisdictions named adjectivally — "New York law governs",
      // "governed by Delaware law". Without these the rule reported the most
      // conventional NDA jurisdiction there is as an unusual one.
      /\b(Delaware|New\s+York|California|Texas|Massachusetts|Illinois|Washington|England|United\s+Kingdom)\s+law\b/i,
    ],
    default_severity: "info",
  }),

  // ────────────────────────────────────────────────────────────────
  // No-precedent / non-solicit / non-circumvention / no-license
  // ────────────────────────────────────────────────────────────────
  presence({
    id: "NDA-D-019",
    name: "No-precedent / no-MFN clause",
    description:
      "NDA may state that signing does not create most-favored-nation obligations or precedent for future terms.",
    citation: genericNdaCite(),
    missing_title: "No-precedent / no-MFN clause missing",
    missing_description:
      "No clause was found stating that the NDA does not establish precedent for future agreements.",
    explanation:
      "A no-precedent clause prevents the receiver from arguing that prior NDAs control subsequent commercial-deal drafting. Optional but common.",
    recommendation:
      "Add: 'This Agreement is not intended to create, and shall not be construed as creating, a precedent for any future agreement between the parties.'",
    // v1.1.0: the rule's own advice — "is not intended to create, and shall
    // not be construed as creating, a precedent" — did not match: the pattern
    // wanted "not create a precedent" with nothing between. Any form of the
    // verb directly before "a/any precedent" is the clause — with the comma
    // the advice itself writes ("construed as creating, a precedent").
    version: "1.1.0",
    present_patterns: [
      /(no\s+precedent|not\s+(create|constitute)\s+a\s+precedent|most\s+favored\s+nation)/i,
      /\b(?:creat|constitut|establish|set)\w*,?\s+(?:a|any)\s+precedent\b/i,
    ],
    default_severity: "info",
  }),

  language({
    id: "NDA-D-020",
    version: "1.2.0",
    name: "Non-solicitation lacks general-solicitation carve-out",
    description:
      "If a non-solicitation clause is present, it should carve out general solicitations not targeted at the other party's personnel.",
    citation: genericNdaCite(),
    bad_title: "Non-solicit lacks general-solicitation carve-out",
    bad_description:
      "A non-solicitation clause was detected, but no carve-out for general solicitations / public job postings was found in the same paragraph.",
    explanation:
      "Without a general-solicitation carve-out, ordinary recruiting (LinkedIn posts, conference recruiters) becomes a contractual breach risk. The standard fix is a general-solicitation safe harbor.",
    recommendation:
      "Carve out: 'Nothing in this clause shall restrict general solicitations of employment not specifically directed at employees of the other party.'",
    bad_patterns: [
      /(non[- ]?solicit|(?:shall|must)\s+not\s+solicit|will\s+not\s+solicit)/i,
      // v1.0.0 keyed only on "solicit" and missed the equivalent no-poach verbs.
      // Tie recruit/hire/poach/induce to a personnel object so an unrelated
      // "shall not hire outside counsel" is not swept in; also catch the
      // fronted-negation "neither party shall …" form.
      /(?:shall|will|must)\s+not\s+(?:recruit|hire|poach|induce)[^.]{0,60}(?:employee|personnel|staff|worker|contractor)/i,
      /(?:neither|no)\s+party\s+(?:shall|will|must)\s+(?:solicit|recruit|hire|poach|induce)[^.]{0,60}(?:employee|personnel|staff|worker|contractor)/i,
      /\bno[- ](?:hire|poach)\b/i,
    ],
    // Was a forward-only negative lookahead, so a carve-out drafted BEFORE the
    // trigger ("Notwithstanding the foregoing, this Section shall not restrict
    // general solicitations ... each party shall not solicit ...") went unseen.
    // The guard reads the whole paragraph, in both directions.
    exclude_if: [/(general\s+solicitation|not\s+specifically\s+directed|general\s+advertis)/i],
    default_severity: "warning",
  }),

  presence({
    id: "NDA-D-021",
    version: "1.1.0",
    name: "No-license / no-ownership-transfer clause",
    description:
      "NDA should state that disclosure does not transfer ownership or grant a license in the Confidential Information.",
    citation: genericNdaCite(),
    missing_title: "No-license clause missing",
    missing_description:
      "No clause was found stating that disclosure does not grant a license or ownership interest.",
    explanation:
      "Courts rarely find that disclosure under an NDA implies a license, but a receiver can still argue it. A one-line denial removes the argument.",
    recommendation:
      "Add: 'No license or other right is granted to Receiving Party in or to the Confidential Information except as expressly set forth in this Agreement.'",
    // "Nothing in this Agreement grants Recipient any licence or ownership
    // interest" is the textbook no-licence clause and matched none of the
    // three: the negation is on "nothing", not on the verb, and the noun is
    // spelled with a c in every UK and Commonwealth NDA (this repo already
    // reads "licence" beside "license" in its instrument vocabulary).
    present_patterns: [
      /no\s+licen[cs]e/i,
      /(does\s+not\s+(grant|convey|transfer)|(?:shall|will|must)\s+not\s+be\s+construed.{0,40}licen[cs]e)/is,
      /\bnothing\b[^.]{0,120}?\b(?:grants?|convey(?:s)?|transfers?|confers?)\b[^.]{0,80}?\blicen[cs]e\b/is,
    ],
    default_severity: "warning",
  }),

  presence({
    id: "NDA-D-022",
    name: "Authority / no-conflicting-obligation representation",
    description:
      "NDA may include a representation that each party has authority to sign and that no conflicting obligations exist.",
    citation: genericNdaCite(),
    missing_title: "Authority / no-conflicting-obligation representation missing",
    missing_description:
      "No representation of authority or absence of conflicting obligations was found.",
    explanation:
      "An authority representation is a low-cost addition that closes off a defensive argument later. Common Paper includes it.",
    recommendation:
      "Add: 'Each party represents that it has full authority to enter into this Agreement and that doing so does not conflict with any other obligation.'",
    present_patterns: [
      /(full\s+(power\s+and\s+)?authority|authority\s+to\s+(enter|execute))/i,
      /no\s+conflicting\s+(obligation|agreement)/i,
    ],
    default_severity: "warning",
  }),

  presence({
    id: "NDA-D-023",
    name: "Successors-and-assigns with consent",
    description: "Assignment should require consent and bind successors.",
    citation: genericNdaCite(),
    missing_title: "Successors-and-assigns / consent-to-assignment missing",
    missing_description: "No successors-and-assigns clause with consent-to-assignment was found.",
    explanation:
      "Without a consent-to-assignment clause, an acquirer of the receiving party could inherit access to Confidential Information without the discloser's approval.",
    recommendation:
      "Add: 'This Agreement shall bind and inure to the benefit of the parties and their successors and permitted assigns. Neither party may assign this Agreement without the prior written consent of the other party.'",
    present_patterns: [
      /successors\s+and\s+assigns/i,
      /(may\s+not\s+assign|(?:shall|will|must)\s+not\s+assign|without.{0,40}consent)/i,
    ],
    default_severity: "warning",
  }),

  // ────────────────────────────────────────────────────────────────
  // Mutual / Unilateral symmetry — §32
  // ────────────────────────────────────────────────────────────────
  language({
    id: "NDA-D-024",
    name: "Mutual NDA — symmetry: receiver-only obligation detected",
    description:
      "In a mutual NDA, obligations should bind both parties equally. Receiver-only phrasing breaks symmetry.",
    citation: genericNdaCite(),
    scope: "mutual",
    bad_title: "Mutual NDA contains a receiver-only / one-sided obligation",
    bad_description:
      "Detected language imposing an obligation solely on the 'Receiving Party' (or one named party) in what should be a mutual agreement.",
    explanation:
      "Mutual NDAs are typically drafted with each party as both Disclosing and Receiving Party. Asymmetric drafting suggests either (a) the wrong template was used, or (b) one party is silently advantaged.",
    recommendation:
      "Rewrite the obligation as bilateral: 'Each party shall ...' rather than 'Receiving Party shall ...'.",
    bad_patterns: [/^(?=.*receiving\s+party)(?!.*each\s+(party|of\s+the\s+parties)).{0,300}$/im],
    // The inline `(?!.*each party)` suppression is line-scoped, but a mutual
    // NDA states the reciprocal roles ONCE — "each party shall act in both
    // capacities" — and then writes obligations against the role, which is the
    // standard and correct convention. Judging each line alone therefore
    // accused the textbook mutual NDA of imposing obligations "solely" on the
    // Receiving Party. The same signal, read across the whole agreement.
    exclude_if_document: [/each\s+(?:party|of\s+the\s+parties)/i],
    default_severity: "warning",
  }),

  presence({
    id: "NDA-D-025",
    name: "Unilateral NDA — only discloser/receiver framing present",
    description:
      "In a unilateral NDA, exactly one party should bear the receiver obligations. Mutual / bilateral phrasing in a unilateral template signals a template mismatch.",
    citation: genericNdaCite(),
    scope: "unilateral",
    missing_title: "Unilateral NDA missing discloser / receiver role framing",
    missing_description:
      "Could not detect a clear unilateral 'Disclosing Party' / 'Receiving Party' role framing.",
    explanation:
      "Unilateral NDAs should clearly name one party as the Disclosing Party and the other as Receiving Party, with obligations running only against the receiver.",
    recommendation:
      "Restate the parties as 'Disclosing Party' and 'Receiving Party' and run all obligations against the Receiving Party only.",
    // "Discloser" and "Recipient" are the OTHER standard pair, and are what
    // `mutual-nda` itself lists as distinguishing phrases. An NDA that defines
    // both in its preamble — 'Wrenfield Audio Labs, Inc. ("Discloser") and
    // Thistledown Robotics, Inc. ("Recipient")' — was told it states no role
    // framing at all.
    present_patterns: [
      /disclos(?:ing\s+party|er).{0,200}(?:receiving\s+party|recipient)/is,
      /(?:receiving\s+party|recipient).{0,200}disclos(?:ing\s+party|er)/is,
    ],
    default_severity: "warning",
  }),
];

if (NDA_DEEP_RULES.length !== 25) {
  throw new Error(`NDA-deep ruleset must export exactly 25 rules; got ${NDA_DEEP_RULES.length}`);
}
