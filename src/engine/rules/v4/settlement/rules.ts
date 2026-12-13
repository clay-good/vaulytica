/**
 * v4 Settlement / release / demand ruleset — 30 rules
 * (spec-v4.md §6.G, Step 50).
 *
 * Six new playbooks: mutual / general release, confidential settlement
 * agreement, demand letter, cease-and-desist letter, tolling agreement,
 * and litigation hold notice. Citations anchor to Cal. Civ. § 1542,
 * NLRB *McLaren Macomb*, SEC Rule 21F-17, FRE 408, FDCPA, Lanham Act
 * § 43(a), state statutes of limitations, PAGA notice, and FRCP 37(e) /
 * *Zubulake*.
 *
 * Rule ids are flat `SET-NNN` (001..030); each rule's
 * `applies_to_playbooks` restricts execution.
 */

import type { Rule } from "../../../finding.js";
import {
  buildV4PresenceRule,
  expressDenial,
  buildV4LanguageRule,
  type V4PresenceSpec,
  type V4LanguageSpec,
} from "../_helpers.js";
import {
  SETTLE_PLAYBOOK_RELEASE,
  SETTLE_PLAYBOOK_SETTLEMENT,
  SETTLE_PLAYBOOK_DEMAND,
  SETTLE_PLAYBOOK_CD,
  SETTLE_PLAYBOOK_TOLLING,
  SETTLE_PLAYBOOK_LITHOLD,
  caCiv1542,
  mclarenMacomb,
  secRule21F17,
  frcp37e,
  zubulake,
  zubulakeV,
  fdcpa,
  lanham43,
  stateLimitations,
  pagaNotice,
  fre408,
  settlePractice,
} from "./_helpers.js";
import { PERIOD_COUNT } from "../../../../extract/counts.js";
import { AMOUNT_IN_WORDS } from "../../../../extract/amounts.js";
import { INDIVIDUAL_CLAIM, INDIVIDUAL_SETTLEMENT } from "../../_helpers.js";

const CATEGORY = "settlement";

const presence = (s: Omit<V4PresenceSpec, "category">): Rule =>
  buildV4PresenceRule({ ...s, category: CATEGORY });
const language = (s: Omit<V4LanguageSpec, "category">): Rule =>
  buildV4LanguageRule({ ...s, category: CATEGORY });

// ────────────────────────────────────────────────────────────────────
// G.1 — Mutual / general release. 5 rules: SET-001..SET-005.
// ────────────────────────────────────────────────────────────────────

const RELEASE_RULES: Rule[] = [
  presence({
    id: "SET-001",
    name: "Releasing parties identified",
    description:
      "Release must identify the releasing parties (Releasor) and the released parties (Releasee), including affiliates / officers / agents.",
    citation: settlePractice(
      "release-parties",
      "General release — parties identification baseline",
      "https://www.americanbar.org/groups/litigation/",
    ),
    playbooks: [SETTLE_PLAYBOOK_RELEASE],
    missing_title: "Releasing / released parties clause missing",
    missing_description:
      "No clause was found identifying the releasing and released parties (with affiliates).",
    explanation:
      "An effective release must bind every entity intended to benefit. Failure to enumerate affiliates, officers, directors, agents, and assigns leaves residual claims against unnamed parties.",
    recommendation:
      "Add 'Parties' or 'Releasor / Releasee' clause enumerating each side plus 'and their respective parents, subsidiaries, affiliates, officers, directors, employees, agents, successors, and assigns'.",
    present_patterns: [
      /releas(or|ee|ing\s+part(y|ies)|ed\s+part(y|ies))/i,
      /(affiliates?|subsidiaries|officers|directors|agents)/i,
    ],
  }),
  presence({
    id: "SET-002",
    // 1.1.2 — a broad release that carves out future claims ("does not release
    // any future claims arising from conduct after the date") tripped the
    // express-denial frame, which read it as a release withheld. The carve-out
    // is now excluded from that frame; a genuine refusal still reports.
    version: "1.2.0",
    name: "Scope of released claims — broad release language",
    description:
      "Release must state the scope of claims released (known / unknown, past / present).",
    citation: settlePractice(
      "release-scope",
      "General release — scope of claims baseline",
      "https://www.americanbar.org/groups/litigation/",
    ),
    playbooks: [SETTLE_PLAYBOOK_RELEASE],
    missing_title: "Scope-of-release clause missing",
    missing_description:
      "No clause was found stating the scope of claims released (known / unknown / past).",
    explanation:
      "Without explicit scope language ('any and all claims, known or unknown, that have accrued or may accrue'), a court may construe the release narrowly.",
    recommendation:
      "Add 'Release of Claims' covering any and all claims, demands, causes of action, known or unknown, arising out of the dispute.",
    present_patterns: [
      /(any\s+and\s+all|each\s+and\s+every)\s+claims?/i,
      /(known\s+(or|and)\s+unknown|known\s+or\s+unknown)\s+claims?/i,
      // Broad-release scope is also signalled by "claims of any / every
      // kind / nature / character / description" and the "now known or
      // HEREAFTER (arising / discovered)" unknown-claims formula — neither of
      // which the two patterns above reach, so a broadly-scoped release drafted
      // that way read as missing its scope clause.
      /\bclaims?\s+of\s+(?:any|every)\s+(?:kind|nature|character|description)/i,
      /now\s+known\s+or\s+(?:hereafter|hereinafter|later|subsequently)\s+(?:arising|discovered|existing|known)/i,
    ],
    // Express-denial guard: the scope phrases ("any and all claims", "known or
    // unknown claims") appear just as readily in a sentence that REFUSES the
    // release, and one present match short-circuits a presence rule. A
    // settlement stating it releases nothing — the opposite of the broad
    // release this rule looks for — scored clean, while one merely silent on
    // scope fired.
    denied_if: [
      // The negative lookahead keeps a CARVE-OUT out of the refusal frame: "does
      // not release any FUTURE claims", "does not release claims ARISING AFTER
      // the Effective Date" is the standard limitation that a release reaches
      // only accrued claims — not a refusal to release at all. Without it, a
      // broadly-scoped release that simply excludes future claims was reported
      // as a release expressly withheld.
      /\b(?:shall|will|must|does|do|may|can|is|are)\s+not\s+releas\w+\b(?![^.]{0,70}?\b(?:future|subsequent|unaccrued|later|not\s+yet\s+accrued|arising\s+(?:after|from)|accruing\s+after|occurring\s+after|after\s+the\s+(?:date|effective|closing))\b)[^.]{0,60}?\b(?:any\s+and\s+all|each\s+and\s+every|known\s+or\s+unknown)?\s*claims?/i,
      /\bno\s+claims?\b[^.]{0,40}?\b(?:are|is)\s+(?:hereby\s+)?released/i,
      // Deliberately NO blanket "reserves all claims" frame: carving claims
      // out of a release ("Releasor reserves all claims arising after the
      // Effective Date") is standard drafting, and no pattern here can tell a
      // carve-out from a refusal to release at all. Only the explicit refusals
      // above are safe to report.
    ],
    denied_title: "Release of claims expressly withheld",
    denied_description:
      "The document states that it does NOT release the claims, or expressly reserves them. A settlement whose release is withheld does not buy the peace the payment is made for — a harder failure than leaving the scope unstated.",
  }),
  presence({
    id: "SET-003",
    version: "1.2.0",
    name: "California § 1542 waiver (if applicable)",
    description:
      "California releases of unknown claims require a specific § 1542 waiver with the statutory text.",
    citation: caCiv1542(),
    playbooks: [SETTLE_PLAYBOOK_RELEASE, SETTLE_PLAYBOOK_SETTLEMENT],
    missing_title: "California § 1542 waiver missing (if applicable)",
    missing_description: "No California Civil Code § 1542 waiver was found.",
    explanation:
      "Under Cal. Civ. § 1542, a general release does NOT extend to claims the releasor does not know or suspect to exist at the time, unless that protection is specifically waived.",
    recommendation:
      "If California law applies, add a § 1542 waiver quoting the statutory text and an express waiver.",
    present_patterns: [
      /(?:section|sec\.)\s+1542/i,
      /(unknown\s+claims|do\s+not\s+know\s+or\s+suspect)/i,
      /(waiv(es?|e|ed|ing)).{0,40}(1542|known\s+or\s+unknown)/is,
    ],
    // § 1542 governs releases under CALIFORNIA law. A New York settlement
    // between New York and Delaware parties is not missing a California
    // waiver (v1.1.0 — the rule fired its "(if applicable)" absence on
    // every settlement regardless of any California connection).
    applicable_if: [/california/i, /\bcal\.\s*(?:civ|civil|lab|labou?r|code)/i, /,\s*CA\s+\d{5}/],
    default_severity: "warning",
  }),
  presence({
    id: "SET-004",
    version: "1.1.0",
    name: "No admission of liability",
    description:
      "Release should state that settlement is not an admission of liability or wrongdoing.",
    citation: fre408(),
    playbooks: [SETTLE_PLAYBOOK_RELEASE, SETTLE_PLAYBOOK_SETTLEMENT],
    missing_title: "No-admission clause missing",
    missing_description: "No clause stating settlement is not an admission of liability was found.",
    explanation:
      "FRE 408 makes settlement offers inadmissible to prove liability, but an explicit 'no-admission' recital reinforces the principle and helps with collateral disputes.",
    recommendation:
      "Add 'No Admission of Liability' recital — the settlement is a compromise of disputed claims, not an admission of fault.",
    present_patterns: [
      // The clause is as often written "WITHOUT [any] admission of liability".
      /(?:no|without)\s+(?:any\s+)?admission\s+of\s+(liability|wrongdoing|fault)/i,
      /(compromise|disputed\s+claim)/i,
    ],
    default_severity: "warning",
  }),
  language({
    id: "SET-005",
    version: "1.2.0",
    name: "Overbroad future-claims release flagged",
    description:
      "Releases that purport to cover future, post-execution claims may be unenforceable or limited by public policy (e.g., CA Civ. Code § 1668).",
    citation: settlePractice(
      "future-claims-policy",
      "Cal. Civ. Code § 1668 (release of future claims policy)",
      "https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=CIV&sectionNum=1668",
    ),
    playbooks: [SETTLE_PLAYBOOK_RELEASE],
    bad_patterns: [
      /releases?.{0,80}(future|hereafter\s+arising|may\s+arise).{0,80}claims?/is,
      /(future|prospective)\s+claims?.{0,80}(of\s+any\s+kind|whatsoever)/is,
      // v1.0.0 only matched the "release … future … claims" order and missed
      // the common form where the claims noun comes first and the future marker
      // follows — "releases all claims, known or unknown, now existing or
      // hereafter arising", "all claims whether now existing or which may arise
      // in the future".
      /releases?[^.]{0,100}\bclaims?\b[^.]{0,80}(?:hereafter\s+arising|which\s+may\s+arise|that\s+may\s+arise|arising\s+(?:in\s+the\s+future|hereafter|after\s+the\s+date)|now\s+existing\s+or\s+hereafter)/is,
    ],
    exclude_if: [
      /releases?\s+(?:does|do|shall|will|must)\s+not\s+(?:extend|apply|cover|include|reach)\b/i,
      // The guard above wants the verb directly after "release", and knows only
      // four modals. The standard construal limit — "This release cannot be
      // construed to release any future claims arising after the Effective
      // Date" — breaks both, and the express limit was flagged as the overbroad
      // release it imposes.
      /(?:does|do|shall|will|can|may|must)\s*not\s+(?:be\s+(?:construed|interpreted|read|deemed)\s+to\s+)?(?:extend|apply|cover|include|reach|release|waive)\b/i,
    ],
    bad_title: "Overbroad future-claims release flagged",
    bad_description:
      "The release appears to cover unaccrued / future claims; courts (including CA under § 1668) limit prospective releases.",
    explanation:
      "California § 1668 voids contracts that exempt a party from responsibility for their own fraud, willful injury, or violation of law. Many jurisdictions are skeptical of releases of unaccrued claims.",
    recommendation:
      "Limit the release to claims that have accrued through the Effective Date; remove blanket future-claims language.",
    default_severity: "warning",
  }),
];

// ────────────────────────────────────────────────────────────────────
// G.2 — Confidential settlement agreement. 5 rules: SET-006..SET-010.
// ────────────────────────────────────────────────────────────────────

const SETTLEMENT_AGREEMENT_RULES: Rule[] = [
  presence({
    id: "SET-006",
    version: "1.1.0",
    name: "Settlement consideration stated",
    description: "Settlement agreement must state the consideration (payment amount, performance).",
    citation: settlePractice(
      "settlement-consideration",
      "Settlement agreement consideration baseline",
      "https://www.americanbar.org/groups/litigation/",
    ),
    playbooks: [SETTLE_PLAYBOOK_SETTLEMENT],
    missing_title: "Settlement consideration clause missing",
    missing_description: "No clause was found stating the consideration paid for the settlement.",
    explanation:
      "Leaving consideration unrecited does not negate it, and compromising a disputed claim is itself consideration (Restatement (Second) of Contracts § 74). Stating the settlement payment still records what each party gives and when.",
    recommendation:
      "Add 'Consideration' or 'Settlement Payment' specifying the amount, currency, payee, and timing.",
    present_patterns: [
      /(settlement\s+payment|settlement\s+amount|settlement\s+sum)/i,
      /(consideration|in\s+consideration)/i,
      new RegExp(
        String.raw`(?:(?:[$€£¥₹₩₽]|\b(?:USD|EUR|GBP|CHF|CAD|AUD|JPY)\s*)\s*[\d,]+|${AMOUNT_IN_WORDS})`,
        "",
      ),
    ],
  }),
  language({
    id: "SET-007",
    version: "1.2.0",
    name: "Overbroad confidentiality / non-disparagement (NLRB scrutiny)",
    description:
      "NLRB McLaren Macomb held that offering severance agreements with broad confidentiality or non-disparagement terms to non-supervisory employees violates NLRA § 8(a)(1).",
    citation: mclarenMacomb(),
    playbooks: [SETTLE_PLAYBOOK_SETTLEMENT],
    bad_patterns: [
      /(employee|claimant|you)\s+(?:shall|will|must)\s+not\s+(disclose|disparage).{0,80}(any|all)\s+(person|individual|terms)/is,
      /confidentiality.{0,80}(terms\s+of\s+this\s+agreement|existence\s+of\s+this\s+settlement|any\s+aspect)/is,
      /non.?disparag.{0,200}(any|all)\s+(person|individual|entity)/is,
      // The dominant NLRB-scrutinized forms — "shall not MAKE any disparaging
      // statement" and "keep the terms … of this Agreement confidential" —
      // that the disclose/disparage verb list and the exact phrasings above
      // miss (the same EMP-020 gap).
      /(?:employee|claimant|you)\s+(?:shall|will|must)\s+not\s+make\s+any\s+(?:disparaging|negative|critical|derogatory)/is,
      /keep\s+(?:the\s+)?(?:terms|amount|existence|contents?)[^.]{0,60}\bof\s+this\s+(?:agreement|settlement)[^.]{0,40}\bconfidential/is,
    ],
    exclude_if: [
      /(?:does|do|shall|will|must)\s+not\s+(?:restrict|prohibit|prevent|preclude|limit|bar|apply\s+to)\b/i,
      /\bnothing\b[^.]{0,60}(?:restrict|prohibit|prevent|preclude|limit|bar|interfere)/i,
    ],
    // McLaren Macomb concerns EMPLOYEES' § 7 rights; a settlement between two
    // companies has no employee to chill. Same gate as SET-008.
    applicable_if: INDIVIDUAL_SETTLEMENT,
    bad_title: "Overbroad confidentiality / non-disparagement flagged",
    bad_description:
      "Settlement appears to contain confidentiality or non-disparagement language broad enough to chill protected concerted activity (NLRA § 7).",
    explanation:
      "McLaren Macomb held that offering severance agreements with broad confidentiality or non-disparagement terms violates NLRA § 8(a)(1). It remains Board precedent, but the General Counsel rescinded the implementing guidance in February 2025. Clauses that broadly restrict covered employees from discussing terms, disparaging the employer, or communicating about the dispute carry that risk.",
    recommendation:
      "Narrow with carve-outs for protected concerted activity, § 7 rights, agency communications (SEC / EEOC / NLRB / DOL), and disclosure of unlawful conduct.",
    default_severity: "warning",
  }),
  presence({
    id: "SET-008",
    version: "1.3.0",
    name: "Whistleblower / agency-communication carve-out",
    description:
      "Confidential settlements must preserve the parties' right to communicate with regulators (SEC Rule 21F-17, EEOC, NLRB, DOL).",
    citation: secRule21F17(),
    playbooks: [SETTLE_PLAYBOOK_SETTLEMENT],
    missing_title: "Whistleblower / agency carve-out missing",
    missing_description: "No protected-rights / agency-communication carve-out was found.",
    explanation:
      "SEC Rule 21F-17 prohibits impeding whistleblower communications; EEOC / NLRB / DOL impose similar limits. Confidentiality must yield to these rights.",
    recommendation:
      "Add 'Protected Rights' carve-out preserving rights to communicate with the SEC, EEOC, NLRB, DOL, or any government agency and to retain any whistleblower bounty.",
    present_patterns: [
      /protected\s+rights?/i,
      /(?<!\b(?:no|not|without|any)\s)(?<!\bnot\s+include\s+any\s)(?:whistleblower|whistle.blower)/i,
      // A government-agency mention is the carve-out only when it PRESERVES the
      // right (may / nothing prevents / retains the right / right to file /
      // free to report). "shall not disclose … to any government agency" is the
      // very prohibition this carve-out is meant to undo — the same
      // fake-carve-out false negative fixed in EMP-021.
      // The agency acronyms carried NO word boundary, and "sec" is inside
      // "Section", "prosecute" and "second". A settlement whose only match was
      // "Ridgeline MAY file the stipulated judgment described in SECtion 8"
      // was read as preserving the right to talk to the SEC — a carve-out
      // found in a sentence about a stipulated judgment (v1.3.0).
      //
      // The carve-out itself is as often written with the negative on the
      // OPERATIVE verb — "This Section does not restrict either Party from
      // communicating with any government agency" — as with "nothing".
      // Requiring the word "nothing" missed the commoner drafting, and the
      // specimen carrying it passed only by the accident above.
      /(?:may|nothing[^.]{0,40}(?:prevent|prohibit|restrict|limit)|(?:does|do|shall|will|must|may)\s+not\s+(?:prevent|prohibit|restrict|limit|preclude|bar)|retains?\s+the\s+right|right\s+to\s+(?:file|report|communicate)|permitted\s+to|free\s+to)[^.]{0,80}(?:government\s+agency|\b(?:sec|eeoc|nlrb|dol)\b)/is,
      // The bare `/(sec|eeoc|nlrb|dol)/` and a second unguarded whistleblower
      // pattern were removed: an agency acronym or "whistleblower" in a
      // PROHIBITION ("shall not report to the SEC", "no whistleblower rights")
      // satisfied the carve-out check, the same fake-carve-out FN — those
      // signals now count only through the guarded whistleblower branch above
      // and the preserving-context agency branch.
    ],
    denied_if: expressDenial(
      String.raw`communicat(?:e|ing|ions?)\s+with\s+(?:the\s+)?(?:sec|eeoc|nlrb|dol|government\s+agenc(?:y|ies))|file\s+a\s+charge|whistleblower\s+(?:rights?|award)`,
    ),
    // The rights this carve-out preserves are an INDIVIDUAL's: Rule 21F-17
    // forbids impeding "an individual from communicating directly with the
    // Commission staff", and the EEOC / NLRB / DOL rights are employees'. Two
    // companies settling a steel-supply invoice dispute were told at CRITICAL
    // that their settlement lacked the carve-out. So it is silenced only by an
    // AFFIRMATIVE showing that no individual is involved: two parties described
    // by their formation ("a Colorado corporation", "a Colorado limited
    // liability company") and no individual party or individual's claim (the
    // claim list SET-009 reads). A bare document still gets the check.
    applicable_if: INDIVIDUAL_SETTLEMENT,
    denied_title: "Whistleblower / agency-communication right expressly denied",
    denied_description:
      "The settlement bars a party from communicating with the SEC, EEOC, NLRB, or DOL. SEC Rule 21F-17 prohibits impeding such communications regardless of what the release says.",
  }),
  presence({
    id: "SET-009",
    version: "1.2.0",
    name: "Tax allocation / IRS Form 1099 / W-2 treatment",
    description:
      "Settlement of employment / personal-injury / contract claims should allocate payment among taxable categories.",
    citation: settlePractice(
      "settlement-tax",
      "IRS Pub. 4345 — settlement and judgment tax treatment",
      "https://www.irs.gov/pub/irs-pdf/p4345.pdf",
    ),
    playbooks: [SETTLE_PLAYBOOK_SETTLEMENT],
    missing_title: "Tax allocation clause missing",
    missing_description: "No clause allocating the payment among taxable categories was found.",
    explanation:
      "IRC § 104(a)(2) excludes physical-injury damages from income; back wages are W-2; emotional-distress, attorney fees, and interest are typically 1099. Failure to allocate triggers IRS scrutiny and unfavorable default treatment.",
    recommendation:
      "Add 'Tax Treatment' allocating among physical-injury (§ 104), wages (W-2), non-wage (1099), attorney fees (1099-MISC / 1099-NEC), and interest.",
    present_patterns: [
      /(1099|w.?2|w2|form\s+1099|tax\s+(allocation|treatment))/i,
      /(internal\s+revenue\s+code|irc\s+§|(?:section|sec\.)\s+104)/i,
    ],
    // The categories this rule allocates among — § 104 physical injury, W-2
    // wages, emotional distress — are an INDIVIDUAL's. Two companies settling
    // a freight contract or a turbine-housing warranty claim have nothing to
    // allocate: the payment is ordinary business income to the recipient. The
    // gate is the claim that makes allocation matter; "employees" alone is not
    // one (every release lists "officers, directors, employees and agents").
    applicable_if: INDIVIDUAL_CLAIM,
    default_severity: "warning",
  }),
  presence({
    id: "SET-010",
    version: "1.2.0",
    name: "Section 162(q) — Harvey Weinstein tax limitation (sexual harassment claims)",
    description:
      "IRC § 162(q) disallows deduction of settlements subject to nondisclosure for sexual harassment / abuse.",
    citation: settlePractice(
      "irc-162q",
      "IRC § 162(q) — no deduction for nondisclosure settlements (sexual harassment / abuse)",
      "https://www.law.cornell.edu/uscode/text/26/162",
    ),
    playbooks: [SETTLE_PLAYBOOK_SETTLEMENT],
    missing_title: "§ 162(q) recital missing (if applicable)",
    missing_description:
      "No IRC § 162(q) recital was found for a settlement that may involve sexual-harassment / abuse claims.",
    explanation:
      "If the settlement covers a sexual-harassment / abuse claim AND is subject to a nondisclosure, § 162(q) disallows the deduction for settlement payments + related attorney's fees.",
    recommendation:
      "If applicable, add a § 162(q) recital acknowledging that the payor will not deduct amounts covered by nondisclosure for sexual-harassment / abuse claims.",
    present_patterns: [
      /(?:section|sec\.)\s+162.?q/i,
      /(harvey\s+weinstein|tcja|tax\s+cuts\s+and\s+jobs\s+act).{0,80}(harassment|abuse)/is,
      /no\s+deduction.{0,80}(harassment|abuse)/is,
    ],
    // § 162(q) reaches only settlements related to sexual harassment or
    // sexual abuse. A commercial dispute with no such claim in the document
    // is not missing the recital (v1.1.0 — the rule fired its
    // "(if applicable)" absence on every confidential settlement).
    applicable_if: [
      /\bharassment\b/i,
      /sexual\s+(?:abuse|assault|misconduct)/i,
      /hostile\s+work\s+environment/i,
      /\btitle\s+vii\b/i,
    ],
    default_severity: "warning",
  }),
];

// ────────────────────────────────────────────────────────────────────
// G.3 — Demand letter. 5 rules: SET-011..SET-015.
// ────────────────────────────────────────────────────────────────────

const DEMAND_LETTER_RULES: Rule[] = [
  presence({
    id: "SET-011",
    version: "1.1.0",
    name: "Statement of facts and legal basis",
    description: "Demand letter must state the factual basis and the legal theory of the claim.",
    citation: settlePractice(
      "demand-letter-baseline",
      "Demand letter baseline content",
      "https://www.americanbar.org/groups/litigation/",
    ),
    playbooks: [SETTLE_PLAYBOOK_DEMAND],
    missing_title: "Statement-of-facts clause missing",
    missing_description:
      "No clause was found stating the factual basis and legal theory of the claim.",
    explanation:
      "Without specific facts and a legal theory, the recipient cannot meaningfully respond and the letter does not preserve the claim for pre-suit purposes.",
    recommendation:
      "Add a numbered statement of facts and a statement of the legal theory (e.g., breach of contract, fraud, statutory violation).",
    present_patterns: [
      /\b(facts?|background)/i,
      /\b(claim|cause\s+of\s+action|legal\s+theory|breach|fraud|statutor)/i,
    ],
  }),
  presence({
    id: "SET-012",
    version: "1.6.0",
    name: "Specific demand and response deadline",
    description:
      "Demand letter must state the specific demand (amount / action) and a response deadline.",
    citation: settlePractice(
      "demand-deadline",
      "Demand letter — response-deadline baseline",
      "https://www.americanbar.org/groups/litigation/",
    ),
    playbooks: [SETTLE_PLAYBOOK_DEMAND],
    missing_title: "Specific demand / deadline clause missing",
    missing_description: "No specific demand or response-deadline clause was found.",
    explanation:
      "A demand letter without a specific demand or deadline is non-actionable. Some statutes set pre-suit notice periods (e.g., PAGA's LWDA period; Cal. Civ. Code § 1782).",
    recommendation:
      "State the specific relief sought (dollar amount, cure action) and a response deadline (typically 14–30 days).",
    present_patterns: [
      new RegExp(
        String.raw`(respond|reply|cure).{0,40}within\s+${PERIOD_COUNT}\s+(?:calendar\s+)?(days?|business\s+days?)`,
        "i",
      ),
      new RegExp(
        String.raw`(${PERIOD_COUNT})\s+(?:calendar\s+)?(days?|business\s+days?).{0,40}(respond|cure|comply)`,
        "i",
      ),
      new RegExp(
        String.raw`(?:(?:[$€£¥₹₩₽]|\b(?:USD|EUR|GBP|CHF|CAD|AUD|JPY)\s*)\s*[\d,]+|${AMOUNT_IN_WORDS})`,
        "",
      ),
      // The deadline is as often a SPELLED number and phrased with "confirm /
      // provide assurance / comply / cease within ten days", not only "respond
      // within 30 days" — a digit-and-verb-only pattern read a plainly stated
      // demand deadline as missing.
      /\b(?:respond|reply|cure|confirm|assur\w+|compl\w+|provid\w+|cease)[^.]{0,60}\bwithin\s+(?:\d{1,3}|(?:twenty|thirty|forty|fifty|sixty|seventy|eighty|ninety)(?:-(?:one|two|three|four|five|six|seven|eight|nine))?|ten|eleven|twelve|thirteen|fourteen|fifteen|sixteen|seventeen|eighteen|nineteen|five|six|seven|eight|nine|one|two|three|four)\s+(?:\([\w\s-]{1,30}\)\s+)?(?:business\s+|calendar\s+)?days?/i,
    ],
  }),
  language({
    id: "SET-013",
    version: "1.2.0",
    name: "FDCPA — abusive / threatening language flagged (debt collection)",
    description:
      "Demand letters in debt-collection contexts must comply with FDCPA (15 U.S.C. § 1692e) — no false / abusive / threatening representations.",
    citation: fdcpa(),
    playbooks: [SETTLE_PLAYBOOK_DEMAND],
    bad_patterns: [
      /(arrest|criminal\s+prosecut|jail|imprison).{0,60}(if|unless|fail)/is,
      /(if\s+you\s+(fail|do\s+not|don.?t)).{0,60}(arrest|criminal\s+prosecut|jail|imprison)/is,
      /(we\s+will\s+(arrange|have)).{0,40}(arrest|criminal\s+prosecut|jail|imprison)/is,
      // v1.0.0's garnish branch required "without <court|judgment>" with no
      // article and missed "garnish your wages without A court judgment"; also
      // add the "failure to pay … arrest / prosecution" lead-in the "if you
      // fail" pattern above did not reach.
      /(seize\s+(your|the)\s+(home|property|wages)|garnish[^.]{0,40}without\s+(?:a\s+)?(court|judgment|judicial|legal))/is,
      /(?:failure\s+to\s+pay|if\s+(?:you\s+)?(?:fail|do\s+not|don.?t|refuse)\s+(?:to\s+)?pay)[^.]{0,60}(arrest|criminal\s+prosecut|prosecut|jail|imprison)/is,
      /threat.{0,40}(violence|harm)/is,
    ],
    exclude_if: [
      // The bad patterns match the passive order ("criminal prosecution … if
      // you fail to pay"), so the guard has to tolerate the passive voice too —
      // otherwise "Criminal prosecution will not be pursued if you fail to pay"
      // is charged with the FDCPA threat it disclaims.
      /(?:does|do|shall|will|must|can|may)\s*not\s+(?:be\s+)?(?:threaten(?:ed)?|seek|sought|pursue[d]?|constitute|contain\s+(?:any\s+)?threat|make\s+any\s+threat)/i,
      /\bnothing\b[^.]{0,60}(?:threat|constitute|arrest|prosecut)/i,
    ],
    bad_title: "Potentially FDCPA-violative threatening language flagged",
    bad_description:
      "Demand letter appears to contain threats of arrest, criminal prosecution, or non-judicial seizure that may violate FDCPA § 1692e.",
    explanation:
      "15 U.S.C. § 1692e prohibits false, deceptive, or misleading representations in connection with the collection of a debt — including threats of action that cannot legally be taken.",
    recommendation:
      "Remove threats of arrest, criminal prosecution, or non-judicial seizure. Use FDCPA-compliant language.",
    default_severity: "warning",
  }),
  presence({
    id: "SET-014",
    name: "Reservation of rights",
    description: "Demand letter should expressly reserve all rights and remedies.",
    citation: settlePractice(
      "demand-reservation",
      "Demand letter — reservation of rights baseline",
      "https://www.americanbar.org/groups/litigation/",
    ),
    playbooks: [SETTLE_PLAYBOOK_DEMAND],
    missing_title: "Reservation-of-rights clause missing",
    missing_description: "No reservation-of-rights clause was found.",
    explanation:
      "Without an express reservation, a recipient may argue waiver / estoppel based on the demand letter's tone or omissions.",
    recommendation:
      "Add 'Reservation of Rights' stating that nothing in the letter waives any rights or remedies available at law or in equity.",
    present_patterns: [
      /reservation\s+of\s+rights/i,
      /(without\s+prejudice|expressly\s+reserve)/i,
      /(no\s+waiver|nothing\s+(herein|in\s+this\s+letter)\s+((?:shall|will|must)|constitutes)\s+a\s+waiver)/i,
    ],
    default_severity: "warning",
  }),
  presence({
    id: "SET-015",
    version: "1.1.0",
    name: "PAGA pre-suit notice — required elements (if applicable)",
    description:
      "California PAGA demand letters must satisfy Cal. Lab. § 2699.3 (LWDA notice, specific Labor Code sections, supporting facts).",
    citation: pagaNotice(),
    playbooks: [SETTLE_PLAYBOOK_DEMAND],
    missing_title: "PAGA notice elements clause missing (if applicable)",
    missing_description:
      "No PAGA-compliant notice elements were found in a letter that may be a PAGA pre-suit notice.",
    explanation:
      "Cal. Lab. § 2699.3 requires PAGA notices to identify the specific Labor Code sections allegedly violated and the facts and theories supporting each alleged violation, delivered to the LWDA online.",
    recommendation:
      "If this is a PAGA notice, list the specific Labor Code sections allegedly violated, the supporting facts, and confirm LWDA filing.",
    // "(if applicable)" was in the NAME and nowhere in the logic: with no
    // gate, the rule fired on every demand letter that is not a PAGA notice —
    // an Illinois UCC collection letter was told its PAGA notice elements were
    // missing. The gate is a CALIFORNIA WAGE-AND-HOUR claim, deliberately
    // broader than the present patterns, so a California wage letter that
    // never says "PAGA" or "LWDA" still reports.
    applicable_if: [
      /\bcalifornia\s+labou?r\s+code\b/i,
      /\bwage\s+and\s+hour\b/i,
      /\bmeal\s+(?:and|or)\s+rest\s+(?:period|break)s?\b/i,
      /\baggrieved\s+employees?\b/i,
      /\blabor\s+code\s+§+\s*\d/i,
      /\bunpaid\s+overtime\b/i,
    ],
    present_patterns: [
      /\bpaga\b/i,
      /(private\s+attorneys?\s+general\s+act|labou?r\s+code\s+§\s*2699)/i,
      /(lwda|labou?r\s+(and\s+)?workforce\s+development\s+agency)/i,
    ],
    default_severity: "warning",
  }),
];

// ────────────────────────────────────────────────────────────────────
// G.4 — Cease-and-desist letter. 5 rules: SET-016..SET-020.
// ────────────────────────────────────────────────────────────────────

const CEASE_DESIST_RULES: Rule[] = [
  presence({
    id: "SET-016",
    version: "1.2.0",
    name: "Identification of protected IP / right",
    description:
      "Cease-and-desist must identify the specific IP, mark, copyrighted work, or right alleged to be infringed.",
    citation: lanham43(),
    playbooks: [SETTLE_PLAYBOOK_CD],
    missing_title: "Protected IP / right identification missing",
    missing_description:
      "No specific identification of the trademark, copyright, patent, or other right was found.",
    explanation:
      "A C&D that does not specify the asserted right is unhelpful and may not preserve willfulness arguments. For Lanham Act claims, the mark (registration number / common-law rights) must be identified.",
    recommendation:
      "Identify the specific trademark (with reg. no.), copyright (with cert. no.), patent (with patent no.), or right alleged to be infringed.",
    present_patterns: [
      // A mark, not "market": the word ends where the noun does.
      /\b(trademarks?|service\s+marks?|marks?)\b/i,
      /(copyright|registration|reg\.?\s*no\.?|patent\s+no\.?)/i,
      /(®|™|©|u\.?s\.?\s+pat)/i,
    ],
  }),
  presence({
    id: "SET-017",
    version: "1.1.0",
    name: "Description of allegedly infringing conduct",
    description: "C&D must describe the allegedly infringing conduct with specificity.",
    citation: lanham43(),
    playbooks: [SETTLE_PLAYBOOK_CD],
    missing_title: "Infringing-conduct description missing",
    missing_description:
      "No description of the allegedly infringing conduct was found in the letter.",
    explanation:
      "Specificity allows the recipient to evaluate and (where appropriate) cure. Vague allegations weaken any later willfulness or laches argument.",
    recommendation:
      "Identify the URL, product, packaging, or content allegedly infringing and describe how it infringes.",
    present_patterns: [
      /\b(infring|us(ing|e)\s+(of\s+)?the\s+(mark|work|patent))/i,
      /(your\s+(product|website|advertisement|use))/i,
    ],
  }),
  presence({
    id: "SET-018",
    version: "1.1.0",
    name: "Demand to cease and specific remedial actions",
    description:
      "C&D must demand cessation and specify the remedial actions (recall, transfer, accounting).",
    citation: settlePractice(
      "cd-demand",
      "Cease-and-desist letter — demand baseline",
      "https://www.americanbar.org/groups/intellectual_property_law/",
    ),
    playbooks: [SETTLE_PLAYBOOK_CD],
    missing_title: "Cease / remedial demand clause missing",
    missing_description: "No clause demanding cessation and specifying remedial actions was found.",
    explanation:
      "Cease-only demands are common, but a well-drafted C&D demands cessation plus remedial action (recall, destruction, domain transfer, accounting).",
    recommendation:
      "Add a numbered demand: cease, recall / destroy, transfer (e.g., domain), provide accounting, and confirm compliance.",
    present_patterns: [
      /(cease\s+and\s+desist|immediately\s+cease)/i,
      /\b(recall|destroy|transfer|accounting|written\s+confirmation)/i,
    ],
  }),
  presence({
    id: "SET-019",
    version: "1.3.0",
    name: "Response deadline",
    description: "C&D must state a response deadline.",
    citation: settlePractice(
      "cd-deadline",
      "Cease-and-desist letter — response deadline baseline",
      "https://www.americanbar.org/groups/intellectual_property_law/",
    ),
    playbooks: [SETTLE_PLAYBOOK_CD],
    missing_title: "Response-deadline clause missing",
    missing_description: "No response deadline was specified in the letter.",
    explanation:
      "Without a deadline the letter is open-ended and the recipient may delay; deadlines also support a willfulness argument if ignored.",
    recommendation: "Add 'Response Required by [date]' — typically 7–14 days for IP C&Ds.",
    present_patterns: [
      new RegExp(
        String.raw`(respond|reply|confirm).{0,40}(?:within|not?\s+later\s+than)\s+${PERIOD_COUNT}\s+(?:calendar\s+)?(days?|business\s+days?)`,
        "i",
      ),
      /(by|not?\s+later\s+than)\s+\d/i,
      // A date that leads with its month: "Response Required by March 15,
      // 2026" is the rule's own advice with the date filled in, and "by" was
      // only read when a digit came next (v1.2.0).
      /(?:by|not?\s+later\s+than|on\s+or\s+before)\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\.?\s+\d{1,2}\b/i,
      // The demand-letter deadline anchor — "within ten (10) days of the date
      // of this letter" — uses a spelled-then-parenthetical count and pins the
      // window to the letter, not to a respond/reply verb.
      new RegExp(
        String.raw`within\s+${PERIOD_COUNT}\s+(?:calendar\s+|business\s+)?days\s+(?:of|from|after)\s+(?:the\s+date\s+of\s+)?this\s+(?:letter|notice|demand)`,
        "i",
      ),
      // A response/compliance verb + a spelled-or-parenthetical day window
      // ("provide written confirmation … within ten (10) days", "cease … within
      // fourteen (14) days").
      new RegExp(
        String.raw`(respond|reply|confirm|compl\w+|cease|remove|provide\s+written).{0,60}?within\s+${PERIOD_COUNT}\s+(?:calendar\s+|business\s+)?days`,
        "i",
      ),
    ],
  }),
  language({
    id: "SET-020",
    version: "1.1.0",
    name: "Anti-SLAPP / extortion risk — overreaching threats flagged",
    description:
      "C&D should avoid threats of unrelated criminal prosecution or other overreach that may give rise to abuse-of-process / extortion / anti-SLAPP exposure.",
    citation: settlePractice(
      "cd-extortion",
      "Cease-and-desist letter — anti-SLAPP / extortion risk baseline",
      "https://www.americanbar.org/groups/intellectual_property_law/",
    ),
    playbooks: [SETTLE_PLAYBOOK_CD],
    bad_patterns: [
      /threat.{0,80}(criminal\s+prosecution|report\s+to.{0,40}authorities)/is,
      /(extortion|blackmail|expose)/is,
      /if\s+you\s+do\s+not.{0,60}we\s+will\s+(contact|notify).{0,40}(employer|family|customers)/is,
      // Threatening to report the recipient to CRIMINAL authorities to extract a
      // settlement is the classic extortion form (Cal. Penal §§ 518–524). v1.0.0
      // required the literal "threat … report to … authorities"; catch the
      // future/conditional "we will report you to the criminal authorities" /
      // "unless you pay … we will refer this to the police". Tied to
      // criminal-justice actors so a benign "report to the regulatory
      // authorities" is not swept in.
      /(?:we\s+(?:will|shall|must|intend\s+to|may)|unless\s+you|if\s+you\s+(?:do\s+not|don.?t|fail|refuse))[^.]{0,70}(?:report|refer|turn\s+you\s+in)[^.]{0,50}(?:criminal\s+(?:authorities|charges|complaint|prosecut)|the\s+police|\bpolice\b|prosecutor|law\s+enforcement|district\s+attorney|sheriff)/is,
    ],
    exclude_if: [
      /\bnothing\b[^.]{0,60}(?:constitutes?|amounts?\s+to|is\s+(?:intended|a\s+threat))/i,
      /(?:does|do|shall|will|must)\s+not\s+(?:constitute|amount\s+to|threaten|contain\s+(?:any\s+)?threat)/i,
    ],
    bad_title: "Potentially overreaching threats flagged",
    bad_description:
      "Letter contains threats of unrelated criminal prosecution, employer contact, or other coercive language that risks anti-SLAPP / extortion exposure.",
    explanation:
      "Threats of unrelated criminal prosecution, employer / family contact, or public exposure may constitute extortion (Flatley v. Mauro, 39 Cal. 4th 299) and expose the sender to abuse-of-process claims.",
    recommendation:
      "Confine the letter to the asserted civil claim and remedies; remove threats of unrelated criminal action, employer contact, or public exposure.",
    default_severity: "warning",
  }),
];

// ────────────────────────────────────────────────────────────────────
// G.5 — Tolling agreement. 4 rules: SET-021..SET-024.
// ────────────────────────────────────────────────────────────────────

const TOLLING_RULES: Rule[] = [
  presence({
    id: "SET-021",
    version: "1.1.0",
    name: "Identification of tolled claims",
    description:
      "Tolling agreement must identify the claims and statutes of limitations being tolled.",
    citation: stateLimitations(),
    playbooks: [SETTLE_PLAYBOOK_TOLLING],
    missing_title: "Identification of tolled claims missing",
    missing_description:
      "No identification of the claims / limitations periods being tolled was found.",
    explanation:
      "A tolling agreement that does not identify the claims tolled may be construed narrowly or as covering only the specifically-named cause of action.",
    recommendation:
      "Identify each cause of action being tolled and the applicable statute of limitations (with citation).",
    present_patterns: [
      /toll(s|ing|ed)?/i,
      /\b(claims?|causes?\s+of\s+action)/i,
      /(statute\s+of\s+limitations?|limitations?\s+period)/i,
    ],
    require_all_present: true,
  }),
  presence({
    id: "SET-022",
    // Every pillar its name lists; any one alone is boilerplate.
    require_all_present: true,
    version: "1.3.0",
    name: "Tolling period — start and end dates / triggering events",
    description:
      "Tolling agreement must state the tolling period (start date / end date / triggers).",
    citation: stateLimitations(),
    playbooks: [SETTLE_PLAYBOOK_TOLLING],
    missing_title: "Tolling-period clause missing",
    missing_description:
      "No clause specifying the tolling period (start / end / triggers) was found.",
    explanation:
      "Without explicit start / end dates or events, the tolling period is ambiguous and the limitations defense may not be effectively waived.",
    recommendation:
      "Add 'Tolling Period' specifying the start date, end date or terminating event, and any notice requirements.",
    present_patterns: [
      /(tolling\s+period|effective\s+date)/i,
      /\b(commences?|begin|start|(?:period\s+)?from\s+(?:[a-z]+\.?\s+\d{1,2}|\d))/i,
      /\b(?:terminates?|ends?|expires?|expiry|expiration)\b/i,
    ],
  }),
  presence({
    id: "SET-023",
    name: "No revival of claims already barred",
    description:
      "Tolling agreement should clarify whether claims already time-barred at execution are revived (default: no).",
    citation: stateLimitations(),
    playbooks: [SETTLE_PLAYBOOK_TOLLING],
    missing_title: "No-revival clause missing",
    missing_description: "No clause addressing revival of already-barred claims was found.",
    explanation:
      "Tolling does not retroactively revive claims that are already time-barred unless the agreement explicitly so provides. Ambiguity invites later disputes.",
    recommendation:
      "Add 'No Revival' clause clarifying that claims already barred at execution are not revived (or expressly revive them with consideration).",
    present_patterns: [
      /(no\s+revival|not\s+revive|already\s+barred)/i,
      /(time.?barred|expired\s+claims?)/i,
    ],
    default_severity: "warning",
  }),
  presence({
    id: "SET-024",
    version: "1.2.0",
    name: "Termination on notice",
    description: "Tolling agreement should be terminable on stated notice by either party.",
    citation: settlePractice(
      "tolling-termination",
      "Tolling agreement — termination baseline",
      "https://www.americanbar.org/groups/litigation/",
    ),
    playbooks: [SETTLE_PLAYBOOK_TOLLING],
    missing_title: "Termination-on-notice clause missing",
    missing_description: "No clause permitting termination on notice was found.",
    explanation:
      "Open-ended tolling is rarely desirable; either side should be able to terminate on notice (e.g., 30 days), at which point the limitations period resumes running.",
    recommendation:
      "Add 'Termination' permitting either party to terminate on 30 days' written notice; specify that the limitations period resumes on termination.",
    present_patterns: [
      /\b(terminat(e|ion)|cancel).{0,60}(notice|days?)/is,
      /(30|thirty|10|ten|14|fourteen)\s+days?\s+(notice|written\s+notice)/i,
      // The clause commonly runs "… thirty (30) days after either Party
      // delivers written notice of termination of this Agreement" — the order
      // is notice-then-termination (not "terminate … notice") and the spelled-
      // then-parenthetical "thirty (30) days" is split from "notice", so the
      // patterns above miss it. A "notice of termination" is a termination-on-
      // notice clause by definition.
      /(?:written\s+)?notice\s+of\s+(?:termination|cancellation)\b/i,
    ],
    default_severity: "warning",
  }),
];

// ────────────────────────────────────────────────────────────────────
// G.6 — Litigation hold notice. 6 rules: SET-025..SET-030.
// ────────────────────────────────────────────────────────────────────

const LIT_HOLD_RULES: Rule[] = [
  presence({
    id: "SET-025",
    version: "1.4.0",
    name: "Triggering event / pending or anticipated litigation",
    description:
      "Litigation hold must describe the triggering event (filed or anticipated litigation / investigation).",
    citation: zubulake(),
    playbooks: [SETTLE_PLAYBOOK_LITHOLD],
    missing_title: "Triggering-event description missing",
    missing_description:
      "No description of the litigation / investigation triggering the hold was found.",
    explanation:
      "Under Zubulake IV (220 F.R.D. 212), persuasive district-court authority, the duty to preserve attaches when litigation is reasonably anticipated; FRCP 37(e) does not itself create that duty. The hold notice should describe the trigger so recipients understand scope.",
    recommendation:
      "Identify the matter (case caption / investigation), the parties, and the date the duty to preserve attached.",
    present_patterns: [
      /\b(litigation|investigation|claim|dispute|matter)/i,
      // "the Company reasonably ANTICIPATES litigation" is the present tense
      // a hold notice is written in, and the past participle alone missed it.
      /\b(anticipat\w+|pending|reasonably\s+(expects?|expected))/i,
    ],
    require_all_present: true,
  }),
  presence({
    id: "SET-026",
    version: "1.2.0",
    name: "Scope of preservation — categories of materials",
    description:
      "Hold notice must identify categories of materials to preserve (documents, emails, ESI, mobile, IM, voicemail).",
    citation: frcp37e(),
    playbooks: [SETTLE_PLAYBOOK_LITHOLD],
    missing_title: "Preservation-scope clause missing",
    missing_description: "No clause identifying the categories of materials to preserve was found.",
    explanation:
      "Rule 37(e) does not create the duty to preserve; it applies only when ESI that should have been preserved is lost because reasonable steps were not taken and cannot be restored or replaced. Relief is limited to curing prejudice, and adverse-inference or terminating sanctions require intent to deprive. The hold should enumerate categories (email, chat, mobile, cloud, shared drives, third-party platforms) so reasonable steps are taken.",
    recommendation:
      "List categories: email, instant messaging (Slack / Teams), text / SMS / mobile, voicemail, paper, shared drives, cloud storage, third-party platforms (e.g., Dropbox, Box, GitHub).",
    present_patterns: [
      /\b(email|e-mail)/i,
      /\b(text|sms|slack|teams|chat|instant\s+messag)/i,
      /\b(electronically\s+stored\s+information|esi|cloud|shared\s+drive)/i,
    ],
  }),
  presence({
    id: "SET-027",
    version: "1.1.0",
    name: "Suspension of routine deletion / retention policies",
    description:
      "Hold notice must suspend routine deletion / records-retention policies on covered materials.",
    citation: frcp37e(),
    playbooks: [SETTLE_PLAYBOOK_LITHOLD],
    missing_title: "Suspension-of-deletion clause missing",
    missing_description: "No clause suspending routine deletion / retention policies was found.",
    explanation:
      "Routine email purge / auto-delete / DLP retention sweeps should be suspended for covered custodians. Rule 37(e) does not create the duty to preserve; it applies only when ESI that should have been preserved is lost because reasonable steps were not taken and cannot be restored or replaced. Relief is limited to curing prejudice, and adverse-inference or terminating sanctions require intent to deprive.",
    recommendation:
      "Add 'Suspension of Routine Deletion' instructing recipients (and IT) to suspend auto-delete, mailbox quotas, and routine retention destruction for covered custodians.",
    present_patterns: [
      /(suspend|hold|stop).{0,40}(deletion|destruction|auto.?delete|retention)/is,
      /(do\s+not\s+delete|preserve\s+all)/i,
    ],
  }),
  presence({
    id: "SET-028",
    version: "1.2.0",
    name: "Custodian list and acknowledgment requirement",
    description: "Hold should identify covered custodians and require written acknowledgment.",
    citation: zubulakeV(),
    playbooks: [SETTLE_PLAYBOOK_LITHOLD],
    missing_title: "Custodian list / acknowledgment clause missing",
    missing_description:
      "No custodian list or acknowledgment requirement was found in the hold notice.",
    explanation:
      "Zubulake V, 229 F.R.D. 422 (S.D.N.Y. 2004), persuasive district-court authority, holds that counsel must oversee preservation. Acknowledgment establishes that custodians received and understood the hold; the custodian list scopes preservation.",
    recommendation:
      "Identify covered custodians and require each to return a signed acknowledgment within a stated period (typically 5–7 business days).",
    present_patterns: [/\b(custodian|recipient)/i, /(acknowledg(e|ment)|confirm\s+receipt)/i],
    default_severity: "warning",
  }),
  presence({
    id: "SET-029",
    name: "Point of contact for questions",
    description:
      "Hold notice should designate a point of contact (in-house or outside counsel) for questions.",
    citation: settlePractice(
      "lit-hold-poc",
      "Litigation hold — point-of-contact baseline",
      "https://www.americanbar.org/groups/litigation/",
    ),
    playbooks: [SETTLE_PLAYBOOK_LITHOLD],
    missing_title: "Point-of-contact clause missing",
    missing_description: "No designated point of contact for hold questions was found.",
    explanation:
      "Custodians often have questions about scope, format, and what to do with specific items. A designated POC ensures consistent answers and helps document the preservation effort.",
    recommendation:
      "Add 'Questions' identifying the in-house or outside counsel POC and contact information.",
    present_patterns: [/(questions?|contact|point\s+of\s+contact)/i, /(@|telephone|phone|email)/i],
    default_severity: "warning",
  }),
  presence({
    id: "SET-030",
    name: "Privilege and confidentiality reminder",
    description:
      "Hold notice itself is typically privileged work-product; the notice should remind recipients not to share it externally.",
    citation: settlePractice(
      "lit-hold-privilege",
      "Litigation hold — privilege / work-product baseline",
      "https://www.americanbar.org/groups/litigation/",
    ),
    playbooks: [SETTLE_PLAYBOOK_LITHOLD],
    missing_title: "Privilege / confidentiality reminder missing",
    missing_description:
      "No privilege / confidentiality reminder regarding the hold notice itself was found.",
    explanation:
      "The hold notice and communications regarding it are typically protected as attorney work product. A reminder helps preserve privilege and limits inadvertent waiver.",
    recommendation:
      "Add 'Confidential — Attorney Work Product / Privileged' header and a reminder not to forward externally.",
    present_patterns: [
      /(attorney\s+work\s+product|work.?product|privileged)/i,
      /(confidential|do\s+not\s+forward|do\s+not\s+share)/i,
    ],
    default_severity: "warning",
  }),
];

// ────────────────────────────────────────────────────────────────────
// Aggregate. 30 rules total.
// ────────────────────────────────────────────────────────────────────

export const SETTLEMENT_RULES: Rule[] = [
  ...RELEASE_RULES,
  ...SETTLEMENT_AGREEMENT_RULES,
  ...DEMAND_LETTER_RULES,
  ...CEASE_DESIST_RULES,
  ...TOLLING_RULES,
  ...LIT_HOLD_RULES,
];

export {
  RELEASE_RULES,
  SETTLEMENT_AGREEMENT_RULES,
  DEMAND_LETTER_RULES,
  CEASE_DESIST_RULES,
  TOLLING_RULES,
  LIT_HOLD_RULES,
};
