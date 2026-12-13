/**
 * v4 Equity / cap-table ruleset — 70 rules (spec-v4.md §6.C, Step 46).
 *
 * Nine playbooks (SAFE, convertible note, option grant, RSU, RSPA,
 * § 83(b) election, IRA, voting agreement, ROFR / co-sale). Citations
 * anchor to NVCA model docs, IRC § 409A / § 422 / § 83 / § 83(b),
 * Treas. Reg. § 1.83-2 / § 1.83-7, UCC Article 3, DGCL §§ 202, 218,
 * and state usury caps for the convertible-note family.
 *
 * Rule ids are flat `EQT-NNN` (001..070); each rule's
 * `applies_to_playbooks` restricts execution.
 */

import { GOVERNING_LAW_PRESENT } from "../../_helpers.js";
import type { Rule } from "../../../finding.js";
import {
  buildV4PresenceRule,
  expressDenial,
  buildV4LanguageRule,
  buildV4CompoundRule,
  type V4PresenceSpec,
  type V4LanguageSpec,
  type V4CompoundSpec,
} from "../_helpers.js";
import {
  EQT_PLAYBOOK_SAFE,
  EQT_PLAYBOOK_CONV_NOTE,
  EQT_PLAYBOOK_OPTION_GRANT,
  EQT_PLAYBOOK_RSU,
  EQT_PLAYBOOK_RSPA,
  EQT_PLAYBOOK_83B,
  EQT_PLAYBOOK_IRA,
  EQT_PLAYBOOK_VOTING,
  EQT_PLAYBOOK_ROFR,
  irc,
  treasReg,
  nvca,
  ycSafe,
  ucc3,
  dgcl,
  usuryGeneric,
  eqtPractice,
} from "./_helpers.js";
import { PERIOD_COUNT } from "../../../../extract/counts.js";
import { AMOUNT_IN_WORDS, CURRENCY_TOKEN } from "../../../../extract/amounts.js";

const CATEGORY = "equity";

const presence = (s: Omit<V4PresenceSpec, "category">): Rule =>
  buildV4PresenceRule({ ...s, category: CATEGORY });
const language = (s: Omit<V4LanguageSpec, "category">): Rule =>
  buildV4LanguageRule({ ...s, category: CATEGORY });
const compound = (s: Omit<V4CompoundSpec, "category">): Rule =>
  buildV4CompoundRule({ ...s, category: CATEGORY });

// ────────────────────────────────────────────────────────────────────
// C.1 — SAFE (Simple Agreement for Future Equity, Y Combinator).
// 9 rules: EQT-001..EQT-009.
// ────────────────────────────────────────────────────────────────────

const SAFE_RULES: Rule[] = [
  presence({
    id: "EQT-001",
    name: "SAFE identifies post-money vs pre-money variant",
    description:
      "Y Combinator publishes both post-money (2018+) and pre-money (legacy) SAFE templates; dilution mechanics differ materially.",
    citation: ycSafe("post-money"),
    playbooks: [EQT_PLAYBOOK_SAFE],
    missing_title: "Post-money / pre-money variant not identified",
    missing_description: "The SAFE does not state whether it is a post-money or pre-money variant.",
    explanation:
      "Post-money SAFEs (2018+) dilute existing equity but not other post-money SAFEs in the same round; pre-money SAFEs dilute each other. Investors and founders must know which they are signing.",
    recommendation:
      "Add a recital identifying the SAFE as post-money or pre-money and (for post-money) reference Y Combinator's 2018 templates.",
    present_patterns: [/post.money/i, /pre.money/i],
  }),
  presence({
    id: "EQT-002",
    name: "Conversion event defined (Equity Financing)",
    description:
      "SAFE must define the conversion event — typically the next preferred-stock financing above a threshold.",
    citation: ycSafe("post-money"),
    playbooks: [EQT_PLAYBOOK_SAFE],
    missing_title: "Equity Financing / conversion event clause missing",
    missing_description: "No Equity Financing or equivalent conversion-event definition was found.",
    explanation:
      "Without a defined Equity Financing the SAFE cannot convert. YC templates use 'Equity Financing' or 'Standard Preferred Stock' as the trigger.",
    recommendation:
      "Add a 'Definitions' clause defining Equity Financing (a bona fide transaction with the principal purpose of raising capital, pursuant to which the Company issues and sells Preferred Stock).",
    present_patterns: [
      /equity\s+financing/i,
      /preferred\s+stock\s+financing/i,
      /next\s+priced\s+round/i,
    ],
  }),
  presence({
    id: "EQT-003",
    name: "Valuation cap or discount rate stated",
    description: "SAFE must specify at least one of: valuation cap, discount rate, or MFN.",
    citation: ycSafe("post-money"),
    playbooks: [EQT_PLAYBOOK_SAFE],
    missing_title: "Valuation cap / discount / MFN missing",
    missing_description:
      "Neither a valuation cap, a discount rate, nor an MFN provision was found.",
    explanation:
      "The economic essence of a SAFE is the conversion price. Without a cap, discount, or MFN, the SAFE converts at the next round price with no investor upside.",
    recommendation:
      "Specify a 'Post-Money Valuation Cap', a 'Discount Rate' (commonly 80%), or 'Most Favored Nation' treatment — at minimum one.",
    present_patterns: [
      /post.money\s+valuation\s+cap/i,
      /valuation\s+cap/i,
      /discount\s+rate/i,
      /most\s+favored\s+nation/i,
      /\bmfn\b/i,
    ],
  }),
  presence({
    id: "EQT-004",
    name: "Liquidity event treatment",
    description: "SAFE must address acquisition / change of control before conversion.",
    citation: ycSafe("post-money"),
    playbooks: [EQT_PLAYBOOK_SAFE],
    missing_title: "Liquidity-event treatment clause missing",
    missing_description:
      "No clause was found addressing what happens on a liquidity event (acquisition, change of control, IPO).",
    explanation:
      "YC SAFE treats acquisition as a liquidity event where the investor receives the greater of (a) the purchase amount or (b) the as-converted amount. Without it the investor's exit treatment is undefined.",
    recommendation:
      "Add a 'Liquidity Event' section providing for the investor's choice of cash-back or as-converted treatment on acquisition / change of control.",
    present_patterns: [/liquidity\s+event/i, /change\s+of\s+control/i, /acquisition/i],
  }),
  presence({
    id: "EQT-005",
    name: "Dissolution event treatment",
    description: "SAFE must address treatment on dissolution.",
    citation: ycSafe("post-money"),
    playbooks: [EQT_PLAYBOOK_SAFE],
    missing_title: "Dissolution-event clause missing",
    missing_description: "No clause was found addressing dissolution.",
    explanation:
      "YC SAFE gives the investor a return-of-purchase-amount priority on dissolution before common stockholders.",
    recommendation:
      "Add a 'Dissolution Event' clause prioritizing return of purchase amount before any distribution to common.",
    present_patterns: [/dissolution/i],
  }),
  presence({
    id: "EQT-006",
    name: "MFN provision references later instruments",
    description:
      "MFN should clearly attach to subsequent SAFEs or convertible securities of the company.",
    citation: ycSafe("post-money"),
    playbooks: [EQT_PLAYBOOK_SAFE],
    missing_title: "MFN scope unclear or absent",
    missing_description:
      "No MFN clause was found, or the MFN does not specify the universe of later instruments to which it attaches.",
    explanation:
      "An MFN that does not specify 'subsequent SAFEs' or 'subsequent convertible securities' is ambiguous and may not extend to later raises.",
    recommendation:
      "Phrase the MFN to attach to 'any subsequent convertible instrument' the Company issues prior to the Equity Financing.",
    present_patterns: [
      /most\s+favored\s+nation.{0,80}(subsequent|future|later)/is,
      /\bmfn\b.{0,80}(subsequent|future|later)/is,
    ],
    default_severity: "warning",
  }),
  presence({
    id: "EQT-007",
    // 1.1.0 — the reps pillar read the NOUN "representations of" / "and
    // warranties", but a SAFE carries a "Representations" section whose
    // operative sentence uses the VERB — "the Company and the Investor each
    // REPRESENT THAT they have the authority …". A SAFE with a plain reps
    // section was told it had none. Now reads the bare "Representations"
    // heading and the "represents (and warrants) that" verb form.
    version: "1.1.0",
    name: "Representations of the company and the investor",
    description:
      "SAFE should carry baseline representations of the company and accredited-investor representation of the investor (Reg D Rule 506).",
    citation: ycSafe("post-money"),
    playbooks: [EQT_PLAYBOOK_SAFE],
    missing_title: "Reps clause missing",
    missing_description: "No company / investor representations clause was found.",
    explanation:
      "YC templates include reciprocal representations and the investor's accredited-investor representation under Reg D Rule 506(b)/(c).",
    recommendation:
      "Add 'Representations' covering the company's authority and the investor's accredited-investor status.",
    present_patterns: [
      /accredited\s+investor/i,
      /representations?\s+(?:of|and\s+warranties)|\brepresents?\s+and\s+warrants?\b|(?:company|investor|part(?:y|ies)|each)\s+(?:hereby\s+)?represents?\s+(?:and\s+warrants?\s+)?that\b|(?:^|\n)\s*(?:\d+\.?\s*)?representations?\s*[.:]/i,
    ],
  }),
  language({
    id: "EQT-008",
    version: "1.5.0",
    name: "Interest-bearing SAFE language",
    description:
      "A SAFE is not a debt instrument; interest accrual is inconsistent with the YC SAFE form.",
    citation: ycSafe("post-money"),
    playbooks: [EQT_PLAYBOOK_SAFE],
    // v1.0.0 required the literal "this SAFE shall/will bear/accrue interest",
    // which missed nearly every real-world interest grant — "the Purchase
    // Amount shall accrue interest", "bears interest at 4%", "interest accruing
    // at 8%". A SAFE that grants interest in ANY affirmative form is the
    // convertible-note-in-disguise this rule targets, so match the interest-
    // accrual verb directly and let `exclude_if` carve out the compliant "does
    // not bear interest" / "no interest shall accrue" forms.
    bad_patterns: [
      /bears?\s+interest/i,
      /(?:shall|will|must|to|may|would)\s+(?:bear|accrue)\s+interest/i,
      /interest\s+(?:shall|will|must|does|is|to)\s+accru/i,
      /interest\s+(?:accrues|accruing)/i,
      /accru(?:e|es|ing|ed)\s+interest/i,
      /(?:simple|compound)\s+interest\s+(?:of|at)\s+\d/i,
      /interest\s+(?:rate\s+)?(?:of|at)\s+(?:a\s+rate\s+of\s+)?\d/i,
    ],
    exclude_if: [
      /\bno\s+interest\b/i,
      // "never" is the adverb form of the same disclaimer: "This SAFE shall
      // never bear interest" is the compliant instrument, not a disguised note.
      /(?:shall|will|must|does|do|may|would)\s+(?:not|never)\s+(?:bear|accrue|be)\b/i,
      /(?:bears?|bearing)\s+no\s+interest/i,
      /\bwithout\s+interest\b/i,
      /\bnon-?interest(?:[-\s]?bearing)?\b/i,
      /\bnot\s+bear\s+interest\b/i,
    ],
    bad_title: "SAFE appears to bear interest — re-characterization risk",
    bad_description:
      "The SAFE includes interest-accrual language, which is inconsistent with the YC template and may indicate a convertible note in disguise.",
    explanation:
      "SAFEs are equity-like; interest is the hallmark of a convertible note. Interest accrual is also state-law-sensitive under usury caps.",
    recommendation:
      "Strike the interest provision. If interest is desired use a convertible note instead.",
    default_severity: "critical",
  }),
  presence({
    id: "EQT-009",
    version: "1.1.0",
    name: "Governing law and forum (Delaware)",
    description: "YC SAFE governing law is Delaware unless modified.",
    citation: ycSafe("post-money"),
    playbooks: [EQT_PLAYBOOK_SAFE],
    missing_title: "Governing-law clause missing",
    missing_description: "No governing-law clause was found.",
    explanation:
      "YC templates govern by Delaware law. Silence creates ambiguity about which corporate-law regime controls conversion mechanics.",
    recommendation: "Add 'Governing Law' selecting Delaware.",
    // The shared set, which reads the ADJECTIVAL form this rule missed:
    // "Delaware law governs this Agreement".
    present_patterns: [...GOVERNING_LAW_PRESENT],
    default_severity: "warning",
  }),
];

// ────────────────────────────────────────────────────────────────────
// C.2 — Convertible Promissory Note. UCC Art. 3; state usury.
// 9 rules: EQT-010..EQT-018.
// ────────────────────────────────────────────────────────────────────

const CONVERTIBLE_NOTE_RULES: Rule[] = [
  presence({
    id: "EQT-010",
    name: "Principal amount stated",
    description:
      "Convertible note must state principal (UCC § 3-104 — unconditional promise to pay a fixed amount).",
    citation: ucc3("104"),
    playbooks: [EQT_PLAYBOOK_CONV_NOTE],
    missing_title: "Principal amount missing",
    missing_description: "No stated principal amount was found.",
    explanation:
      "UCC § 3-104 requires a negotiable instrument to state an unconditional promise to pay a fixed amount of money.",
    recommendation:
      "Add 'FOR VALUE RECEIVED, [Maker] promises to pay to the order of [Payee] the principal amount of $[X]'.",
    present_patterns: [
      /principal\s+amount\s+of\s+\$/i,
      /promise(s)?\s+to\s+pay/i,
      /for\s+value\s+received/i,
    ],
  }),
  presence({
    id: "EQT-011",
    name: "Interest rate stated",
    description:
      "Convertible note should state interest rate (vs. SAFE which does not bear interest).",
    citation: ucc3("104"),
    playbooks: [EQT_PLAYBOOK_CONV_NOTE],
    missing_title: "Interest rate missing",
    missing_description: "No interest-rate clause was found.",
    explanation:
      "Convertible notes carry interest; absence is the hallmark of a SAFE. The note should specify a simple or compound rate and accrual convention.",
    recommendation:
      "Add 'Interest shall accrue on the unpaid principal at a rate of [X]% per annum, compounded annually, until paid in full or converted'.",
    present_patterns: [
      /interest\s+(rate|(?:shall|will|must)|accrues?|of\s+\d)/i,
      /(?<!\d)\d+(\.\d+)?\s*%\s*per\s+annum/i,
    ],
  }),
  language({
    id: "EQT-012",
    version: "1.3.0",
    name: "Interest rate above plausible usury threshold",
    description:
      "Most state usury caps for non-bank lenders sit in the 7–24% range; rates above 25% are heuristically usurious in many states.",
    citation: usuryGeneric(),
    playbooks: [EQT_PLAYBOOK_CONV_NOTE],
    // v1.0.0 anchored on the exact "NN% per annum" adjacency and missed the
    // equally common "NN% per year" and the spelled-out "thirty percent (30%)
    // per annum" (the ")" between the digits and "per" broke the match). Allow
    // "per year" and an optional close-paren / "/yr" so the same usurious rate
    // is caught regardless of how the drafter wrote the annualization.
    // v1.2.0 — two lookbehinds. `(?<![\d.])`: with no left boundary the pattern
    // read the digits AFTER a decimal point, so "6.75% per annum" was "75%" and
    // drew a critical usury finding (as did 8.30% and 1.25%). The second:
    // "one-half of 40% per annum" is 20%, and the figure after "of" is what the
    // rate is a fraction OF.
    bad_patterns: [
      /(?<![\d.])(?<!\b(?:halves|half|thirds?|quarters?|fourths?|fifths?|tenths?|hundredths?)\s{1,3}of\s{1,3})(2[5-9]|[3-9]\d|1\d{2,})\s*(?:%|per\s?cent(?:um)?\b)\s*\)?\s*(?:per\s+(?:annum|year)|annually|an?\s+year\b|\/\s*(?:year|yr|annum))/i,
    ],
    exclude_if: [
      /(?:not\s+to\s+exceed|(?:shall|will|must)\s+not\s+exceed|maximum\s+(?:rate\s+)?(?:permitted|allowed)|highest\s+lawful\s+rate|permitted\s+by\s+(?:applicable\s+)?law)/i,
    ],
    bad_title: "Interest rate may exceed state usury cap",
    bad_description:
      "The convertible note carries an interest rate at or above 25% per annum, which exceeds many state usury caps.",
    explanation:
      "Many state usury statutes cap non-bank consumer / commercial lending in the 7–24% range. Confirm against the applicable state's usury statute and corporate-lender exception.",
    recommendation:
      "Verify the rate against the applicable state's usury cap and corporate-borrower exception; consider a 'usury savings' clause capping at the legal maximum.",
    default_severity: "critical",
  }),
  presence({
    id: "EQT-013",
    version: "1.1.0",
    name: "Maturity date specified",
    description: "Convertible note must have a maturity date.",
    citation: ucc3("108"),
    playbooks: [EQT_PLAYBOOK_CONV_NOTE],
    missing_title: "Maturity date missing",
    missing_description: "No maturity-date clause was found.",
    explanation:
      "A promise that states no time of payment is payable on demand (UCC § 3-108(a)), so omitting a maturity date does not by itself defeat negotiability. A convertible note still needs a stated maturity date to fix when principal and interest fall due if the note does not convert.",
    recommendation:
      "Add 'Maturity Date' stating a date certain on which principal and accrued interest become due if not previously converted.",
    present_patterns: [/maturity\s+date/i, /due\s+(on|and\s+payable\s+on)/i],
  }),
  presence({
    id: "EQT-014",
    name: "Qualified financing / conversion mechanics",
    description:
      "Convertible note must define qualified-financing trigger and conversion price (discount and/or cap).",
    citation: eqtPractice(
      "convertible-note-practice",
      "Practitioner-baseline convertible note (NVCA / Cooley / Wilson Sonsini forms)",
      "https://nvca.org/model-legal-documents/",
    ),
    playbooks: [EQT_PLAYBOOK_CONV_NOTE],
    missing_title: "Qualified-financing conversion clause missing",
    missing_description: "No qualified-financing conversion mechanics were found.",
    explanation:
      "Without a defined qualified financing and conversion price, the note cannot convert — it would simply mature as debt.",
    recommendation:
      "Add 'Qualified Financing' (threshold-sized preferred-stock financing) and the conversion price = lesser of (discount × QF price) or (cap ÷ FDC).",
    present_patterns: [
      /qualified\s+financing/i,
      /next\s+equity\s+financing/i,
      /(discount\s+rate|valuation\s+cap)/i,
    ],
  }),
  presence({
    id: "EQT-015",
    name: "Change-of-control treatment",
    description: "Convertible note must address change of control before conversion.",
    citation: eqtPractice(
      "cn-change-of-control",
      "Convertible-note change-of-control practice (NVCA / Cooley)",
      "https://nvca.org/model-legal-documents/",
    ),
    playbooks: [EQT_PLAYBOOK_CONV_NOTE],
    missing_title: "Change-of-control clause missing",
    missing_description: "No change-of-control clause was found.",
    explanation:
      "Practice baseline: investor's choice of (a) repayment plus premium (1.5–2x) or (b) conversion immediately prior to the change of control at the cap.",
    recommendation:
      "Add a 'Change of Control' clause with both repayment-with-premium and pre-closing-conversion alternatives at investor option.",
    // The event has several standard names. A note whose §2.2 gives the
    // holder 2x repayment or conversion at the cap on a "Corporate
    // Transaction" (an asset sale or a merger) was told at CRITICAL that it
    // has no change-of-control clause.
    present_patterns: [
      /change\s+(?:of|in)\s+control/i,
      /sale\s+of\s+the\s+(company|business)/i,
      /\b(?:corporate\s+transaction|liquidity\s+event|deemed\s+liquidation\s+event)\b/i,
      /sale\s+of\s+all\s+or\s+substantially\s+all\s+of\s+the\s+company['’]s\s+assets/i,
    ],
  }),
  presence({
    id: "EQT-016",
    name: "Subordination acknowledgment",
    description:
      "Convertible notes are typically subordinate to senior debt — clause should say so.",
    citation: eqtPractice(
      "cn-subordination",
      "Practitioner-baseline subordination treatment",
      "https://nvca.org/model-legal-documents/",
    ),
    playbooks: [EQT_PLAYBOOK_CONV_NOTE],
    missing_title: "Subordination clause missing",
    missing_description: "No subordination clause was found.",
    explanation:
      "Practice baseline subordinates convertible notes to senior bank debt and venture debt.",
    recommendation:
      "Add 'Subordination' subordinating the note to existing and future senior indebtedness.",
    present_patterns: [/subordinat/i],
    default_severity: "warning",
  }),
  presence({
    id: "EQT-017",
    name: "Events of default enumerated",
    description: "Convertible note must enumerate events of default.",
    citation: ucc3("104"),
    playbooks: [EQT_PLAYBOOK_CONV_NOTE],
    missing_title: "Events-of-default clause missing",
    missing_description: "No events-of-default clause was found.",
    explanation:
      "Without defined defaults the lender's remedies are limited; standard list: non-payment, bankruptcy, material breach.",
    recommendation:
      "Add 'Events of Default' including non-payment, voluntary / involuntary bankruptcy, and material breach with cure period.",
    present_patterns: [/events?\s+of\s+default/i],
  }),
  presence({
    id: "EQT-018",
    version: "1.1.0",
    name: "Investor accredited-investor representation",
    description:
      "Convertible notes are sold under Reg D Rule 506; investor must represent accredited-investor status.",
    citation: eqtPractice(
      "reg-d-506",
      "SEC Regulation D Rule 506 — Accredited Investor",
      "https://www.law.cornell.edu/cfr/text/17/230.506",
    ),
    playbooks: [EQT_PLAYBOOK_CONV_NOTE],
    missing_title: "Accredited-investor representation missing",
    missing_description: "No accredited-investor representation was found.",
    explanation:
      "Rule 506(b) permits up to 35 non-accredited but sophisticated purchasers; Rule 506(c) requires every purchaser to be accredited and the issuer to take reasonable steps to verify it (17 C.F.R. § 230.506). An accredited-investor representation supports either exemption.",
    recommendation:
      "Add an 'Investor Representations' section confirming accredited-investor status under Rule 501.",
    present_patterns: [/accredited\s+investor/i],
    default_severity: "warning",
  }),
];

// ────────────────────────────────────────────────────────────────────
// C.3 — Stock Option Grant Notice + Agreement. IRC § 409A / § 422.
// 10 rules: EQT-019..EQT-028.
// ────────────────────────────────────────────────────────────────────

const OPTION_GRANT_RULES: Rule[] = [
  presence({
    id: "EQT-019",
    version: "1.1.0",
    name: "Grant date and number of shares stated",
    description:
      "Grant notice must state grant date and the number of shares subject to the option.",
    citation: irc("422", "Incentive Stock Options"),
    playbooks: [EQT_PLAYBOOK_OPTION_GRANT],
    missing_title: "Grant date / number of shares missing",
    missing_description: "No grant date or number of shares clause was found.",
    explanation:
      "Practice baseline: stating the grant date fixes the date of grant (defined in Treas. Reg. § 1.421-1(c)) against which ISO holding periods and the fair-market-value exercise price under IRC §§ 422 and 409A are measured.",
    recommendation: "Add 'Grant Date' and 'Number of Shares' lines in the grant notice header.",
    present_patterns: [
      /grant\s+date/i,
      /number\s+of\s+shares/i,
      /shares?\s+subject\s+to\s+(the\s+)?option/i,
    ],
  }),
  presence({
    id: "EQT-020",
    name: "Exercise price stated",
    description: "Option grant must state exercise price.",
    citation: irc("409A", "Stock right valuation"),
    playbooks: [EQT_PLAYBOOK_OPTION_GRANT],
    missing_title: "Exercise price missing",
    missing_description: "No exercise-price clause was found.",
    explanation:
      "IRC § 409A and § 422 both require the exercise price to be no less than fair market value at grant. Silence creates immediate § 409A exposure.",
    recommendation:
      "Add 'Exercise Price' line stating the per-share price (must be ≥ FMV at grant).",
    present_patterns: [/exercise\s+price/i, /strike\s+price/i],
  }),
  presence({
    id: "EQT-021",
    version: "1.1.0",
    name: "Fair-market-value-at-grant representation",
    description:
      "Grant must represent that the exercise price equals or exceeds FMV at grant (§ 409A safe harbor / § 422(b)(4)).",
    citation: treasReg("1.409A-1(b)(5)(iv)", "FMV safe harbors"),
    playbooks: [EQT_PLAYBOOK_OPTION_GRANT],
    missing_title: "FMV-at-grant representation missing",
    missing_description: "No fair-market-value-at-grant representation was found.",
    explanation:
      "§ 409A safe-harbor requires the exercise price to be no less than the FMV at grant. Boards typically rely on a 409A valuation; the grant should recite the FMV determination.",
    recommendation:
      "Add a recital that the exercise price is equal to or greater than the FMV of the Common Stock as determined by the Board in good faith on the Grant Date.",
    // A board resolution / valuation report often states the "fair value …
    // determined per Treas. Reg. § 1.409A-1(b)(5)(iv)" without the word
    // "market". Accept "fair value" ONLY within proximity of a 409A reference,
    // so a bare ASC-820 accounting "fair value" (a different standard) is not
    // misread as a § 409A FMV determination.
    present_patterns: [
      /fair\s+market\s+value/i,
      /\bfmv\b/i,
      /409a\s+valuation/i,
      /fair\s+value[\s\S]{0,120}\b(?:1\.)?409a|\b(?:1\.)?409a[\s\S]{0,120}fair\s+value/i,
    ],
    default_severity: "warning",
  }),
  presence({
    id: "EQT-022",
    name: "Vesting schedule stated",
    description: "Grant must state vesting schedule.",
    citation: eqtPractice(
      "vesting-practice",
      "Standard 4-year vesting / 1-year cliff practice (NVCA + Common Paper)",
      "https://nvca.org/model-legal-documents/",
    ),
    playbooks: [EQT_PLAYBOOK_OPTION_GRANT],
    missing_title: "Vesting schedule missing",
    missing_description: "No vesting-schedule clause was found.",
    explanation:
      "Standard: 4-year vesting with 1-year cliff. Absence makes the option immediately vested (the default), which is rarely intended.",
    recommendation:
      "Add 'Vesting Schedule' stating 4-year monthly vesting with a 1-year cliff (or chosen variant).",
    present_patterns: [
      /vesting\s+schedule/i,
      /(monthly|quarterly|annually)\s+(vest|over)/is,
      /cliff/i,
    ],
  }),
  presence({
    id: "EQT-023",
    name: "ISO vs NSO designation",
    description:
      "Grant must designate the option as an Incentive Stock Option (§ 422) or Non-qualified Stock Option.",
    citation: irc("422"),
    playbooks: [EQT_PLAYBOOK_OPTION_GRANT],
    missing_title: "ISO / NSO designation missing",
    missing_description: "No ISO / NSO designation was found.",
    explanation:
      "Tax treatment differs sharply: ISOs require § 422 qualification (10-year term, FMV exercise price, $100K limit, employee status, etc.); NSOs trigger ordinary income at exercise.",
    recommendation:
      "Add an 'Option Type' line clearly designating Incentive Stock Option or Non-qualified Stock Option.",
    present_patterns: [
      /incentive\s+stock\s+option/i,
      /\biso\b/i,
      /non.qualified\s+stock\s+option/i,
      /\bnso\b/i,
      /\bnqso\b/i,
    ],
  }),
  presence({
    id: "EQT-024",
    name: "ISO — $100,000 annual limit acknowledgment",
    description:
      "ISO grants vesting in any single year > $100K aggregate FMV at grant convert to NSOs (§ 422(d)).",
    citation: irc("422(d)", "ISO $100,000 limit"),
    playbooks: [EQT_PLAYBOOK_OPTION_GRANT],
    missing_title: "ISO $100K-limit acknowledgment missing",
    missing_description: "No acknowledgment of the § 422(d) ISO $100K-per-year limit was found.",
    explanation:
      "If aggregate FMV of stock with respect to which ISOs are exercisable for the first time in any calendar year exceeds $100K, the excess converts to NSO treatment.",
    recommendation:
      "Add an acknowledgment that ISOs in excess of the § 422(d) $100K annual limit are treated as NSOs.",
    present_patterns: [/\$100,?000/i, /(?:section|sec\.)\s+422\s*\(d\)/i, /100,?000.{0,40}limit/is],
    default_severity: "warning",
  }),
  presence({
    id: "EQT-025",
    version: "1.2.0",
    name: "Post-termination exercise window",
    description:
      "Option must specify post-termination exercise window (typically 3 months for ISO under § 422).",
    citation: irc("422(a)(2)", "ISO 3-month post-termination rule"),
    playbooks: [EQT_PLAYBOOK_OPTION_GRANT],
    missing_title: "Post-termination exercise window missing",
    missing_description: "No post-termination exercise window was found.",
    explanation:
      "ISO status is lost if option exercised more than 3 months after termination (12 months for disability; longer post-death). Grant should specify.",
    recommendation:
      "Add 'Post-Termination Exercise' specifying 3 months (ISO), 12 months disability, and a chosen post-death window.",
    present_patterns: [
      /post.termination/i,
      /3\s*\)?\s*(?:calendar\s+)?months?\s+after\s+termination/i,
      /ninety\s*\(?90\)?\s+(?:calendar\s+)?days?/i,
      /exercise\s+period.{0,40}termination/is,
      // The canonical ISO phrasing — "the vested portion shall remain
      // exercisable for three (3) months after such termination" — uses a
      // spelled-then-parenthetical count, the demonstrative "such", and "remain
      // exercisable" rather than "exercise period", none of which the patterns
      // above reach.
      /exercis\w+[^.]{0,30}?\b(?:months?|days?)\b[^.]{0,30}?\b(?:after|following|from)\b[^.]{0,25}?\btermination\b/i,
    ],
  }),
  presence({
    id: "EQT-026",
    name: "Option expiration / maximum term (10 years)",
    description: "ISOs cap at 10-year term per § 422(b)(3); NSOs follow the same convention.",
    citation: irc("422(b)(3)"),
    playbooks: [EQT_PLAYBOOK_OPTION_GRANT],
    missing_title: "Option-expiration / maximum-term clause missing",
    missing_description: "No expiration-date clause was found.",
    explanation:
      "Option without a stated expiration is non-qualifying under § 422 and creates uncertainty for the holder.",
    recommendation:
      "Add 'Expiration Date' stating the option expires on the 10-year anniversary of the Grant Date.",
    present_patterns: [/expiration\s+date/i, /ten\s*\(?10\)?\s+years/i, /\b10.year\s+term\b/i],
  }),
  presence({
    id: "EQT-027",
    name: "Plan reference",
    description: "Grant must reference the equity-incentive plan under which it is granted.",
    citation: eqtPractice(
      "equity-plan-reference",
      "Practitioner-baseline equity-plan reference",
      "https://nvca.org/model-legal-documents/",
    ),
    playbooks: [EQT_PLAYBOOK_OPTION_GRANT],
    missing_title: "Plan-reference missing",
    missing_description: "No equity-plan reference was found.",
    explanation:
      "Stand-alone option grants exist but are unusual; the standard pattern is grants under an equity-incentive plan with the plan controlling on conflict.",
    recommendation:
      "Reference the plan name and effective date; state that the plan controls in case of conflict.",
    present_patterns: [/equity\s+incentive\s+plan/i, /the\s+plan/i, /stock\s+plan/i],
  }),
  language({
    id: "EQT-028",
    version: "1.3.0",
    name: "Repricing without stockholder approval",
    description:
      "Most equity-incentive plans prohibit repricing without stockholder approval; standalone repricing language is suspicious.",
    citation: eqtPractice(
      "repricing-practice",
      "Equity-plan repricing practice (NYSE / Nasdaq listed-issuer rules)",
      "https://nyseguide.srorules.com/listed-company-manual/",
    ),
    playbooks: [EQT_PLAYBOOK_OPTION_GRANT],
    // v1.1.0 required the literal verb "reprice" AND the "…stockholder approval"
    // word order. Repricing is just as often written as "reduce / lower the
    // exercise price" and the condition reversed to "without approval of the
    // stockholders". Match either action verb and either order; `exclude_if`
    // keeps the good-governance negated forms ("may not reprice", "shall not
    // reduce the exercise price") silent.
    bad_patterns: [
      // "consent" is as common as "approval" in the repricing carve-out, and
      // v1.2.0 matched only the latter — "reduce the strike price without
      // shareholder consent" is the same override, unflagged.
      /(?:reprice|(?:reduc|lower|decreas|reset)\w*\s+(?:the\s+)?(?:exercise|strike|option|purchase)\s+price)[^.]{0,100}without[^.]{0,60}(?:(?:stockholder|shareholder)s?\s+(?:approval|consent)|(?:approval|consent)\s+of\s+(?:the\s+)?(?:stockholder|shareholder)s?)/is,
    ],
    // The standard exchange-required anti-repricing covenant reads "No option
    // MAY BE repriced" / "Options SHALL NOT BE repriced without stockholder
    // approval" — the passive/negated form is the good governance this rule
    // wants, but "repriced without … approval" trips the pattern. The active
    // "shall/may not reprice" was already excluded; add the passive form and the
    // "no <award> … repriced" lead-in.
    exclude_if: [
      /(?:shall|will|must|may)\s+not\s+reprice/i,
      /\bno\s+repricing\b/i,
      /\bnot\s+(?:be\s+)?repric(?:e|ed|ing)\b/i,
      /\bno\s+(?:option|award|grant|stock\s+option|sar)s?\b[^.]{0,40}\brepric/i,
      // The negated-action good-governance form, now that "reduce/lower the
      // exercise price" is a matched action: "may not reduce the exercise
      // price without stockholder approval" is the covenant, not the violation.
      /(?:shall|will|must|may)\s+not\s+(?:be\s+)?(?:reduc|lower|decreas|reset)/i,
      // Every guard above puts the negation directly on the verb, so the
      // emphatic form of the very covenant this rule wants — "Options shall,
      // under no circumstances, be repriced without stockholder approval" —
      // was reported as permitting the repricing it forbids.
      /\b(?:under\s+no\s+circumstances|in\s+no\s+event)\b[^.]{0,60}\b(?:repric|reduc|lower|decreas|reset)/i,
    ],
    bad_title: "Repricing without stockholder approval permitted",
    bad_description:
      "The grant permits the board to reprice the option without stockholder approval, in tension with listed-issuer governance and most plan terms.",
    explanation:
      "NYSE / Nasdaq listing standards generally require stockholder approval for repricing. Most well-drafted plans incorporate this constraint.",
    recommendation: "Strike the repricing override; rely on the plan's standard repricing limits.",
    default_severity: "warning",
  }),
];

// ────────────────────────────────────────────────────────────────────
// C.4 — RSU grant. IRC § 409A; Treas. Reg. § 1.83.
// 7 rules: EQT-029..EQT-035.
// ────────────────────────────────────────────────────────────────────

const RSU_RULES: Rule[] = [
  presence({
    id: "EQT-029",
    name: "Grant date and number of units",
    description: "RSU grant must state grant date and number of units.",
    citation: irc("83"),
    playbooks: [EQT_PLAYBOOK_RSU],
    missing_title: "Grant date / number of units missing",
    missing_description: "No grant date or number-of-units clause was found.",
    explanation: "Number of units and grant date anchor the § 83 income measurement.",
    recommendation: "Add 'Grant Date' and 'Number of Units' header lines.",
    present_patterns: [
      /grant\s+date/i,
      /(number\s+of\s+units|number\s+of\s+rsus|units\s+granted)/i,
    ],
  }),
  presence({
    id: "EQT-030",
    version: "1.1.0",
    name: "Vesting schedule for RSUs",
    description: "Standard 4-year vesting / 1-year cliff or similar.",
    citation: eqtPractice(
      "rsu-vesting",
      "Standard RSU vesting (Common Paper / NVCA)",
      "https://nvca.org/model-legal-documents/",
    ),
    playbooks: [EQT_PLAYBOOK_RSU],
    missing_title: "Vesting schedule missing",
    missing_description: "No RSU vesting-schedule clause was found.",
    explanation: "RSU vesting controls when settlement (and taxation) occurs.",
    recommendation: "Add 'Vesting' with cliff and tail; reference the plan.",
    present_patterns: [/\bvesting/i, /cliff/i],
  }),
  presence({
    id: "EQT-031",
    version: "1.1.0",
    name: "Settlement timing — § 409A short-term-deferral",
    description:
      "Settlement should occur within the § 409A short-term-deferral window (by the 15th day of the third month after the end of the taxable year in which the units vest) or be a § 409A-compliant deferred-compensation plan.",
    citation: treasReg("1.409A-1(b)(4)", "Short-term deferral"),
    playbooks: [EQT_PLAYBOOK_RSU],
    missing_title: "Settlement-timing clause missing",
    missing_description: "No settlement-timing clause was found.",
    explanation:
      "Under Treas. Reg. § 1.409A-1(b)(4), short-term deferral status requires settlement by the 15th day of the third month after the end of the later of the employee's or the employer's taxable year in which the right vests. Outside that window the RSU is § 409A deferred compensation.",
    recommendation:
      "Add 'Settlement' stating the units settle on (or as soon as practicable after) the vesting date, and in any event within the short-term-deferral period of Treas. Reg. § 1.409A-1(b)(4).",
    present_patterns: [/settlement/i, /short.term\s+deferral/i, /2\.5\s+months?/i],
  }),
  presence({
    id: "EQT-032",
    version: "1.1.0",
    name: "Tax-withholding mechanics",
    description:
      "RSUs are subject to FICA when they vest (IRC § 3121(v)(2)) and to federal income-tax withholding when shares are delivered (§ 3402), which may be later.",
    citation: irc("3401", "Withholding"),
    playbooks: [EQT_PLAYBOOK_RSU],
    missing_title: "Tax-withholding mechanics clause missing",
    missing_description: "No tax-withholding clause was found.",
    explanation:
      "Companies typically use sell-to-cover, net settlement, or required cash withholding to satisfy mandatory withholding at vest.",
    recommendation:
      "Add 'Tax Withholding' specifying sell-to-cover or net-share settlement and the holder's obligation if withholding cannot be satisfied.",
    present_patterns: [/withholding/i, /sell.to.cover/i, /net\s+settlement/i],
  }),
  presence({
    id: "EQT-033",
    name: "No § 83(b) for RSUs",
    description:
      "§ 83(b) elections are not available for RSUs (no current property transfer); grant should make this clear.",
    citation: treasReg("1.83-2", "§ 83(b) elections"),
    playbooks: [EQT_PLAYBOOK_RSU],
    missing_title: "§ 83(b)-not-available clause missing",
    missing_description:
      "No clause was found explaining that § 83(b) elections are not available for RSUs.",
    explanation:
      "Treas. Reg. § 1.83-2 requires property to be transferred for a § 83(b) election to be available. RSUs (mere promises) are not property until settlement.",
    recommendation:
      "Add a recital that an 83(b) election is not available with respect to the Units because no property is transferred at grant.",
    present_patterns: [
      /83\s*\(\s*b\s*\).{0,80}not\s+(available|applicable)/is,
      /no\s+((?:section|sec\.)\s+)?83\s*\(\s*b\s*\)\s+election/i,
    ],
    default_severity: "warning",
  }),
  presence({
    id: "EQT-034",
    name: "Termination of service — unvested units forfeited",
    description: "RSU grant should state that unvested units are forfeited on termination.",
    citation: eqtPractice(
      "rsu-forfeiture",
      "Standard RSU forfeiture on termination",
      "https://nvca.org/model-legal-documents/",
    ),
    playbooks: [EQT_PLAYBOOK_RSU],
    missing_title: "Termination-forfeiture clause missing",
    missing_description: "No termination-forfeiture clause was found.",
    explanation:
      "Standard practice: unvested RSUs are forfeited on termination of service for any reason. Without this, holder may claim continued vesting.",
    recommendation:
      "Add 'Termination of Service' stating any Units not vested as of the termination date are forfeited.",
    present_patterns: [/forfeit/i, /termination\s+of\s+(service|employment)/i],
    default_severity: "warning",
  }),
  presence({
    id: "EQT-035",
    name: "Plan reference and conflict-resolution",
    description: "RSU agreement must reference its plan and provide a conflict rule.",
    citation: eqtPractice(
      "rsu-plan-reference",
      "Standard plan-reference language",
      "https://nvca.org/model-legal-documents/",
    ),
    playbooks: [EQT_PLAYBOOK_RSU],
    missing_title: "Plan-reference / conflict-resolution missing",
    missing_description: "No plan reference or conflict-resolution clause was found.",
    explanation:
      "Standard pattern: the equity-incentive plan governs and controls in case of conflict.",
    recommendation:
      "Add a reference to the plan, including a statement that the plan controls on any inconsistency.",
    present_patterns: [/equity\s+incentive\s+plan/i, /the\s+plan/i],
  }),
];

// ────────────────────────────────────────────────────────────────────
// C.5 — Restricted Stock Purchase Agreement (RSPA). IRC § 83.
// 7 rules: EQT-036..EQT-042.
// ────────────────────────────────────────────────────────────────────

const RSPA_RULES: Rule[] = [
  presence({
    id: "EQT-036",
    version: "1.1.0",
    name: "Purchase price stated",
    description: "RSPA must state purchase price (often par or de minimis).",
    citation: irc("83"),
    playbooks: [EQT_PLAYBOOK_RSPA],
    missing_title: "Purchase price missing",
    missing_description: "No purchase-price clause was found.",
    explanation:
      "Without a purchase price the property is treated as compensation income at FMV on transfer (§ 83(a)).",
    recommendation: "Add 'Purchase Price' line with per-share price.",
    // "purchases 4,000,000 shares of common stock at $0.0001 per share" states
    // the price without either phrase, and a founder's agreement that did was
    // told at critical that it had none.
    present_patterns: [
      /purchase\s+price/i,
      /price\s+per\s+share/i,
      new RegExp(
        String.raw`(?:(?:${CURRENCY_TOKEN})\s?\d[\d,.]*|${AMOUNT_IN_WORDS})\s+per\s+share`,
        "i",
      ),
    ],
  }),
  presence({
    id: "EQT-037",
    version: "1.1.0",
    name: "Vesting / repurchase right",
    description: "RSPA must specify vesting schedule and corresponding repurchase right.",
    citation: dgcl("202"),
    playbooks: [EQT_PLAYBOOK_RSPA],
    missing_title: "Vesting / repurchase right missing",
    missing_description: "No vesting or repurchase-right clause was found.",
    explanation:
      "Standard pattern: 4-year vesting with 1-year cliff, and the company has the right to repurchase unvested shares at original cost on termination.",
    recommendation:
      "Add 'Vesting' and 'Repurchase Right' covering company's right to repurchase unvested shares on termination.",
    present_patterns: [/\bvesting/i, /repurchase\s+right/i, /unvested\s+shares/i],
  }),
  presence({
    id: "EQT-038",
    name: "§ 83(b) election advisory",
    description: "RSPA must include § 83(b) election advisory and 30-day deadline.",
    citation: treasReg("1.83-2", "§ 83(b) election"),
    playbooks: [EQT_PLAYBOOK_RSPA],
    missing_title: "§ 83(b) election advisory missing",
    missing_description: "No § 83(b) election advisory was found.",
    explanation:
      "Treas. Reg. § 1.83-2(b) requires the § 83(b) election to be filed within 30 days of transfer. Missing the deadline cannot be cured; the advisory protects the recipient.",
    recommendation:
      "Add an 83(b) advisory recital and exhibit the § 83(b) election form; recommend consultation with tax advisor.",
    present_patterns: [
      /83\s*\(\s*b\s*\)/i,
      /thirty\s*\(?30\)?\s+days/i,
      /30.day\s+(election|filing|window)/i,
    ],
  }),
  presence({
    id: "EQT-039",
    name: "Stock-power exhibit / escrow arrangement",
    description:
      "Repurchase right is typically enforced via stock power + escrow / book-entry restriction.",
    citation: dgcl("202"),
    playbooks: [EQT_PLAYBOOK_RSPA],
    missing_title: "Escrow / stock-power clause missing",
    missing_description: "No escrow / stock-power clause was found.",
    explanation:
      "Without escrow / stock power, the company cannot operationally enforce its repurchase right when the holder departs.",
    recommendation:
      "Add 'Escrow' attaching an assignment-separate-from-certificate stock power and depositing unvested shares with the corporate secretary.",
    present_patterns: [/escrow/i, /stock\s+power/i, /assignment\s+separate\s+from\s+certificate/i],
    default_severity: "warning",
  }),
  presence({
    id: "EQT-040",
    name: "Right of first refusal",
    description: "RSPA typically grants the company a ROFR on vested-share transfers (DGCL § 202).",
    citation: dgcl("202"),
    playbooks: [EQT_PLAYBOOK_RSPA],
    missing_title: "Right-of-first-refusal clause missing",
    missing_description: "No ROFR clause was found.",
    explanation: "Standard pattern: company ROFR on third-party transfers of vested shares.",
    recommendation:
      "Add a ROFR section on transfers of vested shares to third parties; include the standard family-trust / estate carve-outs.",
    present_patterns: [/right\s+of\s+first\s+refusal/i, /\brofr\b/i],
  }),
  presence({
    id: "EQT-041",
    version: "1.2.0",
    name: "Lock-up / market stand-off",
    description: "Modern RSPAs include a 180-day IPO lock-up.",
    citation: eqtPractice(
      "ipo-lockup",
      "FINRA Rule 5131 + practice baseline 180-day IPO lock-up",
      "https://www.finra.org/rules-guidance/rulebooks/finra-rules/5131",
    ),
    playbooks: [EQT_PLAYBOOK_RSPA],
    missing_title: "IPO lock-up / market stand-off clause missing",
    missing_description: "No lock-up / market stand-off was found.",
    explanation:
      "Underwriters require 180-day lock-ups in connection with IPO; building it into the RSPA at issuance avoids future amendments.",
    recommendation:
      "Add a 'Market Stand-Off' section requiring the holder to honor a 180-day lock-up requested by the underwriters in connection with an IPO.",
    // v1.2.0 — a lock-up is written as a covenant, not as a heading. The
    // textbook clause is "Purchaser shall not sell any Share during the one
    // hundred eighty (180) days following the effective date of the Company's
    // initial public offering, if the managing underwriter so requests" — it
    // uses neither term of art, and the bare `180\s+days` branch could not
    // read the numeral where every American agreement puts it, inside the
    // parenthetical after the spelled number.
    present_patterns: [
      /market\s+stand.?off/i,
      /lock[-\s]?up/i,
      /\(?\s*180\s*\)?\s*(?:calendar\s+)?days?/i,
      /one\s+hundred\s+(?:and\s+)?eighty\b/i,
      /(?:(?:shall|will|must)\s+not|agrees?\s+not\s+to|may\s+not)\s+(?:sell|transfer|dispose|offer)[^.]{0,140}?(?:initial\s+public\s+offering|managing\s+underwriter|underwriters?\s+(?:so\s+)?request)/i,
    ],
    default_severity: "warning",
  }),
  presence({
    id: "EQT-042",
    version: "1.1.0",
    name: "Securities-law legend on certificates",
    description: "Restricted shares must bear Rule 144 / state-securities legends.",
    citation: eqtPractice(
      "rule-144-legend",
      "SEC Rule 144 + state securities legend practice",
      "https://www.law.cornell.edu/cfr/text/17/230.144",
    ),
    playbooks: [EQT_PLAYBOOK_RSPA],
    missing_title: "Restricted-securities legend clause missing",
    missing_description: "No Rule 144 / state-securities legend clause was found.",
    explanation:
      "Restricted securities sold under § 4(a)(2) / Reg D must bear a Rule 144 legend; state securities laws often add their own legend.",
    recommendation:
      "Add a 'Legends' section requiring the Rule 144 / state-securities legends until eligibility for unrestricted resale.",
    present_patterns: [
      /rule\s+144/i,
      /restrictive\s+legend/i,
      /these\s+(shares|securities)\s+have\s+not\s+been\s+registered/i,
      // The operative legend covenant — "each certificate representing the
      // Shares shall bear legends referencing the transfer restrictions … under
      // applicable securities laws" — states the requirement without quoting
      // Rule 144 or the literal legend text.
      /\bbear\s+[^.]{0,30}?\blegends?\b/i,
    ],
  }),
];

// ────────────────────────────────────────────────────────────────────
// C.6 — § 83(b) Election Form. Treas. Reg. § 1.83-2.
// 6 rules: EQT-043..EQT-048.
// ────────────────────────────────────────────────────────────────────

const ELECTION_83B_RULES: Rule[] = [
  presence({
    id: "EQT-043",
    version: "1.2.0",
    name: "Election cites § 83(b)",
    description: "§ 83(b) election must reference IRC § 83(b).",
    citation: irc("83(b)"),
    playbooks: [EQT_PLAYBOOK_83B],
    missing_title: "§ 83(b) citation missing",
    missing_description: "No reference to IRC § 83(b) was found.",
    explanation: "Treas. Reg. § 1.83-2 requires the election to be 'an election under § 83(b)'.",
    recommendation:
      "Add the header 'Election to Include in Gross Income in Year of Transfer Pursuant to Section 83(b) of the Internal Revenue Code'.",
    // Two alternative SPELLINGS of one fact, not two facts. Requiring BOTH
    // meant the caption this rule's own recommendation asks the drafter to add
    // — "… Pursuant to Section 83(b) of the Internal Revenue Code" — did not
    // satisfy the rule: a real election carries the statutory citation and
    // never the words "83(b) election".
    //
    // The dropped alternative was also the reason the AND was load-bearing:
    // this family is named "§ 83(b) Election Form", so /83\(b\) election/
    // was answered by the title alone (`v34-title-vacuity.test.ts`). Both
    // spellings kept here carry operative text the title does not — the word
    // "Section", or the name of the Code.
    present_patterns: [
      /(?:section|sec\.)\s+83\s*\(\s*b\s*\)/i,
      /83\s*\(\s*b\s*\)\s+of\s+the\s+internal\s+revenue\s+code/i,
    ],
  }),
  presence({
    id: "EQT-044",
    name: "Taxpayer name, address, SSN",
    description: "§ 83(b) form must include taxpayer identification (Treas. Reg. § 1.83-2(e)(1)).",
    citation: treasReg("1.83-2(e)(1)", "Required content"),
    playbooks: [EQT_PLAYBOOK_83B],
    missing_title: "Taxpayer-identification fields missing",
    missing_description: "No taxpayer name / address / SSN fields were found.",
    explanation:
      "Treas. Reg. § 1.83-2(e)(1) requires the election to state the taxpayer's name, address, and taxpayer-identification number.",
    recommendation: "Include taxpayer name, address, and SSN / TIN.",
    present_patterns: [
      /(name|address).{0,40}(taxpayer|undersigned)/is,
      /social\s+security\s+number/i,
      /taxpayer\s+identification/i,
    ],
  }),
  presence({
    id: "EQT-045",
    name: "Description of property",
    description: "Election must describe the property (Treas. Reg. § 1.83-2(e)(2)).",
    citation: treasReg("1.83-2(e)(2)", "Property description"),
    playbooks: [EQT_PLAYBOOK_83B],
    missing_title: "Property description missing",
    missing_description: "No description of the property (shares + class + number) was found.",
    explanation:
      "The election must describe the property — typically '[X] shares of [Class] common stock of [Company]'.",
    recommendation: "Add the description: number of shares, class, and issuing company.",
    present_patterns: [/shares?\s+of\s+(common|preferred)\s+stock/i, /restricted\s+stock/i],
  }),
  presence({
    id: "EQT-046",
    name: "Date of transfer / restrictions",
    description:
      "Election must state the date of transfer and any restrictions (Treas. Reg. § 1.83-2(e)(3)–(4)).",
    citation: treasReg("1.83-2(e)(3)"),
    playbooks: [EQT_PLAYBOOK_83B],
    missing_title: "Date-of-transfer / restrictions clause missing",
    missing_description: "No date-of-transfer or description-of-restrictions clause was found.",
    explanation:
      "Treas. Reg. § 1.83-2(e)(3)–(4) requires the date of transfer and a description of the restrictions to which the property is subject.",
    recommendation:
      "Add 'Date of Transfer' and 'Restrictions' (e.g., subject to vesting and repurchase by the Company at original cost on termination).",
    present_patterns: [/date\s+of\s+transfer/i, /restrictions?\s+(to\s+which|on)/i],
  }),
  presence({
    id: "EQT-047",
    name: "FMV / amount paid",
    description:
      "Election must state FMV of the property at transfer and the amount paid for it (Treas. Reg. § 1.83-2(e)(5)–(6)).",
    citation: treasReg("1.83-2(e)(5)"),
    playbooks: [EQT_PLAYBOOK_83B],
    missing_title: "FMV / amount-paid clause missing",
    missing_description: "No fair-market-value or amount-paid clause was found.",
    explanation:
      "FMV and amount paid are required to compute the § 83(b) inclusion (FMV − amount paid).",
    recommendation: "Add 'Fair Market Value at Transfer' and 'Amount Paid' lines.",
    present_patterns: [/fair\s+market\s+value/i, /amount\s+paid/i],
  }),
  compound({
    id: "EQT-048",
    version: "1.3.0",
    name: "30-day filing notice + copy to employer",
    description:
      "Treas. Reg. § 1.83-2 requires filing with the IRS within 30 days (§ 1.83-2(c)) and a copy to the service recipient (§ 1.83-2(d)).",
    citation: treasReg("1.83-2", "30-day filing + copy to service recipient"),
    playbooks: [EQT_PLAYBOOK_83B],
    required_patterns: [
      // The deadline is written "thirty (30) days", "thirty days", or the
      // digits-only "30 days" the IRS model election uses; requiring the word
      // "thirty" dropped the last (most common) form.
      /(?:\bthirty\b(?:\s*\(?\s*30\s*\)?)?|\b30\b)\s+(?:calendar\s+)?days/i,
      // "IRS Service Center", but also the spelled-out "Internal Revenue
      // Service Center" (one "service") and "… Office"; the old pattern needed a
      // second literal "service" after the full name, so the spelled form missed.
      /(?:internal\s+revenue\s+service|irs)\s+(?:service\s+)?(?:cent(?:er|re)|office)/i,
      /(employer|company).{0,40}(copy|file)/is,
    ],
    min_match: 2,
    missing_title: "30-day / filing-copies recitals incomplete",
    missing_description:
      "One or more of the three Treas. Reg. § 1.83-2 procedural recitals (30-day window, IRS filing, employer copy) is missing.",
    explanation:
      "Treas. Reg. § 1.83-2(c) requires the election to be filed with the IRS within 30 days of the transfer, and § 1.83-2(d) requires a copy to be furnished to the service recipient. T.D. 9779 (2016) removed the requirement to attach a copy to the taxpayer's return for property transferred on or after January 1, 2016.",
    recommendation:
      "Add procedural recitals covering the 30-day filing window, the IRS service center, and the employer copy.",
    default_severity: "critical",
  }),
];

// ────────────────────────────────────────────────────────────────────
// C.7 — Investor Rights Agreement (IRA). NVCA model.
// 8 rules: EQT-049..EQT-056.
// ────────────────────────────────────────────────────────────────────

const IRA_RULES: Rule[] = [
  presence({
    id: "EQT-049",
    version: "1.1.0",
    name: "Demand registration rights",
    description: "IRA should include demand registration rights (NVCA Model IRA § 2).",
    citation: nvca("ira-demand-registration", "Investor Rights Agreement — Demand Registration"),
    playbooks: [EQT_PLAYBOOK_IRA],
    missing_title: "Demand registration rights clause missing",
    missing_description: "No demand registration rights clause was found.",
    explanation:
      "NVCA model provides preferred holders the right to demand Form S-1 / S-3 registrations after the IPO.",
    recommendation:
      "Add 'Demand Registration' covering S-1 demands (typically 2, after a holding period) and S-3 demands (typically unlimited, subject to a dollar minimum).",
    present_patterns: [/demand\s+registration/i, /form\s+s.1\s+demand/i],
    denied_if: expressDenial(String.raw`demand\s+registration\s+rights?`),
    denied_title: "Demand registration rights expressly denied",
    denied_description:
      "The document states that the investors have no demand registration rights, stripping out the preferred-holder liquidity mechanism the rights agreement exists to grant.",
  }),
  presence({
    id: "EQT-050",
    name: "Piggyback registration rights",
    description:
      "IRA should provide piggyback rights letting investors include their shares in company-initiated registrations.",
    citation: nvca("ira-piggyback", "IRA — Piggyback Registration"),
    playbooks: [EQT_PLAYBOOK_IRA],
    missing_title: "Piggyback registration rights clause missing",
    missing_description: "No piggyback registration rights clause was found.",
    explanation:
      "NVCA model gives preferred holders piggyback rights on company-initiated registrations (with underwriter cutback).",
    recommendation:
      "Add 'Piggyback Registration' including underwriter cutback and pro rata allocation.",
    present_patterns: [/piggyback/i],
  }),
  presence({
    id: "EQT-051",
    name: "Form S-3 registration rights",
    description: "IRA should provide separate S-3 demand mechanics.",
    citation: nvca("ira-s3", "IRA — S-3 Registration"),
    playbooks: [EQT_PLAYBOOK_IRA],
    missing_title: "S-3 demand registration clause missing",
    missing_description: "No S-3 demand registration clause was found.",
    explanation: "NVCA model includes a separate S-3 demand right (cheaper, shelf registration).",
    recommendation: "Add 'Form S-3 Registration' with the customary $1M-$5M aggregate minimum.",
    present_patterns: [/form\s+s.3/i, /\bs.3\s+registration/i],
    default_severity: "warning",
  }),
  presence({
    id: "EQT-052",
    version: "1.2.0",
    name: "Pro rata participation rights",
    description: "Major investors get pro rata participation in subsequent issuances.",
    citation: nvca("ira-pro-rata", "IRA — Pro Rata Right"),
    playbooks: [EQT_PLAYBOOK_IRA],
    missing_title: "Pro rata rights clause missing",
    missing_description: "No pro rata rights clause was found.",
    explanation:
      "NVCA model preserves ownership percentage for major investors in subsequent rounds.",
    recommendation:
      "Add a 'Right to Maintain Proportionate Ownership' section with a major-investor threshold and the standard excluded-issuance carve-outs.",
    // "pro\s.?rata" required whitespace, so the hyphenated "pro-rata" and the
    // closed "prorata" were missed; use "pro[\s-]?rata".
    present_patterns: [/pro[\s-]?rata/i, /right\s+to\s+maintain/i, /preemptive/i],
    denied_if: expressDenial(String.raw`pro[\s-]?rata\s+(?:participation\s+)?rights?`),
    denied_title: "Pro rata participation right expressly denied",
    denied_description:
      "The document states that the investors have no pro rata right to participate in future issuances, eliminating the anti-dilution protection the rights agreement confers on major investors.",
  }),
  presence({
    id: "EQT-053",
    version: "1.1.0",
    name: "Information rights",
    description: "Annual / quarterly financials, monthly financials at threshold, budget.",
    citation: nvca("ira-info-rights", "IRA — Information Rights"),
    playbooks: [EQT_PLAYBOOK_IRA],
    missing_title: "Information rights clause missing",
    missing_description: "No information-rights clause was found.",
    explanation: "NVCA model grants major investors quarterly + annual + budget information.",
    recommendation:
      "Add 'Information Rights' for major investors with the standard cadence and an inspection right.",
    present_patterns: [
      // The section is headed "INFORMATION AND INSPECTION RIGHTS" as often as
      // "Information Rights".
      /information\s+(?:and\s+inspection\s+)?rights|inspection\s+rights/i,
      // Either order, the MONTHLY cadence, and the word "financial" optional:
      // "UNAUDITED MONTHLY financial statements", "unaudited QUARTERLY
      // STATEMENTS", "AUDITED ANNUAL STATEMENTS". The cadence-first,
      // financial-required form read none of them, and a section that delivers
      // four sets of statements was reported at `critical` as delivering none.
      /(?:audited|unaudited)?\s*(?:monthly|quarterly|annual|semi-?annual)\s+(?:audited|unaudited)?\s*(?:financial\s+)?statements?/i,
    ],
  }),
  presence({
    id: "EQT-054",
    version: "1.1.0",
    name: "Right of first offer on new issuances",
    description:
      "Often combined with pro rata: investors get a right of first offer on new securities issuances.",
    citation: nvca("ira-rofo", "IRA — Right of First Offer"),
    playbooks: [EQT_PLAYBOOK_IRA],
    missing_title: "Right-of-first-offer clause missing",
    missing_description: "No right-of-first-offer clause was found.",
    explanation:
      "NVCA-style IRA: company must offer new securities to existing investors before third parties.",
    recommendation:
      "Add 'Right of First Offer' on new securities subject to standard exclusions (employee equity, conversions, M&A).",
    // The same right is headed "PREEMPTIVE RIGHTS" in a large share of
    // investors' rights agreements, and "pro rata rights" or "participation
    // rights" in others. The NVCA model calls it a right of first offer; the
    // documents do not always follow.
    present_patterns: [
      /right\s+of\s+first\s+offer/i,
      /\brofo\b/i,
      /preemptive\s+rights?/i,
      /(?:pro\s+rata|participation)\s+rights?/i,
    ],
    default_severity: "warning",
  }),
  presence({
    id: "EQT-055",
    version: "1.1.0",
    name: "Market stand-off / lock-up on IPO",
    description: "IRA should impose an IPO lock-up on investors.",
    citation: eqtPractice(
      "finra-5131-ira",
      "FINRA Rule 5131 + practice baseline 180-day lock-up",
      "https://www.finra.org/rules-guidance/rulebooks/finra-rules/5131",
    ),
    playbooks: [EQT_PLAYBOOK_IRA],
    missing_title: "IPO market stand-off / lock-up clause missing",
    missing_description: "No IPO market-stand-off clause was found.",
    explanation: "Underwriters require 180-day IPO lock-ups from significant pre-IPO holders.",
    recommendation:
      "Add a 180-day market-stand-off section with the customary underwriter-flexibility clause.",
    present_patterns: [/market\s+stand.?off/i, /lock[-\s]?up/i, /180\s*\)?\s*days?/i],
    default_severity: "warning",
  }),
  presence({
    id: "EQT-056",
    // 1.1.0 — the rule's own name is "upon IPO / MERGER", but the pattern read
    // only "sale of the company" as the event, and its 80-character window could
    // not reach the IPO reference when the clause terminates "on the earlier of
    // a deemed-liquidation event (merger) and the date three years after the
    // Company's initial public offering" — the exact NVCA two-prong form. Added
    // merger / deemed-liquidation / change-of-control and widened the window
    // within the sentence.
    version: "1.1.0",
    name: "Termination of rights upon IPO / merger",
    description:
      "Most rights in the IRA terminate on IPO or sale of the company (except registration rights, which terminate later).",
    citation: nvca("ira-termination", "IRA — Termination"),
    playbooks: [EQT_PLAYBOOK_IRA],
    missing_title: "IRA termination clause missing",
    missing_description: "No termination clause was found.",
    explanation:
      "NVCA model terminates information / participation / observer rights on an IPO or sale; registration rights survive for 3–7 years post-IPO.",
    recommendation:
      "Add 'Termination of Covenants' terminating most rights on IPO / sale, with registration rights surviving for a fixed post-IPO term.",
    present_patterns: [
      /termin(?:ate|ation|ates)\b[^.]{0,120}?(?:ipo|initial\s+public\s+offering|sale\s+of\s+the\s+company|\bmerger\b|deemed[-\s]liquidation|change\s+of\s+control|acquisition\s+of\s+the\s+company)/is,
    ],
    default_severity: "warning",
  }),
];

// ────────────────────────────────────────────────────────────────────
// C.8 — Voting Agreement. DGCL § 218.
// 7 rules: EQT-057..EQT-063.
// ────────────────────────────────────────────────────────────────────

const VOTING_AGREEMENT_RULES: Rule[] = [
  presence({
    id: "EQT-057",
    version: "1.2.0",
    name: "Election of directors covenant",
    description:
      "Voting agreement should bind stockholders to vote for the agreed board composition.",
    citation: dgcl("218"),
    playbooks: [EQT_PLAYBOOK_VOTING],
    missing_title: "Election-of-directors covenant missing",
    missing_description:
      "No covenant binding stockholders to vote for designated directors was found.",
    explanation:
      "DGCL § 218(c) permits voting agreements. NVCA model uses one to enforce board designation rights.",
    recommendation:
      "Add 'Election of Directors' binding each stockholder to vote all of its shares to elect the designees per the charter.",
    present_patterns: [
      /vote\s+(in\s+favou?r|to\s+elect)/i,
      /(elect|appoint).{0,40}designees/i,
      // The canonical covenant: "vote all shares … so as to elect to the Board
      // … directors designated by [holders]". The verb and object sit apart,
      // and "designated"/"nominated" is as common as "designees".
      // `\belect\b` cannot match "elected", which is how the covenant is
      // actually written: "each Stockholder shall vote its Shares so that one
      // director IS ELECTED by the holders of Series A Preferred Stock". And
      // the covenant is as often framed by RESULT — "shall vote all Shares so
      // that the Board consists of five directors" — as by the verb.
      /vote\b[^.]{0,160}\belect(?:s|ed|ing|ion)?\b[^.]{0,40}(?:to\s+the\s+)?(?:board|director)/i,
      /vote\b[^.]{0,120}?\bso\s+that[^.]{0,120}?\b(?:board|directors?)\b/i,
      /(?:elect|appoint)\w*[^.]{0,60}(?:designee|designated|nominat)/i,
    ],
  }),
  presence({
    id: "EQT-058",
    version: "1.1.0",
    name: "Drag-along covenant",
    description:
      "Voting agreement typically carries the drag-along covenant requiring stockholders to support an approved sale.",
    citation: nvca("va-drag-along", "Voting Agreement — Drag-Along"),
    playbooks: [EQT_PLAYBOOK_VOTING],
    missing_title: "Drag-along covenant missing",
    missing_description: "No drag-along covenant was found in the voting agreement.",
    explanation:
      "Drag-alongs bind all stockholders to vote for and execute documents for an approved sale of the company.",
    recommendation:
      "Add 'Drag-Along' triggered by requisite preferred / board approval, with standard appraisal-protection carve-out.",
    // "bring-along" is a recognized synonym for drag-along; an agreement
    // drafted around it was reported as missing the covenant.
    present_patterns: [/(?:drag|bring).along/i],
  }),
  presence({
    id: "EQT-059",
    name: "Irrevocable proxy",
    description:
      "Voting agreements typically grant an irrevocable proxy to back the voting covenant (DGCL § 212).",
    citation: dgcl("212"),
    playbooks: [EQT_PLAYBOOK_VOTING],
    missing_title: "Irrevocable proxy clause missing",
    missing_description: "No irrevocable proxy was found.",
    explanation:
      "DGCL § 212 permits an irrevocable proxy if coupled with an interest. Without it the voting covenant is hard to enforce in practice.",
    recommendation:
      "Add an 'Irrevocable Proxy' coupled with an interest in favor of the corporation / specified party to vote per the covenants.",
    present_patterns: [/irrevocable\s+proxy/i],
    default_severity: "warning",
  }),
  presence({
    id: "EQT-060",
    name: "Successor / transferee covenant",
    description: "Transferees of shares must agree to be bound by the voting agreement.",
    citation: nvca("va-transferee", "Voting Agreement — Transferee Bound"),
    playbooks: [EQT_PLAYBOOK_VOTING],
    missing_title: "Transferee-bound covenant missing",
    missing_description: "No transferee-bound covenant was found.",
    explanation:
      "Standard pattern: transfers are conditioned on the transferee executing a joinder to the voting agreement.",
    recommendation:
      "Add 'Transferee Joinder' conditioning permitted transfers on the transferee's joinder to the voting agreement.",
    present_patterns: [/transferee.{0,40}(bound|joinder)/is, /joinder/i],
    default_severity: "warning",
  }),
  presence({
    id: "EQT-061",
    name: "Specific performance / equitable remedies",
    description: "Voting agreements should provide for specific performance / injunctive relief.",
    citation: nvca("va-remedies", "Voting Agreement — Remedies"),
    playbooks: [EQT_PLAYBOOK_VOTING],
    missing_title: "Specific-performance clause missing",
    missing_description: "No specific-performance / equitable-relief clause was found.",
    explanation:
      "Damages are usually inadequate for voting-agreement breaches; specific performance is essential.",
    recommendation:
      "Add 'Equitable Remedies' acknowledging irreparable harm and authorizing injunctive / specific-performance relief without bond.",
    present_patterns: [/specific\s+performance/i, /injunctive\s+relief/i, /irreparable/i],
  }),
  presence({
    id: "EQT-062",
    version: "1.1.0",
    name: "Termination on IPO / sale",
    description: "Voting agreement should terminate on IPO or sale of the company.",
    citation: nvca("va-termination", "Voting Agreement — Termination"),
    playbooks: [EQT_PLAYBOOK_VOTING],
    missing_title: "Voting-agreement termination clause missing",
    missing_description: "No termination clause was found.",
    explanation: "Without an IPO / sale termination, voting controls survive the liquidity event.",
    recommendation:
      "Add 'Termination' ending the agreement upon the earlier of an IPO and a sale of the company.",
    // A voting agreement usually terminates on an IPO or a Sale, listed as
    // branches of one "terminate upon the earliest of: (a) … (b) …" sentence —
    // so "Sale of the Company" can sit well past 80 chars from "terminate", and
    // the IPO branch is written "(underwritten) public offering", not "IPO".
    present_patterns: [
      /termin(ate|ation)[^.]{0,200}(?:\bipo\b|(?:underwritten\s+)?public\s+offering|firm.commitment|sale\s+of\s+the\s+company)/is,
    ],
    default_severity: "warning",
  }),
  presence({
    id: "EQT-063",
    name: "Stock-power-of-attorney for drag-along",
    description:
      "Drag-along enforcement is strengthened by a power-of-attorney in favor of the company / dragging party.",
    citation: nvca("va-poa", "Voting Agreement — POA"),
    playbooks: [EQT_PLAYBOOK_VOTING],
    missing_title: "POA-for-drag-along clause missing",
    missing_description: "No power-of-attorney for drag-along signatures was found.",
    explanation:
      "Practice baseline: stockholders grant a POA so signatures on drag-along sale documents can be obtained even if the holder refuses.",
    recommendation:
      "Add a 'Power of Attorney' coupled with an interest authorizing execution of sale documents on the holder's behalf when drag-along is triggered.",
    present_patterns: [/power\s+of\s+attorney/i, /coupled\s+with\s+an\s+interest/i],
    default_severity: "info",
  }),
];

// ────────────────────────────────────────────────────────────────────
// C.9 — ROFR / Co-Sale Agreement. DGCL § 202.
// 7 rules: EQT-064..EQT-070.
// ────────────────────────────────────────────────────────────────────

const ROFR_RULES: Rule[] = [
  presence({
    id: "EQT-064",
    version: "1.1.0",
    name: "ROFR — company right",
    description: "Company should have a primary right of first refusal on third-party transfers.",
    citation: dgcl("202"),
    playbooks: [EQT_PLAYBOOK_ROFR],
    missing_title: "Company-ROFR clause missing",
    missing_description: "No company right-of-first-refusal clause was found.",
    explanation: "Standard tier: company has the first right; investors have the secondary right.",
    recommendation:
      "Add 'Company Right of First Refusal' as the primary tier on transfers by founders / common holders.",
    present_patterns: [
      // Either ORDER — the legend reads "subject to a right of first refusal
      // ... on file at the COMPANY's principal office" — and the OPERATIVE
      // form, which never repeats the defined phrase: the section is headed
      // "RIGHT OF FIRST REFUSAL" and the clause reads "The COMPANY MAY ELECT
      // TO PURCHASE all or any portion of the shares described in the Transfer
      // Notice".
      /(company|corporation)[^.]{0,60}right\s+of\s+first\s+refusal/is,
      /right\s+of\s+first\s+refusal[^.]{0,80}(company|corporation)/is,
      /\b(?:the\s+)?Company\s+may\s+elect\s+to\s+purchase\b/i,
    ],
  }),
  presence({
    id: "EQT-065",
    version: "1.1.0",
    name: "ROFR — investor secondary right",
    description: "Investors get a secondary ROFR to the extent the company does not exercise.",
    citation: nvca("rofr-investor", "ROFR / Co-Sale — Investor Tier"),
    playbooks: [EQT_PLAYBOOK_ROFR],
    missing_title: "Investor secondary ROFR missing",
    missing_description: "No investor secondary ROFR clause was found.",
    explanation:
      "If the company does not exercise its primary ROFR, investors typically have a pro rata secondary right.",
    recommendation: "Add 'Investor Right of First Refusal' as a pro rata secondary tier.",
    present_patterns: [
      /(investor|stockholder)[^.]{0,60}right\s+of\s+first\s+refusal/is,
      /right\s+of\s+first\s+refusal[^.]{0,80}(investor|stockholder)/is,
      /secondary\s+(right|tier)/i,
      // The operative form: "Each INVESTOR MAY THEN ELECT TO PURCHASE its pro
      // rata share of the remaining shares, and may OVERSUBSCRIBE for any
      // shares other Investors do not take."
      /\bEach\s+Investor\s+may\s+(?:then\s+)?elect\s+to\s+purchase\b|\boversubscrib\w+/i,
    ],
  }),
  presence({
    id: "EQT-066",
    version: "1.1.0",
    name: "Co-sale right",
    description:
      "Investors should have a co-sale right to participate pro rata in transfers above thresholds.",
    citation: nvca("rofr-co-sale", "ROFR / Co-Sale — Co-Sale Right"),
    playbooks: [EQT_PLAYBOOK_ROFR],
    missing_title: "Co-sale right clause missing",
    missing_description: "No co-sale clause was found.",
    explanation: "Standard NVCA pattern: investors participate pro rata when founders sell.",
    recommendation:
      "Add 'Co-Sale Right' allowing investors to participate pro rata when transferring stockholder elects to sell.",
    // "Co-sale" and "tag-along" are the SAME RIGHT under two names — the US
    // venture form says the first, the European form the second — so requiring
    // BOTH made this a rule no compliant document could satisfy, at
    // `critical`, on an agreement whose Section 2 is headed "RIGHT OF
    // CO-SALE".
    //
    // The conjunction was also doing a second job by accident: the bare word
    // "co-sale" sits in this family's own TITLE, so an OR of the two bare
    // spellings would be satisfied by the title alone. The repair REPLACES the
    // vacuous spelling rather than simply OR-ing it — each alternative is a
    // phrase the operative clause carries and the title does not.
    present_patterns: [
      /right\s+of\s+co.sale|co.sale\s+right/i,
      /tag.along/i,
      /participate\s+in\s+the\s+(?:proposed\s+)?transfer/i,
      /pro\s+rata\s+portion\s+of\s+the\s+total\s+shares/i,
    ],
  }),
  presence({
    id: "EQT-067",
    name: "Permitted transfers carve-outs",
    description: "Carve-outs for permitted family / estate-planning / affiliate transfers.",
    citation: nvca("rofr-permitted", "ROFR / Co-Sale — Permitted Transfers"),
    playbooks: [EQT_PLAYBOOK_ROFR],
    missing_title: "Permitted-transfers carve-out missing",
    missing_description: "No permitted-transfers carve-out was found.",
    explanation:
      "Standard carve-outs: transfers to family trusts for estate planning, to affiliates, to controlled entities — subject to joinder.",
    recommendation:
      "Add 'Permitted Transfers' enumerating estate-planning, affiliate, and intra-family transfers subject to joinder.",
    present_patterns: [/permitted\s+transfer/i, /family\s+(member|trust)/i],
    default_severity: "warning",
  }),
  presence({
    id: "EQT-068",
    version: "1.2.0",
    name: "Notice and election windows",
    description: "ROFR / co-sale need clear notice and election windows.",
    citation: nvca("rofr-mechanics", "ROFR / Co-Sale — Mechanics"),
    playbooks: [EQT_PLAYBOOK_ROFR],
    missing_title: "Notice / election windows missing",
    missing_description: "No notice and election-window mechanics were found.",
    explanation:
      "Mechanics typically: 15 days for company election, 10 days for investor election, with a 60-day sale window if neither exercises.",
    recommendation: "Add explicit notice / election windows for each tier.",
    present_patterns: [
      new RegExp(
        String.raw`(${PERIOD_COUNT})\s*(day|business\s+day|calendar\s+day)s?\s+(after|to\s+elect)`,
        "i",
      ),
      /notice\s+of\s+(intended\s+)?transfer/i,
    ],
    default_severity: "warning",
  }),
  presence({
    id: "EQT-069",
    version: "1.1.0",
    name: "Termination upon IPO",
    description: "ROFR / co-sale should terminate on IPO.",
    citation: nvca("rofr-termination", "ROFR / Co-Sale — Termination"),
    playbooks: [EQT_PLAYBOOK_ROFR],
    missing_title: "IPO-termination clause missing",
    missing_description: "No IPO-termination clause was found.",
    explanation:
      "Without termination, transfer restrictions survive into the public-company period when they would be inoperable / unenforceable.",
    recommendation:
      "Add 'Termination' ending the agreement on the earlier of an IPO or a qualifying sale.",
    present_patterns: [
      // A term clause ends the agreement without ever using the word:
      // "continues until the earliest of the closing of a FIRM-COMMITMENT
      // UNDERWRITTEN PUBLIC OFFERING". Same repair as GOV-041.
      /(?:termin(?:ate|ation)|continues?\s+until|remains?\s+in\s+(?:full\s+force|effect)\s+until|expires?\s+(?:on|upon)|ends?\s+(?:on|upon))[\s\S]{0,140}?(?:\bipo\b|(?:(?:initial|qualified|firm[-\s]commitment|underwritten|registered)\s+)*public\s+offering)/is,
    ],
    default_severity: "warning",
  }),
  presence({
    id: "EQT-070",
    name: "DGCL § 202 noting requirement acknowledged",
    description: "Transfer restrictions must be noted on share records (DGCL § 202).",
    citation: dgcl("202"),
    playbooks: [EQT_PLAYBOOK_ROFR],
    missing_title: "§ 202 noting requirement clause missing",
    missing_description:
      "No clause was found requiring the transfer restrictions to be noted conspicuously on share records.",
    explanation:
      "DGCL § 202(a) makes transfer restrictions enforceable only against parties with notice — typically requiring a legend on the certificate or notation on the book-entry record.",
    recommendation:
      "Add 'Legend on Certificates / Book-Entry Notation' requiring conspicuous notation per DGCL § 202.",
    present_patterns: [
      /(?:section|sec\.)\s+202/i,
      /(legend|notation).{0,80}(transfer|restrictions)/is,
    ],
    default_severity: "warning",
  }),
];

// ────────────────────────────────────────────────────────────────────
// Aggregate. 70 rules total.
// ────────────────────────────────────────────────────────────────────

export const EQUITY_RULES: Rule[] = [
  ...SAFE_RULES,
  ...CONVERTIBLE_NOTE_RULES,
  ...OPTION_GRANT_RULES,
  ...RSU_RULES,
  ...RSPA_RULES,
  ...ELECTION_83B_RULES,
  ...IRA_RULES,
  ...VOTING_AGREEMENT_RULES,
  ...ROFR_RULES,
];

export {
  SAFE_RULES,
  CONVERTIBLE_NOTE_RULES,
  OPTION_GRANT_RULES,
  RSU_RULES,
  RSPA_RULES,
  ELECTION_83B_RULES,
  IRA_RULES,
  VOTING_AGREEMENT_RULES,
  ROFR_RULES,
};
