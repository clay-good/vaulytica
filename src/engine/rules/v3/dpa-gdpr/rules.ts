/**
 * DPA-GDPR ruleset — 55 rules (spec-v3.md §29 / Step 24).
 *
 * Article 28(3) enumerated clauses + Article 28(2)/(4)/(9) governance +
 * Articles 30, 32, 33, 35, 27, 37 + Chapter V international transfer
 * rules + quality-of-text rules.
 *
 * Each rule is scoped to `["dpa-controller-processor",
 * "dpa-processor-subprocessor", "scc-module-2", "scc-module-3"]` so
 * the v2 launch suite is untouched when no DPA playbook is active.
 */

import { expressDenial } from "../../_helpers.js";
import { INSTRUMENT_NOUN_I } from "../../../../extract/instrument-kinds.js";
import { DATE_SHAPE } from "../../../../extract/dates.js";
import type { Rule } from "../../../finding.js";
import {
  buildLanguageRule,
  buildPresenceRule,
  type LanguageSpec,
  type PresenceSpec,
  type RegulatedRuleConfig,
} from "../_regulated-rule.js";
import { INTERNATIONAL_TRANSFER } from "../_transfer-context.js";

const DPA_PLAYBOOKS = [
  "dpa-controller-processor",
  "dpa-processor-subprocessor",
  "scc-module-2",
  "scc-module-3",
];

/**
 * The Article 28(3) clauses the EU SCC Module Two and Module Three text SUPPLIES.
 *
 * An executed SCC set is a cover page, a list of option selections, and three
 * completed annexes. Clause 8's documented-instructions obligation, Clause 8.5's
 * deletion-or-return, Clause 8.6's breach notification, Clause 9's sub-processor
 * flow-down, Clause 12's liability and Clause 16's termination all live in the
 * Commission Implementing Decision the document adopts — and Clause 2
 * (invariability) is why a well-drafted one does not restate them. Re-running
 * this ruleset against such a document found none of the words and reported ten
 * of these missing at CRITICAL on a form that satisfies every one.
 *
 * The rules NOT listed here are the ones the form cannot supply about itself:
 * the Annex I.B description (DPA-001..003), the Annex II and Annex III
 * attachments (DPA-039, DPA-040), the Article 27 representative named in Annex
 * I.A (DPA-030), the document's own effective date (DPA-044) and its notice
 * addresses (DPA-051). Those stay live, and are what fires when an SCC arrives
 * with its annexes missing.
 */
const SUPPLIED_BY_THE_SCC_TEXT = new Set([
  "DPA-006",
  "DPA-007",
  "DPA-008",
  "DPA-009",
  "DPA-010",
  "DPA-011",
  "DPA-012",
  "DPA-013",
  "DPA-014",
  "DPA-015",
  "DPA-016",
  "DPA-017",
  "DPA-018",
  "DPA-020",
  "DPA-021",
  "DPA-022",
  "DPA-024",
  "DPA-025",
  "DPA-028",
  "DPA-029",
  // The GDPR vocabulary comes WITH the adopted clauses: the Decision's text is
  // where "personal data breach" is used as the defined term, and an executed
  // set that does not restate Clause 8.6 does not restate the term either.
  // Left live, this told a Module Two set drafted entirely in GDPR vocabulary
  // that it uses none. The rule keeps its teeth where it earned them — the
  // corpus fixture that writes "data breach" and disclaims the defined-term
  // framework is a `dpa-controller-processor` document, not an adopted form.
  "DPA-041",
  "DPA-045",
  "DPA-047",
  "DPA-052",
  "DPA-053",
  "DPA-054",
]);

const CONFIG: RegulatedRuleConfig = {
  category: "dpa-gdpr",
  applies_to_playbooks: DPA_PLAYBOOKS,
  cite_for(citation: string) {
    // 🚨 This returned the GDPR's ELI for EVERY citation in the ruleset, and
    // five of them name a DIFFERENT INSTRUMENT: Commission Implementing
    // Decision (EU) 2021/914, the Standard Contractual Clauses. So a DPA's
    // bibliography — the list of authorities an attorney checks — read
    //
    //   [11] Commission Implementing Decision (EU) 2021/914, Clause 14
    //        — https://eur-lex.europa.eu/eli/reg/2016/679/oj
    //
    // pointing at Regulation 2016/679. The SCCs are at their own ELI, and the
    // `transfer` ruleset two directories over already cites them correctly:
    // every other `cite_for` in the tree that spans more than one instrument
    // BRANCHES on the citation, and this was the only one that did not.
    const scc = citation.includes("2021/914");
    return {
      id: `${scc ? "scc" : "gdpr"}-${citation.replace(/[^A-Za-z0-9]+/g, "-").toLowerCase()}`,
      source_url: scc
        ? "https://eur-lex.europa.eu/eli/dec_impl/2021/914/oj"
        : "https://eur-lex.europa.eu/eli/reg/2016/679/oj",
    };
  },
  supplied_by_standard_form: SUPPLIED_BY_THE_SCC_TEXT,
};

const presence = (s: PresenceSpec): Rule => buildPresenceRule(s, CONFIG);
const language = (s: LanguageSpec): Rule => buildLanguageRule(s, CONFIG);

export const DPA_GDPR_RULES: Rule[] = [
  // ────────────────────────────────────────────────────────────────
  // Article 28(3) introductory paragraph — subject-matter, duration,
  // nature, purpose, type of personal data, categories of data
  // subjects, controller obligations
  // ────────────────────────────────────────────────────────────────
  presence({
    id: "DPA-001",
    version: "1.2.0",
    name: "Subject-matter of processing identified",
    description: "DPA must identify the subject-matter of the processing.",
    citation: "GDPR Art. 28(3) introductory",
    missing_title: "Subject-matter of processing not identified",
    missing_description: "No clause was found identifying the subject-matter of the processing.",
    explanation:
      "Article 28(3) requires the controller-processor contract to set out the subject-matter and duration of the processing, the nature and purpose, the type of personal data, the categories of data subjects, and the obligations and rights of the controller.",
    recommendation:
      "Add a 'Subject-matter of Processing' clause or an Annex describing the services giving rise to processing.",
    // "Subject Matter and Duration" is the SCC Annex I.B heading and the
    // standard section heading of a commercial DPA — a clause so headed that
    // then describes the processing has identified its subject matter.
    // A DPA rarely gives subject matter a heading of its own: Article 28(3)
    // names five things in one breath, and the drafter follows, both in the
    // heading ("SUBJECT MATTER, DURATION, NATURE AND PURPOSE") and in the
    // sentence under it ("The subject matter, duration, nature and purpose of
    // the processing ... are set out in Annex 1"). The original patterns
    // required "subject-matter" and "of the processing" to be ADJACENT, so
    // the one form every commercial DPA actually uses was the one form that
    // could not match, and a textbook Article 28 agreement reported its own
    // subject matter missing at `critical`. The bounded gap crosses the other
    // four Article 28(3) nouns without crossing a sentence.
    present_patterns: [
      /subject[- ]matter\s+of\s+(the\s+)?processing/i,
      /scope\s+of\s+processing/i,
      /subject[- ]matter\s+and\s+duration/i,
      /subject[- ]matter\b[^.\n]{0,80}?\bof\s+(?:the\s+)?processing\b/i,
      /subject[- ]matter\s*,\s*(?:and\s+)?duration\b/i,
      // The SCC form's own heading for the same content. Annex I.B is headed
      // "DESCRIPTION OF TRANSFER" and is where an executed SCC set states the
      // subject matter, the duration, the nature and the purpose — the whole
      // Article 28(3) introductory paragraph. It never uses the phrase
      // "subject-matter of the processing", so all five patterns above missed
      // a completed annex and this fired at CRITICAL on it.
      /description\s+of\s+(?:the\s+)?transfer/i,
    ],
  }),
  presence({
    id: "DPA-002",
    version: "1.2.0",
    name: "Duration of processing specified",
    description: "DPA must specify the duration of the processing.",
    citation: "GDPR Art. 28(3) introductory",
    missing_title: "Duration of processing not specified",
    missing_description: "No clause was found specifying how long the processing will continue.",
    explanation: "Article 28(3) requires the duration of the processing to be set out.",
    recommendation:
      "State that processing continues for the term of the agreement plus a defined wind-down period.",
    // Same enumerated form as DPA-001 ("the subject matter, duration, nature
    // and purpose of the processing"), plus the present-tense drafting a DPA
    // uses for its own term — "the processing lasts for the term of the
    // Principal Agreement" — which the shall/will-only pattern could not see.
    present_patterns: [
      /duration\s+of\s+(the\s+)?processing|processing\s+(shall|will|must)\s+continue\s+for/i,
      /duration\b[^.\n]{0,60}?\bof\s+(?:the\s+)?processing\b/i,
      /processing\s+(?:shall\s+|will\s+)?(?:continue|last)s?\s+for/i,
      // The duration stated as the PRINCIPAL AGREEMENT'S: "The Processor
      // processes personal data … for the duration of the Agreement".
      /\bprocess\w*\b[^.]{0,160}?\bfor\s+the\s+(?:duration|term|life)\s+of\s+the\s+(?:Principal\s+|Main\s+|Services\s+|Master\s+)?(?:Agreement|Contract|services)\b/i,
      // Annex I.B states the duration as a RETENTION period, which is the
      // wording the Decision's own template uses: "Period for which the
      // personal data will be retained".
      /period\s+for\s+which\s+the\s+personal\s+data\s+will\s+be\s+retained/i,
      /retention\s+period\s+for\s+(?:the\s+)?personal\s+data/i,
      // The completed annex states it as a LABELLED FIELD and a value —
      // "Retention period: 90 days from receipt" — which is how the
      // Decision's own template is filled in. Requiring the trailing "for the
      // personal data" read the template's prose and not the completed form.
      // …and the same completed annex laid out as a TABLE gives "Retention
      // period | 90 days from receipt", because `src/ingest/docx.ts` joins a
      // row's cells with " | ". The Decision's own template IS a table.
      /\bretention\s+period\s*[:\u2014|-]\s*\S/i,
      // Article 28(3) asks for the duration, and a DPA answers it by TYING the
      // processing to the agreement's term: "the duration is the term of the
      // Agreement and the ninety (90) days after it". Nothing above reads a
      // duration stated that way.
      // The parent instrument is named by whatever noun its file uses, and
      // pointing AT the parent is right here — a DPA's processing duration is
      // tied to the term of the agreement it hangs off. (Contrast DPA-045,
      // where only a SELF-reference will do.) `agreement|dpa|addendum` missed
      // every deal papered as a Contract, a Lease or an Order Form.
      new RegExp(
        String.raw`\bduration\b[^.]{0,60}?\b(?:is|shall\s+be|will\s+be|must\s+be)\s+the\s+term\s+of\s+(?:the\s+|this\s+)?(?:${INSTRUMENT_NOUN_I}|dpa)`,
        "i",
      ),
      new RegExp(
        String.raw`(?:for|during)\s+the\s+term\s+of\s+(?:the\s+|this\s+)?(?:${INSTRUMENT_NOUN_I}|dpa)[^.]{0,80}?\bprocess`,
        "i",
      ),
    ],
  }),
  presence({
    id: "DPA-003",
    name: "Nature and purpose of processing",
    description: "DPA must describe the nature and purpose of the processing.",
    citation: "GDPR Art. 28(3) introductory",
    missing_title: "Nature and purpose of processing not described",
    missing_description: "No clause was found describing the nature and purpose of the processing.",
    explanation: "Art. 28(3) requires the nature and purpose of the processing to be stated.",
    recommendation:
      "Add a 'Nature and Purpose of Processing' clause naming the services and processing operations.",
    present_patterns: [
      /nature\s+and\s+purpose\s+of\s+(the\s+)?processing/i,
      // Annex I.B states the two SEPARATELY, under their own headings —
      // "Nature of the processing" and "Purpose of the transfer and further
      // processing" — and the single conjoined pattern read neither.
      /nature\s+of\s+(?:the\s+)?processing\b/i,
    ],
  }),
  presence({
    id: "DPA-004",
    name: "Type of personal data identified",
    description: "DPA must identify the type of personal data processed.",
    citation: "GDPR Art. 28(3) introductory",
    missing_title: "Type of personal data not identified",
    missing_description:
      "No clause was found identifying the categories of personal data processed.",
    explanation:
      "Article 28(3) requires the type of personal data to be specified — typically in an Annex.",
    recommendation:
      "Add an Annex listing the categories of personal data (e.g., name, email, IP, account identifiers).",
    present_patterns: [
      // `types` (plural) had the same hole its US sibling did: no `s?` and no
      // word boundary, so the four letters of "type" matched inside "types"
      // and the required space was not there.
      /\b(?:types?|categories)\s+of\s+personal\s+data|personal\s+data\s+(?:processed|categories)/i,
      // Every major vendor DPA defines its own term — "Customer Personal
      // Data", "Client Personal Data", "Covered Data" — and then writes "the
      // types of Customer Personal Data and categories of data subjects are
      // set out in Annex 1". Requiring the bare statutory noun as the object
      // reads none of them. Case-SENSITIVE: the capital is what makes it a
      // defined term.
      // …and ALL CAPS is a defined term too. Older US drafting writes
      // `"CUSTOMER PERSONAL DATA" means …` and then "the types of CUSTOMER
      // PERSONAL DATA are set out in Annex 1". Requiring Title Case
      // (`[A-Z][a-z]+`) reads a capital followed by a LOWERCASE letter, which
      // an all-caps term does not have — so the very drafting that shouts the
      // term loudest was the one this could not see. The case-sensitivity is
      // still the point: a capital is what marks the term.
      /(?:[Tt]ypes?|[Cc]ategor(?:y|ies))\s+of\s+(?:[A-Z][a-z]+|[A-Z]{2,})(?:\s+(?:[A-Z][a-z]+|[A-Z]{2,}))*\s+(?:Data|DATA|Information|INFORMATION)\b/,
    ],
  }),
  presence({
    id: "DPA-005",
    name: "Categories of data subjects identified",
    description: "DPA must identify the categories of data subjects.",
    citation: "GDPR Art. 28(3) introductory",
    missing_title: "Categories of data subjects not identified",
    missing_description: "No clause was found identifying the categories of data subjects.",
    explanation:
      "Art. 28(3) requires the categories of data subjects (e.g., customers, employees, end users) to be set out.",
    recommendation: "Add an Annex listing the categories of data subjects.",
    present_patterns: [/categor(?:y|ies)\s+of\s+data\s+subjects|data\s+subjects?\s+categor/i],
  }),
  presence({
    id: "DPA-006",
    version: "1.2.0",
    name: "Obligations and rights of the controller stated",
    description: "DPA must state the obligations and rights of the controller.",
    citation: "GDPR Art. 28(3) introductory",
    missing_title: "Obligations and rights of the controller not stated",
    missing_description:
      "No clause was found stating the obligations and rights of the controller.",
    explanation: "Art. 28(3) requires the controller's obligations and rights to be set out.",
    recommendation:
      "Add a clause cross-referencing the controller's responsibilities under the agreement and GDPR.",
    // A SUB-PROCESSING agreement states them BY REFERENCE, which is the
    // mechanism Art. 28(4) prescribes: "the obligations this Agreement imposes
    // on the Sub-Processor are the same as those the Principal DPA imposes on
    // the Processor, as Article 28(4) requires." The controller is not a party
    // to that contract and its rights live in the one it did sign, so
    // demanding a restatement of them here is a fix that would add nothing and
    // risk contradicting the principal DPA. Confined to a document that cites
    // Art. 28(4) or names the upstream contract, so an ordinary
    // controller-to-processor DPA — which carries neither — still has to state
    // them itself.
    present_patterns: [
      /(obligations\s+and\s+rights\s+of\s+the\s+controller|rights\s+and\s+obligations\s+of\s+the\s+controller|controller\s+(shall|will|must)\s+(comply|determine|ensure|instruct|provide))/i,
      // The commonest way a DPA states the controller's Art. 28(3) obligations
      // is to allocate RESPONSIBILITY — "Controller is responsible for the
      // lawfulness of the Personal Data it provides and for having a lawful
      // basis for the Processing" — which names neither "comply" nor
      // "determine", so a complete DPA was told at CRITICAL that it does not
      // state them.
      /\bcontroller\s+(?:is|shall\s+be|will\s+be|must\s+be|remains)\s+(?:solely\s+)?responsible\s+for\b/i,
      /\b(?:article|art\.)\s*28\s*\(\s*4\s*\)/i,
      /\bsame\s+(?:data[- ]protection\s+)?obligations\b[^.]{0,160}?\b(?:principal|main|upstream|head)\s+(?:dpa|data\s+processing\s+agreement|contract|agreement)/is,
    ],
  }),

  // ────────────────────────────────────────────────────────────────
  // Article 28(3)(a)–(h) — the eight required categories
  // ────────────────────────────────────────────────────────────────
  presence({
    id: "DPA-007",
    version: "1.2.0",
    name: "Processing only on documented instructions",
    description:
      "Processor must process personal data only on documented instructions from the controller.",
    citation: "GDPR Art. 28(3)(a)",
    missing_title: "Documented-instructions clause missing",
    missing_description:
      "No clause was found requiring processing only on documented instructions from the controller.",
    explanation:
      "Art. 28(3)(a) requires the processor to act only on documented instructions, including for international transfers (subject to law).",
    recommendation:
      "Add: 'Processor shall process Personal Data only on documented instructions from Controller.'",
    present_patterns: [
      // The obligation is drafted "only/exclusively/solely ON" or "IN ACCORDANCE
      // WITH" the (documented / written) instructions "from / of / provided by"
      // the Controller — the original required "on" + "from/of" only, missing the
      // equally standard "in accordance with the documented instructions of the
      // Controller" and "only as instructed by the Controller" forms.
      /(?:only|exclusively|solely)\s+(?:on|in\s+accordance\s+with)\s+(?:the\s+)?(?:documented\s+|written\s+)*instructions\s+(?:from|of|provided\s+by)\s+(?:the\s+)?controller/i,
      /only\s+as\s+instructed\s+(?:in\s+writing\s+)?by\s+(?:the\s+)?controller/i,
      // The POSSESSIVE form — "only on the Controller's documented
      // instructions", "solely on Customer's written instructions" — is at
      // least as common as the "instructions from the Controller" form the
      // patterns above read, and named neither party generically: a DPA that
      // calls the controller "Customer" or "Client" drafts it this way as a
      // matter of course. Requiring the word "instructions" keeps the
      // possessive from matching "only on the Controller's behalf".
      /(?:only|exclusively|solely)\s+(?:on|in\s+accordance\s+with)\s+(?:the\s+)?[A-Za-z][\w-]*['’]s\s+(?:documented\s+|written\s+)*instructions\b/i,
    ],
  }),
  presence({
    id: "DPA-008",
    version: "1.2.0",
    name: "Confidentiality of authorised persons",
    description:
      "Persons authorised to process personal data must commit themselves to confidentiality.",
    citation: "GDPR Art. 28(3)(b)",
    missing_title: "Confidentiality-commitment clause missing",
    missing_description:
      "No clause was found requiring authorised persons to be subject to confidentiality.",
    explanation:
      "Art. 28(3)(b) requires personnel processing personal data to be bound by confidentiality.",
    recommendation:
      "Add: 'Processor shall ensure that persons authorised to process Personal Data have committed themselves to confidentiality.'",
    present_patterns: [
      /committed\s+(?:themselves\s+)?to\s+confidentiality/i,
      // "bound by AN OBLIGATION OF confidentiality" (and "confidentiality
      // obligations" / "commitment of confidentiality") is the most common
      // Art 28(3)(b) phrasing and broke the rigid "bound by confidentiality"
      // adjacency, so a compliant DPA was falsely flagged missing.
      /(?:duty|obligation|commitment)s?\s+of\s+confidentiality|confidentiality\s+(?:obligation|duty|commitment)s?/i,
      /bound\s+by\s+confidentiality/i,
    ],
    denied_if: expressDenial(String.raw`confidentialit(?:y|ies)|duty\s+of\s+confidence`),
    denied_title: "Confidentiality undertaking expressly disclaimed",
    denied_description:
      "The agreement states that persons authorised to process personal data are not bound by confidentiality. Art. 28(3)(b) requires that undertaking.",
  }),
  presence({
    id: "DPA-009",
    version: "1.2.0",
    name: "Article 32 security measures incorporated",
    description:
      "DPA must require the processor to take all measures required pursuant to Article 32.",
    citation: "GDPR Art. 28(3)(c)",
    missing_title: "Art. 32 security measures clause missing",
    missing_description: "No clause was found incorporating Article 32 security obligations.",
    explanation:
      "Art. 28(3)(c) requires the processor to take all measures required pursuant to Article 32 (security of processing).",
    recommendation:
      "Add a security clause cross-referencing Article 32 and an Annex of technical and organisational measures.",
    // NOT broadened to American "organizational": the Art. 28(3)(e)
    // DSR-assistance clause contains the same phrase verbatim, so the bare
    // TOMs phrase is not evidence of an Art. 32 security clause (the
    // missing-art32 fixture proves it — its only TOMs mention is in the DSR
    // clause).
    present_patterns: [/(?:article|art\.)\s*32|technical\s+and\s+organisational\s+measures/i],
    denied_if: expressDenial(
      String.raw`(?:(?:article|art\.)\s+)?32\s+security|technical\s+and\s+organisational\s+measures|security\s+measures`,
    ),
    denied_title: "Article 32 security measures expressly disclaimed",
    denied_description:
      "The agreement states that the processor does not implement technical and organisational security measures. Art. 28(3)(c) makes Art. 32 measures mandatory.",
  }),
  presence({
    id: "DPA-010",
    name: "Subprocessor terms (Art. 28(2) and (4))",
    description: "DPA must respect the conditions for engaging another processor.",
    citation: "GDPR Art. 28(3)(d)",
    missing_title: "Subprocessor terms missing",
    missing_description: "No clause was found governing engagement of subprocessors.",
    explanation:
      "Art. 28(3)(d) requires the processor to respect the conditions in paragraphs 2 and 4 for engaging another processor (prior authorisation + flow-down of the same obligations).",
    recommendation:
      "Add a 'Sub-processors' clause specifying prior written authorisation (general or specific) and flow-down of GDPR-equivalent obligations.",
    present_patterns: [/(sub[- ]?processor|another\s+processor)/i],
  }),
  presence({
    id: "DPA-011",
    version: "1.2.0",
    name: "Assist controller in responding to data-subject rights",
    description:
      "Processor must assist the controller in responding to data-subject rights requests.",
    citation: "GDPR Art. 28(3)(e)",
    missing_title: "Data-subject-rights assistance clause missing",
    missing_description:
      "No clause was found requiring processor assistance with Chapter III data-subject rights.",
    explanation:
      "Art. 28(3)(e) requires the processor to assist the controller, taking into account the nature of processing, by appropriate technical and organisational measures to fulfil the controller's obligation to respond to data subjects' rights.",
    recommendation:
      "Add: 'Processor shall assist Controller, taking into account the nature of processing, in fulfilling its obligation to respond to requests for exercising data subject rights.'",
    // "assist" was required in the base form, so the conjugated "Processor
    // ASSISTS Controller" (and "assisting") was missed; and the obligation is
    // about responding to data-subject REQUESTS as often as "rights".
    present_patterns: [
      /(assist\w*\s+(?:the\s+)?controller|data\s+subject\s+(?:rights|requests?)|chapter\s+III)/i,
    ],
    denied_if: expressDenial(
      String.raw`data.?subject\s+rights?|data.?subject\s+requests?|assist\w*[^.]{0,30}?data.?subject`,
    ),
    denied_title: "Data-subject-rights assistance expressly disclaimed",
    denied_description:
      "The agreement states that the processor does not assist the controller in responding to data-subject requests. Art. 28(3)(e) requires that assistance.",
  }),
  presence({
    id: "DPA-012",
    version: "1.2.0",
    name: "Assist controller with Articles 32–36 obligations",
    description:
      "Processor must assist the controller with Articles 32–36 obligations (security, breach, DPIA, prior consultation).",
    citation: "GDPR Art. 28(3)(f)",
    missing_title: "Articles 32–36 assistance clause missing",
    missing_description: "No clause was found requiring processor assistance with Arts. 32–36.",
    explanation:
      "Art. 28(3)(f) requires the processor to assist the controller in ensuring compliance with security (Art. 32), breach (Arts. 33–34), DPIA (Art. 35), and prior consultation (Art. 36) obligations.",
    recommendation:
      "Add a clause obligating the processor to assist with Articles 32–36 obligations, taking into account the nature of processing and information available.",
    present_patterns: [
      /((?:articles?|arts?\.)\s*32.{0,8}(to|–|-)\s*36|(?:articles?|arts?\.)\s*33.{0,8}(to|–|-)\s*36|assist.*?(breach|security|DPIA))/i,
    ],
    denied_if: expressDenial(
      String.raw`data\s+protection\s+impact\s+assessment|\bDPIA\b|breach\s+notification`,
    ),
    denied_title: "Article 32-36 assistance expressly disclaimed",
    denied_description:
      "The agreement states that the processor does not assist with security, breach notification, or impact assessments. Art. 28(3)(f) requires that assistance.",
  }),
  presence({
    id: "DPA-013",
    version: "1.2.0",
    name: "Deletion or return at end of services",
    description:
      "Processor must, at the choice of the controller, delete or return all personal data after the end of the provision of services.",
    citation: "GDPR Art. 28(3)(g)",
    missing_title: "Deletion-or-return clause missing",
    missing_description:
      "No clause was found requiring deletion or return of personal data at end of services.",
    explanation:
      "Art. 28(3)(g) requires the processor, at the choice of the controller, to delete or return all the personal data to the controller after the end of the provision of services.",
    recommendation:
      "Add a clause: 'At the choice of the Controller, Processor shall delete or return all Personal Data after the end of the provision of services relating to processing.'",
    present_patterns: [
      // "destroy or return" / "returned or destroyed" is the equally-standard
      // Art. 28(3)(g) phrasing for the same disposal-or-return obligation; the
      // delete-only pattern reported those documents as missing the clause.
      /(?:(?:delet\w*|destroy\w*|destruct\w*)\s+or\s+return\w*|return\w*\s+or\s+(?:delet\w*|destroy\w*|destruct\w*)).*?(personal\s+data|end\s+of\s+(?:the\s+)?(?:provision\s+of\s+)?services)/is,
    ],
    denied_if: expressDenial(String.raw`delet(?:e|ion)\s+or\s+return|return\s+or\s+delet(?:e|ion)`),
    denied_title: "Deletion-or-return obligation expressly disclaimed",
    denied_description:
      "The agreement states that personal data is not deleted or returned at the end of the services. Art. 28(3)(g) requires one or the other at the controller's choice.",
  }),
  presence({
    id: "DPA-014",
    version: "1.1.0",
    name: "Information available for compliance demonstration",
    description:
      "Processor must make available all information necessary to demonstrate compliance with Article 28.",
    citation: "GDPR Art. 28(3)(h)",
    missing_title: "Compliance-demonstration clause missing",
    missing_description:
      "No clause was found requiring the processor to make information available demonstrating Art. 28 compliance.",
    explanation:
      "Art. 28(3)(h) requires the processor to make available to the controller all information necessary to demonstrate compliance with Article 28 and to allow for and contribute to audits, including inspections.",
    recommendation:
      "Add: 'Processor shall make available to Controller all information necessary to demonstrate compliance with Article 28 and shall allow for and contribute to audits, including inspections, conducted by Controller or its mandated auditor.'",
    present_patterns: [
      /(demonstrate\s+compliance|information\s+necessary\s+to\s+demonstrate|allow\s+for\s+and\s+contribute\s+to\s+audits)/i,
    ],
    denied_if: expressDenial(String.raw`audits?|inspections?`),
    denied_title: "Audit / compliance-demonstration right expressly denied",
    denied_description:
      "The agreement states that the controller may not audit or inspect the processor. Art. 28(3)(h) requires the processor to allow for and contribute to audits.",
  }),

  // ────────────────────────────────────────────────────────────────
  // Article 28(2), (4), (9) — subprocessor & form
  // ────────────────────────────────────────────────────────────────
  presence({
    id: "DPA-015",
    version: "1.3.0",
    name: "Subprocessor prior written authorisation (Art. 28(2))",
    description:
      "Processor must obtain prior specific or general written authorisation before engaging a subprocessor.",
    citation: "GDPR Art. 28(2)",
    missing_title: "Subprocessor authorisation clause missing",
    missing_description:
      "No clause was found requiring prior written authorisation for subprocessors.",
    explanation:
      "Art. 28(2) requires the processor not to engage another processor without prior specific or general written authorisation. With general authorisation, the processor must inform the controller of intended changes and give the controller the opportunity to object.",
    recommendation:
      "Add: 'Processor shall not engage another processor without prior specific or general written authorisation of Controller.'",
    // The clause is as often written as a GRANT ("Controller provides/grants
    // general written authorization for Processor to engage …") as the Art.
    // 28(2) prohibition form — the grant form satisfies the same requirement.
    present_patterns: [
      /(prior\s+(specific\s+or\s+general\s+)?written\s+authori[sz]ation|(specific\s+or\s+)?general\s+written\s+authori[sz]ation|authori[sz]ation\s+of\s+(the\s+)?controller).*?(processor|sub-?processor)/is,
    ],
    denied_if: expressDenial(
      String.raw`prior\s+written\s+authorisation|prior\s+written\s+authori[sz]ation|prior\s+(?:written\s+)?consent`,
    ),
    denied_title: "Subprocessor prior-authorisation requirement expressly disclaimed",
    denied_description:
      "The agreement states that no prior authorisation is needed to engage a subprocessor. Art. 28(2) requires prior specific or general written authorisation.",
  }),
  presence({
    id: "DPA-016",
    version: "1.2.0",
    name: "Subprocessor change notification + objection right",
    description:
      "Where general authorisation is used, controller must be informed of intended changes and have the opportunity to object.",
    citation: "GDPR Art. 28(2)",
    missing_title: "Subprocessor change notification / objection missing",
    missing_description:
      "No clause was found giving Controller notification of subprocessor changes and a right to object.",
    explanation:
      "Art. 28(2) requires informing the controller of intended subprocessor changes and giving an opportunity to object.",
    recommendation:
      "Add: 'Processor shall inform Controller of any intended changes concerning the addition or replacement of Sub-processors with reasonable notice, giving Controller the opportunity to object.'",
    // "Controller may (reasonably) object" grants the same objection right as
    // the Art. 28(2) "opportunity to object" wording. The processor mention
    // may come BEFORE the objection ("… replacement of a Sub-processor, and
    // Controller may object …"), so that order is accepted too.
    // SPECIFIC authorisation is the other lawful answer, and this rule's own
    // description says so: "WHERE GENERAL AUTHORISATION IS USED, controller
    // must be informed of intended changes and have the opportunity to
    // object." Art. 28(2) offers the two options, and the notification and
    // objection right belongs only to the general one — a contract that
    // requires PRIOR SPECIFIC WRITTEN AUTHORISATION for every sub-processor
    // has taken the stricter option and owes nothing further. A
    // processor-to-sub-processor agreement whose section 7 says the
    // Sub-Processor "engages no further sub-processor without the Processor's
    // prior specific written authorisation" was told at `critical` that it
    // gave no objection right, which is a drafting fix that would LOOSEN it.
    present_patterns: [
      /(opportunity\s+to\s+object|right\s+to\s+object|may\s+(reasonably\s+)?object).*?(sub[- ]?processor|processor)/is,
      /(sub[- ]?processor|processor).*?(opportunity\s+to\s+object|right\s+to\s+object|may\s+(reasonably\s+)?object)/is,
      /\bprior\s+specific\s+(?:written\s+)?authoris?z?ation\b/i,
      /\bspecific\s+(?:prior\s+)?(?:written\s+)?(?:authoris|authori[sz])ation\b[^.]{0,80}?\bsub[- ]?processor\b/is,
      /\bsub[- ]?processor\b[^.]{0,120}?\bspecific\s+(?:prior\s+)?(?:written\s+)?(?:authoris|authori[sz])ation\b/is,
    ],
  }),
  presence({
    id: "DPA-017",
    version: "1.3.0",
    name: "Subprocessor flow-down of same obligations (Art. 28(4))",
    description:
      "The DPA must require that any subprocessor the processor engages is bound by contract to the same data-protection obligations — a term Art. 28(3)(d) makes mandatory whether or not one is engaged yet.",
    citation: "GDPR Art. 28(4)",
    missing_title: "Subprocessor flow-down clause missing",
    missing_description:
      "No clause was found imposing the same data-protection obligations on subprocessors.",
    explanation:
      "Art. 28(4) requires the processor to impose, by contract or other legal act, the same data-protection obligations on the subprocessor as set out in the contract between the controller and processor.",
    recommendation:
      "Add: 'Where Processor engages a Sub-processor, the same data protection obligations shall be imposed on the Sub-processor by contract.'",
    // "obligations no less protective/onerous/stringent than" is the dominant
    // commercial flow-down formulation and imposes at least the Art. 28(4)
    // "same obligations" standard.
    present_patterns: [
      /(sub[- ]?processor|another\s+processor).*?(same\s+(data[- ]protection\s+)?obligations|same\s+obligations|same\s+terms|equivalent\s+obligations|obligations\s+no\s+less\s+(protective|onerous|stringent|restrictive))/is,
    ],
    denied_if: expressDenial(String.raw`same\s+(?:data\s+protection\s+)?obligations|flow.?down`),
    denied_title: "Subprocessor flow-down expressly disclaimed",
    denied_description:
      "The agreement states that subprocessors are not bound by the same data-protection obligations. Art. 28(4) requires the flow-down.",
  }),
  presence({
    id: "DPA-018",
    name: "DPA in writing including electronic form",
    description: "DPA must be in writing, including in electronic form.",
    citation: "GDPR Art. 28(9)",
    missing_title: "Form-of-agreement clause missing",
    missing_description: "No reference to written / electronic form was found.",
    explanation: "Art. 28(9) requires the contract to be in writing, including in electronic form.",
    recommendation:
      "State: 'This Agreement is in writing, including electronic form, in accordance with Article 28(9) GDPR.'",
    present_patterns: [/(in\s+writing|electronic\s+form|written\s+(contract|agreement))/i],
    default_severity: "warning",
  }),

  // ────────────────────────────────────────────────────────────────
  // Article 32 — security
  // ────────────────────────────────────────────────────────────────
  presence({
    id: "DPA-019",
    version: "1.1.0",
    name: "Pseudonymisation / encryption referenced",
    description:
      "Art. 32(1)(a) lists pseudonymisation and encryption as appropriate measures where relevant.",
    citation: "GDPR Art. 32(1)(a)",
    missing_title: "Pseudonymisation / encryption not referenced",
    missing_description: "No reference to pseudonymisation or encryption was found.",
    explanation:
      "Art. 32(1)(a) lists pseudonymisation and encryption among the technical and organisational measures appropriate to the risk.",
    recommendation: "Reference pseudonymisation or encryption in the security clause / Annex II.",
    present_patterns: [/\b(pseudonymi[sz]ation|encrypt(?:ion|ed))/i],
    default_severity: "warning",
  }),
  presence({
    id: "DPA-020",
    name: "Confidentiality / integrity / availability / resilience",
    description:
      "Art. 32(1)(b) — ability to ensure ongoing confidentiality, integrity, availability and resilience of processing systems.",
    citation: "GDPR Art. 32(1)(b)",
    missing_title: "Confidentiality / integrity / availability / resilience clause missing",
    missing_description:
      "No reference to ongoing confidentiality, integrity, availability, and resilience was found.",
    explanation:
      "Art. 32(1)(b) requires measures to ensure ongoing confidentiality, integrity, availability and resilience of processing systems and services.",
    recommendation:
      "Add a clause referencing CIA-R (confidentiality, integrity, availability, resilience) of processing systems.",
    present_patterns: [
      /(confidentiality.{0,30}integrity.{0,30}availability|availability.{0,30}resilience|integrity.{0,30}availability)/i,
    ],
    default_severity: "warning",
  }),
  presence({
    id: "DPA-021",
    name: "Restore availability after incident",
    description:
      "Art. 32(1)(c) — ability to restore availability and access to personal data in a timely manner.",
    citation: "GDPR Art. 32(1)(c)",
    missing_title: "Restore-availability clause missing",
    missing_description: "No reference to restoring availability after an incident was found.",
    explanation:
      "Art. 32(1)(c) requires the ability to restore the availability and access to personal data in a timely manner in the event of an incident.",
    recommendation: "Add a backup / disaster-recovery clause aligned with Art. 32(1)(c).",
    present_patterns: [
      /(restore\s+availability|disaster\s+recovery|business\s+continuity|backup\s+and\s+recovery)/i,
    ],
    default_severity: "warning",
  }),
  presence({
    id: "DPA-022",
    version: "1.1.0",
    name: "Regular testing of measures",
    description:
      "Art. 32(1)(d) — process for regularly testing, assessing and evaluating effectiveness.",
    citation: "GDPR Art. 32(1)(d)",
    missing_title: "Testing-of-measures clause missing",
    missing_description:
      "No reference to regular testing / assessing of security measures was found.",
    explanation:
      "Art. 32(1)(d) requires a process for regularly testing, assessing and evaluating the effectiveness of measures.",
    recommendation:
      "Reference periodic penetration testing, vulnerability scanning, or independent assessments.",
    present_patterns: [
      /(testing.*(measures|controls)|penetration\s+test|vulnerability\s+(scan|assessment)|periodic\s+assess)/i,
      // Article 32(1)(d)'s own words: "a process for regularly testing,
      // assessing and evaluating the effectiveness of" the measures.
      /\b(?:regularly\s+)?(?:testing|assessing|evaluating)\b[^.]{0,60}\beffectiveness\b/i,
    ],
    default_severity: "warning",
  }),
  language({
    id: "DPA-023",
    version: "1.1.0",
    name: "'Appropriate measures' undefined hand-waving",
    description:
      "Flags DPAs that reference 'appropriate measures' without an Annex of technical and organisational measures.",
    citation: "GDPR Art. 32",
    bad_title: "'Appropriate measures' is undefined hand-waving",
    bad_description: "Detected 'appropriate measures' language without any specific measures.",
    explanation:
      "Art. 32 requires measures appropriate to the risk; 'appropriate' alone, without an Annex or specifics, is hand-waving the regulator has criticised.",
    recommendation:
      "Replace with a specific Annex of technical and organisational measures (TOMs).",
    bad_patterns: [
      /commercially\s+reasonable\s+(security|measures)/i,
      /industry[- ]standard\s+security\b(?!.*?(?:annexure|annex|appendix|exhibit))/is,
      // v1.0.0 caught only "commercially reasonable" / "industry-standard"; the
      // equally-common bare weasel adjective — "reasonable security measures",
      // "reasonable technical and organizational measures", "adequate security
      // measures" — slipped. Match the vague adjective + the security-measures
      // noun. Deliberately NOT "appropriate", which is GDPR Art. 32's own
      // statutory term. The negative lookahead keeps the compliant form where
      // the phrase is DIRECTLY followed by an enumeration of the actual measures
      // ("reasonable security measures, including encryption, access controls,
      // penetration testing") silent — there the specifics are the measures. A
      // paragraph-level specifics guard would over-suppress: a real hand-waving
      // clause states concrete measures and THEN a "commercially reasonable"
      // fallback in the same paragraph, and must still fire.
      /\b(?:reasonable|adequate)\s+(?:security|technical\s+and\s+organi[sz]ational)\s+(?:measures|safeguards|controls)\b(?!\s*(?:[,:]\s*)?(?:includ|such\s+as|namely|comprising|consisting\s+of|e\.g\.))/i,
    ],
    // The second pattern's lookahead only scans FORWARD, so an Annex named
    // before the trigger ("As set forth in Annex II ... industry-standard
    // security") did not suppress it. This rule's own description is "without
    // an Annex of technical and organisational measures", so a paragraph that
    // cites one anywhere is by definition not the hand-waving it targets.
    exclude_if: [/\b(?:annexure|annex|appendix|exhibit|schedule)\b/i],
  }),

  // ────────────────────────────────────────────────────────────────
  // Article 33 — controller / processor breach notification
  // ────────────────────────────────────────────────────────────────
  presence({
    id: "DPA-024",
    version: "1.3.0",
    name: "Processor breach notice to controller (Art. 33(2))",
    description:
      "Processor must notify the controller without undue delay after becoming aware of a personal data breach.",
    citation: "GDPR Art. 33(2)",
    missing_title: "Processor breach-notification clause missing",
    missing_description:
      "No clause was found requiring the processor to notify the controller of a personal data breach.",
    explanation:
      "Art. 33(2) requires the processor to notify the controller without undue delay after becoming aware of a personal data breach.",
    recommendation:
      "Add: 'Processor shall notify Controller without undue delay after becoming aware of a Personal Data Breach.'",
    present_patterns: [
      // The Art. 33(2) obligation is also written "inform" / "give notice to"
      // the controller (common in non-native-English DPA templates); the
      // notify-only patterns missed those. The notify→controller→breach
      // structure of the second pattern keeps a wrong-direction "the Controller
      // shall inform the Processor …" out. "advise" is deliberately excluded as
      // too weak/broad.
      /(personal\s+data\s+breach|breach\s+of\s+personal\s+data|data\s+breach).{0,160}(notif\w+|inform\w*|(?:give|provide)[sd]?\s+notice)/is,
      /(notif\w+|inform\w*|(?:give|provide)[sd]?\s+notice).{0,80}(controller).{0,80}(breach|incident)/is,
      // The controller is named by its ROLE in the agreement — "shall notify
      // Customer without undue delay after becoming aware of a personal data
      // breach" — not by the word "controller", so the second pattern's
      // controller anchor missed it and the first needs the breach FIRST. The
      // look-behind keeps the WRONG DIRECTION out: "the Controller shall
      // inform the Processor of a personal data breach" is not the Article
      // 33(2) obligation and `dpa-gdpr-ruleset.test.ts` pins it as a finding.
      /(?<!\bcontroller\s)(?<!\bcontroller\s+(?:shall|will|must)\s)(?:notif\w+|inform\w*|(?:give|provide)[sd]?\s+notice)[^.]{0,120}?\b(?:personal\s+data\s+breach|data\s+breach|security\s+breach)\b/i,
    ],
    // Express-denial guard: a refusal names the same notification duty the
    // requirement does. Art. 33(2) has no exception, so a processor that
    // declines to notify leaves the controller unable to meet its own 72-hour
    // deadline under Art. 33(1).
    denied_if: [
      /\b(?:is|are)\s+not\s+(?:required|obligated|obliged)\s+to\s+(?:notify|inform)\b/i,
      // The OBJECT of the refusal must be the CONTROLLER. "Processor shall not
      // notify a Supervisory Authority or any Data Subject on Controller's
      // behalf without Controller's prior written instruction" is the opposite
      // of a refusal to notify the controller — it is the clause that keeps the
      // processor from making the controller's Art. 33(1) notification for it —
      // and the old window merely required the word "Controller" within 60
      // characters, so a complete DPA with a 48-hour breach-notice clause was
      // told at CRITICAL that its breach notification is expressly excused.
      /\b(?:shall|will|must|does|do)\s+not\s+(?:notify|inform)\s+(?:the\s+)?(?:controller|customer|client|company|data\s+exporter)\b/i,
      /\b(?:shall|will|must|does|do)\s+not\s+(?:notify|inform)\s+(?:it|them|the\s+other\s+party)?\s*(?:of|about)\s+[^.]{0,40}?\bbreach\b/i,
      /\bno\s+(?:obligation|duty)\s+to\s+(?:notify|inform)\b/i,
    ],
    denied_title: "Processor breach notification expressly excused",
    denied_description:
      "The DPA states that the processor is not required to notify the controller of a personal data breach. Art. 33(2) admits no exception, and without notice the controller cannot meet its own 72-hour obligation under Art. 33(1).",
  }),
  presence({
    id: "DPA-025",
    name: "'Without undue delay' present",
    description: "Breach-notification clause should include 'without undue delay'.",
    citation: "GDPR Art. 33(2)",
    missing_title: "'Without undue delay' language missing",
    missing_description: "Breach-notice clause does not include 'without undue delay'.",
    explanation:
      "Art. 33(2) uses the 'without undue delay' standard; drafters should preserve this exact phrasing.",
    recommendation: "Add 'without undue delay' to the breach-notification clause.",
    present_patterns: [/without\s+undue\s+delay/i],
    default_severity: "warning",
  }),
  presence({
    id: "DPA-026",
    name: "Breach-notice content elements (Art. 33(3))",
    description:
      "Breach notification should include the Article 33(3) content elements (nature, categories, contact, consequences, measures).",
    citation: "GDPR Art. 33(3)",
    missing_title: "Breach-notice content elements not specified",
    missing_description:
      "No clause was found requiring the Art. 33(3) breach-notification content elements.",
    explanation:
      "Art. 33(3) requires the breach notification to describe the nature, categories and approximate numbers, name and contact of the DPO, likely consequences, and measures taken to address.",
    recommendation:
      "Add a clause requiring the processor's breach notice to include the Article 33(3) content elements.",
    present_patterns: [
      /(nature\s+of\s+the\s+(personal\s+data\s+)?breach|categor(?:y|ies)\s+of\s+data\s+subjects|likely\s+consequences|measures\s+taken)/i,
    ],
    default_severity: "warning",
  }),
  language({
    id: "DPA-027",
    version: "1.3.0",
    name: "Breach notice timing stricter than 'undue delay'",
    description:
      "Flags fixed breach-notice deadlines that exceed regulator expectations (e.g., > 72 hours from controller awareness, > 5 days from processor awareness).",
    citation: "GDPR Art. 33(2)",
    bad_title: "Breach-notification timing too loose",
    bad_description:
      "Detected a breach-notice window longer than is consistent with 'without undue delay.'",
    explanation:
      "Art. 33(2) sets no fixed deadline for the processor; EDPB Guidelines 07/2020 recommend the contract fix a specific timeframe so the controller can meet its own 72-hour deadline.",
    recommendation:
      "Tighten the processor's notification window to no more than 48–72 hours after becoming aware.",
    // v1.0.0 required the day count to sit directly against "days" and so missed
    // "within 30 BUSINESS days" / "within 10 CALENDAR days" and the spelled /
    // parenthesized "thirty (30) days". Allow an optional spelled word + paren
    // before the digit and an optional business/calendar/working qualifier
    // after it; the >=10-day threshold (single-digit windows stay silent) is
    // unchanged. The anchor requires a NOTIFICATION term (not the bare word
    // "breach") near the window so an unrelated "cure such breach within 30
    // days" (a termination cure period) or a "sub-processor list … 30 days in
    // advance" notice is not misread as a breach-notification deadline — the
    // v1.0.0 digit-only patterns dodged those only because they used the
    // spelled/parenthesized form.
    bad_patterns: [
      /(?:notif\w+|notification|report(?:s|ed|ing)?|inform|disclos\w+)\b[^.]{0,80}\bbreach\b[^.]{0,80}\b(?:within|not?\s+later\s+than)\s+(?:[a-z]+[-\s]+)?\(?(?:1[0-9]|2[0-9]|3[0-9]|[4-9][0-9]|[1-9][0-9]{2,})\)?\s+(?:business\s+|calendar\s+|working\s+)?days?\b/is,
      /\b(?:within|not?\s+later\s+than)\s+(?:[a-z]+[-\s]+)?\(?(?:1[0-9]|2[0-9]|3[0-9]|[4-9][0-9]|[1-9][0-9]{2,})\)?\s+(?:business\s+|calendar\s+|working\s+)?days?\b[^.]{0,80}(?:notif\w+|notification|report(?:s|ed|ing)?|inform|disclos\w+)[^.]{0,40}breach/is,
    ],
  }),

  // ────────────────────────────────────────────────────────────────
  // Article 30 — records of processing assistance
  // ────────────────────────────────────────────────────────────────
  presence({
    id: "DPA-028",
    version: "1.2.0",
    name: "Article 30 records of processing assistance",
    description:
      "Processor should assist controller with Art. 30 records of processing activities (RoPA).",
    citation: "GDPR Art. 30",
    missing_title: "RoPA assistance clause missing",
    missing_description:
      "No clause was found regarding records of processing activities assistance.",
    explanation:
      "Art. 30 requires records of processing activities; processors typically assist controllers by providing relevant information.",
    recommendation:
      "Add a clause obligating the processor to provide information needed for the controller's Art. 30 RoPA.",
    present_patterns: [/\b(records\s+of\s+processing|(?:article|art\.)\s*30|RoPA)/i],
    default_severity: "warning",
  }),

  // ────────────────────────────────────────────────────────────────
  // Article 35 — DPIA assistance
  // ────────────────────────────────────────────────────────────────
  presence({
    id: "DPA-029",
    version: "1.1.0",
    name: "DPIA assistance (Art. 35)",
    description:
      "Processor should assist controller with Data Protection Impact Assessments under Art. 35.",
    citation: "GDPR Art. 35",
    missing_title: "DPIA assistance clause missing",
    missing_description: "No clause was found requiring DPIA assistance.",
    explanation:
      "Art. 35 requires a DPIA for high-risk processing; the processor is required by Art. 28(3)(f) to assist.",
    recommendation: "Add a DPIA assistance clause referencing Article 35 and the processor's role.",
    // A DPA states the assistance as the Article 28(3)(f) RANGE — "assist
    // Customer in ensuring compliance with the obligations in Articles 32 to
    // 36" — which is the Regulation's own drafting and includes Articles 35
    // and 36, the DPIA and the prior consultation. Reading only the article
    // number 35 told a DPA that quotes the Regulation that it omits the
    // assistance it promises.
    present_patterns: [
      /(data\s+protection\s+impact\s+assessment|DPIA|(?:article|art\.)\s*35)/i,
      /(?:articles?|arts?\.)\s*3[26]\s*(?:to|-|–|through)\s*3[56]/i,
    ],
    default_severity: "warning",
  }),

  // ────────────────────────────────────────────────────────────────
  // Article 27 — EU representative
  // ────────────────────────────────────────────────────────────────
  presence({
    id: "DPA-030",
    version: "1.1.0",
    name: "Article 27 EU representative referenced (where applicable)",
    description: "Non-EU processors should reference their EU representative under Art. 27.",
    citation: "GDPR Art. 27",
    missing_title: "Article 27 EU representative not referenced",
    missing_description: "No reference to an Art. 27 EU representative was found.",
    explanation:
      "Art. 27 requires non-EU controllers and processors to designate an EU representative (with exceptions).",
    recommendation:
      "If processor is non-EU, designate and name an Art. 27 EU representative in the DPA.",
    present_patterns: [
      /((?:article|art\.)\s*27|EU\s+representative|representative\s+in\s+the\s+Union|representative\s+under\s+(?:Article|Art\.)\s*27)/i,
    ],
    default_severity: "warning",
  }),

  // ────────────────────────────────────────────────────────────────
  // Article 37 — DPO reference
  // ────────────────────────────────────────────────────────────────
  presence({
    id: "DPA-031",
    version: "1.1.0",
    name: "Article 37 DPO referenced (where applicable)",
    description:
      "Where required, the DPA should reference the Data Protection Officer under Art. 37.",
    citation: "GDPR Art. 37",
    missing_title: "Data Protection Officer not referenced",
    missing_description: "No reference to a Data Protection Officer was found.",
    explanation:
      "Art. 37 requires a DPO in certain cases; modern DPAs reference contact details for the DPO.",
    recommendation: "Reference the DPO's contact information and Article 37 designation.",
    present_patterns: [/(data\s+protection\s+officer|\bDPO\b|(?:article|art\.)\s*37)/i],
    default_severity: "warning",
  }),

  // ────────────────────────────────────────────────────────────────
  // International transfers — Chapter V (Arts. 44–49)
  // ────────────────────────────────────────────────────────────────
  presence({
    id: "DPA-032",
    version: "1.1.0",
    name: "International transfer mechanism named",
    description: "Where international transfers occur, the DPA must name a Chapter V mechanism.",
    citation: "GDPR Arts. 44–49",
    missing_title: "International transfer mechanism not named",
    missing_description: "No reference to an international transfer mechanism was found.",
    explanation:
      "Articles 44–49 require an adequacy decision, SCCs, BCRs, or a derogation for transfers to third countries.",
    recommendation:
      "Name the relevant mechanism (adequacy decision, EU SCCs Module 2/3, BCRs, or a Chapter V derogation).",
    present_patterns: [
      /(international\s+transfer|chapter\s+V|standard\s+contractual\s+clauses|\bSCCs?\b|adequacy\s+decision|binding\s+corporate\s+rules|\bBCRs?\b)/i,
    ],
    applicable_if: [INTERNATIONAL_TRANSFER],
  }),
  presence({
    id: "DPA-033",
    version: "1.1.0",
    name: "EU SCCs incorporated by reference",
    description: "DPA should incorporate EU SCCs by reference where transfers require them.",
    citation: "Commission Implementing Decision (EU) 2021/914",
    missing_title: "EU SCCs not incorporated",
    missing_description: "No clause was found incorporating the EU Standard Contractual Clauses.",
    explanation:
      "The SCCs are one of the Art. 46 safeguards the parties may choose; no instrument requires them. Under Recital 7 of Decision 2021/914 they are not for importers whose processing is itself subject to the GDPR.",
    recommendation: "Incorporate the EU SCCs by reference and complete Annexes I, II, III.",
    present_patterns: [/(2021\/914|standard\s+contractual\s+clauses|EU\s+SCCs?)/i],
    default_severity: "warning",
  }),
  presence({
    id: "DPA-034",
    version: "1.1.0",
    name: "Transfer Impact Assessment (TIA) referenced",
    description:
      "Following Schrems II, parties should reference a TIA where Chapter V transfers occur.",
    citation: "Commission Implementing Decision (EU) 2021/914, Clause 14",
    missing_title: "Transfer Impact Assessment not referenced",
    missing_description: "No reference to a TIA was found.",
    explanation:
      "Schrems II / SCC Clause 14 requires parties to assess local laws and practices of the recipient country.",
    recommendation:
      "Reference a TIA / Transfer Risk Assessment and the parties' obligations under Clause 14 SCCs.",
    present_patterns: [
      // Clause 14's own subject, named as a heading does: "Clause 14 — Local
      // Laws Assessment". The SCC fixture that states it passed only because
      // "TRA" matched inside "inTRA-EEA".
      /\b(transfer\s+impact\s+assessment|TIA\b|transfer\s+risk\s+assessment|TRA\b|local\s+laws?\s+(?:and\s+practices|assessment))/i,
    ],
    default_severity: "warning",
  }),

  // ────────────────────────────────────────────────────────────────
  // Quality-of-text rules
  // ────────────────────────────────────────────────────────────────
  language({
    id: "DPA-035",
    version: "1.1.0",
    name: "Deletion-or-return choice belongs to processor",
    description:
      "Flags clauses where the processor (not the controller) chooses between deletion and return.",
    citation: "GDPR Art. 28(3)(g)",
    bad_title: "Deletion-or-return choice misallocated to processor",
    bad_description:
      "Detected language giving the processor (not the controller) the choice between deletion and return.",
    explanation:
      "Art. 28(3)(g) says deletion or return is 'at the choice of the controller.' Vendor overreach commonly inverts this.",
    recommendation:
      "Reassign the choice to the controller: 'At the Controller's choice, Processor shall delete or return Personal Data.'",
    bad_patterns: [
      /processor\s+((?:shall|will|must)|may)\s+(choose|elect)\s+to\s+(delete|return)/i,
      /at\s+the\s+(option|choice)\s+of\s+(the\s+)?processor.*?(delete|return)/is,
      // The deletion/return choice belongs to the CONTROLLER under Art.
      // 28(3)(g). "at the Processor's sole discretion, either delete or
      // return" hands it to the processor via "discretion" rather than
      // "option/choice" — the same defect, different word.
      /(?:at\s+the\s+processor['’]?s?\s+(?:sole\s+)?discretion|in\s+the\s+processor['’]?s?\s+(?:sole\s+)?discretion|processor['’]?s?\s+(?:sole\s+)?discretion)[^.]{0,80}(?:delete|return)|(?:delete|return)[^.]{0,80}at\s+the\s+processor['’]?s?\s+(?:sole\s+)?discretion/is,
    ],
  }),
  language({
    id: "DPA-036",
    version: "1.3.0",
    name: "Audit-substitution eliminates audit entirely",
    description:
      "Flags SOC 2 / ISO substitution that eliminates the controller's audit right rather than substituting it.",
    citation: "GDPR Art. 28(3)(h)",
    bad_title: "Audit right eliminated by certification substitution",
    bad_description:
      "Detected language that uses SOC 2 / ISO 27001 to eliminate (not substitute) the controller's audit right.",
    explanation:
      "Art. 28(3)(h) requires the processor to allow for and contribute to audits. SOC 2 / ISO substitution is permitted, but it must not eliminate the right entirely.",
    recommendation:
      "Permit SOC 2 / ISO substitution as a default, but preserve the controller's right to an on-site audit on reasonable cause.",
    bad_patterns: [
      /(SOC\s*2|ISO\s*27001).{0,160}(in\s+lieu\s+of|(?:shall|will|must)\s+(satisfy|fulfill|fulfil)|the\s+sole\s+means)/is,
      /(no\s+(other|additional)\s+audit\s+rights|audit\s+rights?\s+are\s+limited\s+to)/i,
      // Art. 28(3)(h) requires the processor to "allow for and contribute to
      // audits". Substituting a report for the audit ENTIRELY ("in lieu of
      // any audit … Controller shall have no right to conduct or mandate an
      // audit") eliminates the right; the SOC-2-specific branches above miss
      // a generic "certification report" substitution.
      /in\s+lieu\s+of\s+(?:any\s+)?(?:audit|inspection)/is,
      /(?:(?:shall|will|must)\s+have\s+)?no\s+right\s+to\s+(?:conduct|mandate|require|perform)\s+(?:or\s+\w+\s+)?an?\s+audit/is,
    ],
    // The COMPLIANT form the rule wants — a SOC 2 / ISO report provided IN
    // ADDITION TO, and NOT IN LIEU OF, the audit right — states "in lieu of" /
    // "the sole means" only to disclaim them, so the SOC-2 branch flags it as
    // the elimination it actually preserves against. Skip when the paragraph
    // negates the substitution or keeps the report supplementary to the audit.
    exclude_if: [
      // "never ... in lieu of" and the fronted "under no circumstances" are the
      // same non-substitution the rule recommends; the guard knew only "not".
      /\b(?:not|never)\s+(?:be\s+)?(?:\w+\s+){0,2}?in\s+lieu\s+of\b/i,
      /under\s+no\s+circumstances[^.]{0,100}?in\s+lieu\s+of\b/i,
      /\bnot\s+the\s+sole\s+means\b/i,
      /\bdoes\s+not\s+replace\b/i,
      /(?:supplements?|in\s+addition\s+to|without\s+limiting)[^.]{0,40}\baudit/i,
    ],
  }),
  language({
    id: "DPA-037",
    version: "1.1.0",
    name: "Processor unilaterally amends instructions",
    description:
      "Flags clauses where the processor may deviate from controller instructions unilaterally.",
    citation: "GDPR Art. 28(3)(a)",
    bad_title: "Processor permitted to deviate from instructions unilaterally",
    bad_description:
      "Detected language allowing the processor to act outside controller instructions.",
    explanation:
      "Art. 28(3)(a) requires processing only on documented instructions; any deviation must be required by law and the processor must inform the controller.",
    recommendation:
      "Limit deviation to mandatory legal requirements and require advance notice to the controller (unless prohibited by law).",
    bad_patterns: [
      /processor\s+may\s+(deviate|depart)\s+from/i,
      /processor.{0,80}(at\s+its\s+(sole\s+)?discretion).{0,80}(instructions|processing)/is,
      // Art. 29 binds the processor to the controller's instructions.
      // "Processor may unilaterally amend or supplement the Controller's
      // instructions" arrogates that power — the verb is amend/modify/change,
      // not deviate/depart, so the branches above missed it.
      /processor\s+may\s+(?:\w+\s+){0,3}?(?:unilaterally\s+)?(?:amend|modify|change|alter|supplement|override)\s+(?:or\s+\w+\s+)?(?:the\s+)?(?:controller['’]?s?\s+)?instructions/is,
    ],
  }),
  presence({
    id: "DPA-038",
    version: "1.2.0",
    name: "Personal data scope defined or annexed",
    description: "DPA should define personal data scope in an Annex (Annex I for SCCs).",
    citation: "GDPR Art. 28(3) intro / SCC Annex I",
    missing_title: "Personal-data scope annex missing",
    missing_description: "No Annex / appendix was found describing the processing scope.",
    explanation:
      "Modern DPAs and SCCs require an Annex describing the parties, transfer scope, and processing operations.",
    recommendation: "Add an 'Annex I — Description of Transfer' or equivalent appendix.",
    // "Annex I", not "Annex Information" or "Schedule annually".
    present_patterns: [/\b(annexure|annex|appendix|exhibit|schedule)\s+(I|1|A)\b/i],
    default_severity: "warning",
  }),
  presence({
    id: "DPA-039",
    version: "1.1.0",
    name: "Technical and organisational measures annex",
    description:
      "DPA should include an Annex describing technical and organisational measures (Annex II for SCCs).",
    citation: "GDPR Art. 32 / SCC Annex II",
    missing_title: "Technical-and-organisational-measures annex missing",
    missing_description: "No Annex of technical and organisational measures was found.",
    explanation: "Annex II of the SCCs (and the equivalent in DPAs) lists the TOMs.",
    recommendation: "Add an Annex II describing the technical and organisational measures.",
    // American drafting spells it "organizational", and the TOMs are as often
    // named BEFORE the annex ("technical and organizational measures …
    // described in Annex 2") as after it.
    present_patterns: [
      /(annexure|annex|appendix|exhibit|schedule)\s+(II|2|B).{0,40}(technical|organi[sz]ational|TOM)/i,
      /annex\s+of\s+technical\s+and\s+organi[sz]ational/i,
      /(technical\s+and\s+organi[sz]ational\s+measures|TOMs?\b).{0,160}(annexure|annex|appendix|exhibit|schedule)\s+(II|2|B)\b/is,
    ],
    default_severity: "warning",
  }),
  presence({
    id: "DPA-040",
    version: "1.2.0",
    name: "Subprocessor list annex",
    description:
      "DPA should include a list of approved subprocessors (Annex III for SCCs Modules 2 & 3).",
    citation: "Commission Implementing Decision (EU) 2021/914, Annex III",
    missing_title: "Subprocessor list annex missing",
    missing_description: "No Annex listing subprocessors was found.",
    explanation:
      "Under Modules 2 and 3, Annex III must list sub-processors only where the parties choose specific prior authorisation (Clause 9(a), Option 1); under general written authorisation the importer supplies and updates its list.",
    recommendation:
      "Add an Annex III listing approved sub-processors with the categories of data they process.",
    // "the Sub-processors listed in Annex 3" names the subprocessors BEFORE
    // the annex; the annex-first pattern alone missed that order.
    present_patterns: [
      /(annexure|annex|appendix|exhibit|schedule)\s+(III|3|C).{0,40}(sub[- ]?processor|sub-processor\s+list)/i,
      /list\s+of\s+sub[- ]?processors/i,
      /sub[- ]?processors?\s+(listed|set\s+(out|forth)|identified|specified|named)\s+(in|on)\s+(annexure|annex|appendix|exhibit|schedule)\s+(III|3|C)\b/i,
    ],
    default_severity: "warning",
  }),

  // ────────────────────────────────────────────────────────────────
  // Definitions / role identification
  // ────────────────────────────────────────────────────────────────
  presence({
    id: "DPA-041",
    name: "GDPR-current terminology (Personal Data Breach defined)",
    description:
      "DPA should track GDPR terminology (Personal Data Breach, Data Subject, Processor, Controller).",
    citation: "GDPR Art. 4",
    missing_title: "GDPR-current terminology not present",
    missing_description:
      "Could not detect the GDPR-style terms 'Personal Data Breach' or 'Data Subject.'",
    explanation:
      "Art. 4 defines the operative terms; modern DPAs use these capitalised defined terms throughout.",
    recommendation:
      "Define 'Personal Data Breach,' 'Data Subject,' 'Controller,' and 'Processor' cross-referencing Article 4 GDPR.",
    present_patterns: [
      /(personal\s+data\s+breach|data\s+subject\s+(?:shall|will|must)\s+have|controller.{0,40}((?:shall|will|must)\s+have\s+the\s+meaning|means)|processor.{0,40}((?:shall|will|must)\s+have\s+the\s+meaning|means))/is,
    ],
    default_severity: "warning",
  }),
  presence({
    id: "DPA-042",
    version: "1.1.0",
    name: "Controller / Processor roles named",
    description:
      "DPA should clearly identify which party is the Controller and which is the Processor.",
    citation: "GDPR Art. 4(7) and (8)",
    missing_title: "Controller / Processor roles unclear",
    missing_description: "Could not detect both 'Controller' and 'Processor' role labels.",
    explanation: "Both party roles must be named so the regulatory framework attaches correctly.",
    recommendation:
      "Use 'Controller' and 'Processor' (capitalised defined terms) consistently in the preamble and throughout.",
    present_patterns: [/\b(?:controller.*?processor|processor.*?controller)/is],
  }),

  // ────────────────────────────────────────────────────────────────
  // Posture / execution
  // ────────────────────────────────────────────────────────────────
  presence({
    id: "DPA-043",
    name: "Signature block present",
    description: "DPA should be signed by an authorised representative of each party.",
    citation: "GDPR Art. 28(9)",
    missing_title: "Signature block missing",
    missing_description: "No signature block was detected.",
    explanation: "DPAs must be in writing (Art. 28(9)); a signature block evidences execution.",
    recommendation: "Add signature blocks for both parties with name, title, and date.",
    present_patterns: [
      // A conformed "/s/ Name" and a Name:/Title: grid are signature blocks,
      // and STRUCT-003 has read both for a long time. An executed SCC signs
      // "FOR THE DATA EXPORTER / /s/ Rosalind Achebe Kwan / Name: … / Title: …
      // / Date: …" and carries no "By:" at all, so this rule lagged its
      // sibling and reported an executed form as unsigned.
      /By\s*[:|]\s*[_\-\s]+|signature\s+block|authori[sz]ed\s+(signatory|representative)|sign(ed)?\s+by|(?:^|[^\w/])\/s\/\s*\S|\bName:\s*\S[^\n]{0,80}?\bTitle:|\bfor\s+the\s+data\s+(?:exporter|importer)\b/i,
    ],
    default_severity: "warning",
  }),
  presence({
    id: "DPA-044",
    name: "Effective date present",
    description: "DPA should state an effective date.",
    citation: "GDPR Art. 28(3) intro",
    missing_title: "Effective date missing",
    missing_description: "No effective date was detected.",
    explanation: "An effective date anchors the timing rules in the DPA.",
    recommendation: "Add an 'Effective Date' clause near the preamble.",
    // A document that carries its date does not have to call it an "effective
    // date". An executed SCC is "dated April 14, 2026" on its face and signs
    // "Date: April 14, 2026" in Annex I.A, which is the field the Decision's
    // own template gives it.
    present_patterns: [
      /effective\s+date/i,
      new RegExp(`\\bdated\\s+(?:as\\s+of\\s+)?${DATE_SHAPE}`, "i"),
      new RegExp(`\\bdate\\s*:\\s*${DATE_SHAPE}`, "i"),
    ],
    default_severity: "warning",
  }),
  presence({
    id: "DPA-045",
    version: "1.1.0",
    name: "Term and termination clauses",
    description: "DPA should state its term and termination conditions.",
    citation: "GDPR Art. 28(3)(g)",
    missing_title: "Term / termination clauses missing",
    missing_description: "No term or termination clause was detected.",
    explanation:
      "DPAs should state how long the agreement is in effect and the conditions for termination.",
    recommendation: "Add 'Term' and 'Termination' clauses.",
    // The instrument names ITSELF by whichever noun its file uses, and the
    // corpus holds a sub-processing agreement with zero occurrences of
    // "terminate" — its only match here was the literal "term of this
    // Agreement". Renamed, it was told it states no term at all.
    //
    // "THIS", never "the". A DPA states its own term by referring to itself;
    // "the term of the Agreement" points at the PARENT instrument, and it
    // turns up inside retention clauses ("for the term of the Agreement and
    // the ninety days thereafter") that say nothing about how long this
    // addendum lasts. Admitting "the" here let one such passing mention
    // satisfy the check, and `specimen-regression` caught it on
    // `dpa-defined-term.txt`.
    present_patterns: [
      new RegExp(
        `\\b(term\\s+of\\s+(?:this\\s+)?(?:${INSTRUMENT_NOUN_I})|initial\\s+term|termination|terminate)`,
        "i",
      ),
    ],
    default_severity: "warning",
  }),
  presence({
    id: "DPA-046",
    version: "1.1.0",
    name: "Governing-law clause present",
    description: "DPA should specify governing law (typically EU Member State or UK).",
    citation: "GDPR Art. 28(3)",
    missing_title: "Governing-law clause missing",
    missing_description: "No governing-law clause was detected.",
    explanation:
      "GDPR does not specify governing law, but SCC clauses require a Member State choice; DPAs commonly mirror this.",
    recommendation: "Add a governing-law clause naming the applicable Member State (or UK) law.",
    present_patterns: [
      // SINGULAR too. Clause 17's own wording is "the LAW of the EU Member
      // State", and an executed set selects it that way — "In Clause 17, the
      // Parties select the law of Ireland" — which the plural-only branch
      // could not read.
      /\b(governing\s+law|governed\s+by\s+the\s+laws?|laws?\s+of\s+(?:the\s+)?(?:republic\s+of\s+)?[A-Za-z])/i,
      // "Irish law governs this DPA" — the adjectival form, and the fourth
      // ruleset found carrying its own narrower copy of a clause the
      // jurisdictions extractor has read since v1 (CHOICE-001, NDA-D-017,
      // MNA-019). Written case-SENSITIVELY because the jurisdiction is a
      // proper noun; under `i` the leading [A-Z] would match any word.
      /\b[A-Z][A-Za-z]+(?:\s+[A-Z][A-Za-z]+)?\s+law\s+(?:governs?|applies|controls?|(?:shall|will|must)\s+(?:govern|apply|control))/,
      /\bgoverned\s+by\s+[A-Z][A-Za-z]+(?:\s+[A-Z][A-Za-z]+)?\s+law\b/,
    ],
    default_severity: "warning",
  }),
  presence({
    id: "DPA-047",
    version: "1.1.0",
    name: "Liability allocation",
    description: "DPA should allocate liability between Controller and Processor.",
    citation: "GDPR Art. 82",
    missing_title: "Liability allocation clause missing",
    missing_description: "No clause was found allocating liability between the parties.",
    explanation:
      "Art. 82 makes both Controller and Processor potentially liable; DPAs should allocate as between the parties.",
    recommendation: "Add a liability-allocation clause aligned with Article 82 GDPR.",
    present_patterns: [/(liability|indemnif|(?:article|art\.)\s*82)/i],
    default_severity: "warning",
  }),
  language({
    id: "DPA-048",
    version: "1.2.0",
    name: "Controller indemnifies Processor for GDPR fines",
    description:
      "Flags clauses where the controller indemnifies the processor for the processor's own GDPR liability.",
    citation: "GDPR Arts. 82–83",
    bad_title: "Controller indemnifies Processor for GDPR liability",
    bad_description:
      "Detected language requiring the Controller to indemnify the Processor for GDPR-related fines or claims.",
    explanation:
      "Fines are imposed under Art. 83; Art. 82 governs compensation and its apportionment between controller and processor (Art. 82(2), (5)). A processor remains liable for its own infringements; shifting that liability to the controller is vendor overreach, and whether an indemnity for fines is enforceable is a matter of national law.",
    recommendation:
      "Limit indemnification to non-GDPR contract claims, or align with the parties' actual fault.",
    // v1.0.0 required "controller/customer (shall|will) indemnif" with the verb
    // sitting DIRECTLY against the subject, so it caught only the barest form
    // and missed the three phrasings real indemnity clauses actually use: the
    // "agrees to indemnify" verb, and the standard tripartite "shall defend,
    // indemnify and hold harmless" / "shall defend and indemnify" where the
    // "defend," / "defend and" clause breaks the adjacency. Broaden the verb
    // set, allow an intervening defend/reimburse clause, and accept a bare
    // "hold harmless" grant. exclude_if keeps the compliant negated / carved-out
    // forms silent (belt-and-suspenders: "not" already breaks the adjacency).
    bad_patterns: [
      /\b(?:controller|customer)\s+(?:shall|will|must|agrees?\s+to)\s+(?:(?:defend|reimburse)\b[^.]{0,30})?(?:indemnif|hold\s+harmless)[^.]{0,90}(?:processor|GDPR|fine)/is,
    ],
    exclude_if: [
      /\bnot\s+(?:be\s+)?(?:obligated|required|liable)\s+to\s+(?:defend|indemnif|hold)/i,
      /\bno\s+(?:obligation|duty|liability)\s+to\s+(?:defend|indemnif|hold)/i,
      /(?:shall|will|must|does|do|agrees?)\s+not\s+(?:defend|indemnif|hold)/i,
    ],
  }),
  language({
    id: "DPA-049",
    version: "1.1.0",
    name: "Processor caps audit cost on controller exclusively",
    description:
      "Flags clauses where the controller must bear the entire cost of any audit, including audits triggered by processor breach.",
    citation: "GDPR Art. 28(3)(h)",
    bad_title: "Audit cost allocated exclusively to controller",
    bad_description:
      "Detected language allocating all audit costs to the controller without exception.",
    explanation:
      "Standard practice splits routine-audit cost to the controller but allocates cost to the processor where the audit uncovers material breach.",
    recommendation:
      "Carve out an exception for audits revealing material breach (cost shifts to the processor).",
    // v1.0.0 required the exact verb "bear" ("controller shall bear all costs")
    // or "at controller's expense". It missed the equally-common active verb
    // variants ("controller shall be responsible for / shall pay all costs of
    // the audit") and the passive voice ("all costs of any audit shall be borne
    // by the Controller"). Add an active-verb pattern (bear / pay / cover /
    // be responsible|liable for) and a passive pattern, both still requiring an
    // all-encompassing quantifier so a partial-cost split is not flagged.
    bad_patterns: [
      /controller\s+(shall|will|must)\s+bear\s+(all|the\s+entire|the\s+full)\s+costs?\s+of\s+(any\s+)?audit/i,
      /audit.{0,80}(at\s+(the\s+)?controller['’]?s?\s+(sole\s+)?(cost|expense))/is,
      /(?:the\s+)?controller\s+(?:shall|will|must|agrees?\s+to)\s+(?:bear|pay|cover|be\s+(?:responsible|liable)\s+for)\s+(?:all|the\s+(?:entire|full)|any)\s+costs?(?:\s+and\s+expenses?)?[^.]{0,40}audit/is,
      /(?:all\s+)?costs?(?:\s+and\s+expenses?)?\s+of\s+(?:any\s+|the\s+)*audit[^.]{0,60}(?:borne|paid)\s+(?:solely\s+|exclusively\s+)?by\s+(?:the\s+)?controller/is,
    ],
    // The finding claims costs are allocated "without exception", but the
    // patterns never look for one. A clause carrying the exact carve-out this
    // rule recommends ("except where the audit reveals a material breach, in
    // which case Processor shall bear the cost") was flagged all the same.
    exclude_if: [
      /\bexcept\s+(?:where|when|if|that|as|to\s+the\s+extent|in\s+the\s+event)\b/i,
      /\bunless\b/i,
    ],
    default_severity: "warning",
  }),

  // ────────────────────────────────────────────────────────────────
  // Compliance posture
  // ────────────────────────────────────────────────────────────────
  presence({
    id: "DPA-050",
    name: "Personal data referenced in document",
    description: "DPA should reference 'personal data'; absence likely means the wrong template.",
    citation: "GDPR Art. 4(1)",
    missing_title: "Document does not reference personal data",
    missing_description: "No references to personal data were detected.",
    explanation:
      "A DPA template that never mentions 'personal data' is highly likely to be the wrong template.",
    recommendation: "Use a DPA template that explicitly references Personal Data throughout.",
    present_patterns: [/personal\s+data/i],
  }),
  presence({
    id: "DPA-051",
    name: "Notice clause present",
    description: "DPA should specify how formal notices (including breach notices) are delivered.",
    citation: "GDPR Art. 33(2)",
    missing_title: "Notice clause missing",
    missing_description: "No notice clause was detected.",
    explanation:
      "A notice clause anchors how breach notifications and other formal communications travel between the parties.",
    recommendation:
      "Add a notice clause naming the methods (email, certified mail), addresses, and timing requirements.",
    present_patterns: [
      /(notice\s+((?:shall|will)|must)\s+be|notices\s+(under|hereunder|(?:shall|will))|notice\s+address)/i,
    ],
    default_severity: "warning",
  }),
  presence({
    id: "DPA-052",
    version: "1.1.0",
    name: "Survival of GDPR obligations post-termination",
    description:
      "DPA should state that obligations applicable to retained personal data survive termination.",
    citation: "GDPR Art. 28(3)(g)",
    missing_title: "Survival clause missing",
    missing_description: "No survival clause was found extending obligations past termination.",
    explanation:
      "Where personal data is retained post-termination, the protective obligations should survive.",
    recommendation:
      "Add: 'Obligations applicable to retained Personal Data shall survive termination.'",
    // The verb branch required "survive … termination", so the dominant
    // "survive expiration or termination" / "survive the expiry" phrasing was
    // missed whenever the clause carried no "Survival" heading word. Accept
    // expiration / expiry on the verb branch too.
    present_patterns: [/survive\s+(?:the\s+)?(?:termination|expiration|expiry)|survival/i],
    default_severity: "warning",
  }),
  presence({
    id: "DPA-053",
    name: "Records of subprocessor changes available",
    description: "Processor should keep records of subprocessor changes available on request.",
    citation: "GDPR Art. 28(2)",
    missing_title: "Records of subprocessor changes not referenced",
    missing_description:
      "No clause was found making subprocessor-change history available to the controller.",
    explanation:
      "Best-practice DPAs require the processor to maintain a record of subprocessor changes for the controller.",
    recommendation:
      "Add: 'Processor shall maintain a record of Sub-processors and changes thereto, available to Controller on request.'",
    present_patterns: [
      /(record\s+of\s+sub[- ]?processors|sub[- ]?processor\s+(history|log)|maintain.{0,80}sub[- ]?processor)/is,
    ],
    default_severity: "warning",
  }),
  presence({
    id: "DPA-054",
    version: "1.2.0",
    name: "Onward transfer obligations (SCC Clause 8.8)",
    description:
      "Where SCCs apply, the DPA should reference onward-transfer obligations per SCC Clause 8.8.",
    citation: "Commission Implementing Decision (EU) 2021/914, Clause 8.8",
    missing_title: "Onward-transfer clause missing",
    missing_description: "No clause was found governing onward transfers.",
    explanation:
      "Under Module Two Clause 8.8, the importer may disclose data to a third party only on documented instructions, and outside the EU only if the recipient is bound by the Clauses or another listed ground applies.",
    recommendation:
      "Add: 'Onward transfers shall be subject to the same data protection obligations as set out in this Agreement.'",
    present_patterns: [/(onward\s+transfer|clause\s+8\.8|onward[- ]transfer)/i],
    default_severity: "warning",
    applicable_if: [INTERNATIONAL_TRANSFER],
  }),
  presence({
    id: "DPA-055",
    version: "1.1.0",
    name: "Local-law disclosure obligations (Clause 14 / 15)",
    description:
      "Where SCCs apply, processor must notify controller of legally-binding requests by public authorities.",
    citation: "Commission Implementing Decision (EU) 2021/914, Clauses 14 and 15",
    missing_title: "Local-law disclosure obligation missing",
    missing_description:
      "No clause was found requiring notification of public-authority requests for personal data.",
    explanation:
      "SCC Clauses 14 and 15 require the processor to notify the controller of legally-binding requests from public authorities and to challenge such requests where possible.",
    recommendation:
      "Add a clause requiring notification of public-authority requests and an obligation to challenge where permitted.",
    present_patterns: [
      /(public\s+authority|government\s+request|law\s+enforcement\s+request|clause\s+14|clause\s+15)/i,
    ],
    default_severity: "warning",
    applicable_if: [INTERNATIONAL_TRANSFER],
  }),
];

if (DPA_GDPR_RULES.length !== 55) {
  throw new Error(`DPA-GDPR ruleset must export exactly 55 rules; got ${DPA_GDPR_RULES.length}`);
}
