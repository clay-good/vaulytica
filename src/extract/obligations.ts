import type { DocumentTree } from "../ingest/types.js";
import { DEFINITION_LEAD_WORD } from "./definition-lead.js";
import type { Obligation, Party } from "./types.js";
import { AMOUNT_IN_WORDS, CURRENCY_TOKEN } from "./amounts.js";
import {
  ABBREV_BEFORE_NUMBER,
  forEachParagraph,
  posInParagraph,
  trimEdges,
  trimEnd,
} from "./walk.js";

/**
 * Extract every modal-verb obligation from the document.
 *
 * For each sentence containing a deontic modal we parse:
 *   - obligor: the subject of the modal verb (typically a party name or
 *     a defined role like "Provider" / "Customer");
 *   - action: the verb phrase following the modal;
 *   - trigger: any leading `upon`, `if`, `when`, `promptly after` clause;
 *   - qualifier: any `subject to`, `except`, `provided that` clause.
 *
 * This is the LEXDEMOD pattern simplified to deterministic regex. It is
 * intentionally conservative — when we cannot pull a clean obligor, we
 * emit the obligation with `obligor: ""` so the rule engine can flag it
 * via OBLI-001.
 */

// Order matters: multi-word and negative/permissive boundary modals
// precede the bare modals so "may not" / "is required to" win over a
// shorter overlap. (v7 §8: modal completeness.)
const MODALS = [
  "may not",
  // The negative of "is permitted to", and the one OBLI-005's own comment named
  // as missing: "Employee is not permitted to disclose" is the identical
  // restriction as "Employee shall not disclose". Measured 2026-09-08 by
  // rewriting `shall not` across the corpus — **66 of the 121 documents that
  // write a prohibition lost OBLI-005 entirely**, because the obligation was
  // never extracted at all. It sits before "is permitted to" so the negative
  // wins the overlap, which is what the ordering note above is for.
  "is not permitted to",
  "are not permitted to",
  "is required to",
  // Plural subjects state the same duty in the "are …" form — "the parties are
  // required to maintain insurance". Only the singular forms were listed, so a
  // plainly-stated multi-party obligation went unextracted.
  "are required to",
  "is permitted to",
  "are permitted to",
  "is prohibited from",
  "are prohibited from",
  "cannot",
  "shall",
  "must",
  "will",
  // "agrees to" (substantive: "Provider agrees to defend"). The PLURAL "agree
  // to" is deliberately NOT here — "the parties agree to the following terms"
  // is contract-formation boilerplate, not a substantive obligation.
  "agrees to",
  "is responsible for",
  "are responsible for",
  "is obligated to",
  "are obligated to",
  // The English form of the same duty: "the Supplier is obliged to deliver".
  "is obliged to",
  "are obliged to",
  "undertakes to",
  // A covenant IS a binding promise, so "covenants to <verb>" is always a
  // substantive obligation. The multi-verb "covenants and agrees to" form is
  // listed first so the obligor is not truncated to "… covenants and".
  "covenants and agrees to",
  "covenant and agree to",
  "covenants to",
  "covenant to",
  "hereby covenants",
  // A GUARANTY's operative promise has no modal: "Guarantor unconditionally
  // guarantees to Landlord the full and prompt payment of all Base Rent" is
  // the whole of the instrument's duty, and the ledger of a lease guaranty
  // listed everything except it. Only the performative forms — a bare
  // "guarantees" is as often "nothing guarantees that …".
  "irrevocably and unconditionally guarantees",
  "absolutely and unconditionally guarantees",
  "unconditionally and irrevocably guarantees",
  "unconditionally guarantees",
  "hereby guarantees",
];

/** "S <finite verb> … and" — the subject of an elided second verb phrase is S. */
const SHARED_SUBJECT =
  /^\s*([^,;]{2,90}?)\s+(?:has|have|had|is|are|was|were|does|do|did|may|can|could|might|should|owes?|holds?|commenced|acknowledges?|agrees?|represents?|retains?|receives?|remains?)\s+(?:not\s+)?(?:been\s+|be\s+)?\w[\w'’-]*\b[^;]*?(?:\s+(?:and|but)|,\s*or)\s*$/i;

/** A subject opened by a negative determiner: the negation belongs to the row. */
const NEGATED_SUBJECT = /^(?:no|neither|none|nothing)\b/i;

/** A remedy limit's subject, and its verb — together, a cap rather than a covenant. */
const CAP_SUBJECT = /\b(?:liabilit(?:y|ies)|damages|recovery)\b/i;
// "not exceed", or bare "exceed" when the negation sits in the subject:
// "neither party's liability shall exceed the royalties paid" was printed as
// `neither party's liability | shall | exceed …` — a cap, read backwards.
const CAP_ACTION = /^(?:not\s+)?exceed\b/i;

/**
 * A word that makes the "will" right after it the testamentary instrument — a
 * determiner, "by", or a possessive ("the other's will"), optionally opening a
 * quotation (`(my "Will")`).
 */
const NOUN_WILL_BEFORE =
  /(?:\b(?:this|my|his|her|their|our|your|the|a|an|last|prior|any|said|such|joint|mutual|holographic|living|own|free|by)|\w['’]s|\ws['’])\s+["“]?$/i;

const MODAL_RE = new RegExp(String.raw`\b(${MODALS.join("|").replace(/ /g, "\\s+")})\b`, "gi");
/** The same modals, non-global, for a plain "is there one in here" test. */
const MODAL_ANYWHERE = new RegExp(MODAL_RE.source, "i");

/**
 * One character of clause text.
 *
 * 🚨 **A comma is not always a clause boundary.** `[^,;.]+` stopped a trigger
 * at the first thousands separator, so "If Net Revenue for the First Earnout
 * Period is at least **$28,000,000**, Buyer shall pay the Earnout Amount"
 * reached the obligations ledger as `is at least $28` — a financial threshold
 * misstated by six orders of magnitude, in an artifact an attorney acts on. A
 * credit agreement's "$7,500,000" became "$7"; a sponsorship threshold of
 * "18,000 registered participants" became "18".
 *
 * A separator is admitted only where it cannot be punctuation: a comma
 * followed by exactly three digits, or a decimal point followed by a digit.
 * "within 30 days, 60 days" still stops at the comma, and a sentence-final
 * period still ends the clause. The three branches are disjoint — each
 * consumes exactly one character and `[^,;.]` excludes the other two — so
 * there is no ambiguity for the engine to backtrack over (spec-v8 §5).
 */
const CLAUSE_CHAR = String.raw`(?:[^,;.]|,(?=\d{3}(?!\d))|\.(?=\d))`;

/**
 * NEGATIVE INVERSION puts the subject after the modal: "In no event shall the
 * Escrow Agent be liable for consequential damages", "in no event shall the
 * Claimant receive less than …". The ledger printed `In no event | shall |
 * the Escrow Agent be liable …` — the phrase that carries the negation as the
 * party, and the party inside an action that reads as affirmative. The subject
 * is moved back and the negation goes with the verb, as "the Escrow Agent
 * shall not be liable" says the same thing. The verb list is closed: a
 * subject cannot be told from its verb by case alone ("the term of this
 * Sublease extend").
 */
const NEGATIVE_INVERSION = /^(?:in\s+no\s+event|under\s+no\s+circumstances|at\s+no\s+time)$/i;
const INVERTED_VERB =
  /^(.{2,80}?)\s+(be|have|receive|extend|exceed|pay|owe|become|include|survive|apply|continue|accrue|require|obligate|affect|limit|reduce|entitle)\b/i;

function invertNegation(cl: { subject: string; predicate: string; modal: string }): {
  subject: string;
  predicate: string;
  modal: string;
} {
  if (!NEGATIVE_INVERSION.test(cl.subject.trim())) return cl;
  const m = INVERTED_VERB.exec(cl.predicate);
  if (!m || /[,;]/.test(m[1]!)) return cl;
  return {
    subject: m[1]!,
    predicate: `not ${cl.predicate.slice(m[1]!.length).trim()}`,
    modal: cl.modal,
  };
}

/**
 * A deadline ends where a SECOND deliverable and its own deadline begin.
 * "Developer shall deliver a design mockup within fifteen (15) business days
 * after the Effective Date and a fully functional staging site within
 * forty-five (45) days after Client approves the mockup" recorded the staging
 * site and its deadline as part of the mockup's trigger; they belong in the
 * action, where the second deliverable is named.
 */
function endAtSecondDeadline(trigger: string | undefined): string | undefined {
  if (!trigger) return trigger;
  if (/^within\b/i.test(trigger)) {
    const m = /\s+and\s+(?=(?:a|an|the|each|all|any|its|their)\s[^,;.]*?\bwithin\b)/i.exec(trigger);
    if (m) return trigger.slice(0, m.index);
  }
  // …and where a second DUTY begins, its subject left out because it is the
  // same party: "Licensee shall cure the defect within thirty (30) days and
  // shall not ship non-conforming Licensed Products". The deadline ran to the
  // end of the clause, so the second duty sat in the trigger column, and the
  // negative covenant it states was missing from the ledger and from OBLI-005.
  //
  // Every trigger, not only a deadline: "shall notify Client WHEN cumulative
  // fees reach 80% of the not-to-exceed amount and shall not exceed it"
  // filed the covenant as part of the condition. With a comma before "and"
  // the same sentence kept it, so dropping a comma (a notation fold, found
  // by rewriting the corpus) lost a negative covenant on 8 specimens.
  const duty = /\s+and\s+(?=(?:shall|will|must|may|agrees\s+to)\s+(?:not\s+)?[a-z])/i.exec(trigger);
  return duty ? trigger.slice(0, duty.index) : trigger;
}

/**
 * The aside can also OPEN the condition, straight after "If": "If, within
 * ninety (90) days after this Agreement ends, Client signs a lease for a
 * property Broker identified" — a broker's protection period — recorded only
 * "within ninety (90) days after this Agreement ends", the half that says
 * when and not the half that says what. (The branch before INTERRUPTER.)
 *
 * A short prepositional aside set off by commas inside a condition: "If
 * Buyer, AFTER DILIGENT EFFORT, does not obtain the commitment" recorded the
 * trigger as "If Buyer". Led by a preposition, so ", Buyer may terminate," —
 * the next clause — is never read as one.
 */
const INTERRUPTER = String.raw`(?:,\s*(?:after|in|at|for|with|without|despite|by|through|acting|using|on)\s[^,;.]{1,40},(?!\s*(?:and|or|but)\b)${CLAUSE_CHAR}+)?`;

// The parenthetical after a "within" count holds the words as readily as the
// digits: "within 5 (five) business days" is a deadline, and read as none it
// left the window inside the action.
const TRIGGER_RE = new RegExp(
  String.raw`\b(upon\s${CLAUSE_CHAR}+|if,\s*(?:after|in|at|for|with|within|during|before|on|by)\s[^,;.]{1,60},${CLAUSE_CHAR}+|if\s${CLAUSE_CHAR}+${INTERRUPTER}|(?<!\bas\s)when\s(?!due\s+of\b)${CLAUSE_CHAR}+|promptly\s+after\s${CLAUSE_CHAR}+|within\s+(?:\d+|\w+(?:[-\s]\w+)?)\s*(?:\([\w\s-]{1,30}\)\s*)?(?:business\s+)?(?:hours?|days?|weeks?|months?|years?)\b${CLAUSE_CHAR}*)`,
  "i",
);

/**
 * A trigger the predicate states — unless it is ONE ITEM of a schedule the
 * predicate lists. "Sponsor shall pay the Sponsorship Fee in two installments:
 * $22,500 within thirty (30) days after the Effective Date, and $22,500 on or
 * before July 15, 2026" lifted the first item's deadline into the trigger
 * column, where it read as the deadline for both payments and left the action
 * as "$22,500, and $22,500 on or before July 15, 2026". After a colon, with
 * the list running on past it, the deadline stays in the action it belongs to.
 */
const NEXT_INSTALLMENT = new RegExp(
  String.raw`\s(?:and|,)\s+(?:(?:${CURRENCY_TOKEN})\s?\d[\d,.]*|${AMOUNT_IN_WORDS})\s+(?:within|on\s+or\s+before|not?\s+later\s+than|by)\b`,
);

function listItemFree(predicate: string, m: RegExpExecArray | null): string | undefined {
  if (!m) return undefined;
  const after = predicate.slice(m.index + m[0].length);
  if (predicate.slice(0, m.index).includes(":") && /^\s*(?:,\s*(?:and|or)\s|;)/.test(after))
    return undefined;
  // The same schedule without a colon: "payable $6,000 within ten (10) days
  // after the Effective Date and $6,000 within fifteen (15) days after
  // Influencer publishes the last item" ran both installments into one trigger.
  if (NEXT_INSTALLMENT.test(m[0])) return undefined;
  return m[0].trim();
}

const QUALIFIER_RE = new RegExp(
  String.raw`\b(subject\s+to\s${CLAUSE_CHAR}+|except\s${CLAUSE_CHAR}+|provided\s+that\s${CLAUSE_CHAR}+|provided,\s+however,\s+that\s${CLAUSE_CHAR}+)`,
  "i",
);

/**
 * An `except` qualifier whose carve-outs are a LIST runs to the end of the
 * list, not to its first comma.
 *
 * 🚨 "No Manager shall be liable … for any act or omission taken in good
 * faith, except for fraud, gross negligence, willful misconduct, or a knowing
 * violation of law" reached the ledger with the qualifier "except for fraud"
 * and the action "be liable … taken in good faith, gross negligence, willful
 * misconduct, or a knowing violation of law" — an exculpation that reads as
 * covering gross negligence, the exact opposite of the clause.
 *
 * Extended only when everything after the first carve-out is a comma list that
 * ends the sentence on "or"/"and" and carries no second predicate: no modal
 * ("except for fraud, and shall pay the costs"), no finite verb outside a
 * relative clause ("except as retention is required by law, and Sections 3.3
 * and 7.4 survive"), no "and that" ("… and that the Company is under no
 * obligation to register them"), and no lettered list, whose later items are
 * the duty's own ("shall not (a) name Tenant … except where joinder is
 * required, (b) terminate the Lease …").
 */
const SECOND_PREDICATE =
  /\b(?:shall|will|must|may)\b|(?<!\b(?:who|which|that)\s)\b(?:is|are|become|becomes|survive|survives|confers?)\b|,\s*(?:and|or)\s+that\b|\(\s*[a-z]{1,3}\s*\)/i;
const EXCEPT_LIST_TAIL = /^(?:,\s*[^,;]+?)*,?\s+(?:or|and)\s+[^,;]+$/i;

function withExceptListTail(predicate: string, m: RegExpExecArray | null): string | undefined {
  if (!m) return undefined;
  const q = m[0];
  if (!/^except\s/i.test(q)) return q.trim();
  const rest = predicate.slice(m.index + q.length);
  if (SECOND_PREDICATE.test(rest)) return q.trim();
  if (!EXCEPT_LIST_TAIL.test(rest)) return q.trim();
  return trimEnd(q + rest, /[\s.]/);
}

/**
 * A PASSIVE clause's agent, when the passive verb governs it directly:
 * "… shall be selected BY INDEMNITEE", "… shall not be disclosed BY THE
 * COMPANY", "… shall be indemnified and held harmless BY LICENSEE".
 *
 * 🚨 In the passive voice the SUBJECT is not the obligor — it is the thing
 * done to, or the party the duty is owed to — and recording it as the obligor
 * inverts the duty. The obligations ledger prints `obligor` verbatim, so a
 * passive clause reached a lawyer's report as `Independent Counsel | shall |
 * be selected by Indemnitee` (the wrong party owes it), `It | shall | be
 * assigned by the Physician`, and `terms of this Summary of Terms | shall |
 * be disclosed by the Company`. Passive voice is ordinary legal drafting, so
 * this is wrong on real documents, not only under a transform.
 *
 * 🥇 **The agent must be governed by THE PASSIVE VERB, and must be a party to
 * this document.** Both halves were measured, and each looser form is wrong:
 *
 *   - Any "by <capitalised phrase>" in the action: 5 corpus cases, and
 *     "…governed by Ohio" would make OHIO the obligor, because there "by"
 *     introduces a governing law and not an actor.
 *   - Any "by <known party>" anywhere in the action: 7 cases, 3 of them wrong,
 *     because the action text spans several clauses and the by-phrase may
 *     govern a different verb — "be determined by Independent Counsel
 *     selected by INDEMNITEE" is not determined by the Indemnitee.
 *   - Governed directly, and a party: **3 cases, all three correct.**
 *
 * The 390 remaining passives are AGENTLESS ("the Goods shall be delivered"),
 * where the sentence names no obligor at all; those keep the subject, and the
 * reason is in `_known-debt.ts` under `passive-voice-indemnity`.
 */
const PASSIVE_AGENT =
  /^\s*(?:not\s+)?be\s+\w+(?:ed|n)\b(?:\s+(?:and|or)\s+\w+){0,2}(?:\s+(?:harmless|promptly|immediately|solely|jointly|directly|fully|duly)){0,2}\s+by\s+((?:the\s+)?[A-Z][\w.&'’-]*(?:\s+[A-Z][\w.&'’-]*){0,3})/;

export function extractObligations(tree: DocumentTree, parties: Party[]): Obligation[] {
  const partyNames = new Set(parties.map((p) => p.name.toLowerCase()));
  const partyRoles = new Set(parties.flatMap((p) => (p.role ? [p.role.toLowerCase()] : [])));
  const initialedNames = parties.map((p) => p.name).filter((n) => MIDDLE_INITIAL.test(n));
  // As the document writes them, so a re-attributed obligor keeps its casing.
  const partyAsWritten = new Map<string, string>();
  for (const p of parties) {
    if (p.name) partyAsWritten.set(p.name.toLowerCase(), p.name.trim());
    if (p.role) partyAsWritten.set(p.role.toLowerCase(), p.role.trim());
  }

  // A DOCUMENT WRITTEN IN THE FIRST PERSON NAMES ITS OBLIGOR "WE", and the
  // ledger printed the pronoun: 101 of the corpus's 3,822 obligations read
  // "we" in the one column a reader scans to answer "who owes this?". A
  // privacy notice, a WARN notice, an API terms of use and a telehealth
  // consent are all drafted that way, and none of them is anonymous — each
  // names the entity speaking, usually in its first line or in its own
  // parenthetical: `Halcyon Data, Inc. ("Halcyon", "we", or "us")`.
  //
  // ⚠️ Resolved ONLY where the document names exactly ONE party. "we" is the
  // speaker, and with a second party extracted there is nothing in the
  // pronoun itself to say which one speaks — an engagement letter naming the
  // firm, the client and the adverse party would be a guess. Measured over
  // the 363 specimens, 14 of the 27 documents that print a "we" obligor name
  // exactly one party; 7 name none at all.
  //
  // "you" is deliberately NOT resolved, even here: in a one-party document
  // "you" is the party that is *not* named, so resolving it to the sole named
  // party would attribute the duty to the opposite side.
  const soleParty = parties.length === 1 ? parties[0]!.name.trim() : undefined;

  const out: Obligation[] = [];
  let counter = 0;
  const nextId = (): string => `obli-${++counter}`;

  forEachParagraph(tree, (ctx) => {
    const sentences = splitSentences(ctx.text, initialedNames);
    for (const { text: sentence, start } of sentences) {
      // A RECITAL IS NOT A DUTY. "WHEREAS, the Purchase Agreement contemplates
      // that Provider will continue to supply those services …" reports what
      // another instrument provides; the agreement that follows the recitals
      // is where Provider promises anything, and a transition services
      // agreement's ledger listed the recital beside the promise.
      if (/^\s*WHEREAS\b/i.test(sentence)) continue;
      // A single sentence can carry more than one obligation when independent
      // clauses are coordinated ("Provider shall deliver …, and Customer shall
      // pay …"). Split into per-modal clauses so the second obligation is not
      // dropped and its text absorbed into the first (v7 §8 follow-up).
      const clauses = splitModalClauses(sentence).map(invertNegation);
      // A fronted condition governs every duty COORDINATED under it: "If
      // Contractor fails to pay …, Subcontractor may stop work and Contractor
      // shall pay the cost of remobilization". The first clause reads it from
      // its own subject; a later one joined by "and" inherits it.
      const sentenceCondition = clauses[0] ? frontedTrigger(clauses[0].subject) : undefined;
      for (const [k, cl] of clauses.entries()) {
        const modal = cl.modal.toLowerCase().replace(/\s+/g, " ");
        const predicate = cl.predicate;
        const inherited =
          k > 0 &&
          sentenceCondition &&
          /\band\s*$/i.test(sentence.slice(0, sentence.indexOf(cl.subject)))
            ? sentenceCondition
            : undefined;
        // `except` has two grammars and they point at OPPOSITE parties, so
        // the subject is resolved before either is applied.
        const subject = exceptProvisoSubject(cl.subject);
        const obligorExclusion = scopeExclusion(subject);
        // A trailing `except …` always comes off before the obligor is
        // resolved, whether or not it named a party — otherwise the tail wins
        // the `endsWith` match and the obligor reads "Each party except the
        // Provider" → "Provider", or "…any statutory share, except as
        // provided in a". Stripping and RECORDING are separate questions: an
        // `except` clause is a qualifier on the duty, and only an `except`
        // PHRASE naming a party is a carve-out `scopeExclusion` reports.
        // TWO VERB PHRASES UNDER ONE SUBJECT: "THIS NOTE AND THE SECURITIES …
        // HAVE NOT BEEN REGISTERED UNDER … ANY STATE SECURITIES LAW AND MAY NOT
        // BE SOLD" printed the obligor as `OR ANY STATE SECURITIES LAW AND`.
        // When the text before the modal ends in "and" and carries an earlier
        // finite verb, the subject is what precedes that verb.
        // Not when that subject is NEGATED: "Neither Party may subcontract …
        // without approval, and shall bind each approved subcontractor" means
        // each party shall bind — the negation does not carry across "and".
        const sharedMatch = SHARED_SUBJECT.exec(stripExceptTail(subject));
        const shared =
          sharedMatch && !NEGATED_SUBJECT.test(sharedMatch[1]!.trim()) ? sharedMatch : null;
        const subjectForObligor = shared ? shared[1]! : stripExceptTail(subject);
        let obligor = resolveObligor(subjectForObligor, partyNames, partyRoles);
        // A NEGATED SUBJECT CARRIES THE SENTENCE'S MEANING. Resolution shortens
        // a long subject to its trailing noun phrase or a party mention, and
        // "No delay or omission by Lender in exercising any right … shall
        // operate as a waiver" printed as `exercising any right under this Note
        // | shall | operate as a waiver` — the opposite of the note. Where the
        // shortening would drop a leading No/Neither/None, the subject is kept
        // as written. Short negated subjects ("No person") always kept it.
        const negatedSubject = subjectForObligor.trim().replace(/(?<![\s,;:])[\s,;:]+$/, "");
        // Only a subject that is ONE noun phrase: with a comma or semicolon in
        // it, the "subject" spans a clause boundary and the negation belongs to
        // an earlier clause ("Neither Party may assign … without consent, which
        // shall not be unreasonably withheld").
        if (
          NEGATED_SUBJECT.test(negatedSubject) &&
          !/[,;]/.test(negatedSubject) &&
          !NEGATED_SUBJECT.test(obligor)
        ) {
          obligor = negatedSubject;
        }
        // The apodosis of a conditional usually refers back to the protasis
        // with a pronoun — "If Supplier cannot meet accepted orders, IT shall
        // allocate available Products …" — and a ledger column reading "it"
        // names nobody. Only a BARE pronoun is resolved this way: an apodosis
        // with its own subject is not coreferent, and "If Wife cannot
        // refinance within that period, THE HOMESTEAD shall be listed for
        // sale" would otherwise be recorded as a duty of the Wife's.
        if (BARE_PRONOUN.test(obligor)) {
          obligor =
            protasisObligor(subject, partyNames, partyRoles) ??
            (FIRST_PERSON_PLURAL.test(obligor) ? soleParty : undefined) ??
            obligor;
        }
        // A PASSIVE clause names its obligor after "by", not before the modal.
        // See PASSIVE_AGENT: the agent must be governed by the passive verb
        // itself and be a party to this document, because both looser readings
        // were measured wrong.
        const passiveAgent = PASSIVE_AGENT.exec(predicate);
        if (passiveAgent) {
          const agent = passiveAgent[1]!.replace(/^the\s+/i, "").trim();
          // The agent may carry the sentence's own final period, and the name
          // pattern has to allow an interior dot for "Globex Industries, Inc.".
          // So the full form is tried first and the trimmed form second —
          // "… by Licensee." must not be looked up as `licensee.`.
          const asWritten =
            partyAsWritten.get(agent.toLowerCase()) ??
            partyAsWritten.get(agent.toLowerCase().replace(/\.$/, ""));
          if (asWritten) obligor = asWritten;
        }
        // A FRONTED condition is a trigger too, and it lives in the SUBJECT.
        // `TRIGGER_RE` was only ever run over the predicate, so "If my wishes
        // are unknown, my agent shall …" reached the obligations ledger with
        // an EMPTY trigger column — the one column a lawyer scans to answer
        // "when does this bite?". 258 of the corpus's 3,688 obligations were
        // in that state. `stripFrontedAdverbial` already identifies exactly
        // this material to keep it out of the obligor, and then discards it.
        const trigger = endAtSecondDeadline(
          listItemFree(predicate, TRIGGER_RE.exec(predicate)) ??
            frontedTrigger(subject) ??
            inherited,
        );
        const nested = trigger ? decomposeNestedTriggers(trigger) : undefined;
        const qualifier = withExceptListTail(predicate, QUALIFIER_RE.exec(predicate));
        let action = predicate;
        if (trigger) action = action.replace(trigger, "").trim();
        if (qualifier) action = action.replace(qualifier, "").trim();
        // A run, not one character: excising the trigger clause leaves behind
        // the comma that separated it from the main clause, so a sentence with
        // BOTH a trigger and a qualifier ("…shall deliver the Deliverables
        // within thirty (30) days of the Effective Date, subject to …") ended
        // up as "deliver the Deliverables ," — the single-character strip took
        // the sentence's own period and left the stranded comma behind it.
        //
        // Trimmed by scan rather than by `/[\s.,;]+$/`, which is quadratic: an
        // unanchored trailing-run pattern retries from every index, so a
        // pathological all-commas paragraph took ~19s where the budget is 2s.
        // The fuzz-boundary guard (spec-v8 §5) catches exactly this.
        action = trimEnd(action, /[\s.,;]/);
        // The mirror image: a modal followed by a fronted clause ("Provider
        // shall, no later than 5:00 p.m. …, deliver the Deliverables") starts
        // the predicate at the comma, so the action read ", no later than …".
        // Only leading separators are trimmed — a leading "." never occurs
        // here, and trimming one would eat a decimal.
        action = trimEdges(action, /[\s,;]/);
        // The same excision leaves a seam MID-string when the cut clause sat
        // between two others: "shall deliver the Deliverables, provided that
        // the Client has paid the Deposit, no later than 30 days after
        // execution" loses the middle clause and reads "deliver the
        // Deliverables, , no later than …". Collapse the doubled separator.
        action = action.replace(/,\s*,/g, ",");
        // The same excision leaves the space that preceded the cut clause
        // stranded BEFORE the comma that followed it: "install operating
        // system and application updates within thirty days, and store
        // Company information …" became "…updates , and store …". 225 of the
        // corpus's 3,688 rows carried one, in the action column of a CSV a
        // lawyer reads.
        action = action.replace(/\s+([,;])/g, "$1").replace(/\s{2,}/g, " ");

        // A MODAL WITH NO VERB PHRASE AFTER IT IS NOT AN OBLIGATION. "will" is
        // also a noun, and legal documents are where it is one: "employment
        // with the Company is at will", "any trust created under this Will",
        // "by beneficiary designation, or by will". Each produced a row whose
        // obligor was a sentence fragment ("employment with the Company is at")
        // and whose ACTION WAS EMPTY — "who must do what", with the what
        // missing, printed straight into the obligations ledger a lawyer reads.
        //
        // The trigger/qualifier test is what keeps this narrow. An action can
        // also come back empty because the TRIGGER swallowed the verb phrase
        // ("you must within 10 days after recording send a copy…", where the
        // trigger pattern's tail runs to the sentence end) — that row names a
        // real duty and is kept. Only a modal with nothing after it at all is
        // dropped. 7 of the corpus's 8 empty actions are the noun; the eighth
        // is that swallowed trigger, and it survives.
        if (!action && !trigger && !qualifier) continue;

        // A PRO-VERB WITH NOTHING TO STAND FOR. "4. What you must not do." is
        // a litigation hold's section heading, and the ledger counted it as
        // the document's one negative covenant while the "Do not delete …"
        // instructions beneath it went uncounted. A bare "do" names no act;
        // "shall do so within ten days" carries its referent and stays.
        if (/^(?:not\s+)?do[.!?]?$/i.test(action.trim()) && !trigger && !qualifier) continue;

        // A QUESTION NAMES NO ONE. Plain-language documents title their
        // sections as questions — "What you must preserve", "Who will do the
        // work", "What will happen", "Whether you must provide the data" —
        // and pasted, each heading line read as a duty owed by "What you" or
        // "Who". The subject opens on an interrogative; a party never does.
        // Only a SHORT, comma-free line: "Where the Customer requests, Provider
        // shall …" and "Whether or not …, Seller shall …" open on the same
        // words and are conditions on real duties.
        if (
          /^\s*(?:\d+(?:\.\d+)*\.?\s+)?(?:who|what|whether|where|why|how|which)\b(?!ever)/i.test(
            cl.subject,
          ) &&
          !sentence.includes(",") &&
          sentence.trim().split(/\s+/).length <= 8
        )
          continue;

        // A CAP IS NOT A DUTY. "Each party's total liability … shall not exceed
        // the amounts paid" limits a remedy; nobody promises to refrain from
        // anything. Judged on the RAW subject: the mutual-subject resolution
        // turns "EACH PARTY'S TOTAL LIABILITY" into "the parties", and the
        // ledger printed `the parties | shall | NOT EXCEED …`. "Customer shall
        // not exceed the usage limits" has no liability subject and stays.
        if (CAP_ACTION.test(action) && CAP_SUBJECT.test(cl.subject)) continue;

        // A STATEMENT OF LAW IS NOT A DUTY. "…any claim THAT CANNOT BE
        // RELEASED as a matter of law", "…a right that may not be waived",
        // "…liability that cannot be limited under applicable law" describe
        // what the law forbids the parties to do, inside a restrictive
        // relative clause; the ledger printed `any claim that | cannot | be
        // released as a matter of law` as though a claim owed something.
        if (
          /\b(?:that|which|to\s+the\s+extent\s+(?:they|it|such\s+\w+)|insofar\s+as\s+(?:they|it))\s*$/i.test(
            cl.subject,
          ) &&
          /^(?:cannot|can not|may not|must not)$/i.test(modal) &&
          /^(?:\w+ly\s+)?be\s+\w+(?:ed|en)\b/i.test(action)
        ) {
          continue;
        }
        // …nor is the consumer caveat that follows a disclaimer: "Some states
        // do not allow limitations on implied warranties, so THIS LIMITATION
        // MAY NOT APPLY to you" says the law may override the clause, and
        // printed `…so this limitation | may not | apply to you`.
        if (
          /^may\s+not$/i.test(modal) &&
          /^apply\b/i.test(action) &&
          /\b(?:this|these|the|such|that)\s+(?:limitations?|exclusions?|disclaimers?|provisions?|waivers?)\s*$/i.test(
            cl.subject,
          )
        ) {
          continue;
        }

        // A WARRANTY'S ROW SAYS WHAT IS WARRANTED. With the warrantor as the
        // obligor, "Supplier warrants that the Services will be provided with
        // due care" printed `The Supplier | will | be provided with due care`
        // — the Services' predicate on the Supplier, which inverts it. The
        // declaring verb is the modal and the that-clause is the action.
        const declared = declarationOf(subjectForObligor);
        const rowModal = declared ? declared.verb : modal;
        const rowAction = declared
          ? `that ${declared.clauseSubject} ${cl.modal} ${action}`.replace(/\s+/g, " ").trim()
          : action;

        out.push({
          id: nextId(),
          obligor,
          action: rowAction,
          trigger,
          qualifier,
          ...(nested ? { nested_triggers: nested } : {}),
          ...(obligorExclusion ? { obligor_exclusion: obligorExclusion } : {}),
          modal: rowModal,
          raw_text: sentence.trim(),
          position: posInParagraph(ctx, start, start + sentence.length),
        });
      }
    }
  });

  return out;
}

/**
 * Split a sentence into independent modal-verb clauses. A single modal yields
 * one clause byte-identical to the pre-split behavior (subject before the
 * modal, predicate after). A second modal starts a NEW clause only when a
 * comma-and / semicolon boundary separates it from the previous clause AND a
 * non-empty new subject sits between that boundary and the modal — so a bare
 * "goods and services" or an elided subject ("shall deliver and shall install")
 * does not over-split, and a subordinate "goods that the Customer shall inspect"
 * is kept with the first obligation. Conservative by design: an ambiguous
 * coordination stays one obligation rather than fabricating a second.
 */
/** A pronoun standing alone names nobody in a ledger column. */
const BARE_PRONOUN = /^(?:it|they|he|she|we)$/i;

/**
 * See `soleParty`: the pronoun a first-person document uses for itself. Only
 * "we" — the object form "us" cannot reach this branch, because `BARE_PRONOUN`
 * above is what opens it and lists subject forms only.
 */
const FIRST_PERSON_PLURAL = /^we$/i;

/**
 * The party the protasis names, for an apodosis that refers back to it with a
 * pronoun. Truncated at the protasis's own modal, so the subject is what is
 * resolved and not the whole condition.
 */
function protasisObligor(
  subject: string,
  partyNames: Set<string>,
  partyRoles: Set<string>,
): string | undefined {
  const p = PROTASIS.exec(subject);
  if (!p) return undefined;
  let inner = p[0]
    .replace(/^\s*(?:if|when|unless|should|in\s+the\s+event|where)\s+/i, "")
    .replace(/(?<![,\s])[,\s]+$/, "");
  MODAL_RE.lastIndex = 0;
  const m = MODAL_RE.exec(inner);
  if (m) inner = inner.slice(0, m.index).trim();
  if (!inner) return undefined;
  const resolved = resolveObligor(inner, partyNames, partyRoles);
  // Only a party is an improvement on a pronoun. A protasis whose subject is
  // not one ("If a conflict arises that we cannot cure", "If a provision is
  // held unenforceable") has nothing better to offer, and substituting its
  // fragment would trade a vague obligor for a wrong one.
  const key = resolved.toLowerCase();
  return partyNames.has(key) || partyRoles.has(key) || key === "the parties" ? resolved : undefined;
}

/**
 * A sentence opening with a subordinate clause that closes on a comma. Bounded
 * and `[^.;]` so it cannot run past the sentence it fronts.
 */
const PROTASIS =
  /^\s*(?:(?:\d+(?:\.\d+)+\.?|\d+\.|\([a-z0-9]{1,4}\))\s+)?(?:if|when|unless|should|in\s+the\s+event|where)\b[^.;]{3,200}?,\s/i;

// A personal pronoun opens a clause as surely as a name: "You may not give or
// accept cash or a cash equivalent and you may not give anything of value to
// a government official" was one covenant, not two. With a comma before
// "and" the same sentence split, so dropping a serial comma (a notation fold
// over the corpus) merged a code of conduct's covenants. So does a possessive
// before the name ("and its Affiliates shall").
// A second proviso repeats its "that": "provided that gifts … may not exceed
// the annual exclusion and that my Agent may not make a gift to the Agent" —
// "that" is consumed, so the new subject is "my Agent".
// And the inverted negative "… and in no event shall the Claimant receive
// less" opens a clause as ", and in no event" does; `invertNegation` then
// moves the subject back behind the modal.
const BARE_AND_NAMED_SUBJECT =
  /\s+and\s+(?:that\s+)?(?=(?:(?:(?:the|each|either|its|their|our|your|my)\s+)?[A-Z][\w'’-]*(?:\s+[A-Z][\w'’-]*){0,3}|(?:you|we|they|he|she|it)|in\s+no\s+event)\s*$)/;

function splitModalClauses(
  sentence: string,
): { subject: string; predicate: string; modal: string }[] {
  const modals: { index: number; len: number; text: string }[] = [];
  MODAL_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = MODAL_RE.exec(sentence)) !== null) {
    // A HYPHEN IS A WORD BOUNDARY, so the `\b` in MODAL_RE opens inside a
    // hyphenated compound and "at-will" reads as the modal "will". Employment
    // documents are full of it, and the resulting row is not a near-miss but
    // nonsense: "No provision of this Agreement alters the at-will nature of
    // the employment" became obligor "of this Agreement alters the at-",
    // action "nature of the employment", and a section heading "Term; At-Will
    // Employment." became a duty to do "Employment". 22 rows across 13
    // specimens, every one false, and none reachable by the empty-action guard
    // below because the compound's SECOND half supplies a plausible action.
    //
    // The test is a hyphen with a word character before it — a genuine
    // compound. A dash that OPENS a clause ("— shall pay") is not one, and an
    // em-dash is not a hyphen at all.
    if (m.index > 0 && /\w[-\u2010\u2011]$/.test(sentence.slice(0, m.index))) continue;
    // …and the same idiom UNHYPHENATED, as a predicate: "Employment is at
    // will: either party may end it at any time" printed the row
    // `Employment is at | will | : either the Employer or the Nanny may end
    // it`. No modal ever follows "at" directly.
    if (/^will$/i.test(m[1]!) && /\bat\s+$/i.test(sentence.slice(0, m.index))) continue;
    // "WILL" THE INSTRUMENT IS A NOUN, AND A WILL SAYS IT ON EVERY PAGE. The
    // empty-action guard below only catches the noun at the end of a sentence;
    // mid-sentence the words after it pass for an action. A clean Texas will
    // put 7 nonsense rows into a 14-row ledger: "LAST | will | AND TESTAMENT OF
    // …", "all references in this | will | to "my spouse" are to him", "her
    // last | will | and testament". A determiner or "by" directly before the
    // word, or "and testament" after it, makes it the noun — no modal ever
    // follows "this", "my", "the" or "last" directly. "that" and "each" are
    // deliberately absent: "goods that will be delivered", "each will bear its
    // own costs" are modals.
    if (
      /^will$/i.test(m[1]!) &&
      (NOUN_WILL_BEFORE.test(sentence.slice(0, m.index)) ||
        /^\s+and\s+testament\b/i.test(sentence.slice(m.index + m[0].length)))
    )
      continue;
    modals.push({ index: m.index, len: m[0].length, text: m[1]! });
  }
  if (modals.length === 0) return [];

  // A MODAL INSIDE A FRONTED CONDITION IS PART OF THE CONDITION, NOT THE DUTY.
  // "If Supplier cannot meet total demand, it shall allocate available
  // Products among its distributors …" has its duty in the apodosis; `cannot`
  // states when the duty arises. `CONJ` has no boundary at ", it ", so the
  // whole sentence became ONE obligation with modal `cannot` and action "meet
  // accepted orders, it shall allocate …" — the condition read as the duty and
  // the real duty swallowed inside it. 15 corpus rows, every one wrong, and
  // three of them published an obligor of "If it" or "If a conflict arises
  // that we".
  //
  // Only dropped when a modal survives OUTSIDE the protasis, so a sentence
  // whose only modal is the conditional one still yields its obligation.
  const protasis = PROTASIS.exec(sentence);
  if (protasis && modals.some((x) => x.index >= protasis[0].length)) {
    const kept = modals.filter((x) => x.index >= protasis[0].length);
    modals.length = 0;
    modals.push(...kept);
  }

  // The `.\s+` alternative recovers a duty stranded when splitSentences kept an
  // ambiguous abbreviation ("5:00 p.m. The Provider shall …") in one sentence.
  // It has to know the same abbreviations splitSentences does, or it undoes that
  // work one stage later: "described in Ex. 4 of this Agreement and Client shall
  // pay …" split at "Ex." and handed the second duty the obligor "4 of this
  // Agreement and Client".
  const CONJ = new RegExp(
    String.raw`(?:,\s+and\s+|;\s+and\s+|;\s+|(?<!\b(?:${ABBREV_BEFORE_NUMBER})\b)\.\s+)`,
    "gi",
  );
  const EXCEPT_BOUNDARY = /\bexcept\s+that\s+/gi;
  // Anchored, so it fires only when the candidate new subject BEGINS with the
  // proviso — "the fee, provided that …" mid-subject is untouched.
  const PROVISO_LEAD = /^provided\s*,?\s*(?:however\s*,?\s*)?that\b/i;
  // Each clause records where its subject starts and which modal it owns.
  const clauses: { subjectStart: number; modal: (typeof modals)[number]; predEnd?: number }[] = [
    { subjectStart: 0, modal: modals[0]! },
  ];
  for (let k = 1; k < modals.length; k += 1) {
    const prev = clauses[clauses.length - 1]!.modal;
    const regionStart = prev.index + prev.len;
    const region = sentence.slice(regionStart, modals[k]!.index);
    CONJ.lastIndex = 0;
    let last: RegExpExecArray | null = null;
    let cm: RegExpExecArray | null;
    while ((cm = CONJ.exec(region)) !== null) last = cm;
    // `, except that <subject> <modal>` opens a proviso that carries its own
    // subject and its own duty, and CONJ does not list it — so "Each party
    // shall bear its own expenses, except that Parent shall pay all filing
    // fees under the HSR Act" was ONE obligation, obligor "the parties", with
    // Parent's duty absorbed into its action. The proviso's own subject is the
    // boundary, and the later of the two wins: a proviso that opens AFTER the
    // last conjunction is the nearer clause start.
    EXCEPT_BOUNDARY.lastIndex = 0;
    let lastExcept: RegExpExecArray | null = null;
    let em: RegExpExecArray | null;
    while ((em = EXCEPT_BOUNDARY.exec(region)) !== null) lastExcept = em;
    if (lastExcept && (!last || lastExcept.index > last.index)) last = lastExcept;
    // A BARE "and" before a NAMED subject is a boundary too: "Seller shall
    // deliver the deed and Buyer shall pay the balance of the Purchase Price"
    // was one row, Seller's, with Buyer's duty inside its action. The subject
    // must be a Title-Case name, optionally after a determiner, running
    // straight to the modal — "pay the fees and expenses the Customer may
    // incur" is a subordinate modal and stays merged.
    if (!last) last = BARE_AND_NAMED_SUBJECT.exec(region);
    if (!last) continue; // no clause boundary → subordinate modal, keep merged
    const subjectStart = regionStart + last.index + last[0].length;
    // A proviso carries its own modal, so the semicolon boundary split it into
    // a second obligation — and the split dropped the negation with it.
    // "Customer shall have the right to inspect Provider's records; provided
    // that any such inspection shall not unreasonably interfere with
    // Provider's business operations" produced a phantom duty whose obligor
    // was the literal words "provided that any such inspection" and whose
    // action read as an affirmative duty TO interfere — the inversion of what
    // the clause says.
    //
    // Which repair is right depends on the proviso. A NEGATED one restricts
    // the clause before it and states no duty of its own, so it is kept merged
    // and QUALIFIER_RE records it as the first obligation's `qualifier`. An
    // AFFIRMATIVE one ("; provided that Customer shall pay all undisputed fees
    // within thirty days") is a genuine second duty, so it still splits —
    // suppressing that would lose a real obligation, as an adversarial pass
    // showed. Either way the lead-in is stripped off the subject, which also
    // fixes the obligor it used to corrupt ("provided that Customer").
    const provisoLead = PROVISO_LEAD.exec(sentence.slice(subjectStart, modals[k]!.index));
    let clauseStart = subjectStart;
    if (provisoLead) {
      const after = sentence.slice(modals[k]!.index + modals[k]!.len);
      if (/^\s*(?:not|never)\b/i.test(after)) continue; // restriction → qualifier
      clauseStart = subjectStart + provisoLead[0].length;
    }
    if (sentence.slice(clauseStart, modals[k]!.index).trim().length === 0) continue; // elided subject
    // A subject holds no modal. The boundary is searched back to the last
    // clause KEPT, so after an elided duty ("…, and shall not demolish …
    // consent, which shall not be unreasonably withheld") it found the ", and"
    // before that duty and made "shall not demolish … consent, which" the
    // subject of the relative clause: a phantom "Beneficiary shall not be
    // unreasonably withheld" and the demolition covenant lost inside it.
    if (MODAL_ANYWHERE.test(sentence.slice(clauseStart, modals[k]!.index))) continue;
    clauses[clauses.length - 1]!.predEnd = regionStart + last.index;
    clauses.push({ subjectStart: clauseStart, modal: modals[k]! });
  }

  // 🚨 A MODAL THAT OPENS THE SENTENCE HAS NO SUBJECT, AND A DUTY NOBODY OWES
  // IS NOT A DUTY. "Covenants to be performed after the Closing survive until
  // performed in accordance with their terms" is a survival clause whose
  // subject is the NOUN "Covenants" — the same trap as `will` in "at-will" and
  // "this Will", one entry along in the same MODALS list. The obligation it
  // produced had an EMPTY obligor, and OBLI-001 duly reported the contract as
  // carrying "1 obligation with ambiguous obligor", quoting a sentence that
  // obliges no one. That finding was a PINNED expectation, which is where a
  // false accusation goes to be forgotten.
  //
  // The mirror of the check five lines up, which already drops a LATER clause
  // whose subject was elided; the first clause never had one.
  const bodied = clauses.filter((c) => sentence.slice(c.subjectStart, c.modal.index).trim() !== "");
  return bodied.map((c) => ({
    subject: sentence.slice(c.subjectStart, c.modal.index).trim(),
    predicate: sentence.slice(c.modal.index + c.modal.len, c.predEnd ?? sentence.length).trim(),
    modal: c.modal.text,
  }));
}

/**
 * Decompose a nested trigger into its chain of sub-conditions. A
 * trigger like "within 60 days of the date that the other party
 * provides notice that it has received the goods" carries two embedded
 * "that …" conditions; extraction otherwise keeps only the top level.
 * Returns the ordered sub-clauses, or undefined when there is no nesting.
 */
/**
 * 🚨 **`that` is not always a complementizer, and splitting on the bare word
 * turned a trigger into nonsense.** "if that changes" decomposed to
 * `["if", "changes"]`; "within thirty (30) days of entry of that order — that
 * is" to `["within thirty (30) days of entry of", "order —", "is"]`. A
 * DEMONSTRATIVE `that` names WHICH ONE ("that court", "that person", "that
 * order") and opens no sub-condition at all.
 *
 * The test is the determiner lookahead `LEADING_SUBORDINATOR` already uses on
 * the obligor for exactly this distinction — a complementizer is followed by a
 * new subject, a demonstrative by the noun it modifies. `so that` is excluded
 * separately: it states a PURPOSE ("so that the Business can meet the
 * forty-five (45) day statutory deadline"), not a condition the duty waits on.
 */
const NESTED_COMPLEMENTIZER =
  /(?<!\bso\s)\bthat\s+(?=(?:the|a|an|its|his|her|their|our|your|each|any|no|such|all|either|both|every|this|these|those|it)\s+\S)/gi;

function decomposeNestedTriggers(trigger: string): string[] | undefined {
  const parts = trigger
    .split(NESTED_COMPLEMENTIZER)
    .map((p) => trimEdges(p, /[\s,]/))
    .filter((p) => p.length > 0);
  return parts.length >= 2 ? parts : undefined;
}

/**
 * `except` has two grammars, and they name OPPOSITE parties.
 *
 * As a PREPOSITION it narrows the subject — "Each party except the Provider
 * shall maintain insurance" — and the carve-out must come off before the
 * obligor is resolved, or the trailing excluded name wins the `endsWith`
 * match and the one party that does not owe the duty is reported as owing it.
 * That is `scopeExclusion` below.
 *
 * As a SUBORDINATOR (`except that`) it opens a PROVISO carrying its own
 * subject and its own duty, and stripping there is the same inversion one step
 * further on: it deletes the real obligor and leaves the `endsWith` match to
 * land on whoever the clause BEFORE happened to name. "OEM may label the
 * Products under OEM's own brand and need not identify Supplier, except that
 * OEM shall not remove any Supplier notice" reported SUPPLIER as owing a duty
 * not to remove Supplier's own notice — the duty is OEM's, and it is owed TO
 * Supplier. Eight of the corpus's eleven `except` subjects were misattributed
 * this way, and the obligations ledger is a CSV a lawyer reads.
 *
 * `splitModalClauses` already draws exactly this distinction for `provided
 * that` (PROVISO_LEAD, "which also fixes the obligor it used to corrupt").
 * This is the same repair for `except`, which never got it.
 */
const EXCEPT_THAT = /\bexcept\s+that\b/i;

function exceptProvisoSubject(subject: string): string {
  const m = EXCEPT_THAT.exec(subject);
  if (!m) return subject;
  const after = subject.slice(m.index + m[0].length).trim();
  // An `except that` with nothing after it inside this clause is a proviso
  // whose subject was elided; the sentence's own subject still governs.
  return after.length > 0 ? after : subject;
}

/**
 * Take a trailing `except …` off the subject before the obligor is resolved.
 *
 * Whether or not the clause named a party, its tail wins the `endsWith` match
 * otherwise: "Each party except the Provider" resolved to "Provider" — the one
 * party carved out — and "…to any statutory share, except as provided in a"
 * resolved to that fragment.
 *
 * A clause boundary INSIDE the tail means the `except` clause has ENDED and
 * the sentence's real subject follows it, so nothing is stripped: "Nothing in
 * this Declaration prohibits an Owner from installing a solar energy device
 * … except as permitted by Sections 202.010 and 202.007 of the Texas Property
 * Code, and the Board shall …" owes its duty to the Board, and cutting at
 * `except` would leave the obligor reading "energy device or a rain barrel".
 */
function stripExceptTail(subject: string): string {
  const i = subject.search(/\bexcept\b/i);
  if (i < 0) return subject;
  if (/,\s+and\s+|;\s+/.test(subject.slice(i))) return subject;
  return subject.slice(0, i).trim() || subject;
}

/**
 * Function words that open an `except` CLAUSE rather than name a party.
 * "except as provided in a will", "except by will or the laws of descent",
 * "EXCEPT AS THOSE MAY NOT BE EXCLUDED UNDER MANDATORY LAW" — the remaining
 * three corpus `except` subjects, each of which put a cross-reference or a
 * bare preposition into a field whose whole job is to name the party that
 * does NOT owe the duty.
 */
const EXCEPT_NOT_A_PARTY =
  /^(?:as|by|to|for|in|on|with|under|upon|pursuant|where|when|while|insofar|if|and|or|the\s*$)\b/i;

/**
 * Capture a scope-narrowing exclusion in the obligor subject:
 * "Each party except the Provider shall …" → "Provider".
 */
function scopeExclusion(subject: string): string | undefined {
  const m = /\bexcept\s+(?:for\s+)?(?:the\s+)?([A-Za-z][\w .'’-]{1,40}?)\s*$/i.exec(
    subject.replace(/[,;]\s*$/, "").trim(),
  );
  if (!m) return undefined;
  const excluded = trimEdges(m[1]!, /[\s.]/).trim();
  if (!excluded || EXCEPT_NOT_A_PARTY.test(excluded)) return undefined;
  return excluded;
}

/** A party name written with an initial: "Maya R. Okafor", "J. Robert Hale". */
const MIDDLE_INITIAL = /\b[A-Z]\.\s+[A-Z]/;

/**
 * Split a paragraph into sentences.
 *
 * `initialedNames` are the parties whose names carry an initial. "Maya R.
 * Okafor is designated the partnership representative … and shall keep the
 * Members informed" is one sentence, and a period followed by a space and a
 * capital looks like a boundary — so the duty reached the ledger with the
 * obligor "Okafor". Reading every "R. Okafor" as a name would merge "under
 * Schedule A. The Company shall …", so only the names the document itself
 * gives its parties are protected.
 */
function splitSentences(
  text: string,
  initialedNames: readonly string[] = [],
): { text: string; start: number }[] {
  const inName = new Set<number>();
  for (const name of initialedNames) {
    for (let at = text.indexOf(name); at !== -1; at = text.indexOf(name, at + 1)) {
      for (let k = 0; k < name.length; k++) if (name[k] === ".") inName.add(at + k);
    }
  }
  // An O(n) manual scan, byte-for-byte equivalent to the prior
  // `/[^.!?]+[.!?]+/g` (a maximal run of non-terminators followed by ≥1
  // terminator). That global regex is O(n²) on a paragraph with NO `.!?`
  // terminator (a long clause, or a hostile run of commas/hyphens/digits): at
  // every start position the greedy `[^.!?]+` scans to end, then the required
  // `[.!?]+` fails and backtracks uselessly — a ReDoS hang (spec-v8 §5). The
  // scan emits the same spans: leading terminators are skipped, a span needs ≥1
  // non-terminator then ≥1 terminator, and an unterminated trailing remainder is
  // dropped (the whole-text fallback below covers the no-sentence case).
  const out: { text: string; start: number }[] = [];
  const n = text.length;
  // `!`/`?` always end a sentence. A `.` does NOT: it also writes decimals
  // ("$5.00"), hosts ("vendor.com") and abbreviations ("5:00 p.m.", "123 Main
  // St.", "U.S."), and treating every one as a terminator truncated real
  // obligations. "Provider shall deliver notice no later than 5:00 p.m.
  // Eastern Time on the Delivery Date" recorded the action as "deliver notice
  // no later than 5:00 p" and silently DROPPED the rest as an unterminated
  // remainder; worse, a split at "St." in an address left the next "sentence"
  // starting mid-clause, so a following obligation resolved its obligor to the
  // fragment "Suite 400, and".
  //
  // The rule, shared in spirit with `SENTENCE_END` in ./walk.ts: a sentence
  // ends where the next one STARTS — whitespace + a capital or digit — or at
  // the end of the text. So "$5.00", "vendor.com" and "123 Main St., Suite
  // 400" no longer end a sentence, which is what used to truncate an
  // obligation's action and hand the next one an obligor of "Suite 400, and".
  //
  // An abbreviation followed by a CAPITAL is left as a boundary on purpose.
  // It is ambiguous — "5:00 p.m. Eastern Time" is one sentence, "5:00 p.m. The
  // Provider shall then execute…" is two — and an earlier version that
  // suppressed it merged the second shape, swallowing the Provider's duty into
  // the previous sentence's action and reporting the obligor as "Notice".
  // Losing a whole obligation is worse than cutting one short, so the boundary
  // stands; walk.ts documents the same call at more length for the rule
  // helpers, which reached it from the other direction.
  //
  // The check is O(1) and local, so the O(n) scan — and the ReDoS property it
  // exists for — is preserved.
  const ABBREV_RE = new RegExp(String.raw`\b(?:${ABBREV_BEFORE_NUMBER})$`);
  const isTerm = (i: number): boolean => {
    const c = text[i]!;
    if (c === "!" || c === "?") return true;
    if (c !== ".") return false;
    if (inName.has(i)) return false;
    if (i >= 2 && /[a-z]/.test(text[i - 1]!) && text[i - 2] === ".") return false;
    let j = i + 1;
    let sawSpace = false;
    while (j < n && (text[j] === " " || text[j] === "\t" || text[j] === "\n" || text[j] === "\r")) {
      sawSpace = true;
      j += 1;
    }
    if (j >= n) return true; // trailing period closes the last sentence
    if (!sawSpace) return false; // "$5.00", "vendor.com", "p.m"
    // A cross-reference or date abbreviation before its number is not a
    // sentence end — "described in Ex. 4", "in accordance with Sec. 7", "by
    // Jan. 5". Splitting there truncated the action at "…described in Ex" and
    // dropped the rest as an unterminated remainder. Same list, and so the same
    // answer, as SENTENCE_END in ./walk.js; the two had drifted apart.
    if (text[j]! >= "0" && text[j]! <= "9") {
      return !ABBREV_RE.test(text.slice(Math.max(0, i - 6), i));
    }
    return /[A-Z]/.test(text[j]!);
  };
  let i = 0;
  while (i < n) {
    while (i < n && isTerm(i)) i += 1; // skip leading terminators
    if (i >= n) break;
    const start = i;
    while (i < n && !isTerm(i)) i += 1; // [^.!?]+
    if (i >= n) {
      // An UNTERMINATED REMAINDER after a sentence is still a sentence. A
      // list lead-in ends on a colon and its items follow in the next
      // paragraphs: "1. INDEMNITY. The Indemnitor will indemnify … arising out
      // of or resulting from:" — and "1." and "INDEMNITY." being sentences
      // made the clause a remainder, so the agreement's one indemnity left the
      // ledger. Pasted text, where the items share the paragraph, never
      // showed it; a DOCX gives each item its own paragraph.
      const rest = text.slice(start);
      if (out.length > 0 && rest.trim().length >= 20 && /[A-Za-z]/.test(rest))
        out.push({ text: rest, start });
      break;
    }
    while (i < n && isTerm(i)) i += 1; // [.!?]+
    out.push({ text: text.slice(start, i), start });
  }
  if (out.length === 0 && text.trim().length > 0) {
    out.push({ text, start: 0 });
  }
  return out;
}

/**
 * A sentence that opens with a fronted adverbial puts its SUBJECT after the
 * comma: "Within five (5) business days after the Effective Date, **Seller**
 * shall file the stipulation", "For three (3) years after the Closing, **each
 * Seller** shall not compete", "Until the expiration of four (4) years after
 * the furnishing of the Services, **Medical Director** shall make the records
 * available". The subject capture reaches back to the start of the clause, so
 * the whole adverbial came with it — and the last-resort branch below then
 * published "days after the Effective Date, Seller" as the party who owes the
 * duty, in the findings and in the critical-dates register.
 *
 * Keyed on the opening subordinator, so a genuinely comma-bearing subject is
 * untouched: "Seller, Buyer, and the Company shall" does not start with one.
 *
 * "to the extent" is here; "to the FULLEST extent permitted by law," was not,
 * and that is the opening of nearly every indemnity clause written in the
 * United States. An owner-architect agreement published the obligor of its
 * indemnity as "fullest extent permitted by law, Architect", which matched no
 * party, so OBLI-002 reported that only the Owner indemnified — on a document
 * where the Architect indemnifies the Owner in the very sentence being read.
 */
const FRONTED_ADVERBIAL =
  /^(?:within|for|if|upon|on|before|after|during|notwithstanding|subject\s+to|in\s+the\s+event|at|unless|when|while|except|to\s+the\s+(?:fullest\s+|maximum\s+|greatest\s+|extent\s+)?extent|following|pending|provided|in\s+connection\s+with|in\s+accordance\s+with|from|until|as\s+of|beginning|commencing|so\s+long\s+as|concurrently|promptly|immediately|thereafter|not\s+later\s+than|no\s+later\s+than|between\s+the)\b/i;

/**
 * The trigger inside a fronted adverbial, when the predicate states none.
 *
 * Same material `stripFrontedAdverbial` removes from the obligor, read for
 * what it says rather than thrown away. The trigger VOCABULARY is unchanged —
 * `TRIGGER_RE` decides, exactly as it does on the predicate — so this widens
 * where a trigger is looked for and not what counts as one.
 */
function frontedTrigger(subject: string): string | undefined {
  const s = subject.trimStart();
  if (!FRONTED_ADVERBIAL.test(s)) return undefined;
  const lastComma = s.lastIndexOf(",");
  // Nothing after the comma means the whole subject is the adverbial and no
  // subject follows it — not a fronted clause, and `stripFrontedAdverbial`
  // leaves it alone for the same reason.
  if (lastComma < 0 || !s.slice(lastComma + 1).trim()) return undefined;
  const adverbial = s.slice(0, lastComma);
  // A TEMPORAL adverbial is the trigger whole, even when TRIGGER_RE knows none
  // of its words: "At the end of the Term, Lessee shall return the Equipment",
  // "On signing, Lessee shall pay a security deposit". Not a conditional or
  // scope phrase ("Notwithstanding …", "To the extent …"), which is not a
  // time.
  return (
    TRIGGER_RE.exec(adverbial)?.[0]?.trim() ??
    (TEMPORAL_ADVERBIAL.test(adverbial) && !/[,;]/.test(adverbial) ? adverbial.trim() : undefined)
  );
}

const TEMPORAL_ADVERBIAL =
  /^(?:at\s+the\s+(?:end|expiration|expiry|termination|conclusion|beginning|start)\s+of|for\s+(?:a\s+period\s+of\s+)?[\w-]+(?:\s+\([\w\s-]{1,30}\))?\s+(?:business\s+|calendar\s+)?(?:days?|weeks?|months?|years?)\b|on|upon|after|before|following|during|until|beginning|commencing|promptly|immediately|no\s+later\s+than|not\s+later\s+than)\b/i;

function stripFrontedAdverbial(subject: string): string {
  if (!FRONTED_ADVERBIAL.test(subject.trimStart())) return subject;
  const lastComma = subject.lastIndexOf(",");
  if (lastComma < 0) return subject;
  const tail = subject.slice(lastComma + 1).trim();
  // A tail that is only a coordinator is the seam of a verb series, not a
  // subject: "On a default, Landlord may terminate this Lease, recover
  // possession, and recover damages, and shall use …" — the subject is after
  // the FIRST comma.
  if (/^(?:and|or|but)$/i.test(tail)) {
    const firstComma = subject.indexOf(",");
    const rest = subject.slice(firstComma + 1).trim();
    return rest.length > 0 ? rest : subject;
  }
  return tail.length > 0 ? tail : subject;
}

/**
 * A subordinator is not part of the subject it introduces.
 *
 * "obtain written assurances from the recipient **that** the recipient will
 * notify …" makes the duty the recipient's; the "that" is the conjunction that
 * attaches the clause, and it printed straight into the obligations ledger's
 * obligor column ("that the recipient", "that the Work", "That the Grantor").
 * 11 rows across the corpus, every one a clean improvement.
 *
 * The determiner lookahead is what keeps this off a DEMONSTRATIVE. "that party
 * shall …" is a subject whose first word is doing real work, and stripping it
 * would lose which party. So the strip fires only when a determiner follows —
 * "that **the** recipient", never "that party".
 */
const LEADING_SUBORDINATOR =
  /^(?:that|which|whereby|whereupon)\s+(?=(?:the|a|an|its|his|her|their|our|your|each|any|no|such|all|either|both|every|this|these|those)\s+\S|(?:it|he|she|they|we|you|neither)\b)/i;

const DECLARANT =
  /^([^,;]{1,60}?)\s+((?:(?:hereby|further|also|expressly)\s+)?(?:represents?|warrants?|certif(?:y|ies))(?:\s+and\s+(?:represents?|warrants?|certif(?:y|ies)|covenants?))?)\s+(?:to\s+(?:the\s+)?\w+\s+)?that\s+(?=\S)/i;

/**
 * A warranty's declarant, its declaring verb, and the that-clause's own
 * subject — or null when the subject is not a plain declaration (a comma
 * before the modal, a disclaimer, a fronted phrase). One owner for the
 * obligor resolution and for the row's modal and action.
 */
function declarationOf(
  subject: string,
): { declarant: string; verb: string; clauseSubject: string } | null {
  const trimmed = trimEdges(stripFrontedAdverbial(subject), /[,;.\s]/);
  const declared = DECLARANT.exec(trimmed);
  if (
    !declared ||
    /[,;]/.test(trimmed.slice(declared[0].length)) ||
    /\b(?:not|never|or)$/i.test(declared[1]!.trim()) ||
    /^(?:by|in|on|at|for|upon|after|if|when)\b/i.test(declared[1]!.trim())
  ) {
    return null;
  }
  return {
    declarant: declared[1]!,
    verb: declared[2]!.toLowerCase().replace(/\s+/g, " "),
    clauseSubject: trimmed.slice(declared[0].length).trim(),
  };
}

/**
 * The antecedent of a trailing non-restrictive "…, who" / "…, which": the
 * NEAREST phrase opened by a determiner ("The Company communicates revisions
 * to ALL USERS, who" → "all Users"; "the liens listed on Schedule 4.3, which"
 * keeps its head), else a capitalized name ("Escrow Agent's then-current
 * rates"). Up to seven words back.
 */
function antecedentOf(subject: string): string | undefined {
  const m = /,\s+(?:who|which)$/.exec(subject);
  if (!m) return undefined;
  const words = subject.slice(0, m.index).trim().split(/\s+/);
  const window = words.slice(Math.max(0, words.length - 7));
  for (let i = window.length - 1; i >= 0; i -= 1) {
    if (/^(?:the|a|an|all|each|any|every|its|our|their)$/i.test(window[i]!)) {
      return window.slice(i).join(" ");
    }
  }
  const named = window.findIndex((w) => /^[A-Z]/.test(w));
  return named >= 0 ? window.slice(named).join(" ") : undefined;
}

/** A modal, an auxiliary, a copula or a past participle: the mark of a clause. */
const CLAUSE_VERB =
  /\b(?:shall|will|must|may|can|is|are|was|were|has|have|had|be|been|does|do|did|[a-z]{3,}ed)\b/i;

function resolveObligor(subject: string, partyNames: Set<string>, partyRoles: Set<string>): string {
  return stripSubordinator(resolveObligorInner(subject, partyNames, partyRoles));
}

function stripSubordinator(obligor: string): string {
  return obligor.replace(LEADING_SUBORDINATOR, "");
}

function resolveObligorInner(
  subject: string,
  partyNames: Set<string>,
  partyRoles: Set<string>,
): string {
  // A clause's subject after ", and" arrives with the coordinator when a
  // fronted condition was stripped at that comma: "If …, Buyer may terminate
  // this Agreement, and the Earnest Money shall be refunded" → "and the
  // Earnest Money".
  // …and a SECTION NUMBER that opens the sentence is not part of the subject:
  // "10.2 Any action arising out of this Agreement", "(b) The chair of the
  // board" lost their determiners to the number in front of them.
  // So is a list MARKER inside it: a run-in list joins its items into one
  // sentence when an abbreviation hides the boundary ("(b) Amplified sound
  // ends at 10:30 p.m. (c) Loading dock access must be scheduled"), and the
  // subject is what follows the last marker.
  const trimmed = trimEdges(
    stripFrontedAdverbial(
      subject
        .trim()
        .replace(/^(?:\d+(?:\.\d+)+\.?|\d+\.|\([a-z0-9]{1,4}\))\s+(?=[A-Z])/, "")
        .replace(/^[\s\S]*\s\((?:[a-z]|[ivx]{1,4}|\d{1,2})\)\s+(?=[A-Z])/, "")
        // …and a heading run into its first clause: "PENSION 6.1 You will be
        // enrolled" — pasted text joins the heading line to the clause below
        // it, and the obligor read "Pension 6.1 You".
        .replace(/^[A-Z][A-Za-z ,&'’-]{0,60}\s(?:\d+\.\d+(?:\.\d+)*\.?)\s+(?=[A-Z])/, ""),
    ),
    /[,;.\s]/,
  ).replace(/^(?:and|but|or)\s+(?=\S)/i, "");
  // A WARRANTY is the warrantor's: "Lessor warrants that the Equipment will be
  // in good working order on delivery" puts the Equipment before the modal,
  // and the ledger printed "Lessor warrants that the Equipment" as the party
  // who owes it. Not "acknowledges" or "agrees" — "Employee acknowledges that
  // the Company will …" is the Company's duty.
  // Only where the that-clause runs straight to the modal: "Each party
  // represents that it has dealt with no broker other than X, whose commission
  // Seller shall pay" is Seller's duty, reached through a relative clause. And
  // not a DISCLAIMER ("Licensor does not represent or warrant that …") or a
  // fronted phrase the declarant slot would swallow ("By accepting this offer
  // you represent that …").
  const declared = declarationOf(trimmed);
  if (declared) return resolveObligorInner(declared.declarant, partyNames, partyRoles);
  // A CONSENT QUALIFIER is the consenting party's duty: "without Seller's
  // prior written consent, which shall not be unreasonably withheld" binds
  // Seller, and the ledger printed "Seller's consent, which" as the obligor.
  const consent =
    /(?:^|\s)((?:[Tt]he\s+other\s+|[Tt]he\s+|[Ee]ach\s+)?(?:[A-Z][\w.-]*|other|indemnifying\s+party|other\s+party)(?:\s+[A-Z][\w.-]*){0,3})['’]s?\s+(?:prior\s+)?(?:written\s+)?(?:consent|approval),\s+which$/.exec(
      trimmed,
    ) ?? /\b(?:consent|approval)\s+of\s+([^,;]{2,60}?),\s+which$/i.exec(trimmed);
  if (consent) return resolveObligorInner(consent[1]!, partyNames, partyRoles);
  // A NON-RESTRICTIVE RELATIVE names its antecedent: "communicates revisions to
  // all Users, who must acknowledge this policy" is the Users' duty; "the
  // appellate CM/ECF system, which will serve counsel" the system's.
  const antecedent = antecedentOf(trimmed);
  if (antecedent) return resolveObligorInner(antecedent, partyNames, partyRoles);
  const lower = trimmed.toLowerCase();
  // A VERB SERIES under one named subject: "The Representative controls its
  // own methods of work, pays its own expenses, and is responsible for its own
  // taxes" puts the modal-like phrase last, and the subject before it is the
  // whole series. When the series opens on a party and ends on "and", the
  // party is the obligor.
  // The NEAREST such clause wins: "University bears the cost … unless …, in
  // which case Licensee bears the cost and shall pay the shortfall" is the
  // Licensee's duty, not the University's.
  if (/\band$/i.test(trimmed)) {
    let best: { at: number; label: string } | undefined;
    for (const label of [...partyNames, ...partyRoles]) {
      // The label case-insensitively, the verb after it case-SENSITIVELY: a
      // lowercase third-person verb, so "Tenant Improvements" is no clause.
      for (let at = lower.indexOf(label); at !== -1; at = lower.indexOf(label, at + 1)) {
        const before = at === 0 ? "" : lower[at - 1]!;
        if (before && !/\s/.test(before)) continue;
        if (!/^\s+(?:[a-z]+s|may|shall|will|must|can)\b/.test(trimmed.slice(at + label.length)))
          continue;
        if (!best || at > best.at) best = { at, label };
      }
    }
    if (best) return findOriginalCasing(trimmed, best.label);
  }
  // A compound subject naming TWO parties ("The Provider and the Customer shall
  // each …", "Acme Corp. and Globex Inc. shall jointly …") states a MUTUAL
  // obligation. The endsWith matches below key on the tail of the subject, so
  // they would attribute the whole duty to whichever party happens to sit last
  // — making OBLI-002 read a shared obligation as one-sided (a false asymmetry).
  // When the "and"-joined segments each resolve to a known party/role, the duty
  // is borne by both, so it resolves to "the parties" like "each party" does.
  const segments = lower.split(/\s+and\s+/);
  if (segments.length >= 2) {
    const resolvedCount = segments.filter((seg) => {
      const t = seg.trim();
      for (const name of partyNames) if (endsWithWord(t, name)) return true;
      for (const role of partyRoles) if (endsWithWord(t, role)) return true;
      return false;
    }).length;
    if (resolvedCount >= 2) return "the parties";
  }
  // Direct party-name match.
  for (const name of partyNames) {
    if (endsWithWord(lower, name)) {
      return findOriginalCasing(trimmed, name);
    }
  }
  for (const role of partyRoles) {
    if (endsWithWord(lower, role)) {
      return findOriginalCasing(trimmed, role);
    }
  }
  if (/\b(?:the\s+parties|each\s+party|either\s+party)\b/i.test(trimmed)) {
    return "the parties";
  }
  // A SUBJECT PRONOUN AT THE END of a longer subject is the subject: "…and if
  // we cancel an order after charging you WE will refund", "contact us within
  // the warranty period and WE will repair it". Only after a coordinator, a
  // subordinate clause or another pronoun, so "Buyer and you" is untouched.
  const pronoun =
    /(?:\b(?:and|so|then|or)\s+|\b(?:[Ii]f|[Ww]hen|[Uu]nless|[Oo]nce|[Aa]fter|[Bb]efore|[Uu]ntil|[Ww]here)\b[^,;]*\s(?<!\b(?:under|to|with|from|by|of|for|in|on|at|about|against|into|through|over)\s))(we|We|they|They|he|He|she|She|I|you|You|YOU|it|It)$/.exec(
      trimmed,
    );
  if (pronoun && trimmed.split(/\s+/).length > 1) return pronoun[1]!;
  // A PARTICIPIAL ASIDE between commas is not the subject: "Final-sale items,
  // marked as such on the Site, cannot be returned" is the items'.
  const aside =
    /^((?:[A-Z]|(?:the|any|each|all|no)\s)[^,;]{1,60}),\s+(?:\w+ed|\w+ing)\b[^,;]*$/.exec(trimmed);
  if (
    aside &&
    !CLAUSE_VERB.test(aside[1]!.replace(/-\w+ed\b/g, "")) &&
    !/\b(?:which|that|who)\b/i.test(trimmed)
  ) {
    return resolveObligorInner(aside[1]!, partyNames, partyRoles);
  }
  // Last-resort: the last 2–6 words of the subject.
  //
  // 🚨 This is the branch that makes 8.8% of obligors sentence fragments, and
  // the module header's promise (emit `obligor: ""` so the rule engine can flag
  // it, which is what OBLI-001 exists for) is the opposite of what happens
  // here. Honouring that promise makes OBLI-001 fire on 173 of 312 specimens —
  // 55% — which is either a large true-positive discovery or a large noise
  // addition, and deciding which is a judgment about the product.
  //
  // ⚠️ MEASURED 9.545.0, AND THE OBVIOUS SUB-FIX DOES NOT APPLY. 134 of the
  // corpus's 3,187 obligors end in a COORDINATOR — "SOLE SHAREHOLDER OF THE
  // BORROWER AND", "violates its published advertising policies, and", a bare
  // "AND" — which looks exactly like the seam of a chained predicate
  // ("Provider shall X, and shall Y"), where the right repair is to inherit the
  // previous clause's subject. It is not that: **124 of the 134 sit in a
  // sentence with only ONE modal**, so there is no earlier clause to inherit
  // from. Implemented and measured anyway, subject inheritance in
  // `splitModalClauses` repairs **2**. Reverted rather than shipped — two
  // repairs do not pay for a concept the data does not support. The remaining
  // 124 are subjects that begin mid-sentence, which is the general fragment
  // problem above, not a sub-shape with its own answer.
  // A NEW CLAUSE'S SUBJECT after a coordinator: "Additional contributions may
  // be made only with the approval of Members holding a majority of the
  // Percentage Interests, and Percentage Interests shall be adjusted" is two
  // clauses, and the second one's subject is everything after ", and". Only
  // when the text before the coordinator has a verb of its own — otherwise
  // the comma is a LIST's ("Every director, officer, and employee shall",
  // "Any change to the scope, Deliverables, dates, or fees must").
  const coordinated = /[,;]\s+(?:and|but|or)\s+([^,;]+)$/i.exec(trimmed);
  if (
    coordinated &&
    coordinated[1]!.trim().split(/\s+/).length <= 6 &&
    // A noun phrase, not an adverbial ("at Closing") or a relative clause
    // whose own subject is still to come ("any other liability that").
    !/^(?:at|to|for|in|on|by|with|from|under|upon)\b|\b(?:that|which|who)$/i.test(
      coordinated[1]!.trim(),
    ) &&
    CLAUSE_VERB.test(trimmed.slice(0, coordinated.index))
  ) {
    return coordinated[1]!.trim();
  }
  // The same boundary with no comma, after a PERMISSIVE clause the modal list
  // does not split on: "Buyer may terminate this Agreement and the Earnest
  // Money shall be refunded to Buyer" is the Earnest Money's row, not "this
  // Agreement and the Earnest Money". Only a named subject after the "and".
  const permissive =
    /\b(?:may|can)\s+\S[^]*?(\s+and\s+)((?:the\s+|each\s+|either\s+)?[A-Z][\w'’-]*(?:\s+[A-Z][\w'’-]*){0,3})$/.exec(
      trimmed,
    );
  if (permissive) return permissive[2]!;
  // A subject that begins inside an earlier clause ends on its own noun
  // phrase after the last comma: "…shall not be filed except on notice to all
  // interested persons, a Party shall …" is the Party's duty, and "…to comply
  // with discovery, the court may …" the court's. Only a short phrase that
  // opens on a determiner, a pronoun or a capital — not a coordinator, a
  // preposition, or an entity descriptor ("Acme Corp., a Delaware
  // corporation").
  const afterComma =
    /,\s+((?:the|a|an|no|each|any|it|we|you|they|he|she|[A-Z][\w'’-]*)(?:\s+[\w'’-]+){0,3})$/.exec(
      trimmed,
    );
  if (
    afterComma &&
    !/\b(?:corporation|company|partnership|llc|l\.?p\.?|entity|association|trust|bank|individual|resident)$/i.test(
      afterComma[1]!,
    ) &&
    // A legal suffix is the end of a NAME the comma split ("Ridgeline
    // Aerospace Components, Inc"), and "each of which" is a relative clause.
    !/^(?:inc|corp|co|ltd|llc|llp|l\.?p|n\.?a|plc|gmbh|s\.?a)\.?$/i.test(afterComma[1]!) &&
    !/\b(?:which|whom|whose)\b/i.test(afterComma[1]!) &&
    !/^(?:and|or|but|nor|at|in|on|for|by|with|from|to|under|upon|without|subject|including|except|if|when|unless|which|who|that)\b/i.test(
      afterComma[1]!,
    ) &&
    !CLAUSE_VERB.test(afterComma[1]!)
  ) {
    return afterComma[1]!;
  }
  // A subject that a RELATIVE CLAUSE modifies names the head noun phrase: "A
  // Member who receives a bona fide offer for its interest shall first offer
  // it to the other Members" is owed by a Member, not by "bona fide offer for
  // its interest".
  const relative =
    /^((?:a|an|the|each|any|every|no)\s+(?:[A-Za-z][\w'’-]*\s+){0,2}?[A-Za-z][\w'’-]*)\s+(?:who|whom|whose)\s/i.exec(
      trimmed,
    );
  if (relative) return relative[1]!;
  // A SUBJECT THAT DEFINES A TERM is named by the term: "The period from
  // March 2, 2026 through September 2, 2026 (the "Tolling Period") shall not
  // be counted" is the Tolling Period's row. Taking the words before it made
  // the obligor depend on how the dates were written — spelled out, they cost
  // words and commas, and the same clause with slashed dates resolved
  // differently (`drafting-spellings` caught it).
  // …unless it defines TWO: "Calloway Labs Inc. ("Calloway") and Vantablack
  // Therapeutics AS ("Vantablack") will exchange confidential information" is
  // both parties' duty, and naming only the last term made OBLI-002 report a
  // one-sided confidentiality obligation.
  const definedTerms = [
    ...trimmed.matchAll(
      new RegExp(
        String.raw`\(\s*(?:(?:${DEFINITION_LEAD_WORD}),?\s+){0,4}(?:the\s+)?["“]([^"”]{1,40})["”]\s*\)`,
        "g",
      ),
    ),
  ].map((d) => d[1]!.trim().toLowerCase());
  if (
    definedTerms.length >= 2 &&
    /\band\b/i.test(trimmed) &&
    definedTerms.every((d) => partyNames.has(d) || partyRoles.has(d))
  ) {
    return "the parties";
  }
  const definedSubject = /\(\s*((?:the\s+)?)["“]([A-Z][^"”]{1,40})["”]\s*\)$/.exec(trimmed);
  if (definedSubject) return `${definedSubject[1] ? "the " : ""}${definedSubject[2]!.trim()}`;
  const words = trimmed.split(/\s+/).filter(Boolean);
  if (words.length === 0) return "";
  // A WHOLE NOUN PHRASE is kept whole. Six trailing words cut the head off a
  // seven-word subject: "Any action arising out of this Agreement shall be
  // brought …" became "action arising out of this Agreement", and "Ad valorem
  // taxes for the current year" became "valorem taxes …". A subject that
  // opens on a determiner or a capital and carries no comma, semicolon or
  // clause verb is one phrase up to ten words.
  if (
    words.length <= 10 &&
    /^(?:[A-Z]|(?:the|any|each|all|no|every|such|either|neither|both|a|an)\s)/.test(trimmed) &&
    !/[,;:]/.test(trimmed) &&
    !CLAUSE_VERB.test(trimmed) &&
    // Not a fronted phrase missing its comma ("At the end of the engagement
    // we", "As a Tier 2 issuer the Company"), a relative clause, a section
    // number, or a subject that stops on a coordinator.
    !FRONTED_ADVERBIAL.test(trimmed) &&
    !/^(?:as|if|by)\b/i.test(trimmed) &&
    !/\b(?:that|which|who|whom)\b/i.test(trimmed) &&
    !/\b\d+\.\d+\b/.test(trimmed) &&
    !/\b(?:and|or)$/i.test(trimmed)
  ) {
    return trimmed;
  }
  return words.slice(Math.max(0, words.length - 6)).join(" ");
}

/**
 * `haystack` ends with `word` as a whole word. A bare `endsWith` read
 * "Subcontractor warrants that the Work" as ending in the role "contractor",
 * and the ledger gave the subcontractor's warranty to the contractor.
 */
function endsWithWord(haystack: string, word: string): boolean {
  if (!haystack.endsWith(word)) return false;
  const before = haystack.charAt(haystack.length - word.length - 1);
  return before === "" || !/[\p{L}\p{N}]/u.test(before);
}

function findOriginalCasing(source: string, lowerNeedle: string): string {
  const idx = source.toLowerCase().lastIndexOf(lowerNeedle);
  if (idx < 0) return lowerNeedle;
  return source.slice(idx, idx + lowerNeedle.length);
}
