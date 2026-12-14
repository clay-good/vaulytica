import type { DocumentTree } from "../ingest/types.js";
import { DEFINITION_LEAD_WORD, DEFINITION_VERB } from "./definition-lead.js";
import type { DefinitionMap, DefinitionEntry, DocPosition } from "./types.js";
import { forEachParagraph, forEachSection, posInParagraph, SENTENCE_END } from "./walk.js";

/**
 * Find every defined term and every use of each. Two recognition paths:
 *
 * 1. Section-level: a section whose heading matches `definitions`,
 *    `defined terms`, or `glossary` is treated as a definitions section;
 *    each paragraph within is parsed for `"Term" means …` or
 *    `Term means …` definitions.
 * 2. Inline: anywhere in the document, `"Term" means …` (with explicit
 *    quotes) is treated as an inline definition.
 *
 * After collecting definitions, the document is re-scanned to record every
 * occurrence of each defined term *outside* its definition. Terms with
 * zero outside-uses populate {@link DefinitionMap.unused_terms}.
 *
 * Finally, Title-Case multi-word phrases that appear in the body but are
 * not defined (and are not party names) are recorded as
 * `undefined_capitalized`. The list is downstream input to STRUCT-006.
 */

// Case-insensitive on `means`: a quoted term followed by "Means"/"MEANS" (common
// after a list marker, in ALL-CAPS drafting, or from OCR) is still a definition;
// without the `i` flag the whole defined term was silently dropped from
// STRUCT-004/005/006 and the definitions appendix. The quoted-term requirement
// keeps this from matching an ordinary sentence that merely contains "means".
//
// The `(?:, as/when used …,)?` aside covers the dominant drafting form that
// interposes a scope clause between the quoted term and its defining verb —
// `"Confidential Information", as used herein, means …`, `"Purchase Price",
// when used in this Agreement, means …`. Without it the closing quote was no
// longer adjacent to `means`, the term went unregistered, and STRUCT-006
// reported it as used-but-undefined. The aside is comma-anchored on
// "as/when used" and bounded by `[^,.]` so it cannot cross a sentence.
// `will` joins `shall` as an optional modal — modern drafting writes
// `"Renewal Window" will mean …` as often as `shall mean`.
//
// The quoted-term class carries `.` (and `/`, `'`) like its sibling patterns
// below: a defined term is often an abbreviation with an internal period —
// `"U.S. Person" means …`, `"U.K. Subsidiary" means …`, `"No. 5 Warehouse"
// means …` — and the bare `[\w\s\-&]` class stopped the term at the first
// period, so the closing quote never lined up and the whole definition was
// dropped (STRUCT-006 then reported the term as used-but-undefined). Safe
// because the term is quote-bounded: a period can only sit BETWEEN the quotes.
/**
 * The tail of an instrument's NAME, immediately after a defined term: up to
 * three further capitalised words ending in a document-kind noun. "Business
 * Associate **Agreement**", "OEM **AGREEMENT**", "Equipment **Lease**".
 *
 * Anchored at the match's end and deliberately narrow. The broader test — any
 * following capitalised word, which is what `_helpers.ts` uses where
 * over-filtering only suppresses a finding — moves 82 rows instead of 32 here
 * and takes eight terms' genuine uses with it, because this feeds the UNUSED
 * bucket as well.
 */
const INSTRUMENT_NAME_TAIL =
  /^\s+(?:[A-Z][A-Za-z]*\s+){0,3}(?=[A-Z])(?:agreement|terms|guaranty|note|policy|addendum|deed|lease|plan|charter|bylaws|certificate|licen[cs]e)\b/i;

// A DEFINITIONS TABLE — the term in one cell, "means …" in the next — reaches
// the extractor flattened to `"Affiliate" | means …`, or with the term unquoted
// at the row's start, `Affiliate | means …`. Neither registered: the cell
// separator stood between the closing quote and the verb, and an unquoted term
// is no inline definition at all. A facility agreement's definitions schedule
// set as a table defined nothing.
const DEFINITION_INLINE =
  /(?:(?<!\w)["“”'‘’]([A-Z][\w\s\-&/'’.]{1,80}?)["“”'‘’]\s*(?:\|\s*)?|^\s*([A-Z][\w\s\-&/'’.]{1,60}?)\s*\|\s*)(?:,\s*(?:as|when)\s+used\b[^,.]{0,40},\s*)?(?:shall\s+|will\s+)?means?\b/gi;
// The other inline defining verbs — `"Effective Date" refers to …`, `"Territory"
// is defined as …`, `"Deliverables" shall refer to …`. DEFINITION_INLINE knows
// only "means"/"shall mean", so these terms went unregistered and STRUCT-006
// reported them as used-but-undefined. The optional `collectively` adverb
// covers the multi-instrument idiom `The "Transaction Documents" collectively
// refer to …`, where the adverb pushed "refer to" off the anchor. The
// `defined` branch also reads `is hereby defined to mean`, `shall be defined
// as`, and `is defined to include` — the modal/adverb variants of the plain
// `is defined as` form.
const DEFINITION_INLINE_REFERS =
  /(?<!\w)["“”'‘’]([A-Z][\w\s\-&/'’.]{1,80}?)["“”'‘’]\s+(?:(?:shall|will|must)\s+)?(?:collectively\s+)?(?:refers?\s+to|denotes?|(?:(?:is|are)(?:\s+hereby)?|shall\s+be|will\s+be)\s+defined\s+(?:as|to\s+(?:mean|include)\b))/gi;
// A term defined by a plain COPULA and a value — `The "Valuation Cap" is
// $12,000,000`, `The "Discount Rate" is twenty percent (20%)`, `The "Cure
// Period" shall be ten (10) business days`. This is ordinary drafting for a
// term whose definition is a single number, and none of the "means" / "refers
// to" / "is defined as" matchers see it, so STRUCT-006 reported the term as
// used-but-undefined on documents that define it perfectly well. Gated three
// ways so a quoted USAGE is not swept in as a definition: the term is quoted,
// it is introduced by "The", and a NUMBER has to follow within a short window
// — which is what makes it a value rather than a comment about the term. `g`,
// not `gi`: under the `i` flag `[A-Z]` matches lowercase too, so the leading
// article is matched explicitly instead.
const DEFINITION_INLINE_COPULA =
  /\b[Tt]he\s+(?<!\w)["“”'‘’]([A-Z][\w\s\-&/'’.]{1,80}?)["“”'‘’]\s+(?:is|are|shall\s+be|will\s+be|must\s+be)\s+(?=[^.]{0,60}?(?:[$€£¥₹₩₽]\s?\d|\b\d))/g;
// The same copula with the definiendum at the END of the clause — `The Escrow
// Amount, together with all interest and earnings on it, is the "Escrow Fund"`,
// `Sections 8, 9 and 13, collectively, are the "Surviving Provisions"`. The
// matcher above wants the quoted term BEFORE the verb, which is the shape a
// term defined by a single value takes; a term defined by AGGREGATING things
// already named takes this one, and an M&A escrow agreement's central defined
// term was invisible because of it.
//
// The trailing punctuation is what makes it a definition rather than a quoted
// usage: the quoted term has to CLOSE the clause. "The result is the 'Fair
// Market Value' determined under Section 3" continues past the quote and does
// not match.
const DEFINITION_TRAILING_COPULA =
  // The closing period is INSIDE the quotation in American style — `together
  // they are the "Parties."` — and the term class admits a period, so the
  // capture swallowed it and defined "Parties." instead of "Parties". The
  // optional period before the closing quote is what keeps the sentence's own
  // punctuation out of the term.
  /\b(?:is|are|shall\s+be|will\s+be|must\s+be|constitutes?|constitute)\s+(?:collectively\s*,?\s*)?the\s+(?<!\w)["“”'‘’]([A-Z][\w\s\-&/'’.]{1,80}?)\.?["“”'‘’]\s*(?=[.;,)]|$)/g;
// A period / term defined by its BOUNDS rather than by "means" — `The "Tolling
// Period" shall begin on the Effective Date and shall continue until …`, `the
// "Restricted Period" shall commence on the Closing`. The quoted term is the
// definitional marker; the loop keeps only a term ending in Period/Term (a
// bounded temporal defined term) so an ordinary quoted usage is not swept in.
const DEFINITION_INLINE_PERIOD =
  /(?<!\w)["“”'‘’]([A-Z][\w\s\-&/'’.]{1,60}?)["“”'‘’]\s+(?:shall|will|must)\s+(?:begin|commence|start|run)\b/gi;
// A role a party occupies CONDITIONALLY — "each party may act as a 'Disclosing
// Party' when it discloses … and as a 'Receiving Party' when it receives". Both
// parties share each role, so it is never introduced with a "(the 'X')"
// parenthetical or "means"; the quoted term followed by "when it/the/such …" is
// the definition. This is the mutual-NDA idiom STRUCT-006 flagged as undefined.
const DEFINITION_ROLE_WHEN =
  /(?<!\w)["“”'‘’]([A-Z][\w\s\-&/'’.]{1,40}?)["“”'‘’]\s+when\s+(?:it|the|such|either|each|a\s+party)\b/gi;
// The bare (unquoted) glossary form carries the period in its term class for the
// same reason the quoted matchers do — "U.S. Person means …", "Non-U.S. Holder
// means …" are unquoted defined terms in interpretation sections. This matcher
// only runs inside a Definitions/Interpretation section (see Pass 1), so a
// numbered-cross-reference line like "Section 4.2 means …" is not a realistic
// false positive here.
const DEFINITION_BARE = /^\s*([A-Z][\w\s\-&.]{1,80}?)\s+(?:(?:shall|will|must)\s+)?means?\b/i;
// A pure glossary entry inside a Definitions/Glossary section: a quoted term at
// the START of the paragraph, then a colon or dash, then its definition — with
// no "means"/"refers to" verb (`"Delivery Point": the loading dock`, `"Term" —
// the laws of Delaware`). Common in definition schedules and data-processing
// addenda. Used ONLY in Pass 1 (section-scoped) and anchored at paragraph start
// so an ordinary mid-sentence quotation followed by a colon is not swept in.
const GLOSSARY_ENTRY = /^\s*(?<!\w)["“”'‘’]([A-Z][\w\s\-&/'’.]{1,80}?)["“”'‘’]\s*[:—–]\s+\S/;

/**
 * The double-alias definition: `"Protected Health Information" or "PHI"
 * means …`. DEFINITION_INLINE requires `means` right after the closing
 * quote, so only the SECOND term registered and the first — the term the
 * document then uses everywhere — was reported by STRUCT-006 as never
 * defined. Both names name the same definition.
 */
const DEFINITION_ALIASED =
  // The alias is as often PARENTHESIZED — `"You" (or "Your") means …`, which
  // is how every contributor license agreement defines its two pronouns — and
  // the unparenthesized form matched neither term, so the definition was lost
  // entirely and "Your Contributions" was reported as never defined.
  new RegExp(
    String.raw`(?<!\w)["“”'‘’]([A-Z][\w\s\-&/'’.]{1,80}?)["“”'‘’]\s*(?:\(\s*)?(?:or|and)\s+(?<!\w)["“”'‘’]([A-Z][\w\s\-&/'’.]{1,60}?)["“”'‘’]\s*\)?\s*(?:${DEFINITION_VERB})\b`,
    "gi",
  );

/**
 * The other inline convention, and the dominant one in commercial drafting:
 * the term is introduced by a parenthetical after the phrase it names —
 * `Acme Corp, a Delaware corporation ("Customer")`, `any Statement of Work
 * ("SOW")`, `its pre-existing tools and methodologies ("Vendor Background
 * IP")`. Recognizing only `"Term" means …` made STRUCT-004 report "Vaulytica
 * did not find a Definitions section or any inline-defined terms" on 15 of the
 * 19 minimal-PASS fixtures, every one of which defines its terms this way.
 *
 * The closing `)` must follow the quote immediately, so a quoted phrase used
 * mid-parenthetical (`(the "Services" described in Exhibit A)`) is not read as
 * a definition.
 *
 * The article may sit INSIDE the quotes as readily as outside — `("the Firm")`,
 * `("the Client")` — which is the dominant convention in UK drafting and common
 * in US practice. Requiring the quote to open on a capital missed all of them,
 * so a contingency fee agreement that defines both its parties in its first
 * sentence was reported as having no defined terms at all. The article is not
 * part of the term: the body writes "the Firm", and the term is "Firm".
 *
 * A POSSESSIVE determiner introduces a term as readily as an article: "holds
 * the percentage interest set out in Schedule A (its "Percentage Interest")"
 * is how an operating agreement defines each member's share, and "(their
 * "Pro Rata Share")" how a stockholders agreement does. Neither was read, so
 * an LLC agreement was told "Percentage Interests" is used but never defined.
 */
/**
 * The phrase a parenthetical definition names: the text before the "(", back
 * to where that phrase begins.
 *
 * A fixed 160-character window cut the definitions table mid-word and ran
 * back through the previous party's clause: an Australian agreement's
 * "Supplier" was defined as "es Agreement (this "Agreement") is made on 3
 * August 2026 between Coastline Analytics …", and its "Customer" as the
 * Supplier's address followed by the Customer's name. The phrase now starts
 * after the nearest preceding sentence break, closing parenthesis, "between"
 * or colon — and when none is in reach, at a word boundary marked "…".
 */
function namedPhraseBefore(text: string, index: number): string {
  const from = Math.max(0, index - 200);
  const window = text.slice(from, index);
  let cut = -1;
  // Only a parenthesis that closes a DEFINITION ends the previous phrase — a
  // registration number, "(ABN 12 345 678 901)", sits inside the name.
  for (const re of [/[.;:]\s/g, /["”'’]\s*\)/g, /\bbetween\s/gi, /\bamong\s/gi]) {
    let b: RegExpExecArray | null;
    while ((b = re.exec(window)) !== null) cut = Math.max(cut, b.index + b[0].length);
  }
  let phrase = cut >= 0 ? window.slice(cut) : window;
  // A phrase that starts after a party's closing parenthesis opens on the
  // conjunction or comma that joined the two parties.
  phrase = phrase.replace(/^(?:\s*(?:,|and\b|or\b))+\s*/i, "").trim();
  if (cut < 0 && from > 0) {
    const firstSpace = phrase.search(/\s/);
    phrase = `…${firstSpace >= 0 ? phrase.slice(firstSpace).trim() : phrase}`;
  }
  return phrase;
}

const DEFINITION_PARENTHETICAL = new RegExp(
  String.raw`\((?:\s*(?:(?:each|collectively|together|individually)\s+(?:such\s+)?[a-z][a-z\s]{0,30}?,|the|this|these|each|an?|its|his|her|their|your|our|collectively|together|individually|${DEFINITION_LEAD_WORD}|THE|THIS|THESE|EACH|AN?|ITS|HIS|HER|THEIR|YOUR|OUR|COLLECTIVELY|TOGETHER|INDIVIDUALLY)[,]?\s+)*["'\u201C\u2018](?:(?:[Tt]he|[Tt]his|[Aa]n?)\s+)?([A-Z][\w\s\-&/'’\u2019.]{1,60}?)["'\u201D\u2019]\s*\)`,
  "g",
);

/**
 * The paired collective/individual parenthetical \u2014 the party-definition idiom
 * DEFINITION_PARENTHETICAL cannot see because its first quoted term is not
 * immediately followed by `)`:
 *
 *   `(each a "Limited Partner" and, together with the General Partner, the "Partners")`
 *   `(individually a "Party" and collectively the "Parties")`
 *   `(the "Company" and, together with its subsidiaries, the "Group")`
 *
 * BOTH quoted names are defined terms. The two-quoted-terms requirement plus a
 * collective/individual connective between them keeps this off a single term
 * used mid-parenthetical (`(the "Services" described in Exhibit A)` \u2014 one quote,
 * no pairing connective). Without it, STRUCT-006 flagged the individual term
 * ("Limited Partner", "Party") and often the collective ("Partners") as
 * used-but-never-defined.
 */
const DEFINITION_PAIR_PARENTHETICAL = new RegExp(
  String.raw`\((?:\s*(?:the|this|these|each|an?|collectively|together|individually|severally|${DEFINITION_LEAD_WORD}|THE|THIS|THESE|EACH|AN?|COLLECTIVELY|TOGETHER|INDIVIDUALLY|SEVERALLY)[,]?\s+)*["'\u201C\u2018]([A-Z][\w\s\-&/'’\u2019.]{1,60}?)["'\u201D\u2019][\s,]+and\b[^)]*?\b(?:collectively|together|individually|each|severally)\b[^)]*?\bthe\s+["'\u201C\u2018]([A-Z][\w\s\-&/'’\u2019.]{1,60}?)["'\u201D\u2019]\s*\)`,
  "g",
);

/**
 * The OR-ALIAS parenthetical: TWO names for ONE thing, introduced together.
 *
 *   `(each, a "Statement of Work" or "SOW")`
 *   `(the "Agreement" or "Master Agreement")`
 *
 * `DEFINITION_ALIASED` reads this shape only in the `"X" or "Y" means …` form,
 * and `DEFINITION_PARENTHETICAL` needs its quote closed by `)`, so the first
 * name — the long one the document's headings use — was lost and the term it
 * names was reported as used but never defined. The connective is `or`, not
 * the `and` of the paired collective/individual idiom above: these are
 * alternative names, not two different groups.
 */
const DEFINITION_OR_ALIAS_PARENTHETICAL = new RegExp(
  String.raw`\((?:\s*(?:the|this|these|each|an?|collectively|together|individually|${DEFINITION_LEAD_WORD})[,]?\s+)*["'\u201C\u2018]([A-Z][\w\s\-&/'’\u2019.]{1,60}?)["'\u201D\u2019]\s+or\s+(?:(?:the|an?)\s+)?["'\u201C\u2018]([A-Z][\w\s\-&/'’\u2019.]{1,60}?)["'\u201D\u2019]\s*\)`,
  "g",
);

/**
 * The two-term parenthetical WITHOUT a collective connective — the shape
 * `DEFINITION_PAIR_PARENTHETICAL` cannot see because it requires one of
 * "collectively / together / individually / each / severally" between the two
 * quoted names:
 *
 *   `(each, an "SOW", and the services under all SOWs, the "Consulting Services")`
 *   `(the "Note", and the security agreement securing it, the "Loan Documents")`
 *
 * The failure is not that the second term is missed: NEITHER term is found,
 * because `DEFINITION_PARENTHETICAL` needs its quote closed by `)`, the
 * trailing pattern's run cannot cross the first quote, and the pair pattern
 * wants a connective. Both names are then reported by STRUCT-006 as terms the
 * document forgot to define, on the sentence that defines them.
 *
 * Tight by construction: the second quoted name must close the parenthetical
 * behind `, the`, and the run between the two names admits neither a quote nor
 * a paren — so `(the "Services" described in the "Statement of Work")` is not
 * a pair. The comma before "and" is optional: `(each, an "SOW" and the
 * services under all SOWs, the "Consulting Services")` is the same pair with
 * no serial comma, and requiring it lost both terms again.
 */
const DEFINITION_APPOSITIVE_PAIR_PARENTHETICAL = new RegExp(
  String.raw`\((?:\s*(?:the|this|these|each|an?|collectively|together|individually|severally|${DEFINITION_LEAD_WORD})[,]?\s+)*["'\u201C\u2018]([A-Z][\w\s\-&/'’\u2019.]{1,60}?)["'\u201D\u2019]\s*,?\s+and\b[^)"\u201C\u201D]{0,200},\s+(?:collectively\s+|together\s+|individually\s+)?the\s+["'\u201C\u2018]([A-Z][\w\s\-&/'’\u2019.]{1,60}?)["'\u201D\u2019]\s*\)`,
  "g",
);

/**
 * A single defined term that trails a PROSE preamble inside its parenthetical:
 *
 *   `the sum of $2,000,000 (together with all interest and earnings thereon,
 *    the "Escrow Fund")`
 *   `Meridian, Inc. (as defined in Section 3, the "Company")`
 *
 * DEFINITION_PARENTHETICAL only tolerates a whitelist of lead-in words before
 * the quoted term, so an appositive that describes the term first ("together
 * with all interest and earnings thereon") strands the definition and
 * STRUCT-006 reports the term as undefined. The discriminating signal is a
 * comma followed by `the`/`collectively the`/`together the` immediately before
 * the quoted term at the close of the parenthetical; a quoted term merely USED
 * mid-parenthetical (`(a sum equal to the "Base Amount")`) has no such comma
 * and the `[^)"\u201C\u201D]{0,200}` run cannot cross another quote.
 */
// The run is BOUNDED, and that is a denial-of-service fix as much as a
// correctness one: `\([^)…]*` on a paragraph of unclosed parentheses rescans to
// the end of the paragraph from every "(" it finds, which is quadratic. Sixty
// thousand of them took four seconds in `extractDefinitions` alone, and this
// tool runs in the reader's own tab on a document the reader did not write. A
// defined-term parenthetical is a few words long; two hundred characters is
// already generous.
const DEFINITION_TRAILING_PARENTHETICAL =
  /\([^)"\u201C\u201D]{0,200},\s+(?:collectively\s+|together\s+|individually\s+)?the\s+["'\u201C\u2018]([A-Z][\w\s\-&/'’\u2019.]{1,60}?)["'\u201D\u2019]\s*\)/g;

/**
 * Meaning-by-reference: a term (or a list of terms) is defined by pointing at
 * another instrument's definition rather than stating one — the dominant
 * convention in DPAs and BAAs importing a statute's vocabulary:
 *
 *   `Personal Data, Data Subject, Processing, Controller and Processor shall
 *    have the meaning given in Article 4 GDPR.`
 *   `"Business Associate" shall have the meaning given to such term in
 *    45 CFR § 160.103.`
 *
 * Recognizing only `means …` left every such term unregistered: STRUCT-004
 * reported "no defined terms", STRUCT-006 flagged the terms as
 * used-but-undefined, and the capitalization rules never saw them at all.
 * The match anchors on the verb tail; the term list is parsed back from the
 * start of the sentence, so a fallback clause ("Capitalized terms not
 * otherwise defined herein shall have the meaning given in the MSA")
 * contributes nothing — its subject is not a Title-Case term list.
 * The tail tolerates periods inside numeric citations (`45 CFR § 160.103`).
 * The `same` adjective + `as` connector cover the statutory-import idiom
 * `"Controller" has the same meaning as in the GDPR` / `… as set forth in
 * the DPA`, which the participle-only verb list missed.
 */
const DEFINITION_MEANING_TAIL =
  /\b(?:shall\s+|will\s+)?(?:each\s+)?ha(?:ve|s)\s+the\s+(?:respective\s+|same\s+)?meanings?\s+(?:given|set\s+forth|set\s+out|ascribed|assigned|specified|defined|stated|as\s+(?:in|set|used|defined|given|ascribed|specified|that))\b(?:[^.;]|\.(?=\d)|(?<=\b(?:No|Nos|Art|Arts|Sec|Secs|Fig|Ex|Sch|Ch|Para|Paras|Pt|Vol|Jan|Feb|Mar|Apr|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec))\.(?=\s+\d))*/g;

/**
 * The derivative-form convention: `"Processing" means …, and "Process" and
 * "Processed" shall be construed accordingly.` The construed terms carry a
 * sibling definition's meaning — they are defined terms, not undefined
 * capitalized phrases.
 */
const DEFINITION_CONSTRUED_TAIL =
  /\b(?:shall|will|must|is\s+to|are\s+to)\s+(?:each\s+)?be\s+construed\s+accordingly\b/g;

/** A quoted Title-Case name conferred by a naming verb: designated the "X", known as "X". */
const DESIGNATED_NAME =
  /\b(?:designated|named|known|referred\s+to|styled|called|titled|entitled)\s+(?:as\s+)?(?:the\s+|an?\s+)?["“'‘’]([A-Z][\w\s\-&/'’.]{0,60}?)["”]/g;

/** A quoted Title-Case phrase inside a term list. */
const QUOTED_TERM = /(?<!\w)["“'‘’]([A-Z][\w\s\-&/'’.]{0,60}?)["”'’](?!\w)/g;

/**
 * A cover-block field label: `Issue Date: May 15, 2026` / `Principal
 * Amount: $500,000`. Term sheets, notes, and order forms constitute their
 * terms this way, and the body then uses them ("from the Issue Date") —
 * STRUCT-006 called every such term used-but-undefined. Ingest joins
 * adjacent cover lines into one paragraph, so a qualifying paragraph
 * (short, opening with a label) may carry several label:value pairs; each
 * value runs to the next label. Two-to-five Title-Case words per label, so
 * a signature block's "By:"/"Date:" or a notice's "Attn:" never registers.
 */
// The separator is a PIPE as often as a colon: a cover block laid out as a
// TABLE flattens to "Plan Year | February 1, 2026 through January 31, 2027"
// (`src/ingest/docx.ts` joins each row's cells with " | "), and a term the
// cover block defines is defined either way. Without this, a plan's own Plan
// Year — used throughout the body — was a term it forgot to define.
/**
 * A signature-block form label, when it is the LAST word of a captured field
 * label and something precedes it.
 *
 * The comment above claims a signature block's `By:` never registers, because
 * a label must be two-to-five Title-Case words and `By` alone is one. That
 * holds for the block as it is WRITTEN and not for the block as it is READ:
 * ingest joins adjacent lines into one paragraph, so
 *
 *     SABLEWOOD PROVISIONS COMPANY
 *     By: /s/ Odile Marchetti-Brun
 *
 * arrives as "SABLEWOOD PROVISIONS COMPANY By: …" — four words, and the label
 * registers after all. The corpus carried 21 of these, and the definitions
 * report says of each: defined, and never used. "NORTHGATE RETAIL PARTNERS
 * LLC By" is not a term any document defines.
 *
 * Only the three words that no defined term ever ENDS in. `Date` and `Name`
 * are deliberately absent: "Effective Date", "Maturity Date", "Closing Date"
 * and "Trade Name" are ordinary terms and the corpus defines them. `Title` is
 * absent for the same reason a real-estate glossary may define "Marketable
 * Title" — it costs six of the twenty-one and is recorded rather than guessed.
 */
const SIGNATURE_FORM_LABEL = /\s(?:By|Attn|Its)$/;

/**
 * A ROUTING INSTRUCTION shouted in a form's header, not a term the document
 * defines. Real legal forms open with one — a mechanics' lien notice writes
 * "TO THE OWNER:" over the owner's address, a warranty deed "AFTER RECORDING
 * RETURN TO:", a UCC-1 "SEND ACKNOWLEDGMENT TO:", a QDRO "IN RE THE MARRIAGE
 * OF:" — and every one registered as a defined term, so the definitions report
 * told a lawyer that "TO THE DIRECT CONTRACTOR" was defined and never used.
 * Seven such lines across the corpus, every one with zero uses.
 *
 * Two signals, both required. The label must be SHOUTED, because the
 * instruction is form furniture and a document writes furniture in capitals;
 * and it must OPEN with a preposition or an imperative, because that is what
 * makes it an instruction rather than a name. Measured over all 58 ALL-CAPS
 * extracted terms, the pair drops exactly those seven and keeps every real one
 * — GUARANTOR, PHI, GDPR, FAR, DFARS, GUARANTEED OBLIGATIONS.
 *
 * ⚠️ `NOTICE` is deliberately absent. "NOTICE TO THE PRINCIPAL" in the durable
 * power-of-attorney is the same kind of heading and would be a legitimate
 * eighth, but a label merely BEGINNING with "Notice" is not an instruction
 * ("Notice Address", "Notice Period"), and widening on one specimen is how a
 * suppression starts eating real terms. Recorded, not guessed at.
 */
const FORM_INSTRUCTION_LABEL =
  /^(?:TO|FROM|AFTER|BEFORE|SEND|RETURN|MAIL|DELIVER|IN RE|ATTENTION|ATTN)\b/;

/** Shouted: the label is its own upper-casing and carries real letters. */
function isShoutedLabel(term: string): boolean {
  return term === term.toUpperCase() && /[A-Z]{2}/.test(term);
}

const FIELD_LABEL = /\b([A-Z][A-Za-z]*(?:\s+[A-Z][A-Za-z]*){1,4})\s*(?::|\|)\s+/g;

/**
 * A field's value states a FACT — "May 1, 2026", "$250,000", "net 30". A value
 * that imposes an obligation is a clause, and the label in front of it is a
 * RUN-IN HEADING: "Governing Law: This Statement of Work shall be governed by
 * the laws of the State of New York." registered "Governing Law" as a term the
 * SOW defines, and CROSS-DEFTERM-002 then told the MSA and the DPA — which
 * carry the same heading mid-paragraph — that they use it undefined.
 *
 * Case-SENSITIVE, so the month "May" in a date is not the modal.
 */
const OPERATIVE_VALUE = /\b(?:shall|must|will)\b/;
const FIELD_BLOCK_MAX_LENGTH = 240;

/** What may precede a cover block's FIRST label: nothing, or a capitalized
 * title / entity run of at most eight tokens. Case-SENSITIVE by design. */
const FIELD_BLOCK_PREFIX = /^\s*(?:[A-Z][^\s]*\s+){0,8}$/;

/** A definition that points at an exhibit/schedule/section rather than stating its own text. */
const DEFINITION_REFERENCE =
  /\b(?:attached\s+(?:hereto\s+)?as|set\s+forth\s+in|described\s+in|defined\s+in|as\s+set\s+out\s+in|in)\s+((?:Exhibit|Schedule|Appendix|Annexure|Annex|Attachment|(?:Section|Sec\.)|(?:Article|Art\.))\s+[A-Z0-9][\w.()-]*)/i;

/** A scope-gating prefix that confines a definition to a section/clause. */
const DEFINITION_SCOPE =
  /\b(?:for\s+(?:the\s+)?purposes\s+of|as\s+used\s+in|solely\s+for\s+purposes\s+of)\s+(?:this\s+)?((?:Section|Article|Clause|Paragraph)\s+[\w.()-]+)[,:\s]*$/i;

const DEFINITIONS_HEADING = /\b(definitions?|defined\s+terms|glossary|interpretation)\b/i;
// A hyphenated word is ONE word. Without that, "Dmitri Sokolov-Reyes" captured
// as "Dmitri Sokolov" — a name that matches nothing else in the document, so
// every signature-block and person guard missed it and the employee named on a
// performance improvement plan was reported as a term it forgot to define.
// "Non-Disclosure Agreement" was read as "Disclosure Agreement" for the same
// reason.
/**
 * How far a per-match guard may look.
 *
 * Every guard around the Title-Case scan is ANCHORED — the forward ones start
 * at `^` and the backward ones end at `$` — and the longest reach among them is
 * a few dozen characters. Slicing the whole remainder (or the whole preamble)
 * for every match made the scan quadratic in the paragraph: eight hundred
 * kilobytes of Title-Case prose pasted as ONE paragraph spent thirty-five
 * seconds here. A window an order of magnitude past the longest guard costs
 * nothing and makes the scan linear.
 */
const GUARD_WINDOW = 400;

/**
 * How much text a definition may carry.
 *
 * These loops take "everything after the defining verb" as the definition, and
 * on a paragraph that is one long blob that is the whole document — sliced and
 * trimmed once per definition, which is quadratic. A definition that runs past
 * four thousand characters is not a definition any more, and every one in the
 * corpus is orders of magnitude shorter.
 */
const DEFINITION_TEXT_MAX = 4000;

/**
 * A run of two to five Title-Case words. The letters are UNICODE and the edges
 * are lookarounds, not `\b`: `[A-Z][a-z]+` stopped inside "Lindström", and `\b`
 * (ASCII-only even under the `u` flag) accepted the cut, so the definitions
 * report printed "Desmond Achebe-Lindstr" and "José García" was never read.
 */
const TITLE_CASE_WORD = String.raw`\p{Lu}\p{Ll}+(?:-\p{Lu}\p{Ll}+)*`;
const TITLE_CASE_PHRASE = new RegExp(
  String.raw`(?<![\p{L}\p{N}_])(${TITLE_CASE_WORD}(?:\s+${TITLE_CASE_WORD}){1,4})(?![\p{L}\p{N}_])`,
  "gu",
);

/**
 * Place names are proper nouns, never contractual defined terms. A
 * governing-law or address clause naming "New York" or "New Jersey" was
 * reported by STRUCT-006 as a Title-Case term "used but not defined" — a place
 * is not a term a contract defines. The two-word US states (New York, New
 * Jersey, New Mexico, New Hampshire, North/South Carolina/Dakota, West
 * Virginia, Rhode Island, District of Columbia) are the ones TITLE_CASE_PHRASE
 * captures as multi-word candidates; the single-word states never reach the
 * multi-word phrase list.
 */
/**
 * A time zone is a proper noun, never a contractual defined term.
 *
 * Every deadline in a purchase agreement, a discovery response, and a notice
 * clause is stated in one — "5:00 p.m. Eastern Time on the forty-fifth day" —
 * and the Title-Case run picks it up as a phrase the document uses twice and
 * never defines. Same class as the street-suffix and place-name guards below.
 */
const TIME_ZONE_NAMES = new Set([
  "Eastern Time",
  "Central Time",
  "Mountain Time",
  "Pacific Time",
  "Eastern Standard Time",
  "Central Standard Time",
  "Mountain Standard Time",
  "Pacific Standard Time",
  "Eastern Daylight Time",
  "Central Daylight Time",
  "Mountain Daylight Time",
  "Pacific Daylight Time",
  "Coordinated Universal Time",
  "Greenwich Mean Time",
  "Universal Time",
  "Local Time",
]);

const PLACE_NAMES = new Set([
  "New York",
  "New Jersey",
  "New Mexico",
  "New Hampshire",
  "North Carolina",
  "South Carolina",
  "North Dakota",
  "South Dakota",
  "West Virginia",
  "Rhode Island",
  "District of Columbia",
  "United States",
  "United Kingdom",
  "New York County",
  "New Castle County",
  "Los Angeles",
  "San Francisco",
  "Santa Clara",
  "Hong Kong",
  "England and Wales",
]);
const COMMON_WORDS = new Set([
  "Effective Date",
  "Agreement",
  "Section",
  "Article",
  "Exhibit",
  "Schedule",
  "Attachment",
  // Organizational units referenced by name ("report it to Human
  // Resources") — proper nouns, never document-defined terms.
  "Human Resources",
  "Legal Department",
  "Information Technology",
]);

/**
 * Proper-noun statute titles are the law's name, not a term the document
 * defines — bylaws cite "the General Corporation Law of the State of
 * Delaware" the way a contract cites "New York", and STRUCT-006 reported
 * the statute as "used but not defined". Same reasoning as PLACE_NAMES.
 */
const STATUTE_NAMES = new Set([
  "General Corporation Law",
  "Securities Act",
  "Securities Exchange Act",
  "Internal Revenue Code",
  "Uniform Commercial Code",
  "Code of Civil Procedure",
  "Fair Labor Standards Act",
  "National Labor Relations Act",
  // Named federal regulatory rules referenced by their term of art. They end in
  // "Rule", not "Act/Code/Law", so the suffix guard misses them, yet a BAA that
  // uses "Privacy Rule"/"Security Rule" is importing the HIPAA regulation's own
  // vocabulary (45 C.F.R. Parts 160/164), not leaving a term undefined. Every
  // BAA uses these without a definitions entry — flagging them told drafters to
  // define the CFR. Scoped to recognized named rules, not any "X Rule" phrase.
  "Privacy Rule",
  "Security Rule",
  "Breach Notification Rule",
  "Enforcement Rule",
  "Omnibus Rule",
  "Common Rule",
  "Red Flags Rule",
  "Volcker Rule",
]);

/**
 * Named institutions and legal terms of art that a contract uses as proper
 * nouns, never as terms it defines: "Internal Revenue Service", "Federal
 * Reserve", "New York Stock Exchange", "Force Majeure", "Generally Accepted
 * Accounting Principles". Their words run consecutively in Title Case, so —
 * unlike "Securities and Exchange Commission", which the lowercase "and" already
 * splits — TITLE_CASE_PHRASE captures them whole and, absent this list, reported
 * each as a Title-Case term the document uses twice but never defines. Keyed in
 * lowercase for a case-insensitive compare. Generic drafting terms that a
 * contract is EXPECTED to define ("Governmental Authority", "Material Adverse
 * Effect") are deliberately excluded, so a document that capitalizes them
 * without a definition is still flagged.
 */
const WELL_KNOWN_ENTITIES = new Set(
  [
    "Internal Revenue Service",
    "Federal Reserve",
    "Federal Trade Commission",
    "Federal Deposit Insurance Corporation",
    "Consumer Financial Protection Bureau",
    "Environmental Protection Agency",
    "Food and Drug Administration",
    "European Central Bank",
    "European Commission",
    "Financial Conduct Authority",
    "New York Stock Exchange",
    "Nasdaq Stock Market",
    "London Stock Exchange",
    "American Arbitration Association",
    "International Chamber of Commerce",
    "National Labor Relations Board",
    "United Nations",
    "World Health Organization",
    "Supreme Court",
    "Force Majeure",
    "Force Majeure Event",
    "Generally Accepted Accounting Principles",
    "International Financial Reporting Standards",
    "Standard Contractual Clauses",
    "Social Security",
    "Social Security Administration",
    // Geographic / political proper nouns whose consecutive Title-Case words
    // TITLE_CASE_PHRASE captures whole ("United States"/"New York" are already
    // in PLACE_NAMES; these are the ones it lacked).
    "European Union",
    "European Economic Area",
    "North America",
    "South America",
    "Great Britain",
    "Silicon Valley",
  ].map((s) => s.toLowerCase()),
);

/**
 * A body constituted by a sentence naming its chair and its members — a
 * "Crisis Management Team", an "Incident Response Team", a "Working Group" —
 * is the same case as an office: a continuity plan that says "The Crisis
 * Management Team is chaired by the Chief Operating Officer and includes …"
 * has not left a term undefined, it has constituted the body. "Committee" was
 * already here; its siblings sit beside it now.
 *
 * Corporate-office titles are designations, not defined terms: bylaws that
 * empower "the Chief Executive Officer" to call a special meeting have not
 * left a defined term undefined — the office is constituted by the officers
 * article, and every governance document capitalizes titles this way. Any
 * phrase ENDING in "Officer" is an office ("Compliance Officer", "Privacy
 * Officer", "Data Protection Officer") — offices are constituted by
 * appointment, not by a definitions section. The signature-block designations
 * ("Authorized Signatory", "Managing Partner") are the same: a title on the
 * "Title:" line an execution block, not a defined term, so they are covered
 * too.
 */
/**
 * US state names, for the named-public-body test. Two-word states already sit
 * in {@link PLACE_NAMES}; these are the single-word ones the phrase test needs
 * to recognize as a LEADING word rather than as the whole phrase.
 */
const US_STATE_NAMES = new Set([
  "Alabama",
  "Alaska",
  "Arizona",
  "Arkansas",
  "California",
  "Colorado",
  "Connecticut",
  "Delaware",
  "Florida",
  "Georgia",
  "Hawaii",
  "Idaho",
  "Illinois",
  "Indiana",
  "Iowa",
  "Kansas",
  "Kentucky",
  "Louisiana",
  "Maine",
  "Maryland",
  "Massachusetts",
  "Michigan",
  "Minnesota",
  "Mississippi",
  "Missouri",
  "Montana",
  "Nebraska",
  "Nevada",
  "Ohio",
  "Oklahoma",
  "Oregon",
  "Pennsylvania",
  "Tennessee",
  "Texas",
  "Utah",
  "Vermont",
  "Virginia",
  "Washington",
  "Wisconsin",
  "Wyoming",
]);

const OFFICER_TITLES =
  /^(?:[A-Z][\w\s]*\s(?:Officer|Committee|Subcommittee|Team|Panel|Task\s+Force|Working\s+Group)|(?:[A-Z][\w]*\s+)?Vice\s+President(?:,?\s+[A-Z][\w\s]*)?|(?:[A-Z][a-z]+\s+){0,2}General\s+Counsel|(?:Outside|In-?[Hh]ouse|Inside|Litigation|Regulatory|Corporate|Trial)\s+Counsel|Chair(?:person|man|woman)(?:\s+of\s+the\s+Board)?|Board\s+of\s+Directors|Managing\s+(?:Member|Director|Partner)|(?:General|Limited)\s+Partner|Authorized\s+(?:Signator(?:y|ies)|Representative|Person|Agent))$/;

/**
 * Sentence-initial words that are commonly capitalized but never
 * function as defined terms. Filtering by *first word* eliminates the
 * "Each Party," "If Client," "Neither Party" style false positives
 * that arose every time a sentence began with one of these words
 * followed by a capitalized noun. We match on the first word of the
 * candidate phrase, not on the full phrase, so legitimate phrases
 * like "Each Statement of Work" still fail this filter and so do
 * cases like "The Services" (where "The" is the leading stopword).
 */
/**
 * A signature-block label immediately before a name — "By: ", "By: /s/ ",
 * "Name: ", "Printed Name: ", or a bare conformed-signature mark.
 */
/**
 * A regulation CLAUSE NUMBER immediately before the phrase: "FAR clause
 * 52.225-5, Trade Agreements", "GSAR 552.238-81, Price Reductions". The
 * dotted-hyphenated form is distinctive to the FAR/GSAR/DFARS numbering and
 * does not collide with a contract's own "Section 2.1".
 */
const CLAUSE_NUMBER_BEFORE = /\b\d{1,3}\.\d{1,4}(?:-\d+)+(?:\([a-z0-9]+\))*,?\s+$/;

/** A court named as an institution: "Ninth Circuit", "Tenth Circuits", "Court of Chancery". */
const COURT_NAME_TERM =
  /\b(?:First|Second|Third|Fourth|Fifth|Sixth|Seventh|Eighth|Ninth|Tenth|Eleventh|Federal|D\.C\.)\s+Circuits?$|\bCourts?(?:\s+of\s+[A-Z][\w'’]*)*$/;

/**
 * A SPELLED-OUT AMOUNT is a number, not a defined term.
 *
 * Drafted instruments write a figure twice — "Fifty Thousand Dollars
 * ($50,000)", "One Million Dollars ($1,000,000)", "Twenty-Five Percent (25%)"
 * — because the words and the digits check each other, and the words are in
 * Title Case for exactly the same reason a defined term is. A well-drafted
 * agreement therefore hands the undefined-term scan its most common Title-Case
 * phrase that nobody could ever define: the fixture corpus writes its amounts
 * in digits, so every specimen was clean until the corpus was rewritten in the
 * convention every real contract uses, and six documents were then told that
 * "Fifty Thousand Dollars" and "Ten Thousand Dollars" are terms they forgot to
 * define.
 *
 * A phrase made of nothing but number words, optionally closed by a unit noun,
 * is an amount. Requiring the whole phrase to be number words keeps a real term
 * that merely opens with one — "Second Closing", "First Refusal Notice" — where
 * it belongs.
 */
const NUMBER_WORD =
  "(?:zero|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|thirteen|fourteen|" +
  "fifteen|sixteen|seventeen|eighteen|nineteen|twenty|thirty|forty|fifty|sixty|seventy|eighty|" +
  "ninety|hundred|thousand|million|billion|trillion|and|no)";
const AMOUNT_UNIT =
  "(?:dollars?|cents?|pounds?|euros?|pesos?|rupees?|yen|percent|shares?|units?|days?|weeks?|" +
  "months?|years?|hours?|installments?)";
const SPELLED_AMOUNT_TERM = new RegExp(
  `^(?:${NUMBER_WORD}[-\\s]+)+(?:${NUMBER_WORD}|${AMOUNT_UNIT})$|^(?:${NUMBER_WORD}[-\\s]+)*${NUMBER_WORD}\\s+${AMOUNT_UNIT}$`,
  "i",
);

/** The phrase is the PLAINTIFF half of a case name: "Celotex Corp. v. Catrett". */
const CASE_NAME_PLAINTIFF = /^[.'’]?\s*v\.\s/;
/** The phrase is the DEFENDANT half: "Reeves v. Sanderson Plumbing Prods.". */
const CASE_NAME_DEFENDANT = /\bv\.\s+(?:[A-Z][\w.'’-]*\s+)*$/;

const SIGNATURE_LABEL_BEFORE =
  /(?:^|[\s|])(?:By|Name|Print(?:ed)?\s+Name|Signature|Signed)\s*:\s*(?:\/s\/\s*)?$|\/s\/\s*$/i;

/**
 * All-caps words that are drafting connectives rather than acronyms. A
 * Title-Case phrase that follows one of these is its own phrase, not the tail
 * of a longer one, so the acronym-head guard must not swallow it.
 */
const ALL_CAPS_CONNECTIVES = new Set([
  "AND",
  "OR",
  "THE",
  "NOT",
  "NO",
  "ALL",
  "ANY",
  "IF",
  "OF",
  "TO",
  "IN",
  "BY",
  "FOR",
  "NOW",
  "THAT",
  "THIS",
  "SUCH",
  "SHALL",
  "MUST",
  "MAY",
  "WILL",
  "IS",
  "ARE",
  "BE",
  "AS",
  "AT",
  "ON",
  // "IT", "US" and "WE" are NOT here. An all-caps pronoun essentially never
  // heads a Title-Case phrase, while "IT Service Desk" and "US Bankruptcy
  // Court" are ordinary — listing them as connectives reinstated the very
  // false accusation the guard exists to stop.
]);

const TITLE_CASE_LEADING_STOPWORDS = new Set([
  "Each",
  // "Every" sat beside "Each" in every drafter's vocabulary and not in this
  // list: "Every Owner is a member of the Association" was reported as a use
  // of an undefined term "Every Owner", on a declaration that defines "Owner"
  // in its first article. Its siblings are here for the same reason.
  "Every",
  "Certain",
  "Several",
  "Various",
  "Most",
  "Many",
  "If",
  "Neither",
  "Either",
  "Both",
  "All",
  "Any",
  "Some",
  "This",
  "These",
  "That",
  "Those",
  "The",
  "A",
  "An",
  "It",
  "He",
  "She",
  "They",
  "We",
  "You",
  "I",
  // The POSSESSIVE determiners. A power of attorney is written in the first
  // person and refers to the defined "Agent" as "My Agent" throughout —
  // reported as an undefined Title-Case term on the instrument that defines
  // it. Their siblings are here for the same reason a leading article is:
  // "Its Confidential Information" and "Their Representatives" are uses of the
  // defined terms, not new ones. ("Your" is deliberately ABSENT — a consumer
  // ToS commonly DEFINES "Your Content" as a term in its own right.)
  "My",
  "Our",
  "Its",
  "Their",
  "His",
  "Her",
  "Such",
  "Other",
  "Another",
  "No",
  "Not",
  "Nothing",
  "When",
  "Where",
  "While",
  "As",
  "For",
  "From",
  "In",
  "On",
  "Of",
  "To",
  "At",
  "Upon",
  "With",
  "By",
  "And",
  "Or",
  "But",
  "Nor",
  "So",
  "Yet",
  "After",
  "Before",
  "During",
  "Until",
  "Without",
  "Within",
  "Notwithstanding",
  "Provided",
  "Subject",
  "Including",
  // Sentence-initial participles and conjunctions that open a clause about a
  // defined term rather than naming one. An owner-architect agreement paces
  // its phases with "Following Owner's written approval of the schematic
  // design, Architect shall ..." three times over, and was told it uses a
  // term "Following Owner" it never defined. Their siblings already in this
  // list — "After", "Before", "During", "Until", "Upon", "Notwithstanding" —
  // are the same word in the same position.
  "Following",
  "Pending",
  "Prior",
  "Except",
  "Unless",
  "Absent",
  "Because",
  "Since",
  "Although",
  "Though",
  "Once",
  "Whenever",
  "Wherever",
  "Whether",
  "Regardless",
  "Assuming",
  "Given",
  "Effective",
  "Promptly",
  "Immediately",
  "Concurrently",
  "Accordingly",
  "Consequently",
  "Thereafter",
  "Additionally",
  "Furthermore",
  "Moreover",
  "Therefore",
  "However",
  "Otherwise",
  "Failure",
  "Each Party",
  "Either Party",
  "Neither Party",
  "Both Parties",
  "The Parties",
  "The Party",
]);

/**
 * Where a paragraph's clause heading ends, or -1: the whole of a numbered
 * heading line ("5. Release Date."), or the run-in title of a numbered clause
 * ("5. Release Date. On the date …"). Title-cased, so a numbered SENTENCE
 * ("1. The Release Date is …") has none.
 */
function clauseHeadingEnd(text: string): number {
  const m =
    /^\s*(?:(?:article|(?:section|sec\.)|clause)\s+)?\d+(?:\.\d+)*\.?\s+([^.;:]{1,60})(?:[.:](?=\s|$)|$)/i.exec(
      text,
    );
  if (!m || /\b[a-z][a-z]{3,}\b/.test(m[1]!)) return -1;
  return m[0].length;
}

export function extractDefinitions(tree: DocumentTree): DefinitionMap {
  const definitions = new Map<string, DefinitionEntry>();

  // Pass 1: section-level definitions sections.
  forEachSection(tree, (section) => {
    if (!DEFINITIONS_HEADING.test(section.heading)) return;
    let _pIdx = 0;
    for (const p of section.paragraphs) {
      const text = p.runs.map((r) => r.text).join("");
      const inline = scanInlineDefinitions(text, {
        section_id: section.id,
        paragraph_id: p.id,
        start: p.runs[0]?.start ?? 0,
        end: p.runs[p.runs.length - 1]?.end ?? 0,
      });
      for (const d of inline) registerDefinition(definitions, d);
      const bare = DEFINITION_BARE.exec(text);
      if (bare) {
        const term = bare[1]!.trim();
        const def = text
          .slice(bare.index + bare[0].length)
          .trim()
          .replace(/^[-:]+\s*/, "");
        const start = p.runs[0]?.start ?? 0;
        const reference = cleanRef(DEFINITION_REFERENCE.exec(def)?.[1]);
        registerDefinition(definitions, {
          term,
          definition: def,
          defined_at: {
            section_id: section.id,
            paragraph_id: p.id,
            start,
            end: start + text.length,
          },
          used_at: [],
          ...(reference ? { reference } : {}),
        });
      }
      // Only when neither a verb-based inline definition nor the bare "Term
      // means …" form recognized this paragraph do we fall back to the quoted
      // colon/dash glossary form, so a paragraph that already defined a term is
      // never re-read.
      if (inline.length === 0 && !bare) {
        const glossary = GLOSSARY_ENTRY.exec(text);
        if (glossary) {
          const term = glossary[1]!.trim();
          // Slice from the END of the match, not `term.length`: the pattern
          // consumes the opening quote, the (possibly-longer-than-`term`) quoted
          // phrase, the closing quote, and the ":"/"—" separator, ending on the
          // first non-space char of the definition. Using the trimmed term's
          // length as an offset landed mid-term and prepended a stray fragment
          // ('"Delivery Point": the dock' → 't": the dock').
          const def = text
            .slice(glossary.index + glossary[0].length - 1)
            .replace(/^["“”'’\s]*/, "")
            .replace(/^[:—–]\s*/, "")
            .trim();
          const start = p.runs[0]?.start ?? 0;
          const reference = cleanRef(DEFINITION_REFERENCE.exec(def)?.[1]);
          registerDefinition(definitions, {
            term,
            definition: def,
            defined_at: {
              section_id: section.id,
              paragraph_id: p.id,
              start,
              end: start + text.length,
            },
            used_at: [],
            ...(reference ? { reference } : {}),
          });
        }
      }
      _pIdx += 1;
    }
  });

  // Pass 2: inline definitions everywhere.
  forEachParagraph(tree, (ctx) => {
    for (const d of scanInlineDefinitions(ctx.text, {
      section_id: ctx.section.id,
      paragraph_id: ctx.paragraph.id,
      start: ctx.start,
      end: ctx.end,
    })) {
      registerDefinition(definitions, d);
    }
    FIELD_LABEL.lastIndex = 0;
    const labels: { term: string; start: number; valueStart: number }[] = [];
    // A TWO-COLUMN ROW repeats its label: "Name: Marisol Trent    Name: Marcus
    // Ellery Doyle" is the signature row of two parties side by side, and the
    // second "Name:" read the first party's name as part of its label —
    // "Marisol Trent Name" entered the definitions report.
    const rowLabel = /^\s*([A-Z][A-Za-z]*)\s*:/.exec(ctx.text)?.[1];
    {
      let f: RegExpExecArray | null;
      while ((f = FIELD_LABEL.exec(ctx.text)) !== null) {
        let term = f[1]!.trim();
        if (SIGNATURE_FORM_LABEL.test(term)) continue;
        let at = f.index;
        // A legal name's suffix is not part of the label after it. A cover
        // block whose company line has no closing period ("Halbrook Robotics,
        // Inc" over "Plan Year: February 1, 2026 …", joined into one
        // paragraph) read the label as "Inc Plan Year", and Plan Year was then
        // reported as an undefined term; with "Inc." the period split them.
        const suffix = /^(?:Inc|Corp|LLC|Ltd|LLP|LP|PLLC|PLC|Co)\s+/.exec(term);
        if (suffix) {
          term = term.slice(suffix[0].length);
          at += f[0].indexOf(term);
        }
        if (rowLabel && term.endsWith(` ${rowLabel}`)) continue;
        // …and in a SIGNATURE row any signature label ends the previous
        // column's value: "Title: Chief Executive Officer    Date: April 14,
        // 2026" is not a term "Chief Executive Officer Date".
        if (
          rowLabel &&
          /^(?:By|Name|Title|Date|Its|Signature)$/i.test(rowLabel) &&
          / (?:By|Name|Title|Date|Its|Signature)$/i.test(term)
        )
          continue;
        if (isShoutedLabel(term) && FORM_INSTRUCTION_LABEL.test(term)) continue;
        labels.push({ term, start: at, valueStart: f.index + f[0].length });
      }
    }
    // Length is a proxy for "this is a field sheet, not prose", and it is a
    // fact about the LAYOUT rather than about the document: the same cover
    // block is five short paragraphs when a table renders it and one long one
    // when the blank lines are stripped, and only the first was read. A RUN of
    // three or more label/value pairs is unmistakable however long it runs — a
    // sentence that happens to carry a colon has one. So the cap still decides
    // the one- and two-label case, where length is the only signal there is.
    const FIELD_BLOCK_MIN_LABELS = 3;
    if (
      ctx.text.trim().length <= FIELD_BLOCK_MAX_LENGTH ||
      labels.length >= FIELD_BLOCK_MIN_LABELS
    ) {
      // Only a paragraph that OPENS with a label is a cover block — a
      // sentence that happens to contain "Wire Instructions: …" mid-flow
      // is prose, not a field sheet.
      // A cover block routinely opens with the COMPANY or the plan NAME before
      // its first label — "Halbrook Robotics, Inc. Plan Year: February 1, 2026
      // …" — and requiring the label to open the paragraph missed every one of
      // those, so STRUCT-006 reported "Plan Year" as a term the plan forgot to
      // define, on the plan whose header defines it. The prefix must be a run
      // of CAPITALIZED tokens, tested case-sensitively, which is what keeps the
      // prose sentence this guard was written against ("… and the Wire
      // Instructions: …") out — its first lowercase word ends the run.
      if (labels.length > 0 && FIELD_BLOCK_PREFIX.test(ctx.text.slice(0, labels[0]!.start))) {
        for (let i = 0; i < labels.length; i++) {
          const value = ctx.text
            .slice(labels[i]!.valueStart, labels[i + 1]?.start ?? ctx.text.length)
            .trim();
          if (!value || OPERATIVE_VALUE.test(value)) continue;
          registerDefinition(definitions, {
            term: labels[i]!.term,
            definition: value,
            defined_at: {
              section_id: ctx.section.id,
              paragraph_id: ctx.paragraph.id,
              start: ctx.start,
              end: ctx.end,
            },
            used_at: [],
            form: "field-label",
          });
        }
      }
    }
  });

  // Pass 3: record every use of each term outside its definition.
  const caseVariantUse = new Set<string>();
  for (const entry of definitions.values()) {
    // Match the term as defined and its regular plural/singular — a term
    // defined in one number is routinely used in the other ("Confidential
    // Material" … "the Confidential Materials"; "Deliverables" … "each
    // Deliverable"), which is still a use, not a template leftover.
    // The article a definition QUOTES is not part of the term the body uses:
    // '"The Berth Agreement" means …' is used as "the Berth Agreement"
    // everywhere after, and the term went unmatched. The document was then
    // told BOTH that "The Berth Agreement" is never used and that "Berth
    // Agreement" is a term it forgot to define — two findings that contradict
    // each other, about one term.
    const bare = articleLess(entry.term);
    const variants = [
      entry.term,
      regularPlural(entry.term),
      regularSingular(entry.term),
      bare,
      bare ? regularPlural(bare) : undefined,
      bare ? regularSingular(bare) : undefined,
    ].filter((v): v is string => !!v && v !== entry.term);
    // Either apostrophe, wherever a term carries one. Word writes the curly
    // one and a pasted clause carries the straight one, so a document mixes
    // them routinely — and the two spellings are the same term. Matched
    // literally, a definition written "Sellers' Representative" against a body
    // that writes "Sellers’ Representative" recorded `used_at: []`, and the
    // definitions report says of that: "defined but never used", about a term
    // the document uses twice. Neither apostrophe is a regex metacharacter, so
    // this rewrite is safe after escaping.
    const alternatives = [entry.term, ...new Set(variants)]
      .map((v) => escapeRegExp(v).replace(/['’]/g, "['’]"))
      .join("|");
    const needle = new RegExp(`\\b(?:${alternatives})\\b`, "g");
    // A mention inside an INSTRUMENT'S NAME is held back until the end: it is
    // only a use if the document has no other. See INSTRUMENT_NAME_TAIL.
    const nameOnlyUses: DocPosition[] = [];
    forEachParagraph(tree, (ctx) => {
      // Skip the definition itself. For an express definition that is the
      // whole paragraph — a term repeated inside its own definition body
      // ("… but Confidential Information does not include …") is a
      // self-reference, not a use. A PARENTHETICAL is different: it defines
      // the term mid-sentence in the operative text, and the same paragraph
      // routinely goes on to use it ('any Statement of Work ("SOW") … the SOW
      // shall control'). Skipping that whole paragraph reported the term as
      // never used.
      const inDefiningParagraph =
        entry.form !== "parenthetical" && ctx.paragraph.id === entry.defined_at.paragraph_id;
      // The end of the sentence the definition marker sits in, in paragraph
      // coordinates. Falls back to the paragraph end when the definition is
      // the paragraph's last sentence, which is the previous behaviour.
      let definitionSentenceEnd = ctx.start + ctx.text.length;
      if (inDefiningParagraph) {
        const markerAt = entry.defined_at.start - ctx.start;
        const after = new RegExp(SENTENCE_END, "g");
        after.lastIndex = Math.max(0, markerAt);
        const end = after.exec(ctx.text);
        if (end) definitionSentenceEnd = ctx.start + end.index + end[0].length;
      }
      needle.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = needle.exec(ctx.text)) !== null) {
        const pos = posInParagraph(ctx, m.index, m.index + m[0].length);
        if (pos.start >= entry.defined_at.start && pos.end <= entry.defined_at.end) continue;
        // Inside the defining paragraph, only text BEFORE the definition
        // marker is operative use — an embedded definition ('… consummates a
        // Change of Control … "Change of Control" means a merger …') is used
        // by the clause that precedes it, while a repetition AFTER the marker
        // is the definition body talking about itself ("… but Confidential
        // Information does not include …").
        //
        // That self-reference ends with the DEFINITION'S OWN SENTENCE, not
        // with the paragraph. A drafter defines a term and then uses it three
        // times in the sentences that follow, in the same numbered clause:
        // '"Closing Working Capital" means current assets less current
        // liabilities. The Purchase Price assumes Closing Working Capital of
        // $3,100,000. If Closing Working Capital exceeds the Target …'. All
        // three uses were suppressed and the term was reported as one the
        // drafter defined and never used — on the clause that uses it most.
        if (
          inDefiningParagraph &&
          pos.end > entry.defined_at.start &&
          pos.start < definitionSentenceEnd
        )
          continue;
        // 🚨 AN INSTRUMENT'S NAME IS NOT A USE OF THE DEFINED TERM INSIDE IT.
        // A BAA defines "Business Associate" as a party and is titled
        // "Business Associate Agreement"; an OEM agreement defines "OEM" and
        // is headed "OEM AGREEMENT". `\b` sits happily inside the longer
        // name, so the title counted as the term's FIRST use and 32 documents
        // were told they use a party role before defining it — on the line
        // that names the document. `_helpers.ts` draws this same distinction
        // for CROSS-DEFTERM-002; the extractor never got it.
        //
        // Held back rather than dropped: if the title is the ONLY mention,
        // discarding it would report the term as defined and never used, which
        // is a different false finding. A DPA that defines "Processing" and
        // otherwise says only "Processing Agreement" is exactly that case.
        if (INSTRUMENT_NAME_TAIL.test(ctx.text.slice(m.index + m[0].length))) {
          nameOnlyUses.push(pos);
          continue;
        }
        // A CLAUSE'S HEADING IS NOT A USE. "5. Release Date." heads the clause
        // that defines "Release Date", and nothing else in an escrow agreement
        // says it. Pasted, that heading is a paragraph and counted as the
        // term's use; as a DOCX it is a heading, and the term was (rightly)
        // reported as defined and never used.
        if (m.index + m[0].length <= clauseHeadingEnd(ctx.text)) continue;
        entry.used_at.push(pos);
      }
    });
    if (entry.used_at.length === 0) entry.used_at.push(...nameOnlyUses);

    // A term the document uses only in the other case is USED — the defect is
    // the capitalization, and STRUCT-009 already reports exactly that. An
    // anti-bribery policy defines "Government official" and then says
    // "interact with a government official" a dozen times; the document was
    // told BOTH that the term is never used and that it is inconsistently
    // capitalized, which cannot both be true.
    if (entry.used_at.length === 0) {
      const loose = new RegExp(`\\b(?:${alternatives})\\b`, "gi");
      forEachParagraph(tree, (ctx) => {
        if (caseVariantUse.has(entry.term)) return;
        const inDefiningParagraph =
          entry.form !== "parenthetical" && ctx.paragraph.id === entry.defined_at.paragraph_id;
        loose.lastIndex = 0;
        let m: RegExpExecArray | null;
        while ((m = loose.exec(ctx.text)) !== null) {
          const pos = posInParagraph(ctx, m.index, m.index + m[0].length);
          // A PARENTHETICAL definition is carved out of the ordinary noun that
          // precedes it — "for the premises located at 100 Building Way (the
          // \"Premises\")", "the Meridian Grid project (the \"Project\")" — so a
          // lowercase occurrence before it is that noun, not a use of the
          // term. An express definition is different: a trust puts its
          // definitions section LAST, and "descendants" in Article 3 is a use
          // of the "Descendants" defined in Article 6. STRUCT-009 draws the
          // same line, for the same reason.
          if (entry.form === "parenthetical" && pos.start < entry.defined_at.end) continue;
          if (inDefiningParagraph && pos.end > entry.defined_at.start) continue;
          caseVariantUse.add(entry.term);
          break;
        }
      });
    }
  }

  // A field-label term is a fact-sheet entry — "Effective Date: January 1,
  // 2026" states its fact whether or not the body ever repeats the label, so
  // its non-reuse is not the template-leftover signal unused_terms exists to
  // report.
  // A double-alias definition ('"Protected Health Information" or "PHI" means
  // …') registers both names at the SAME defined-at span, and the document then
  // uses only one of them ("PHI"). A use of either alias satisfies both, so the
  // unused one is not a template leftover.
  const usedAliasSpans = new Set(
    [...definitions.values()]
      .filter((e) => e.used_at.length > 0)
      .map((e) => `${e.defined_at.start}:${e.defined_at.end}`),
  );
  const unused_terms = [...definitions.values()]
    .filter((e) => e.used_at.length === 0 && e.form !== "field-label")
    .filter((e) => !usedAliasSpans.has(`${e.defined_at.start}:${e.defined_at.end}`))
    .filter((e) => !caseVariantUse.has(e.term))
    .map((e) => e.term)
    .sort();

  // Pass 4: undefined Title-Case phrases.
  const definedNames = new Set([...definitions.keys()]);
  // A term defined WITH its article is the same term the body uses without
  // one, so the article-less form is defined too.
  for (const key of [...definedNames]) {
    const bare = articleLess(key);
    if (bare) definedNames.add(bare.toLowerCase());
  }
  const undefinedHits = new Map<string, DocPosition[]>();
  /**
   * Title-Case phrases the document SIGNS. A phrase introduced by a signature
   * label is a person, and it is a person everywhere else it appears too — the
   * preamble, the notary acknowledgment, the body — so the term is dropped
   * entirely rather than the signed occurrence alone.
   */
  const signedNames = new Set<string>();
  // A party to a CITED CASE is not a term the drafter forgot to define. An
  // appellate brief's table of authorities and argument name "Celotex Corp.",
  // "Sanderson Plumbing Prods.", and "Entek Int'l" several times each, and
  // every one was reported as an undefined Title-Case term. Like a signatory,
  // a case name is dropped wherever it appears: a brief cites the same case in
  // its table of authorities, its standard of review, and its argument.
  const caseNames = new Set<string>();
  /**
   * Phrases seen at least once as a CITY — followed by a comma and a state.
   * A place is a place everywhere else it appears too, so like a signatory
   * and a case name it is dropped wherever it is used.
   */
  const cityNames = new Set<string>();
  /** The candidate key a phrase is recorded under (a leading article dropped). */
  const canonicalOf = (phrase: string): string => {
    const w = phrase.split(/\s+/);
    return TITLE_CASE_LEADING_STOPWORDS.has(w[0]!) && w.length > 2 ? w.slice(1).join(" ") : phrase;
  };
  const caption = captionText(tree);
  // Every HEADING the document carries, styled or standalone. A phrase that
  // names a section of this document is a cross-reference to it, not a term
  // the drafter forgot to define: a set of discovery responses is headed
  // "GENERAL OBJECTIONS" and its answers say "subject to the General
  // Objections above", and that was reported as an undefined Title-Case term.
  // The same reasoning as the numbered-heading test below — a term whose
  // section is headed with it has been addressed by that section.
  const headings = new Set<string>();
  forEachSection(tree, (section) => {
    const heading = section.heading.trim();
    if (heading) headings.add(heading.toLowerCase());
  });
  forEachParagraph(tree, (ctx) => {
    const line = ctx.text.trim();
    if (line.length > 0 && line.length <= 80 && !/[.;:!?]$/.test(line) && isTitleCaseSegment(line))
      headings.add(line.toLowerCase());
    // A RUN-IN heading titles its section exactly as a standalone one does:
    // "4. Base Rent. Base Rent shall be $34.50 per rentable square foot ...".
    // Occurrences inside the heading segment were already discounted, but the
    // heading's own words were never registered AS a heading, so every use of
    // the term in the paragraph beneath it counted — and a lease letter of
    // intent was told it uses Base Rent, Commencement Date and Operating
    // Expenses without defining them, when each titles the section that
    // states it.
    for (const runIn of runInHeadingTitles(ctx.text)) headings.add(runIn.toLowerCase());
  });
  // A name the document confers in quotation marks — "the right to be
  // designated the "Official Coffee Sponsor"", "a program known as "Partner
  // Rewards"" — is introduced there exactly as a defined term is, and the
  // document may then use it unquoted ("announcing Sponsor as Official Coffee
  // Sponsor"). A sponsorship agreement's own title for its sponsor was
  // reported as a term it forgot to define.
  const designatedNames = new Set<string>();
  forEachParagraph(tree, (ctx) => {
    for (const m of ctx.text.matchAll(DESIGNATED_NAME))
      designatedNames.add(m[1]!.trim().toLowerCase());
  });
  // Names of natural persons who sign or appear before a notary — collected
  // from conformed-signature lines ("/s/ Nora Castellanos") and notarial
  // recitals ("personally appeared Nora Castellanos") — are people, not
  // defined terms, wherever else they appear.
  const personNames = new Set<string>();
  // Prefixes of full entity names — "Granite Peak Lenders LLC" yields
  // "Granite Peak" and "Granite Peak Lenders" — are the SHORT FORMS a
  // document uses after introducing the entity, not defined terms. Briefs
  // and letters shorten this way without any parenthetical definition.
  const entityPrefixes = new Set<string>();
  forEachParagraph(tree, (ctx) => {
    for (const re of [
      // A conformed signature with the printed name beneath it, after the
      // paste path has joined the two lines with a space: "/s/ Adaeze Chinelo
      // Oduya Adaeze Chinelo Oduya, Settlor and Trustee". The bounded capture
      // below stops at four words, so a THREE-word name doubled runs to six
      // and the halving that follows compared "adaeze chinelo" against "oduya
      // adaeze" and found no repetition — a trust reported its own settlor as
      // a Title-Case term the drafter forgot to define. Requiring the
      // repetition with a backreference reads the doubling directly and is
      // indifferent to how many words the name has.
      /\/s\/\s+([A-Z][\w'’-]+(?:\s+[A-Z][\w'’-]+){0,3})\s+\1(?![\w'’-])/g,
      /\/s\/\s+([A-Z][\w'’-]+(?:\s+[A-Z][\w'’-]+){0,3})/g,
      /\b(?:personally\s+appeared|I,)\s+([A-Z][\w'’-]+(?:\s+[A-Z][\w'’-]+){0,3})/g,
      // The signatory name printed on a "Name:" line of an execution block —
      // "Name: Eleanor Vance" — is a person, not a defined term.
      /\bName:\s+([A-Z][\w'’-]+(?:\s+[A-Z][\w'’-]+){0,3})/g,
      // The printed name beneath a signature blank — "________ Elena Marquez,
      // Incorporator" — is a signatory (a person), not a defined term. Two-plus
      // Title-Case words after the rule so a bare "Signature of X" label form
      // (single leading word before a lowercase connector) is not swept in.
      /_{6,}\s*([A-Z][\w'’-]+(?:\s+[A-Z][\w'’-]+){1,3})\b/g,
      // A person introduced by their relationship to the drafter — "my wife
      // Priya Raghunathan Halloran", "my son Emil Halloran", "my brother
      // Cormac Halloran" — is a natural person, and a will names its family
      // this way throughout. A will has no "parties" for the party extractor
      // to find, so every family member was reported as a Title-Case term
      // the will forgot to define. Collecting them here also covers the bare
      // list form ("my children: Ana Halloran, Emil Halloran, and Soren
      // Halloran"), because the set is matched against every later use.
      // A person named with their OFFICE in apposition — "Renata Kowalczyk,
      // Chief Executive Officer", "Ellis Danforth, Chief Financial Officer",
      // "Ruth Ellingham, Partner" — is a natural person. A franchise
      // disclosure document names its officers this way in Item 2 and nowhere
      // signs anything, so the signature-line and notarial sources found
      // nothing and every officer was reported as a Title-Case term the
      // document forgot to define. The office list is closed, so an ordinary
      // "Acme Holdings, Inc." or a defined term followed by a common noun is
      // not swept in.
      /\b([A-Z][\w'’-]+(?:\s+[A-Z][\w'’-]+){1,3}),\s+(?:the\s+)?(?:Chief\s+\w+\s+Officer|President|Vice\s+President|Executive\s+Vice\s+President|Senior\s+Vice\s+President|Treasurer|Secretary|General\s+Counsel|Managing\s+(?:Member|Partner|Director)|Partner|Principal|Director\s+of\s+[A-Z]\w+|Manager|Incorporator|Trustee|Executor|Notary\s+Public)\b/g,
      /\b(?:my|his|her|their|our)\s+(?:beloved\s+|late\s+|step-?|former\s+)?(?:wife|husband|spouse|partner|son|daughter|child|brother|sister|mother|father|grandson|granddaughter|grandchild|niece|nephew|cousin|uncle|aunt|executor|trustee|guardian)\s+([A-Z][\w'’-]+(?:\s+[A-Z][\w'’-]+){0,3})/g,
    ]) {
      re.lastIndex = 0;
      let pm: RegExpExecArray | null;
      while ((pm = re.exec(ctx.text)) !== null) {
        const captured = pm[1]!.toLowerCase();
        personNames.add(captured);
        // The paste path joins a block's lines with spaces, so a conformed
        // signature and the printed name beneath it arrive as one string:
        // "/s/ Priya Raghunathan Priya Raghunathan, Member and Manager". The
        // capture then holds the name TWICE, matches no later use of it, and
        // every use was reported as a Title-Case term the document forgot to
        // define — on a document that names her four times and where she
        // signs it.
        const halves = captured.split(/\s+/);
        if (halves.length % 2 === 0) {
          const half = halves.length / 2;
          const first = halves.slice(0, half).join(" ");
          if (first === halves.slice(half).join(" ")) personNames.add(first);
        }
      }
    }
    // The AMPERSAND is part of the name in a huge share of firms and title
    // companies — "Fernbank Title & Trust, LLC", "Grantham & Boyle LLP",
    // "Hollis & Parr LLP". Without it the run stopped at the first word and
    // the prefix was never registered, so "Fernbank Title" was reported as a
    // Title-Case term the contract forgot to define.
    const ENTITY_NAME =
      /\b([A-Z][\w'’-]+(?:\s+(?:&|and)\s+[A-Z][\w'’-]+|\s+[A-Z][\w'’-]+){1,4}),?\s+(LLC|Inc\.?|Corp\.?|Ltd\.?|L\.P\.|LLLP|LLP|PLLC|P\.?C\.?|P\.?A\.?|N\.A\.|GmbH)(?![\w])/g;
    ENTITY_NAME.lastIndex = 0;
    let em: RegExpExecArray | null;
    while ((em = ENTITY_NAME.exec(ctx.text)) !== null) {
      const words = em[1]!.toLowerCase().split(/\s+/);
      for (let k = 2; k <= words.length; k++) entityPrefixes.add(words.slice(0, k).join(" "));
      // Half of these suffixes are Title-Case words, not initialisms, so the
      // candidate phrase INCLUDES the suffix — "Meridian Optics Corp." yields
      // the candidate "Meridian Optics Corp", which no prefix of "Meridian
      // Optics" matches. The addressee of a cease-and-desist letter was
      // reported as a Title-Case term the letter forgot to define.
      // Only the Title-Case suffixes; TITLE_CASE_PHRASE never reaches an
      // all-caps one, so "Acme Holdings LLC" needs nothing here.
      if (/^[A-Z][a-z]/.test(em[2]!)) {
        entityPrefixes.add(`${words.join(" ")} ${em[2]!.replace(/\.$/, "").toLowerCase()}`);
      }
    }
  });
  forEachParagraph(tree, (ctx) => {
    // A run-in heading ("4. Mutual Release by Meridian. Upon receipt …")
    // capitalizes its words as heading STYLE, not defined-term usage;
    // occurrences inside the heading segment are not uses of a term.
    const headingEnd = runInHeadingEnd(ctx.text);
    // A standalone heading LINE — a short, Title-Case, unpunctuated
    // paragraph ("Risks Related to Our Lending Business") — is heading
    // style throughout; none of its phrases are defined-term uses.
    const trimmed = ctx.text.trim();
    // Hoisted out of the match loop below. Both are facts about the PARAGRAPH,
    // and computing them per match — `.trim()` copies the whole string, and the
    // citation test scans it — is O(n) per match, which is quadratic on a
    // paragraph carrying thousands of Title-Case phrases. A contract pasted with
    // no blank lines is one paragraph.
    const citesFederalCode = /\b\d+\s*(?:U\.S\.C\.|C\.F\.R\.)/.test(ctx.text);
    // The composition test builds a pattern FROM the phrase, so it cannot be
    // hoisted — but the same phrase recurs, and the answer does not change
    // within a paragraph. Memoized, it is paid once per DISTINCT phrase.
    const compositionCache = new Map<string, boolean>();
    const definedByComposition = (phrase: string): boolean => {
      const cached = compositionCache.get(phrase);
      if (cached !== undefined) return cached;
      const answer = new RegExp(
        `\\b(?:the\\s+)?${phrase.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\s+(?:(?:shall|will|must)\\s+)?(?:consists?\\s+of|comprises?|are\\s+comprised\\s+of|is\\s+comprised\\s+of)\\b`,
        "i",
      ).test(ctx.text);
      compositionCache.set(phrase, answer);
      return answer;
    };
    // A NUMBERED standalone heading ("4. Due Diligence Materials.") is the
    // same construct, and drafters end it with a period as often as not. The
    // section number is what distinguishes it from a Title-Case sentence, so
    // the terminal period is forgiven only when one is present: a commercial
    // purchase agreement was told "Due Diligence Materials" was a term it
    // forgot to define, on a document whose section 4 is headed with it.
    const numbered = /^\d+(?:\.\d+)*\.?\s+(.+?)\.?$/.exec(trimmed);
    const headingLine = numbered ? numbered[1]! : trimmed;
    if (
      headingLine.length > 0 &&
      headingLine.length <= 80 &&
      !/[.;:!?]$/.test(headingLine) &&
      isTitleCaseSegment(headingLine)
    ) {
      return;
    }
    TITLE_CASE_PHRASE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = TITLE_CASE_PHRASE.exec(ctx.text)) !== null) {
      const phrase = m[1]!;
      if (m.index < headingEnd) continue;
      // A candidate whose final word is immediately followed by ":" has bled
      // across a field boundary in a signature or cover block — ingest joins
      // "Name: Eleanor Vance" and "Title: Chief Executive Officer" into one
      // paragraph, so the phrase "Eleanor Vance Title" swept up the next label.
      // The trailing ":" marks a label, not a defined-term use — and so does a
      // trailing "|", because a signature block laid out as a TABLE flattens to
      // "Title | Chief Executive Officer" (`src/ingest/docx.ts`). The pipe is
      // the cell boundary doing exactly the job the colon does here.
      if (ctx.text[m.index + m[0].length] === ":") continue;
      if (
        /^\s*\|/.test(ctx.text.slice(m.index + m[0].length, m.index + m[0].length + GUARD_WINDOW))
      )
        continue;
      // "in this Annual Report on Form 10-K" — a "this"-prefixed phrase is
      // the document referring to ITSELF (or to a companion instrument it
      // just named), not an undefined term.
      if (/\bthis\s+$/i.test(ctx.text.slice(Math.max(0, m.index - 8), m.index))) continue;
      // The document's caption is its NAME; a phrase inside the caption line
      // or inside an echo of it ("This Confidential Settlement Agreement and
      // Mutual Release (this 'Agreement') …") is title vocabulary.
      if (caption && insideOccurrenceOf(ctx.text, caption, m.index, phrase.length)) continue;
      // A phrase that sits inside the CAPTION is the document's own name
      // wherever else it appears, not only on the caption line. Compared case
      // -insensitively because a caption is routinely set in capitals: a HIPAA
      // form headed "ACKNOWLEDGMENT OF RECEIPT OF NOTICE OF PRIVACY PRACTICES"
      // was told that "Privacy Practices" — a fragment of its own title, which
      // the Title-Case run cuts at the lowercase "of" — was a term it forgot
      // to define.
      if (caption && caption.toLowerCase().includes(phrase.toLowerCase())) continue;
      // A phrase soon followed by a defining parenthetical is the SUBJECT
      // that parenthetical names — "This Employee Handbook (this
      // 'Handbook') …" defined the whole phrase as "Handbook"; its words are
      // not a separate undefined term.
      if (
        new RegExp(
          String.raw`^[^().;]{0,40}\(\s*(?:(?:the|this|each|an?|collectively|together|individually|${DEFINITION_LEAD_WORD}),?\s+){0,6}["“'‘’]`,
        ).test(ctx.text.slice(m.index + phrase.length, m.index + phrase.length + 100))
      ) {
        continue;
      }
      // A candidate whose first word is immediately preceded by a hyphen is the
      // tail of a hyphenated compound, not a standalone term: "Software-as-a-
      // Service Terms of Service" yielded the phantom term "Service Terms".
      if (ctx.text[m.index - 1] === "-") continue;
      // Likewise the tail of an and-joined Title-Case name: "Securities and
      // Exchange Commission" splits at the lowercase "and", yielding the
      // phantom term "Exchange Commission".
      if (/[A-Z][a-z]+\s+and\s+$/.test(ctx.text.slice(Math.max(0, m.index - 24), m.index)))
        continue;
      const phraseLower = phrase.toLowerCase();
      if (definedNames.has(phraseLower)) continue;
      if (designatedNames.has(phraseLower)) continue;
      // A named institution or legal term of art is a proper noun, not a term
      // the document left undefined. Test the article-stripped form too, since a
      // sentence-initial "The Federal Reserve" is canonicalized to "Federal
      // Reserve" downstream but reaches this check with the article still on.
      const wknWords = phrase.split(/\s+/);
      const wknCanonical =
        wknWords.length > 2 && TITLE_CASE_LEADING_STOPWORDS.has(wknWords[0]!)
          ? wknWords.slice(1).join(" ").toLowerCase()
          : phraseLower;
      if (WELL_KNOWN_ENTITIES.has(phraseLower) || WELL_KNOWN_ENTITIES.has(wknCanonical)) continue;
      // A SINGULAR use of a defined PLURAL term — "each Licensed Patent" where
      // "Licensed Patents" is the defined term — is that term's use, not a new
      // undefined one. (The mirror, a plural use of a defined singular, is
      // handled by isCompoundOfDefined further down.) The bare "+s"/"+es"
      // forms are kept for a final word already ending in "s" ("Asset Class" →
      // "Asset Classes"); regularPlural adds the "y" → "ies" case ("Licensed
      // Facility" → "Licensed Facilities") that neither bare form produces.
      const definedAsPlural = regularPlural(phraseLower);
      if (
        definedNames.has(`${phraseLower}s`) ||
        definedNames.has(`${phraseLower}es`) ||
        (definedAsPlural !== null && definedNames.has(definedAsPlural))
      ) {
        continue;
      }
      // TITLE_CASE_PHRASE cannot cross an all-caps word, so a candidate is
      // often a truncation of a longer defined term — "Contractor Background"
      // cut from the defined "Contractor Background IP". A word-boundary
      // prefix of a defined term is that term's use, not a new undefined one.
      let prefixOfDefined = false;
      for (const name of definedNames) {
        if (name.startsWith(`${phraseLower} `)) {
          prefixOfDefined = true;
          break;
        }
      }
      if (prefixOfDefined) continue;
      // A phrase composed entirely of defined terms is a compound USE of
      // those terms, not a new undefined one: "Process Personal Data" where
      // "Process" and "Personal Data" are both defined (GDPR vocabulary
      // imported by reference) is the two defined terms in sequence.
      if (isCompoundOfDefined(phraseLower, definedNames)) continue;
      if (COMMON_WORDS.has(phrase)) continue;
      if (PLACE_NAMES.has(phrase)) continue;
      if (TIME_ZONE_NAMES.has(phrase)) continue;
      if (STATUTE_NAMES.has(phrase)) continue;
      // A Title-Case phrase ending in "Act", "Code", or "Law" is a statute's
      // title or a body of law ("Bank Secrecy Act", "Utah Code", "Delaware
      // General Corporation Law", "Governing Law", "Applicable Law") — the
      // law's name, not a term the document defines. A phrase the document
      // genuinely defines this way ("Data Protection Law means …") is already
      // excluded as a defined term; only the undefined law reference remains.
      if (/\s(?:Act|Code|Law)$/.test(phrase)) continue;
      // The same statute title, when it runs past the five-word cap
      // TITLE_CASE_PHRASE imposes: "New York Limited Liability Company Law"
      // captures as "New York Limited Liability Company", and the suffix test
      // above cannot see the word that makes it a law. Look at what follows.
      // The statute noun can sit a couple of words further on: "Age
      // Discrimination in Employment Act" captures as "Age Discrimination",
      // because the Title-Case run stops at the lowercase "in". Every OWBPA
      // release names that Act, and every one reported the fragment as a term
      // it forgot to define.
      if (
        /^[^.;]{0,40}?\b(?:Act|Code|Law)\b/.test(
          ctx.text.slice(m.index + phrase.length, m.index + phrase.length + GUARD_WINDOW),
        )
      )
        continue;
      // The statute's name can also FOLLOW the noun: "Code of Civil
      // Procedure", "Rules of Civil Procedure", "Laws of New York". Every
      // California filing cites the first of those, and "Civil Procedure" was
      // reported as a term the filing forgot to define.
      if (
        /\b(?:Code|Rules?|Laws?|Acts?|Statutes?|Regulations?)\s+of\s+$/i.test(
          ctx.text.slice(Math.max(0, m.index - 24), m.index),
        )
      )
        continue;
      // A VESSEL, aircraft, or hull NAME — "the M/V Bayou Sentinel", "the S/S
      // United States" — is a proper noun the document names, not a term it
      // defines. The prefix is the whole signal.
      if (
        /\b(?:M\/V|MV|S\/S|SS|M\/T|MT|F\/V|FV|R\/V|USNS|USCGC|USS|HMS)\s*$/i.test(
          ctx.text.slice(Math.max(0, m.index - 8), m.index),
        )
      )
        continue;
      // A Title-Case fragment that is part of a COMPOUND INSTRUMENT NAME:
      // "the Vessel Refit AND SERVICES AGREEMENT" captures as "Vessel Refit",
      // because the Title-Case run stops at the lowercase "and". The document
      // is naming another agreement, not defining a term. Same reasoning as
      // the `Act` / `Code` / `Law` lookahead above, for the instrument nouns.
      if (
        /^\s+(?:and|&|of|for|to)\s+(?:[A-Z][\w-]*\s+){0,3}(?:Agreement|Contract|Lease|Deed|Indenture|Note|Plan|Policy|Charter|Bylaws|Rules)\b/.test(
          ctx.text.slice(m.index + phrase.length, m.index + phrase.length + GUARD_WINDOW),
        )
      )
        continue;
      // A candidate immediately followed by an ALL-CAPS ACRONYM is the front
      // half of a longer term: "Joint Foreground IP" captures as "Joint
      // Foreground", because the Title-Case run needs a lowercase tail on
      // every word and "IP" has none. The document defines "Foreground IP",
      // not "Joint Foreground".
      if (
        /^\s+[A-Z]{2,6}\b/.test(
          ctx.text.slice(m.index + phrase.length, m.index + phrase.length + GUARD_WINDOW),
        )
      )
        continue;
      // The NAME OF ANOTHER INSTRUMENT the document references — "the
      // Investors' Rights Agreement", "the Voting Agreement", "the Restated
      // Certificate". A document that names another agreement is not defining
      // a term, and whether that instrument is attached is STRUCT-018's
      // question, not this one's.
      if (
        /\s(?:Agreement|Certificate|Indenture|Debenture|Mortgage|Guaranty|Guarantee|Charter|Bylaws|By-laws|Judgment|Decree|Stipulation)$/.test(
          phrase,
        )
      )
        continue;
      // The NAME OF A RULE SET — "the Commercial Arbitration Rules", "the
      // Construction Industry Mediation Procedures". A body's published rules
      // are an external authority, like a statute, and a document that invokes
      // them does not define them.
      if (/\b(?:Rules|Procedures|Regulations|Guidelines)$/.test(phrase)) continue;
      // A candidate whose LAST word is a RELATIONAL PARTICIPLE is the front
      // half of a phrase the Title-Case run cut at a lowercase connector:
      // "Risks Related to Our Business and Industry" arrives as "Risks
      // Related", because the run stops at "to". No document defines a term
      // ending in one of these — they are all prepositional heads waiting for
      // an object.
      if (
        /\s(?:Related|Relating|Regarding|Concerning|Pertaining|Arising|Attributable|Associated|Connected|Applicable|Subject)$/.test(
          phrase,
        )
      )
        continue;
      if (headings.has(phraseLower)) continue;
      // The article belongs to the SENTENCE, not to the heading. "The Escrow
      // Agent is Fernbank Title & Trust, LLC" sits under a section headed
      // "4. ESCROW AGENT.", and the term is canonicalized to "Escrow Agent"
      // further down — but the heading test ran against "the escrow agent"
      // and missed, so the section's own title was reported as a term the
      // contract forgot to define.
      const bareForHeading = articleLess(phraseLower);
      if (bareForHeading && headings.has(bareForHeading)) continue;
      // A person named after a PERSON FIELD label — "Author: Dana Okwuosa",
      // "Recipients: Peter Vance", "cc: Renata Silva", "Custodian: Marcus
      // Bell". A privilege log is a table of exactly these, and every name in
      // one was reported as a Title-Case term the log forgot to define. The
      // labels are mid-paragraph, so the cover-block test above cannot see
      // them.
      if (
        /\b(?:Author|Authors|Recipient|Recipients|From|To|Cc|Bcc|Custodian|Custodians|Attendees|Present|Signator(?:y|ies)|Witness|Notary|Preparer|Reviewer|Interviewer|Deponent)s?\s*:\s*$/i.test(
          ctx.text.slice(Math.max(0, m.index - 16), m.index),
        )
      )
        continue;
      // A named PUBLIC BODY: a state or country name followed by the office or
      // agency it belongs to — "Illinois Attorney General", "Nevada Governor",
      // "Oregon Health Authority". A term a contract defines does not begin
      // with the name of a state.
      // A phrase ending in an ORGANIZATION noun is an organization's NAME —
      // "Cascade Valley Hospital", "Fairhaven Trust Company", "Commercial
      // Lending Group". A contract's defined terms do not end that way; the
      // single-word "Company" and "Trust", which do, never reach this
      // multi-word candidate list.
      if (
        /\s(?:Hospital|Clinic|University|College|Institute|Foundation|Association|Bank|Laborator(?:y|ies)|Company|Corporation|Group|Partners|Ventures|Holdings|Systems)$/.test(
          phrase,
        )
      )
        continue;
      const leadWord = phrase.split(/\s+/)[0]!;
      if (PLACE_NAMES.has(leadWord) || US_STATE_NAMES.has(leadWord)) continue;
      // The same test for the MULTI-WORD place names. A phrase whose lead word
      // is a state ("Ohio Public Records Act") has always been skipped, but
      // `PLACE_NAMES` holds "United States" and "New York" as two words, so
      // only their lead word — "United", "New" — was ever compared, and it
      // matches nothing. A university licence reciting the retained rights of
      // the "United States Government" was told it is a term the licence
      // forgot to define. Every sovereign, agency, and court name in a
      // document is built this way.
      if ([...PLACE_NAMES].some((place) => place.includes(" ") && phrase.startsWith(`${place} `)))
        continue;
      // A candidate followed by a comma and a STATE is a city. "the operations
      // center in Fargo, North Dakota, the co-location facility in Sioux
      // Falls, South Dakota" — a continuity plan names both, and "Sioux Falls"
      // was reported as a term the plan forgot to define. The single-word
      // cities never reach here (the phrase test needs two words); it is the
      // two-word ones that do, and the state after the comma is what says so.
      const afterPhrase = ctx.text.slice(
        m.index + phrase.length,
        m.index + phrase.length + GUARD_WINDOW,
      );
      const cityState = /^\s*,\s*([A-Z][a-z]+(?:\s+[A-Z][a-z]+)?)\b/.exec(afterPhrase);
      if (cityState && (US_STATE_NAMES.has(cityState[1]!) || PLACE_NAMES.has(cityState[1]!))) {
        // Recorded, not merely skipped. A plan names its alternate site once
        // in full — "the co-location facility in Sioux Falls, South Dakota" —
        // and twice more bare, so skipping only the qualified occurrence left
        // the other two to clear the two-occurrence floor on their own.
        cityNames.add(canonicalOf(phrase));
        continue;
      }
      if (OFFICER_TITLES.test(phrase)) continue;
      // A phrase introduced by an HONORIFIC is a person: "Dr. Ingrid
      // Vasconcelos-Amaru", "Hon. Marisol Aguirre-Vance", "Prof. Emil
      // Halloran". A research consent form names its principal investigator
      // that way twice — in the header block and in the contact section — and
      // the investigator was reported as a term the form forgot to define.
      if (
        /\b(?:Dr|Mr|Mrs|Ms|Mx|Prof(?:essor)?|Hon|Rev|Sir|Dame|Fr|Sr|Capt|Col|Gen|Lt|Sgt|Rabbi|Pastor|Judge|Justice)\.?\s+$/.test(
          ctx.text.slice(Math.max(0, m.index - 12), m.index),
        )
      )
        continue;
      // A phrase HEADED BY AN ACRONYM. TITLE_CASE_PHRASE cannot include an
      // all-caps word, so a capture that begins immediately after one is the
      // tail of a longer phrase, and reporting it names a term the document
      // never wrote: an AI policy that maintains an "AI Tool Register" was
      // told it uses "Tool Register" without defining it. This started as a
      // list of OFFICE abbreviations — "VP Information Security", "CISO
      // Operations", where a security questionnaire reported "Information
      // Security", the job of the person who signed it — but the shape is
      // general, and every domain has its own acronyms: "IT Service Desk",
      // "HR Business Partner", "FDA Advisory Committee".
      //
      // The all-caps drafting connectives are excluded: those genuinely do
      // precede an unrelated Title-Case phrase ("WHEREAS Buyer Parent has
      // ..."), so the capture after them is not a truncation.
      // A single capital letter is a SERIES or EXHIBIT designator and heads a
      // phrase the same way an acronym does: "Series B Preferred Stock",
      // "Exhibit C Specifications", "Class A Common Stock". `[A-Z][a-z]+`
      // needs a lower-case letter after the capital, so the run breaks at the
      // designator and a plan of dissolution was told it uses a term
      // "Preferred Stock" it never defined — on the sentence that names the
      // Series A and Series B preferences.
      const acronymBefore = /\b([A-Z][A-Z0-9]{0,5})\s$/.exec(
        ctx.text.slice(Math.max(0, m.index - 8), m.index),
      );
      // "A" and "I" are single-capital ENGLISH WORDS, not designators: "A
      // Program Rule may be amended" opens with the article, and reading it as
      // a designator suppressed a term the document really does leave
      // undefined.
      if (
        acronymBefore &&
        !ALL_CAPS_CONNECTIVES.has(acronymBefore[1]!) &&
        !["A", "I"].includes(acronymBefore[1]!)
      )
        continue;
      // The VALUE of a cover-block field — "Requesting organisation: Thornbury
      // Federal Credit Union" — is a fact the document states, not a term it
      // defines. Recognized only on a short paragraph that OPENS with the
      // label, which is what a cover block is; a sentence that happens to
      // carry a colon mid-flow is prose.
      // The pipe again: the VALUE of a cover-block field is a fact the document
      // states in either layout, and a table row states it with a cell boundary.
      const fieldValue = /^\s*[A-Z][A-Za-z]*(?:\s+[A-Za-z]+){0,4}\s*(?::|\|)\s*/.exec(ctx.text);
      if (
        fieldValue &&
        trimmed.length <= FIELD_BLOCK_MAX_LENGTH &&
        m.index === fieldValue[0].length
      )
        continue;
      // A phrase immediately followed by a corporate suffix (", Inc.",
      // " LLC") is an entity NAME, not a defined term — same reasoning as
      // the street-address guard, keyed on the unambiguous suffix.
      // The list covers the non-US forms too: a European controller is named
      // "Halewood Data Systems B.V." in the notice that names it, and every
      // use of the name was reported as a Title-Case term the document forgot
      // to define.
      if (
        // The periods are OPTIONAL. A professional corporation writes itself
        // "Ridgeway Valley Pediatric Associates, PC" as often as "P.C.", and
        // the dotted spellings alone missed every medical, legal, and
        // accounting practice that drops them.
        /^,?\s*(?:Inc|L\.?L\.?C|Ltd|Corp|Co|N\.?A|P\.?C|P\.?A|GmbH|S\.?A|B\.?V|N\.?V|A\.?G|PLC|LLLP|LLP|PLLC|L\.?P|S\.p\.A|Pty|Pte|SARL)\b/.test(
          ctx.text.slice(m.index + phrase.length, m.index + phrase.length + 12),
        )
      )
        continue;
      // A street address ("88 Dockside Avenue") is a proper noun, never a
      // contractual defined term — same reasoning as PLACE_NAMES, keyed on
      // the unambiguous street-suffix last word. Likewise a named county or
      // parish ("Pierce County") in a legal description or venue recital.
      if (
        /\s(?:Avenue|Street|Road|Boulevard|Drive|Lane|Parkway|Highway|Way|Place|Court|Terrace|Circle|Plaza|Square|Trail|Row|Turnpike|Crossing|County|Parish|Borough)$/.test(
          phrase,
        )
      )
        continue;
      // "Last Will" is the front half of the document's own title, split at
      // the lowercase "and" in "my Last Will and Testament". The title is not
      // a term the instrument defines — it is what the instrument IS.
      if (
        /^\s*and\s+Testament\b/.test(
          ctx.text.slice(m.index + phrase.length, m.index + phrase.length + GUARD_WINDOW),
        )
      )
        continue;
      // An ordinal instrument name ("First Amendment", "Second Addendum") is
      // the TITLE of a companion document, not a term this one defines.
      if (
        /^(?:First|Second|Third|Fourth|Fifth|Sixth|Seventh|Eighth|Ninth|Tenth)\s+(?:Amendment|Addendum|Modification|Restatement|Supplement)$/.test(
          phrase,
        )
      )
        continue;
      // A numbered-instrument fragment: "Change Order No. 3" captures as
      // "Change Order No" (the abbreviation's word survives, its period and
      // number don't). The fragment is part of a document NUMBER, not a term.
      //
      // The number is as often alphanumeric as bare: a policy, a claim, a
      // docket, and a purchase order all carry a prefixed identifier
      // ("Policy No. CGL-4471982", "Claim No. MC-2026-118447"), and the
      // digits-only test read those as an undefined "Policy No". A short
      // letter run is admitted before the digits, which still requires a
      // digit and so cannot swallow a sentence continuing after the
      // abbreviation ("No. The parties …", "No. Section 5 applies").
      if (
        /\sNo$/.test(phrase) &&
        /^\.\s*(?:\d|[A-Za-z]{1,6}[-\u2011\u2013]?\d)/.test(
          ctx.text.slice(m.index + phrase.length, m.index + phrase.length + GUARD_WINDOW),
        )
      )
        continue;
      if (personNames.has(phraseLower)) continue;
      // A name carrying the lawyer's post-nominal ("Marcus Field, Esq.") is a
      // natural person. A privilege log, a certificate of service, and a
      // signature block all name people who are not parties, so the party
      // extractor's `personNames` never sees them, and each name used twice
      // was reported as a Title-Case term the document forgot to define.
      if (/^,?\s*Esq\b/.test(ctx.text.slice(m.index + phrase.length, m.index + phrase.length + 8)))
        continue;
      // A citation to an issued authority — "Federal Rule of Civil Procedure
      // 26(c)", "Local Rule 7.1", "Revenue Procedure 93-27", "Treasury
      // Regulation § 1.704-1", "Revenue Ruling 99-5" — names the authority,
      // not a term this document defines. Same reasoning as the
      // `Act`/`Code`/`Law` suffix above, but these nouns need the citation
      // shape to follow them, because a document may genuinely define a
      // "Program Rule" or a "Special Procedure".
      if (
        /\s(?:Rules?|Procedures?|Regulations?|Ruling|Bulletin|Notice|Circular)$/.test(phrase) &&
        /^\s*(?:of\s+[A-Z]|§|\d)/.test(
          ctx.text.slice(m.index + phrase.length, m.index + phrase.length + GUARD_WINDOW),
        )
      )
        continue;
      // The MIRROR of the same citation shape: the authority's name continues
      // AFTER an "of", and the lowercase "of" ends the Title-Case run, so the
      // tail arrives as its own candidate. "Ohio Rules of Professional
      // Conduct" yields "Ohio Rules" (caught above) and then "Professional
      // Conduct" — which every engagement letter, ethics policy, and
      // conflicts waiver cites repeatedly, and each was reported as a
      // Title-Case term the document forgot to define. Gated on the authority
      // noun immediately before the "of", so an ordinary "Schedule of Base
      // Rent Adjustments" or "Statement of Base Services" still flags.
      // "Procedures of" is deliberately NOT here: unlike Rules/Regulations/
      // Canons it names an internal process at least as often as an
      // authority, and the sibling guard above already excludes it whenever
      // the citation shape actually follows.
      // An ORGANIZATIONAL UNIT continues the same way — "Office of Technology
      // Transfer", "Department of Homeland Security", "Bureau of Land
      // Management" — and yields the tail as its own candidate. A university
      // licence signed by its "Office of Technology Transfer" was told it uses
      // a term "Technology Transfer" without defining it. These nouns name a
      // body, never a document, so unlike "Statement of" / "Schedule of" the
      // tail is part of a proper NAME rather than a title the drafter left
      // undefined.
      if (
        /\b(?:Rules?|Regulations?|Canons?|Office|Bureau|Ministry|Secretariat|Chamber|Institute|Academy|Council|Commission|Board|Department|Agency|Division|Directorate)\s+of\s+$/.test(
          ctx.text.slice(Math.max(0, m.index - GUARD_WINDOW), m.index),
        )
      )
        continue;
      // A REGULATORY INSTRUMENT named by the regulation that creates it — a
      // Suspicious Activity Report, a Currency Transaction Report, a
      // Certificate of Dissolution. The document does not define it because
      // the Code of Federal Regulations already has, and an AML policy that
      // files one "as 31 C.F.R. 1020.320 requires" was told it uses a term it
      // never defined. Keyed on the instrument noun AND a federal citation in
      // the same sentence, so an ordinary "Annual Report" is untouched.
      if (
        /\b(?:Report|Return|Form|Statement|Certificate|Registration|Notice)s?$/.test(phrase) &&
        citesFederalCode
      )
        continue;
      // A phrase followed by an IDENTIFYING NUMBER names a specific instrument,
      // not a term: "Purchase Orders 44117, 44219, and 44320", "Invoice 8842",
      // "Work Order 51". The Title-Case run stops at the digits, so the noun
      // arrives on its own and a set of discovery requests was told it uses a
      // term "Purchase Orders" it never defined — on the sentence that
      // identifies exactly which orders it means.
      //
      // Three digits or more, so an ordinal section reference is untouched and
      // a two-word phrase followed by a year is not swept in.
      if (
        /^\s*(?:Nos?\.\s*)?\d{3,}\b/.test(
          ctx.text.slice(m.index + phrase.length, m.index + phrase.length + GUARD_WINDOW),
        )
      )
        continue;
      // A term the document defines by its COMPOSITION, outside a Definitions
      // section: "The Contract Documents consist of the prime contract between
      // Contractor and Owner, the drawings and specifications listed in
      // Exhibit B, and all addenda and change orders." That sentence is the
      // definition — a subcontract puts it in its scope-of-work article, where
      // the unquoted `DEFINITION_BARE` matcher deliberately does not run, and
      // the term was reported as one the subcontract forgot to define.
      //
      // "consist of" and "comprise" are unmistakably definitional, which is
      // what makes it safe to read them anywhere; "means" is not read here for
      // the same reason `DEFINITION_BARE` stays section-scoped.
      if (definedByComposition(phrase)) continue;
      // The same unit, named after the PERSON WHO LEADS IT, where the leading
      // noun is lower-case and so is not itself part of the Title-Case run:
      // "the head of Corporate Communications", "the director of Human
      // Resources". A continuity plan that routes every public statement
      // through "the head of Corporate Communications" was told it uses a term
      // "Corporate Communications" without defining it.
      if (
        /\b(?:head|director|chair|chief|manager|lead|supervisor|administrator|superintendent|dean|president|secretary|treasurer|controller)\s+of\s+$/i.test(
          ctx.text.slice(Math.max(0, m.index - 30), m.index),
        )
      )
        continue;
      // A judicial district or division is a place inside a court's name — "the
      // United States District Court for the Northern District of Illinois" —
      // and every settlement, pleading, and forum clause names one. The
      // Title-Case run stops at the lowercase "of", so "Northern District"
      // arrived as its own candidate and was reported as a term the document
      // forgot to define.
      if (
        /\b(?:District|Circuit|Division|Department)$/.test(phrase) &&
        /^\s*of\s+[A-Z]/.test(
          ctx.text.slice(m.index + phrase.length, m.index + phrase.length + GUARD_WINDOW),
        )
      )
        continue;
      if (entityPrefixes.has(phraseLower)) continue;
      // The title of an attachment, on its label line — "Schedule A — Trust
      // Property", "Exhibit B – Form of Note". That is the attachment's NAME,
      // not a use of a defined term, and the standalone-heading test above
      // only catches it while the label has a paragraph to itself. A trust
      // pasted out of a PDF, where the schedule label runs on into the notary
      // block, was told "Trust Property" was a term it forgot to define.
      if (
        /\b(?:Exhibit|Schedule|Appendix|Annexure|Annex|Attachment)\s+[A-Z0-9][\w.-]*\s*[—–-]\s*$/.test(
          ctx.text.slice(Math.max(0, m.index - 40), m.index),
        )
      )
        continue;
      // A phrase introduced with a residence or origin ("Diego Castellanos,
      // residing at 9 Elm Row", "Lucia Ferrante, of Burlington") is a natural
      // person, not a defined term.
      if (
        /^,\s+(?:residing|of\s+[A-Z]|whose\s+address)/.test(
          ctx.text.slice(m.index + phrase.length, m.index + phrase.length + 24),
        )
      )
        continue;
      if (TITLE_CASE_LEADING_STOPWORDS.has(phrase)) continue;
      // Only strip sentence-initial-stopword patterns from the candidate
      // list when the phrase is short (2 words). Longer phrases like
      // "The Special Reserve Fund" or "The Annual Operating Plan" are
      // ordinary capitalized noun phrases worth flagging when undefined.
      const words = phrase.split(/\s+/);
      if (words.length === 2 && TITLE_CASE_LEADING_STOPWORDS.has(words[0]!)) continue;
      // A sentence-initial article fused onto a DEFINED term is that term's
      // use: "The Escrow Agent shall release …" is the defined "Escrow
      // Agent", not an undefined "The Escrow Agent". The remainder is tested
      // the same way a non-stopword phrase is (see the isCompoundOfDefined
      // check above), so a plural of a defined singular counts too — "All
      // Licensed Products" is the defined "Licensed Product" in the plural,
      // not an undefined term. A stopword-led phrase whose remainder is NOT
      // defined ("The Special Reserve Fund") still flags.
      if (
        TITLE_CASE_LEADING_STOPWORDS.has(words[0]!) &&
        isCompoundOfDefined(words.slice(1).join(" ").toLowerCase(), definedNames)
      ) {
        continue;
      }
      // Normalize a sentence-initial article off the candidate: "The
      // Contract Sum will be increased …" and "increased the Contract Sum"
      // are occurrences of ONE term, and reporting "Contract Sum" and "The
      // Contract Sum" side by side is the same term twice.
      // A signature block names its signatory two or three times — "By: /s/
      // Ignatius Mbeki" over "Name: Ignatius Mbeki" — and that is a person
      // signing, not a term the drafter forgot to define. Nine specimens
      // reported their own signatories as undefined Title-Case terms, and the
      // shape of a personal name is not distinguishable from the shape of a
      // defined term ("Marisol Thibodeaux", "Base Rent") — but the CONTEXT is:
      // a defined term is never introduced by a signature label.
      //
      // A phrase the document SIGNS is a person, wherever else it appears: a
      // trust names its settlor in the preamble, again under the conformed
      // signature, and once more in the notary acknowledgment, and none of
      // those three is a term the drafter forgot to define. So the whole term
      // is dropped, not just the signed occurrence.
      if (SIGNATURE_LABEL_BEFORE.test(ctx.text.slice(Math.max(0, m.index - 24), m.index))) {
        signedNames.add(canonicalOf(phrase));
        continue;
      }
      // A spelled-out amount is a number, not a term. Dropped wherever it
      // appears, like a signatory: a contract states the same figure in the
      // fee clause, the cap, and the schedule.
      if (SPELLED_AMOUNT_TERM.test(phrase.trim())) {
        caseNames.add(canonicalOf(phrase));
        continue;
      }
      // A COURT is an institution the document names, not a term it defines.
      // A cert petition describing a circuit split writes "the Second, Third,
      // Sixth, and Tenth Circuits" in every section that discusses it, and
      // "Tenth Circuits" was reported as a term the petition forgot to define.
      if (COURT_NAME_TERM.test(phrase)) {
        caseNames.add(canonicalOf(phrase));
        continue;
      }
      // A REGULATION CLAUSE is cited by number and name — "FAR clause 52.225-5,
      // Trade Agreements", "GSAR clause 552.238-81, Price Reductions", "in
      // accordance with FAR 8.405-3". The name is the regulation's, not a term
      // the drafter forgot to define, and a federal contract cites the same
      // clause in several sections. Like a signatory and a case name, it is
      // dropped wherever it appears.
      if (CLAUSE_NUMBER_BEFORE.test(ctx.text.slice(Math.max(0, m.index - 40), m.index))) {
        caseNames.add(canonicalOf(phrase));
        continue;
      }
      // "<Phrase> v. Other" or "Other v. <Phrase>" — the two halves of a case
      // name. The "v." is the whole signal; a reporter citation may or may not
      // follow, since a short-form cite has none.
      if (
        CASE_NAME_PLAINTIFF.test(
          ctx.text.slice(m.index + phrase.length, m.index + phrase.length + 8),
        ) ||
        CASE_NAME_DEFENDANT.test(ctx.text.slice(Math.max(0, m.index - 60), m.index))
      ) {
        caseNames.add(canonicalOf(phrase));
        continue;
      }
      let canonical = phrase;
      let start = m.index;
      if (TITLE_CASE_LEADING_STOPWORDS.has(words[0]!) && words.length > 2) {
        canonical = words.slice(1).join(" ");
        start = m.index + phrase.length - canonical.length;
      }
      const list = undefinedHits.get(canonical) ?? [];
      list.push(posInParagraph(ctx, start, start + canonical.length));
      undefinedHits.set(canonical, list);
    }
  });
  const undefined_capitalized = [...undefinedHits.entries()]
    .filter(([term]) => !signedNames.has(term) && !caseNames.has(term) && !cityNames.has(term))
    .filter(([, positions]) => positions.length >= 2)
    .map(([term, positions]) => ({ term, positions }))
    .sort((a, b) => a.term.localeCompare(b.term, "en"));

  const { cycles: circular_terms, truncated } = detectCircularDefinitions([
    ...definitions.values(),
  ]);

  return {
    entries: [...definitions.values()].sort((a, b) => a.term.localeCompare(b.term, "en")),
    unused_terms,
    undefined_capitalized,
    ...(circular_terms.length > 0 ? { circular_terms } : {}),
    ...(truncated ? { circular_truncated: true as const } : {}),
  };
}

/**
 * Walk the definition graph (term A → term B when A's definition text
 * references defined term B) and return each cycle as an ordered list
 * of terms. Deterministic: terms are processed in sorted order and each
 * cycle is canonicalized to start at its alphabetically-first term.
 */
export const CYCLE_SEARCH_STEPS = 200_000;

export function detectCircularDefinitions(entries: DefinitionEntry[]): {
  cycles: string[][];
  truncated: boolean;
} {
  const byTerm = new Map<string, DefinitionEntry>();
  for (const e of entries) byTerm.set(e.term, e);
  const terms = [...byTerm.keys()].sort();
  // Adjacency: A → B when B (a defined term other than A) appears in A's definition.
  const edges = new Map<string, string[]>();
  for (const a of terms) {
    const def = byTerm.get(a)!.definition;
    const targets = terms.filter(
      (b) => b !== a && new RegExp(`\\b${escapeRegExp(b)}\\b`).test(def),
    );
    edges.set(a, targets);
  }
  const cyclesByKey = new Map<string, string[]>();
  // The depth cap alone does not bound this. A credit agreement's definitions
  // cite each other densely, and the number of simple paths of length eight
  // grows as the branching factor to the eighth: a 166,000-character EDGAR
  // credit agreement ran for over an hour and exhausted an 8 GB heap here. So
  // the walk also has a step budget, far above what any ordinary document
  // spends; once it is spent the cycles already found are reported, every one
  // of them real, and the report says the list is incomplete.
  let steps = 0;
  const visit = (start: string, node: string, path: string[], seen: Set<string>): void => {
    if (path.length > 8) return; // bound DFS on dense definition graphs
    for (const next of edges.get(node) ?? []) {
      if (++steps > CYCLE_SEARCH_STEPS) return;
      if (next === start && path.length >= 2) {
        const cycle = [...path];
        const min = cycle.indexOf([...cycle].sort()[0]!);
        const rotated = [...cycle.slice(min), ...cycle.slice(0, min)];
        cyclesByKey.set(rotated.join("\0"), rotated);
      } else if (!seen.has(next)) {
        seen.add(next);
        visit(start, next, [...path, next], seen);
        seen.delete(next);
      }
    }
  };
  for (const t of terms) visit(t, t, [t], new Set([t]));
  return {
    cycles: [...cyclesByKey.values()].sort((a, b) => a.join().localeCompare(b.join(), "en")),
    truncated: steps > CYCLE_SEARCH_STEPS,
  };
}

/** Trim a captured reference/scope label and strip trailing sentence punctuation. */
function cleanRef(raw: string | undefined): string | undefined {
  if (!raw) return undefined;
  const v = raw.trim().replace(/(?<![.,;:])[.,;:]+$/, "");
  return v || undefined;
}

/** The first clause of a string — up to the first sentence-ending `.`/`;`. */
function firstClause(text: string): string {
  const m = /[.;]/.exec(text);
  return m ? text.slice(Math.max(0, m.index - DEFINITION_TEXT_MAX), m.index) : text;
}

function scanInlineDefinitions(text: string, base: DocPosition): DefinitionEntry[] {
  const out: DefinitionEntry[] = [];
  DEFINITION_ALIASED.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = DEFINITION_ALIASED.exec(text)) !== null) {
    const definition = text
      .slice(m.index + m[0].length, m.index + m[0].length + DEFINITION_TEXT_MAX)
      .trim();
    if (!definition) continue;
    // The `i` flag the defining verb needs also weakens the leading `[A-Z]` of
    // each alias to "any letter"; restore the anchor explicitly.
    if (!/^[A-Z]/.test(m[1]!.trim()) || !/^[A-Z]/.test(m[2]!.trim())) continue;
    for (const term of [m[1]!.trim(), m[2]!.trim()]) {
      out.push({
        term,
        definition,
        defined_at: {
          section_id: base.section_id,
          paragraph_id: base.paragraph_id,
          start: base.start + m.index,
          end: base.start + m.index + m[0].length,
        },
        used_at: [],
      });
    }
  }
  DEFINITION_INLINE.lastIndex = 0;
  while ((m = DEFINITION_INLINE.exec(text)) !== null) {
    // A term may carry a straight or curly apostrophe ("Sellers' Representative"),
    // so with single quotes the lazy capture can run across a quote boundary:
    // `'You' and 'Your' mean …` captured one term, "You' and 'Your". Split it
    // where a closing quote meets the next opening one, as the double-quoted
    // pair already arrives.
    for (const coordinated of (m[1] ?? m[2]!).split(/['’]\s*,?\s*(?:and|or|,)\s+['‘]/)) {
      const term = coordinated.trim();
      // The pattern needs its `i` flag for the case-varying defining verb, which
      // also weakens its leading `[A-Z]` to "any letter" — so a LOWERCASE quoted
      // phrase registered as a defined term. A trust amendment reading `All
      // references in the Trust to "this Trust" MEAN the Trust as amended`
      // yielded a term named "this Trust", which STRUCT-005 then reported as
      // defined and never used. The anchor is restored explicitly here rather
      // than by dropping the flag, which would lose every ALL-CAPS definition.
      if (!/^[A-Z]/.test(term)) continue;
      const after = text
        .slice(m.index + m[0].length, m.index + m[0].length + DEFINITION_TEXT_MAX)
        .trim();
      if (!after) continue;
      // Only the term's own defining clause (up to the first sentence break) can
      // supply its by-reference target — otherwise an unrelated later sentence in
      // the same paragraph ("… Exhibit B for reference only.") is mis-attributed
      // as this term's reference.
      const reference = cleanRef(DEFINITION_REFERENCE.exec(firstClause(after))?.[1]);
      const scope = cleanRef(
        DEFINITION_SCOPE.exec(text.slice(Math.max(0, m.index - DEFINITION_TEXT_MAX), m.index))?.[1],
      );
      out.push({
        term,
        definition: after,
        defined_at: {
          section_id: base.section_id,
          paragraph_id: base.paragraph_id,
          start: base.start + m.index,
          end: base.start + m.index + m[0].length,
        },
        used_at: [],
        ...(reference ? { reference } : {}),
        ...(scope ? { scope } : {}),
      });
    }
  }
  DEFINITION_INLINE_REFERS.lastIndex = 0;
  while ((m = DEFINITION_INLINE_REFERS.exec(text)) !== null) {
    const term = m[1]!.trim();
    // The pattern needs its `i` flag for the case-varying defining verb,
    // which also weakens its leading `[A-Z]` to "any letter". Restore the
    // capitalization anchor explicitly — a quoted LOWERCASE phrase is not a
    // defined term. (Dropping the flag would lose every ALL-CAPS definition.)
    if (!/^[A-Z]/.test(term)) continue;
    const after = text
      .slice(m.index + m[0].length, m.index + m[0].length + DEFINITION_TEXT_MAX)
      .trim();
    if (!after) continue;
    out.push({
      term,
      definition: after,
      defined_at: {
        section_id: base.section_id,
        paragraph_id: base.paragraph_id,
        start: base.start + m.index,
        end: base.start + m.index + m[0].length,
      },
      used_at: [],
    });
  }
  DEFINITION_INLINE_COPULA.lastIndex = 0;
  while ((m = DEFINITION_INLINE_COPULA.exec(text)) !== null) {
    const term = m[1]!.trim();
    // The pattern needs its `i` flag for the case-varying defining verb,
    // which also weakens its leading `[A-Z]` to "any letter". Restore the
    // capitalization anchor explicitly — a quoted LOWERCASE phrase is not a
    // defined term. (Dropping the flag would lose every ALL-CAPS definition.)
    if (!/^[A-Z]/.test(term)) continue;
    const after = text
      .slice(m.index + m[0].length, m.index + m[0].length + DEFINITION_TEXT_MAX)
      .trim();
    if (!after) continue;
    out.push({
      term,
      definition: after,
      defined_at: {
        section_id: base.section_id,
        paragraph_id: base.paragraph_id,
        start: base.start + m.index,
        end: base.start + m.index + m[0].length,
      },
      used_at: [],
    });
  }
  DEFINITION_TRAILING_COPULA.lastIndex = 0;
  while ((m = DEFINITION_TRAILING_COPULA.exec(text)) !== null) {
    const term = m[1]!.trim();
    // The definition is what came BEFORE the copula — this is the one matcher
    // whose definiendum trails its definiens.
    const before = text.slice(Math.max(0, m.index - DEFINITION_TEXT_MAX), m.index).trim();
    if (!before) continue;
    out.push({
      term,
      definition: before,
      defined_at: {
        section_id: base.section_id,
        paragraph_id: base.paragraph_id,
        start: base.start + m.index,
        end: base.start + m.index + m[0].length,
      },
      used_at: [],
    });
  }
  DEFINITION_INLINE_PERIOD.lastIndex = 0;
  while ((m = DEFINITION_INLINE_PERIOD.exec(text)) !== null) {
    const term = m[1]!.trim();
    // The pattern needs its `i` flag for the case-varying defining verb,
    // which also weakens its leading `[A-Z]` to "any letter". Restore the
    // capitalization anchor explicitly — a quoted LOWERCASE phrase is not a
    // defined term. (Dropping the flag would lose every ALL-CAPS definition.)
    if (!/^[A-Z]/.test(term)) continue;
    // Only a bounded temporal term — "Tolling Period", "Restricted Period",
    // "Term" — is defined by "shall begin/commence"; a plain quoted noun is not.
    if (!/\b(?:Period|Term)$/.test(term)) continue;
    out.push({
      term,
      definition: text
        .slice(m.index + m[0].length, m.index + m[0].length + DEFINITION_TEXT_MAX)
        .trim(),
      defined_at: {
        section_id: base.section_id,
        paragraph_id: base.paragraph_id,
        start: base.start + m.index,
        end: base.start + m.index + m[0].length,
      },
      used_at: [],
    });
  }
  DEFINITION_ROLE_WHEN.lastIndex = 0;
  while ((m = DEFINITION_ROLE_WHEN.exec(text)) !== null) {
    // Same restored anchor: see DEFINITION_INLINE above.
    if (!/^[A-Z]/.test(m[1]!.trim())) continue;
    out.push({
      term: m[1]!.trim(),
      definition: text
        .slice(m.index + m[0].length, m.index + m[0].length + DEFINITION_TEXT_MAX)
        .trim(),
      defined_at: {
        section_id: base.section_id,
        paragraph_id: base.paragraph_id,
        start: base.start + m.index,
        end: base.start + m.index + m[0].length,
      },
      used_at: [],
    });
  }
  for (const conv of [
    { tail: DEFINITION_MEANING_TAIL, form: "meaning-reference" as const },
    { tail: DEFINITION_CONSTRUED_TAIL, form: "construed" as const },
  ]) {
    conv.tail.lastIndex = 0;
    while ((m = conv.tail.exec(text)) !== null) {
      const listStart = sentenceStartBefore(text, m.index);
      const terms = parseTermList(text.slice(listStart, m.index));
      if (terms.length === 0) continue;
      const definition = m[0].trim();
      const reference = cleanRef(DEFINITION_REFERENCE.exec(definition)?.[1]);
      for (const term of terms) {
        out.push({
          term,
          definition,
          defined_at: {
            section_id: base.section_id,
            paragraph_id: base.paragraph_id,
            start: base.start + listStart,
            end: base.start + m.index + m[0].length,
          },
          used_at: [],
          ...(reference ? { reference } : {}),
          form: conv.form,
        });
      }
    }
  }
  DEFINITION_PARENTHETICAL.lastIndex = 0;
  while ((m = DEFINITION_PARENTHETICAL.exec(text)) !== null) {
    const term = m[1]!.trim();
    // The phrase the parenthetical names: the run of text before it, back to
    // the nearest clause break. That is what the drafter defined the term to
    // mean, and it keeps the entry's `definition` from swallowing the whole
    // paragraph.
    const definition = namedPhraseBefore(text, m.index);
    out.push({
      term,
      definition,
      defined_at: {
        section_id: base.section_id,
        paragraph_id: base.paragraph_id,
        start: base.start + m.index,
        end: base.start + m.index + m[0].length,
      },
      used_at: [],
      form: "parenthetical",
    });
  }
  DEFINITION_TRAILING_PARENTHETICAL.lastIndex = 0;
  while ((m = DEFINITION_TRAILING_PARENTHETICAL.exec(text)) !== null) {
    const term = m[1]!.trim();
    const definition = namedPhraseBefore(text, m.index);
    out.push({
      term,
      definition,
      defined_at: {
        section_id: base.section_id,
        paragraph_id: base.paragraph_id,
        start: base.start + m.index,
        end: base.start + m.index + m[0].length,
      },
      used_at: [],
      form: "parenthetical",
    });
  }
  for (const pairRe of [
    DEFINITION_PAIR_PARENTHETICAL,
    DEFINITION_APPOSITIVE_PAIR_PARENTHETICAL,
    DEFINITION_OR_ALIAS_PARENTHETICAL,
  ]) {
    pairRe.lastIndex = 0;
    while ((m = pairRe.exec(text)) !== null) {
      const definition = namedPhraseBefore(text, m.index);
      for (const g of [m[1]!, m[2]!]) {
        out.push({
          term: g.trim(),
          definition,
          defined_at: {
            section_id: base.section_id,
            paragraph_id: base.paragraph_id,
            start: base.start + m.index,
            end: base.start + m.index + m[0].length,
          },
          used_at: [],
          form: "parenthetical",
        });
      }
    }
  }
  return out;
}

/**
 * The offset just after the last sentence boundary (`.`, `;`, `:`) before
 * `index`. A period followed by a digit is a numeric citation
 * (`45 CFR § 160.103`), not a boundary.
 */
function sentenceStartBefore(text: string, index: number): number {
  for (let i = index - 1; i >= 0; i--) {
    const ch = text[i]!;
    if ((ch === "." || ch === ";" || ch === ":") && !/\d/.test(text[i + 1] ?? "")) return i + 1;
  }
  return 0;
}

/**
 * Parse the subject of a meaning-tail sentence into defined-term candidates.
 * Quoted phrases win when present (they survive interior "and"s); otherwise
 * the bare list is split on commas and "and". A subject that is ordinary
 * prose ("Capitalized terms used but not defined herein") yields nothing.
 */
function parseTermList(listText: string): string[] {
  const out: string[] = [];
  QUOTED_TERM.lastIndex = 0;
  let sawQuote = false;
  let q: RegExpExecArray | null;
  while ((q = QUOTED_TERM.exec(listText)) !== null) {
    sawQuote = true;
    const term = q[1]!.trim();
    if (isPlausibleTerm(term)) out.push(term);
  }
  if (sawQuote) return out;
  for (const raw of listText.split(/,|\band\b/)) {
    const term = raw
      .trim()
      .replace(/^(?:the\s+)?(?:terms?\s+)?/i, "")
      .trim();
    if (isPlausibleTerm(term)) out.push(term);
  }
  return out;
}

/**
 * A term-list candidate must read as a defined term: every word capitalized
 * (up to two camelCase lead letters — "ePHI") or a lowercase connector, no
 * more than six words, and a lone word must not be a sentence-flow stopword
 * or boilerplate noun ("It", "Agreement").
 */
function isPlausibleTerm(term: string): boolean {
  if (term.length < 2 || term.length > 60) return false;
  const words = term.split(/\s+/);
  if (words.length > 6) return false;
  for (const w of words) {
    if (/^[a-z]{0,2}[A-Z][\w\-&/'’.]*$/.test(w)) continue;
    if (/^(?:of|and|or|for|to|in|the|a|an)$/.test(w)) continue;
    return false;
  }
  if (words.length === 1 && (TITLE_CASE_LEADING_STOPWORDS.has(term) || COMMON_WORDS.has(term))) {
    return false;
  }
  if (words.length === 2 && TITLE_CASE_LEADING_STOPWORDS.has(words[0]!)) return false;
  return /^[a-z]{0,2}[A-Z]/.test(term);
}

/** Lowercase words a Title-Case heading or caption legitimately leaves lowercase. */
const HEADING_CONNECTORS = /^(?:of|and|or|by|to|in|for|the|a|an|with|under|on|at|from)$/;

/** Every word capitalized (or a heading connector) — heading/caption style. */
function isTitleCaseSegment(segment: string): boolean {
  const words = segment.trim().split(/\s+/);
  if (words.length === 0) return false;
  for (const w of words) {
    if (/^[A-Z0-9(&]/.test(w)) continue;
    if (HEADING_CONNECTORS.test(w)) continue;
    // Title punctuation: "Employee Handbook — Halcyon Grid Systems, Inc."
    if (/^[—–-]$/.test(w)) continue;
    return false;
  }
  return true;
}

/**
 * The document's caption line — the first paragraph, when it reads as a
 * title (Title-Case throughout, short, no terminal sentence punctuation)
 * rather than as prose. Plain-text ingest keeps the caption as an ordinary
 * paragraph, so without this Pass 4 read the document's own name as a
 * defined-term candidate ("Mutual Release" from "Confidential Settlement
 * Agreement and Mutual Release").
 */
function captionText(tree: DocumentTree): string | undefined {
  const first = tree.sections[0]?.paragraphs[0];
  if (!first) return undefined;
  const text = first.runs
    .map((r) => r.text)
    .join("")
    .trim();
  if (text.length < 8 || text.length > 90) return undefined;
  // A trailing period only disqualifies a caption when it is sentence
  // punctuation — "Amended and Restated Bylaws of Beacon Instruments, Inc."
  // ends with the entity suffix's abbreviation point, and rejecting it left
  // every phrase in the caption a defined-term candidate.
  if (/[.;:!?]$/.test(text) && !/\b(?:Inc|LLC|L\.L\.C|Ltd|Corp|Co|N\.A|P\.C|S\.A)\.$/.test(text)) {
    return undefined;
  }
  if (text.split(/\s+/).length < 2) return undefined;
  return isTitleCaseSegment(text) ? text : undefined;
}

/**
 * The end offset of a run-in heading segment — a numbered or lettered list
 * marker followed by a short Title-Case phrase and a sentence break
 * ("4. Mutual Release by Meridian. Upon receipt …"). Returns 0 when the
 * paragraph does not open with one (a numbered SENTENCE — "4. Client shall
 * pay Vendor." — fails the Title-Case check and is not a heading).
 */
function runInHeadingEnd(text: string): number {
  const m = /^\s*(?:\d+(?:\.\d+)*|[A-Z])[.)]\s+([A-Z][^.;:]{0,80}?)[.;:]\s/.exec(text);
  if (!m) return 0;
  return isTitleCaseSegment(m[1]!) ? m[0].length : 0;
}

/** The TITLE of a run-in heading — "4. Base Rent. …" yields "Base Rent". */
/**
 * The TITLES of every run-in heading in a paragraph — "4. Base Rent. …"
 * yields "Base Rent".
 *
 * EVERY heading, not just the leading one. When a document arrives with its
 * blank lines stripped — a PDF copy-paste — the ingest joins its lines into
 * one paragraph, so a `^`-anchored test could see only the first section's
 * title and the rest of the document's headings went unregistered. That made
 * the finding set depend on the FORMAT of the upload, which is exactly what
 * `format-invariance.test.ts` exists to forbid.
 */
function runInHeadingTitles(text: string): string[] {
  // A DECIMAL clause number carries no delimiter: "3.1 Base Rent. Tenant shall
  // pay annual Base Rent of $674,800" — the period belongs to the number, not
  // after it. Requiring "." or ")" after the digits meant every subsection
  // heading in a decimal-numbered agreement went unregistered, and a net lease
  // was told it uses Base Rent without defining it. A bare integer still needs
  // its delimiter, so an ordinary sentence opening on a year is not a heading.
  const RE = /(?:^|[.;]\s+)(?:\d+(?:\.\d+)+|\d+[.)]|[A-Z][.)])\s+([A-Z][^.;:]{0,80}?)[.;:]\s/g;
  const titles: string[] = [];
  RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = RE.exec(text)) !== null) {
    const title = m[1]!.trim();
    if (isTitleCaseSegment(title)) {
      titles.push(title);
      continue;
    }
    // An ALL-CAPS run-in heading — "4. ESCROW AGENT. The Escrow Agent is
    // Fernbank Title & Trust, LLC" — titles its section exactly as a
    // title-case one does, and a residential purchase contract numbers its
    // sections that way from end to end. Capitalization is evidence only where
    // the document offers CONTRAST, so what follows the heading must not
    // itself be capitals; in an all-caps instrument this branch stays silent.
    const rest = text.slice(m.index + m[0].length, m.index + m[0].length + 200);
    const capsHeading = /[A-Z]/.test(title) && title === title.toUpperCase();
    if (capsHeading && /[a-z]/.test(rest) && title.length <= 60) titles.push(title);
  }
  return titles;
}

/** True when [index, index+length) lies inside an occurrence of `container` in `text`. */
function insideOccurrenceOf(
  text: string,
  container: string,
  index: number,
  length: number,
): boolean {
  // Only an occurrence starting within `container.length` characters BEFORE the
  // index can contain it, so the search starts there rather than at zero. The
  // old scan walked every occurrence in the document for every match, which is
  // quadratic in general and catastrophic when the container itself repeats —
  // a caption that appears forty thousand times in a paste made this the single
  // most expensive thing in the extractor: eight hundred kilobytes of
  // Title-Case prose took thirty-five seconds. The loop now runs at most
  // `container.length` times.
  const lo = Math.max(0, index - container.length);
  let at = text.indexOf(container, lo);
  while (at !== -1 && at <= index) {
    if (index >= at && index + length <= at + container.length) return true;
    at = text.indexOf(container, at + 1);
  }
  return false;
}

/**
 * True when the phrase's words segment fully into defined term names.
 * A segment matches its defined term through a trailing plural — "Your
 * Contributions" is the defined "Your" + "Contribution", and demanding the
 * exact singular reported the compound as a new undefined term.
 */
function isCompoundOfDefined(phraseLower: string, definedNames: Set<string>): boolean {
  const words = phraseLower.split(/\s+/);
  const matches = (seg: string): boolean =>
    definedNames.has(seg) ||
    (seg.endsWith("es") && definedNames.has(seg.slice(0, -2))) ||
    (seg.endsWith("s") && definedNames.has(seg.slice(0, -1)));
  const reachable: boolean[] = new Array(words.length + 1).fill(false);
  reachable[0] = true;
  for (let i = 1; i <= words.length; i++) {
    for (let j = 0; j < i; j++) {
      if (reachable[j] && matches(words.slice(j, i).join(" "))) {
        reachable[i] = true;
        break;
      }
    }
  }
  return reachable[words.length]!;
}

function registerDefinition(map: Map<string, DefinitionEntry>, entry: DefinitionEntry): void {
  const key = entry.term.toLowerCase();
  const existing = map.get(key);
  if (existing && existing.definition) return; // first definition wins
  map.set(key, entry);
}

/**
 * A term with a leading article dropped — "The Berth Agreement" → "Berth
 * Agreement" — or undefined when it has none, or nothing would be left of it.
 */
function articleLess(term: string): string | undefined {
  const words = term.split(/\s+/);
  const first = words[0] ?? "";
  // The definition map is keyed in lower case and the entry carries the term
  // as written, so the stopword test has to read both.
  const capitalized = first.charAt(0).toUpperCase() + first.slice(1).toLowerCase();
  if (words.length < 3 || !TITLE_CASE_LEADING_STOPWORDS.has(capitalized)) return undefined;
  return words.slice(1).join(" ");
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * Regular English plural of a term's final word — "Confidential Material" →
 * "Confidential Materials", "Disclosing Party" → "Disclosing Parties",
 * "Franchise" → "Franchises". Returns null when no simple rule applies (the
 * final word already ends in "s", so its plural is ambiguous — "Losses" vs an
 * already-plural "Fees"). Used only to count a singular-defined term that the
 * body uses in the plural as a genuine use, so STRUCT-005 does not report it as
 * an unused template leftover.
 */
const isShouted = (word: string): boolean => /[A-Z]/.test(word) && word === word.toUpperCase();

function regularPlural(term: string): string | null {
  const m = /^(.*?)(?<!\S)(\S+)$/.exec(term);
  if (!m) return null;
  const [, head, last] = m as unknown as [string, string, string];
  if (/s$/i.test(last)) return null;
  // In the case of the word: a shouted "ASSUMED LIABILITY" pluralizes to
  // "ASSUMED LIABILITIES", not "ASSUMED LIABILITies".
  const cased = (suffix: string): string => (isShouted(last) ? suffix.toUpperCase() : suffix);
  let plural: string;
  if (/[^aeiou]y$/i.test(last)) plural = last.replace(/y$/i, cased("ies"));
  else if (/(x|z|ch|sh)$/i.test(last)) plural = last + cased("es");
  else plural = last + cased("s");
  return head + plural;
}

/**
 * Regular English singular of a plural term's final word — the mirror of
 * {@link regularPlural}, for a term defined in the plural ("Deliverables",
 * "Affiliates", "Parties") that the body uses in the singular. Guarded by a
 * round trip: the candidate singular is only accepted when re-pluralizing it
 * reproduces the exact term, so a non-plural word ending in "s" ("Business" →
 * "Busines" → "Businesses" ≠ "Business") is rejected. Returns null when no
 * simple rule applies.
 */
function regularSingular(term: string): string | null {
  const m = /^(.*?)(?<!\S)(\S+)$/.exec(term);
  if (!m) return null;
  const [, head, last] = m as unknown as [string, string, string];
  let singularLast: string | null = null;
  if (/[^aeiou]ies$/i.test(last)) singularLast = last.replace(/ies$/i, isShouted(last) ? "Y" : "y");
  else if (/(ses|xes|zes|ches|shes)$/i.test(last)) singularLast = last.replace(/es$/i, "");
  else if (/[^s]s$/i.test(last)) singularLast = last.replace(/s$/i, "");
  if (!singularLast) return null;
  const candidate = head + singularLast;
  return regularPlural(candidate) === term ? candidate : null;
}
