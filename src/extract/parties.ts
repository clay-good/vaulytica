import type { DocumentTree } from "../ingest/types.js";
import { DEFINITION_LEAD_WORD } from "./definition-lead.js";
import type { Party, DocPosition } from "./types.js";
import { forEachParagraph, trimEdges, trimEnd } from "./walk.js";
import { ATTACHMENT_KIND } from "./attachment-kinds.js";
import { monthNumber } from "./absolute-date.js";

/**
 * Extract contracting parties from the document preamble and signature
 * blocks. Heuristics, in order:
 *
 * 1. Preamble pattern: `between X and Y` / `by and between X, … and Y, …`,
 *    looked up in the first 25% of the document.
 * 2. Defined-role pattern: `X, a Delaware corporation ("Provider")`. The
 *    quoted label is the role; the leading entity name is the party.
 * 3. Signature-block pattern: lines containing `By: ___` near the end of
 *    the document anchor the canonical party names. Names from signature
 *    blocks are unioned with preamble matches.
 *
 * Conservative: when no clean match is found, an empty array is returned.
 * Downstream rules (STRUCT-001) catch the absence.
 */

const ENTITY_TYPES = [
  "corporation",
  "company",
  "inc\\.?",
  "llc",
  "l\\.l\\.c\\.",
  "ltd\\.?",
  "limited liability company",
  "limited partnership",
  "partnership",
  "trust",
  "individual",
  "sole proprietorship",
  "professional corporation",
  "pllc",
  // The CANONICAL capitalizations of the abbreviations, added exactly (not by
  // making the whole alternation case-insensitive — the name capture is
  // anchored on `[A-Z]`, and under `i` that matches lower-case and starts
  // manufacturing parties out of ordinary prose). Without these, a party named
  // the way American contracts actually name one — "Harbor Point Ventures LLC
  // (the \"Company\")" — was invisible to this path, and the role it declares
  // in the same breath was lost with it.
  "LLC",
  "L\\.L\\.C\\.",
  "LLP",
  "PLLC",
  "gmbh",
  "ag",
  "plc",
  // The rest of the canonical capitalizations — the ones an American legal
  // name is actually written with. The LLC family was added when a party
  // named "Harbor Point Ventures LLC" turned out to be invisible here, but
  // the far commoner suffixes were left in their lower-case-only form, so
  // 'Vertex Systems, Inc. ("Vendor")' was invisible in exactly the same way:
  // `inc\.?` never matched "Inc." at all, this pattern being case-SENSITIVE
  // by design. The party and — worse — the role it declares in the same
  // breath were both lost, and a party with no role is invisible to every
  // rule that compares an obligor against the party set. The only reason it
  // ever appeared to work is the descriptive appositive: "…, Inc., a Delaware
  // CORPORATION" matched on the lower-case long form. Drop the appositive, as
  // a short-form agreement does, and the document reported no parties.
  // "Corp." was missing in BOTH cases — the list has never held any form of
  // it, only the spelled-out "corporation".
  // ONLY the abbreviations are added in title case. The title-case LONG forms
  // are not legal-name suffixes so much as DEFINED TERMS and STATUTE NAMES:
  // bylaws say "the Corporation" in every section and an operating agreement
  // says "the Company", which sentence-initially reads as the name "The"
  // followed by an entity type (the probe duly manufactured parties named
  // "The" and "Each Parent"); and "the Delaware LIMITED LIABILITY COMPANY Act,
  // 6 Del. C. § 18-101" — the citation every Delaware operating agreement
  // carries in its formation section — manufactured a party named "Delaware",
  // which then stood beside the real member and made RISK-002 read the
  // indemnity as one-sided. The abbreviations carry no such double life.
  // Written WITHOUT the abbreviation period, unlike their lower-case twins.
  // The period after "Inc" is also a sentence period, and consuming it here
  // blinds the role gap's abbreviation guard — the one that refuses to cross
  // "…and Beta Corp. The Services are described in Exhibit A (\"Services\")"
  // and hand Beta the role "Services". Leaving the period in the text lets
  // that guard read it: a period followed by a capital ends the clause, a
  // period followed by anything else is an abbreviation and is stepped over.
  "Inc",
  "Corp",
  "corp",
  "Ltd",
  // And the ALL-CAPS forms, for the instrument set in capitals from the
  // caption to the signature. `BETWEEN_RE` reads such a preamble's NAMES, but
  // its second capture terminates at the first sentence period — which is the
  // one inside "INC." — so the second party's role parenthetical fell outside
  // the capture and the party was registered roleless. In mixed case
  // `PARTY_DECL` supplies that role from the same sentence; in capitals it
  // could not see the suffix at all.
  "INC",
  "CORP",
  "LTD",
  "L\\.P\\.",
  "LP",
  "GmbH",
  "PLC",
];

const US_STATE =
  "(?:Alabama|Alaska|Arizona|Arkansas|California|Colorado|Connecticut|Delaware|Florida|Georgia|Hawaii|Idaho|Illinois|Indiana|Iowa|Kansas|Kentucky|Louisiana|Maine|Maryland|Massachusetts|Michigan|Minnesota|Mississippi|Missouri|Montana|Nebraska|Nevada|New Hampshire|New Jersey|New Mexico|New York|North Carolina|North Dakota|Ohio|Oklahoma|Oregon|Pennsylvania|Rhode Island|South Carolina|South Dakota|Tennessee|Texas|Utah|Vermont|Virginia|Washington|West Virginia|Wisconsin|Wyoming|District of Columbia|D\\.C\\.)";

// `g` only (not `gi`) — the case-insensitive flag would defeat the
// capitalized-word name pattern and let the engine slurp lowercase
// connectives like `is`, `made`, `between`, `and` into the captured
// name. Entity-type tokens in the text are lowercase by convention
// ("a Delaware corporation"); the `ENTITY_TYPES` list mirrors that.
/**
 * The adjectives that may sit between the formation state and the entity type
 * — "a Pennsylvania NONPROFIT corporation", "a Delaware PUBLIC BENEFIT
 * corporation". A closed vocabulary, not "any lower-case word": an open run
 * bridges a name to an unrelated type straight across the verb, and
 * "Nothing in this Agreement creates a partnership between Acme and Globex"
 * then manufactures parties out of a sentence written to deny the
 * relationship.
 */
/**
 * An entity suffix immediately followed by a comma ENDS a name. The name run
 * admits commas and periods inside a token so "Acme Widgets, Inc." and
 * "Skadden, Arps, Slate, Meagher & Flom LLP" stay whole — but once the type
 * has been written the next comma separates two DIFFERENT parties, and the run
 * walked straight through it: an "among" preamble listing "Acme Inc., Beta
 * LLC, and Gamma Ltd." produced a party named "Acme Inc., Beta". Written in
 * both cases — including the ALL-CAPS one, where the case-mixed entries
 * ("[Cc]orp", "[Ll]td") silently did not apply and an "among" list of three
 * uppercase parties yielded a fourth named "BETA CORP., AND GAMMA".
 */
const ENTITY_SUFFIX_BEFORE_COMMA = String.raw`\b(?:[Ii][Nn][Cc]|[Ll][Ll][Cc]|L\.L\.C|[Ll][Tt][Dd]|[Cc][Oo][Rr][Pp]|[Ll][Ll][Pp]|L\.L\.P|LLLP|LP|L\.P|[Pp][Ll][Ll][Cc]|P\.C|PC|N\.A|S\.A|[Cc][Oo])\.?,`;

const ENTITY_QUALIFIERS =
  "(?:non-?profit|not-for-profit|limited|liability|professional|public|benefit|close|mutual|general|private|registered|statutory|business|cooperative|stock|joint|domestic|foreign|municipal|charitable)";

/**
 * A paragraph that OPENS with an entity descriptor — "A Delaware
 * corporation", "a Colorado nonprofit corporation".
 *
 * Anchored at the START, which is what makes it a cover-block line rather than
 * a descriptor embedded in a sentence (those the name patterns already read).
 * It is deliberately NOT anchored at the end: stripping a document's blank
 * lines — what a PDF copy-paste produces — joins the descriptor to whatever
 * follows it, so `articles-org.txt` presents "A Colorado Limited Liability
 * Company Filed pursuant to Section 7-80-204 …" as one paragraph, and an
 * end-anchored form recovered the state in every layout but that one.
 */
const STANDALONE_DESCRIPTOR = new RegExp(
  String.raw`^[Aa]n?\s+(?:the\s+)?(${US_STATE})\s+(?:${ENTITY_QUALIFIERS}\s+){0,3}(${ENTITY_TYPES.join("|")})\.?(?![A-Za-z])`,
  "i",
);

const PARTY_DECL = new RegExp(
  // Each name token is BOUNDED (`{0,80}`, not `*`): the name is followed by a
  // REQUIRED entity-type suffix, so an unbounded token matches a long letter
  // run, fails to find the suffix, and backtracks the run from every start
  // position — O(n²) on a hostile uppercase run (a ReDoS hang, spec-v8 §5). No
  // real name token exceeds 80 chars, so this is byte-identical and now linear.
  // A name may not begin immediately after the indefinite article, and a firm
  // name is joined by an AMPERSAND. Both guard the qualifier run below: it
  // admits "a Pennsylvania NONPROFIT corporation" and "a Pennsylvania LIMITED
  // LIABILITY partnership", which the state slot alone could not hold — so
  // neither party of an owner-architect agreement carried a role, and a role
  // is what every rule comparing an obligor to the party set matches on. But
  // without the article guard the same run let a match START at a nationality
  // adjective ("Stark Cloud Ireland Ltd., an IRISH private limited company"
  // registered a party named "Irish"), and without the ampersand the run broke
  // at the "&" ("Vessel & Roark Architects LLP" registered twice, once as
  // "Roark Architects LLP"). The article guard is written in BOTH cases and on
  // BOTH sides of the name's first character: a cover block sets the entity
  // descriptor on its own line — "Alderbrook Instruments, Inc." over "A
  // Delaware corporation" — where the article is capitalized and is itself the
  // first thing the name run can anchor on, so a lower-case-only look-BEHIND
  // let the whole descriptor through and registered a party named "A
  // Delaware". No legal name opens with an indefinite article — nor CONTAINS
  // one as a whole token, which is the same guard one token to the right:
  // `ingestPaste` joins a block's lines with SPACES, so that cover block
  // arrives as "Alderbrook Instruments, Inc. A Delaware corporation Adopted by
  // the Board …" and the name run walked from the legal name straight through
  // the article into the descriptor. The article SEPARATING the name from its
  // descriptor is matched in both cases for the same reason — on its own line
  // the descriptor is capitalized, and reading "Pemberton Ridge Land
  // Conservancy / A Colorado nonprofit corporation" as a party is the whole
  // point of the pattern. A capitalized article only ever precedes a real
  // entity descriptor here, because the state, the qualifiers and the type
  // that follow it are all closed vocabularies.
  // The entity-type group needs a non-letter boundary on BOTH sides. Without a
  // trailing one the short types match the START of ordinary words — `inc` in
  // "including", `ag` in "agreement". Without a leading one they match the END
  // of a longer word: `corporation` sits inside "In·corporation", so a heading
  // "EU SCC Incorporation" yielded the party "EU SCC In". Either way a junk
  // name is manufactured, and it is not harmless — rules that compare a phrase
  // against the party set (STRUCT-006) treat it as real and party-tallying
  // rules (RISK-002) report counts against it.
  //
  // 🚨 THE GUARDS EXCLUDED A LETTER AND ADMITTED A DIGIT, and an identifier is
  // where digits and suffix letters run together. A GSA schedule writes "UEI:
  // K7MDX4RB2LP9"; `LP` sits between "2" and "9", both guards passed, and the
  // appendix published a party named "K7MDX4RB2" with entity type "LP" — a
  // manufactured party AND a truncated identifier, exactly the harm the
  // paragraph above describes, reached through the one boundary it did not
  // close. An entity suffix is always its own TOKEN, so neither side may be a
  // letter OR a digit.
  //
  // ⚠️ The sibling guards at `STANDALONE_DESCRIPTOR` and `BETWEEN_RE` are left
  // as they are: the first is anchored after "a"/"an" and the second requires a
  // comma before the suffix, so a digit cannot sit against the suffix in
  // either.
  String.raw`(?<!\b(?:[Aa]|[Aa][Nn])\s)(?![Aa]n?\s)([A-Z][\w&.,'’-]{0,80}(?:(?<!${ENTITY_SUFFIX_BEFORE_COMMA})\s+(?:&\s+)?(?![Aa]n?\s)[A-Z][\w&.,'’-]{0,80}){0,6})\s*,?\s*(?:[Aa]n?)?\s*(?:(${US_STATE})\s+)?(?:${ENTITY_QUALIFIERS}\s+){0,3}(?<![A-Za-z0-9])(${ENTITY_TYPES.join("|")})(?![A-Za-z0-9])` +
    // A QUALIFIER may sit between the entity type and the role parenthetical:
    // "Sonoran Crest Management, Inc., an Arizona corporation HOLDING ARIZONA
    // REAL ESTATE BROKER LICENSE NUMBER BR-558214 (\"Manager\")". Requiring the
    // parenthetical to follow the type immediately dropped the role — and
    // `BETWEEN_RE` cannot supply it either, because its capture terminates at
    // the comma before "an Arizona corporation". A party with no role is
    // invisible to every rule that compares an obligor against the party set,
    // so OBLI-002 reported a MUTUAL indemnity as one-sided.
    //
    // The gap refuses to cross "and", so it cannot reach past this party's
    // clause into the next party's role, and the leading period is admitted
    // only as an ABBREVIATION period — one not followed by a capital across a
    // space — so it cannot run past the end of the sentence.
    // The parenthetical usually carries an ARTICLE before the quoted role —
    // `(the "Company")`, `(collectively, "Sellers")` — and requiring the quote
    // to open the parenthesis dropped the role on the most common form there
    // is.
    // The gap and the parenthetical are ONE optional group: with the gap
    // optional and non-greedy on its own, the engine always matched it empty
    // and the role was never reached.
    String.raw`(?:(?:\.(?!\s+[A-Z]))?\s*(?:(?!\band\b)[^.;()]){0,120}?\s*\(\s*(?:(?:the|each|collectively(?:,)?|together|individually|(?:${DEFINITION_LEAD_WORD}),?)\s+){0,6}["“”']([^"”'’\)]+)["“”']\s*\))?`,
  "g",
);

/**
 * The suffix forms a legal name carries after a comma ("Globex Industries,
 * Inc."). Shared by `BETWEEN_RE`'s terminator and `BARE_ENTITY_SUFFIX` so the
 * two cannot disagree about what counts as a suffix.
 */
const LEGAL_SUFFIX = String.raw`l\.?p\.?|l\.?l\.?c\.?|inc\.?|corp\.?|corporation|co\.?|ltd\.?|limited|llp|pllc|gmbh|a\.?g\.?|plc|s\.?a\.?|sarl|n\.?v\.?|b\.?v\.?|pty`;

/**
 * A comma does NOT end the second party when it is the comma that separates a
 * legal name from its own suffix. Stopping there captured "Globex Industries"
 * out of "…and Globex Industries, Inc., a New York corporation", which
 * registered under a different key than the full name `PARTY_DECL` captures —
 * so one company became TWO parties, the second roleless. Party-tallying rules
 * (RISK-002) count that phantom.
 */
/**
 * The terminator comma must not fire INSIDE a parenthetical. A collective role
 * is written with one — `and the party purchasing the Shares (each, a
 * "Purchaser")` — and the capture stopped at it, losing the role and with it
 * the only handle a descriptor-named party has.
 *
 * `(?![^()]{0,300}\))` reads: from here, a ")" is not reachable without crossing a
 * paren. Inside a parenthetical the next paren character IS ")", so the
 * lookahead fails and the comma is passed over; outside one it is "(" (or
 * there is none), so the comma terminates as before.
 */
// The parenthesis lookahead is BOUNDED too, and it was the expensive half:
// `(?![^()]*\))` scans FORWARD to the end of the document from every comma it
// tests, looking for a closing parenthesis that a paragraph without any will
// never have. That is O(n) per occurrence — 3,081 ms for a 480 KB preamble
// against 8 ms bounded. A parenthetical that matters closes within a clause.
//
// The two captures are BOUNDED and cannot cross a line. `(.+?)` with `$` among
// the terminators means that on a paragraph with no sentence break — a contract
// pasted with no blank lines — each "between" scans to the end of the document
// looking for one, which is O(n) per occurrence and quadratic overall: a
// preamble naming parties took 3.5 seconds at 480 KB. A party's name and
// descriptor together are a couple of hundred characters.
// A MIDDLE INITIAL'S PERIOD DOES NOT END A PARTY. "and Daniel K. Osei
// ("Tenant")" stopped at "K.", so a residential lease named a second tenant
// "Daniel K" with no role. A period straight after a lone capital letter is an
// initial (or one letter of "L.P."), never the end of the preamble.
const BETWEEN_RE = new RegExp(
  String.raw`\bbetween\s+([^\n]{1,400}?)\s+and\s+([^\n]{1,400}?)(?:;|(?<!\b[A-Z])\.|,(?!\s*(?:${LEGAL_SUFFIX})(?![A-Za-z]))(?![^()]{0,300}\))|$)`,
  "gi",
);

/**
 * A THREE-OR-MORE party preamble is introduced with "among", not "between":
 * "by and among X, Y, and Z". `BETWEEN_RE` only ever reads two parties, so a
 * shareholders' / merger / JV agreement that names its parties in an
 * "among"-list left every party but the entity-typed ones (which `PARTY_DECL`
 * catches independently) unread — and an all-individual "among" preamble
 * ("by and among Alice Walker, Bob Marley, and Carol King") reported "no
 * parties" outright. The captured list runs to the sentence terminator and is
 * split into its members below. Gated by the same `PREAMBLE_LEAD` as `between`,
 * so "allocated among the members" / "shared among the parties" in ordinary
 * prose is not read as a preamble.
 *
 * The list body absorbs an in-abbreviation period rather than treating it as
 * the sentence terminator — the corpus writes its "among" lists with
 * abbreviated entity types ("Alpha Inc., Beta Corp., and Gamma Ltd.", "Acme
 * Inc. ("Buyer"), …"), so a non-greedy `.+?` stopped at the FIRST period
 * ("Alpha Inc") and dropped every party but the first. A period is in-word when
 * it is NOT followed by whitespace/end (`Inc.,` `L.P.` `Ltd`) OR when a role
 * parenthetical or an "and" connector follows across a space (`Inc. ("Buyer")`,
 * `Corp. and Gamma …`). Those two arms are the only period-space contexts a
 * party list opens; anything else after a period-space — a new capitalized word
 * (a fresh sentence "…Z. This Agreement …", a middle initial "Alice B. Walker")
 * or the end of the paragraph — terminates the list, so the capture never runs
 * past the preamble sentence. The three arms are mutually exclusive (a char is a
 * non-period, a period with no following space, or a period with a following
 * space), so the `+` is unambiguous — no backtracking (spec-v8 §5). Kept
 * case-insensitive so an ALL-CAPS preamble ("BY AND AMONG …") still reads.
 */
const AMONG_RE = /\bamong\s+((?:[^.;\n]|\.(?!\s|$)|\.(?=\s+(?:and\s|["“(])))+)(?:[.;]|$)/gi;

/**
 * The period of a middle initial inside a personal name: "by and among Maya
 * R. Okafor, Daniel Reyes and Priya Natarajan" ended the list at "Maya R",
 * so an LLC agreement among three individuals registered one party, named
 * "Maya R". `BETWEEN_RE` already declines to end a name on a lone capital;
 * this is the same call for "among". Case-SENSITIVE on purpose (AMONG_RE is
 * not), and a reference noun is excluded, so "the Members listed on Schedule
 * A. The Members agree …" still ends the list.
 */
const MIDDLE_INITIAL_DOT = new RegExp(
  String.raw`(?<!\b(?:${ATTACHMENT_KIND}|Section|Article|Class|Series|Part|Tranche)\s[A-Z])(?<=\b[A-Z][a-z]+\s[A-Z])\.(?=\s+[A-Z][a-z])`,
  "g",
);

// A member that is nothing but an entity-type suffix — produced when an "among"
// list separates the suffix from the name with a comma ("Alpha Holdings, L.P.")
// and `AMONG_SEP` splits on that comma. The name (e.g. "Alpha Holdings") is kept
// on its own; the bare "L.P." / "LLC" fragment is not a party.
const BARE_ENTITY_SUFFIX = new RegExp(`^(?:${LEGAL_SUFFIX})$`, "i");

/**
 * Split an "among" party list into members. Consumes the Oxford / non-Oxford
 * comma and the trailing "and" as ONE separator ("X, Y, and Z" and "X, Y and
 * Z" both yield three). Each member is name-cleaned downstream, and
 * `cleanPartyName` rejects a lowercase-leading entity descriptor ("a Delaware
 * corporation") on its own, so a mixed list of names and descriptors keeps only
 * the names. Case-insensitive so an ALL-CAPS preamble's "… AND …" join is
 * consumed as a separator, not left glued to the last member ("AND GAMMA LTD").
 */
const AMONG_SEP = /\s*,\s*(?:and\s+)?|\s+and\s+/i;

/**
 * `between X and Y` names the contracting parties only inside an actual
 * preamble. The same three words are everywhere in ordinary drafting — "the
 * difference **between** Gross Revenue and Net Revenue", "any conflict
 * **between** this MSA and any Statement of Work" — and reading those as a
 * preamble invents parties named "Gross Revenue" and "Net Revenue for the
 * applicable period". A junk party is not inert: STRUCT-006 treats it as a
 * real name and stops reporting the term as undefined, and every rule that
 * tallies by party (RISK-002) reports a count against it.
 *
 * So the phrase must be introduced the way a preamble introduces it. The
 * corpus writes exactly three forms:
 *   1. `… by and between X and Y`;
 *   2. `… is made / entered into / executed / dated … between X and Y`;
 *   3. `This Statement of Work is between X and Y` — the instrument names
 *      ITSELF as the sentence's subject, so the lead-in is anchored to the
 *      start of the sentence and must end on the copula. That anchor is what
 *      keeps a fee sentence out: "The Service Fee **is the difference**
 *      between Gross Revenue and Net Revenue" opens the same way but does not
 *      end on `is`, and "**Fees payable** under this Agreement are …" does not
 *      open with the instrument at all.
 * A bare instrument noun immediately before the word also reads (`the Master
 * Services Agreement between X and Y` — an SOW naming its parent contract).
 * Anything else is prose that merely contains the word.
 *
 * The `\.(?!\s)` alternative keeps each lead-in window inside one sentence
 * while tolerating an in-word period, so a statutory citation in the recital
 * ("entered into pursuant to 45 CFR § 164.504(e) between …") still reads. The
 * window is 160 chars because a real recital runs long: the DPA corpus writes
 * 114 chars of statutory citation between "entered into" and "between".
 */
const INSTRUMENT =
  "(?:agreement|contract|amendment|addendum|lease|deed|indenture|memorandum|mou|nda|msa|sow|dpa|baa|eula|guaranty|note|assignment|release|licence|licen[cs]e)";

/**
 * The instrument's own title, where a cover block puts it in front of the
 * party's name: "OPERATING AGREEMENT OF Harbor Point Ventures LLC", "DEED OF
 * TRUST OF ...". Anchored at the start of the captured name and requiring the
 * "of", so an entity whose name merely contains one of these words is
 * untouched. Three words may precede the instrument noun, because Delaware
 * titles the document by its statute: "LIMITED LIABILITY COMPANY AGREEMENT OF
 * HARBORLIGHT DESIGN LLC" registered a party named with the whole title.
 */
const TITLE_BEFORE_NAME = new RegExp(
  String.raw`^(?:this\s+)?(?:[A-Za-z]+\s+){0,3}${INSTRUMENT}\s+of\s+`,
  "i",
);

/**
 * The preamble's own lead-in, where an ALL-CAPS instrument puts it in front of
 * the party's name. `PARTY_DECL` tells a name from prose by capitalization, and
 * an all-caps preamble offers no contrast at all: every word of "THIS AGREEMENT
 * IS ENTERED INTO BY AND BETWEEN VERTEX SYSTEMS LLC" starts with a capital, so
 * the name run walked back through the whole lead-in and registered a party
 * named "ENTERED INTO BY AND BETWEEN VERTEX SYSTEMS" — with the real party's
 * role attached, standing beside the real party that `BETWEEN_RE` reads from
 * the same sentence. Two parties became four, and every rule that tallies by
 * party (RISK-002, STRUCT-017, OBLI-002) counted the phantoms.
 *
 * Stripped only from the FRONT of the captured name, and only as whole words
 * followed by a space, so a name that CONTAINS one of these words keeps it
 * ("SMITH AND WESSON", "BANK OF AMERICA") and a name that merely starts with
 * the same letters is untouched ("AT&T" is not "AT ").
 */
const PREAMBLE_LEADIN_BEFORE_NAME = new RegExp(
  String.raw`^(?:(?:this|that|the|and|or|by|between|among|with|is|are|be|made|make|entered|enter|into|dated|as|of|effective|on|hereby|witnesseth|now|therefore|whereas|to|for|in|at|it|${INSTRUMENT})\s+)+`,
  "i",
);

// A month's abbreviation period is inside the sentence too: "made as of Apr.
// 14, 2026 between …" ended the preamble's lead-in at "Apr.", and three
// family-law agreements were reported as naming no parties at all.
const SAME_SENTENCE = String.raw`(?:[^.;\n]|\.(?!\s)|(?<=\b(?:Jan|Feb|Mar|Apr|Jun|Jul|Aug|Sept?|Oct|Nov|Dec))\.(?=\s+\d))`;
/**
 * How much front matter the preamble window covers when the paragraph count
 * is small — about a page, which is where a preamble lives in any layout.
 */
const PREAMBLE_CHAR_FLOOR = 2500;

/**
 * How much of a document's tail the signature window covers when the
 * paragraph count is small. See the window itself for why a fraction of the
 * paragraph count cannot do this job alone.
 */
const SIGNATURE_CHAR_FLOOR = 4000;

/** The number of leading paragraphs whose text totals at least `chars`. */
/** {@link paragraphsCovering} read from the END: how many trailing paragraphs
 * it takes to cover `chars` characters. */
function paragraphsCoveringFromEnd(
  paragraphs: ReadonlyArray<{ text: string }>,
  chars: number,
): number {
  let total = 0;
  let n = 0;
  while (n < paragraphs.length && total < chars) {
    total += paragraphs[paragraphs.length - 1 - n]!.text.length;
    n += 1;
  }
  return n;
}

function paragraphsCovering(paragraphs: ReadonlyArray<{ text: string }>, chars: number): number {
  let total = 0;
  let n = 0;
  while (n < paragraphs.length && total < chars) {
    total += paragraphs[n]!.text.length;
    n += 1;
  }
  return n;
}

const PREAMBLE_LEAD = new RegExp(
  "(?:" +
    String.raw`\bby\s+and\s+` +
    "|" +
    `\\b${INSTRUMENT}\\s+` +
    "|" +
    String.raw`(?:^|[.;]\s)\s*(?:this|the)\s+${SAME_SENTENCE}{0,80}\b(?:is|are|was|were)\s+` +
    "|" +
    String.raw`\b(?:made|entered\s+into|executed|dated|effective)\b${SAME_SENTENCE}{0,160}` +
    ")$",
  "i",
);

/**
 * A TITLE that shares the preamble's paragraph.
 *
 * A flat paste — a PDF copy, a blank-line-stripped export — merges the title
 * line into the paragraph below it, so "This Lease is between Landlord …" no
 * longer STARTS the paragraph and `PREAMBLE_LEAD`'s start anchor fails. Every
 * party in the document was lost with it: a triple net lease whose parties
 * extract cleanly in the normal layout extracted NONE once its blank lines
 * were stripped.
 *
 * Case-SENSITIVE by design, and deliberately not folded into `PREAMBLE_LEAD`,
 * which carries the `i` flag: a title is capitalized, and the run must stop at
 * the first lowercase word. That is what keeps an ordinary sentence —
 * "Landlord shall provide notice of the difference and the amount is …" — from
 * reading as a title followed by a preamble.
 */
const TITLE_BEFORE_PREAMBLE = /^(?:[A-Z(][^\s.;]*\s+){1,12}(?=(?:This|The)\s)/;

/** `PREAMBLE_LEAD`, tolerating a title line merged in front of the preamble. */
/**
 * The lead-ins that only a PREAMBLE carries. `PREAMBLE_LEAD` also accepts a
 * bare instrument noun ("Agreement between …"), which a document title carries
 * too, so the two are distinguished here rather than conflated.
 */
const STRONG_PREAMBLE_LEAD = new RegExp(
  "(?:" +
    String.raw`\bby\s+and\s+` +
    "|" +
    String.raw`(?:^|[.;]\s)\s*(?:this|the)\s+${SAME_SENTENCE}{0,80}\b(?:is|are|was|were)\s+` +
    "|" +
    String.raw`\b(?:made|entered\s+into|executed|dated|effective)\b${SAME_SENTENCE}{0,160}` +
    ")$",
  "i",
);

/**
 * A standalone document title: a short line, no terminal sentence punctuation,
 * and no lower-case sentence body — either ALL CAPS or Title Case.
 */
function isDocumentTitleLine(text: string): boolean {
  const line = text.trim();
  if (line.length === 0 || line.length > 120) return false;
  if (/[.;:!?]$/.test(line)) return false;
  const letters = line.replace(/[^A-Za-z]/g, "");
  if (letters.length === 0) return false;
  const allCaps = letters === letters.toUpperCase();
  const titleCase = line
    .split(/\s+/)
    .every((w) => !/^[a-z]/.test(w) || TITLE_CASE_MINOR_WORD.test(w));
  return allCaps || titleCase;
}

/** The words a Title Case line is allowed to leave lower-case. */
const TITLE_CASE_MINOR_WORD =
  /^(?:a|an|the|and|or|nor|but|for|of|to|in|on|at|by|with|from|as|per)$/i;

function hasPreambleLead(lead: string): boolean {
  if (PREAMBLE_LEAD.test(lead)) return true;
  const withoutTitle = lead.replace(TITLE_BEFORE_PREAMBLE, "");
  return withoutTitle !== lead && PREAMBLE_LEAD.test(withoutTitle);
}

/**
 * A LABELED party line: "Data Exporter: Globex EU SARL, a French société à
 * responsabilité limitée, 15 rue Lafayette, 75009 Paris, France".
 *
 * The SCC annexes, the UK IDTA tables and certificates of insurance name their
 * parties this way — no preamble, no "between", and often a foreign entity
 * type the declaration pattern does not know. Without this path STRUCT-001
 * reported "Vaulytica could not identify the parties to this Agreement" about
 * a document naming them under a "Parties" heading.
 *
 * The label must open the line and the name must be capitalized, so a
 * descriptive sentence ("Recipient: the party receiving Confidential
 * Information") is not read as a party name.
 */
/** The role labels a party line or a role-first preamble uses. */
const PARTY_ROLE_LABEL = String.raw`Data\s+Exporter|Data\s+Importer|Exporter|Importer|Discloser|Disclosing\s+Party|Recipient|Receiving\s+Party|Covered\s+Entity|Business\s+Associate|Controller|Processor|Sub-?processor|Service\s+Provider|Subcontractor|Sublicensee|Sublessee|Landlord|Tenant|Lessor|Lessee|Licensor|Licensee|Buyer|Seller|Purchaser|Vendor|Supplier|Provider|Customer|Client|Company|Employer|Employee|Contractor|Consultant|Borrower|Lender|Guarantor|Trustee|Grantor|Settlor|Named\s+Insured|Insured|Insurer|Producer|Sponsor|Party\s+[AB]`;

const LABELED_PARTY = new RegExp(
  // The name body absorbs an in-abbreviation period — one followed by a
  // non-space ("J.P.", "N.A.") or by a Capitalized continuation ("J.P. Morgan")
  // — but stops at a sentence period (followed by a space + lowercase word, or
  // end). Without this, a name whose first token is an initialed abbreviation
  // ("Lender: J.P. Morgan Chase Bank") failed the `{2,80}` minimum at the first
  // period and was dropped entirely, so a labeled-only document (SCC annex,
  // IDTA table) reported STRUCT-001 "could not identify the parties".
  // A label is the WHOLE label: "Media Company: Brightwater Media Group LLC"
  // registered the party with the role "Company", the tail of a label this
  // list does not know, and the ledger named its obligor "company". A known
  // label that is the tail of a line's first words is someone else's label
  // (mid-line, in flattened text, it may follow any word), so at a line's
  // start the qualifier joins the role — "Media Company" — while "Our
  // Client:" is the Client. "|"
  // is a table's colon ("Data Exporter | Meridiaan Zorgtechnologie B.V.").
  String.raw`(?:^|(?<=[\s\n]))(?<!(?:^|\n)[ \t]*(?!(?:Our|Your|Their|The|This|Each|Such)\b)[A-Z][a-z]+[ \t])((?:(?<=(?:^|\n)[ \t]*)(?!(?:Our|Your|Their|The|This|Each|Such)\b)[A-Z][a-z]+[ \t])?(?:${PARTY_ROLE_LABEL}))\s*[:|]\s*(?!\s)([A-Z](?:[^\n,;.|]|\.(?!\s|$)|\.(?=\s+[A-Z])){2,80})`,
  "g",
);

/**
 * The role labels of a ONE-SIDED instrument, whose preamble names its parties
 * as "<Name> (the \"<Role>\")" with no entity-type suffix — an individual
 * guarantor, a trust settlor, an insured. PARTY_DECL requires an entity type,
 * so those parties went uncaptured and STRUCT-001 reported "no parties" about
 * a guaranty / security agreement / trust / insurance summary that names them
 * plainly ("by Harold Vance (the \"Guarantor\") in favor of … (the
 * \"Lender\")").
 *
 * Deliberately EXCLUDES the reciprocal roles (Receiving Party, Recipient,
 * Discloser, Disclosing Party) a MUTUAL agreement uses: an obligation stated
 * on "the Receiving Party" is borne by whichever party is receiving, so
 * surfacing that role as a single party would make OBLI-002 read the
 * role-based mutuality as a one-sided (asymmetric) obligation. These
 * one-sided roles denote a fixed position only one party holds.
 */
// A power of attorney names its two sides "<Name> (the \"Principal\")" and
// "<Name> (the \"Agent\"/\"Attorney-in-Fact\")" with no entity-type suffix, so
// PARTY_DECL missed both and STRUCT-001 reported "no parties" on a plainly
// captioned POA. "Agent"/"Principal" are quote-anchored on both sides here, so
// a credit agreement's "Administrative Agent" (a space, not a quote, precedes
// "Agent") is untouched.
// The CONVEYANCE, TENANCY, and EMPLOYMENT pairs belong here by the same test
// the paragraph above states: a seller is never also the buyer, a landlord
// never also the tenant. They were missing, and the form that names parties
// this way is not a rarity — a Texas One to Four Family Residential Contract
// opens "The seller, Thomas Aurelio Harper and Eleanor Marguerite Harper (the
// \"Seller\"), agrees to sell and convey to the buyer, Nadia Harper Okonkwo
// (the \"Buyer\")", which is a numbered PARTIES section rather than a
// "between" preamble. It reported STRUCT-001 "No parties identified" about a
// contract whose first numbered paragraph is headed PARTIES.
//
// Licensor / Licensee and Discloser / Recipient stay OUT: a cross-licence and
// a mutual NDA put both parties in both roles, and surfacing one of them as a
// single party would make OBLI-002 read a role-stated mutual obligation as
// one-sided.
const ONE_SIDED_ROLE = String.raw`Guarantor|Grantor|Grantee|Settlor|Trustor|Trustee|Beneficiary|Debtor|Secured\s+Party|Creditor|Mortgagor|Mortgagee|Pledgor|Pledgee|Assignor|Assignee|Surety|Maker|Payee|Borrower|Lender|Insured|Insurer|Named\s+Insured|Indemnitor|Indemnitee|Principal|Attorney-in-Fact|Agent|Seller|Buyer|Purchaser|Landlord|Tenant|Lessor|Lessee|Sublessor|Sublessee|Sublandlord|Subtenant|Franchisor|Franchisee|Employer|Employee`;
// The paren may carry more than the one role — a revocable trust names one
// person as both settlor and trustee: "Margaret Okafor (the \"Grantor\" and
// initial \"Trustee\")" — so allow trailing content (no nested close paren)
// after the role before the paren closes.
// The name must START at a word edge: without one, "Manchester M4 5CD (the
// "Employee")" registered a party "CD" out of the tail of a UK postcode.
const ROLE_LABELED_PARTY = new RegExp(
  String.raw`(?<![\w&.'’-])([A-Z][\w&.,'’-]{0,80}(?:\s+[A-Z][\w&.,'’-]{0,80}){0,5})\s*\(\s*(?:(?:${DEFINITION_LEAD_WORD}),?\s+){0,4}(?:the\s+)?["“”'](${ONE_SIDED_ROLE})["“”'][^)]{0,60}\)`,
  "g",
);

/**
 * The same shape in an ALL-CAPS instrument.
 *
 * Old-form guaranties, bonds, and powers of attorney are set in capitals from
 * the caption to the signature: `BY MARTIN R. ODEGAARD … (THE "GUARANTOR"), IN
 * FAVOR OF NORTHLAND MERCANTILE BANK, N.A. (THE "LENDER")`. The pattern above
 * is case-SENSITIVE — its lead-in "the" and its Title-Case role names — so an
 * all-caps document registered no parties at all and STRUCT-001 reported "could
 * not identify the parties" about a preamble that names both.
 *
 * Used ONLY when the document offers no case contrast, and the NAME capture is
 * restricted to all-caps, so nothing a mixed-case document produces can change.
 */
const ROLE_LABELED_PARTY_CAPS = new RegExp(
  String.raw`(?<![\w&.'’-])([A-Z][A-Z&.,'’\d-]{0,80}(?:\s+[A-Z][A-Z&.,'’\d-]{0,80}){0,5})\s*\(\s*(?:THE\s+)?["“”'](${ONE_SIDED_ROLE})["“”'][^)]{0,60}\)`,
  "gi",
);

/**
 * A NATURAL PERSON introduced by a personal descriptor before the role.
 *
 * Every deed, affidavit, and personal instrument names its human parties this
 * way, and a Louisiana Act of Cash Sale — the deed used in every property
 * transfer in the state — is the plainest example there is:
 *
 *   THOMAS AURELIO HARPER, a person of the full age of majority, domiciled in
 *   the Parish of Orleans, State of Louisiana, whose mailing address is 412
 *   Sycamore Lane, New Orleans, Louisiana 70118 (the "Vendor"),
 *
 * `PARTY_DECL` reaches the entity form of that sentence — "Acme Inc., a
 * Delaware corporation with its principal place of business at … (the
 * 'Company')" — because it requires an ENTITY TYPE, and a human being has
 * none. The two role-parenthetical readers reach it only when the paren
 * FOLLOWS the name directly, and here a clause of description stands between
 * them. So the act of sale reported "No parties identified" about a document
 * whose two appearing parties are named in capitals on its face.
 *
 * The whole chain is required — a name, a comma, an article, a
 * natural-person noun, and the role parenthetical within the same
 * paren-free run — so ordinary prose cannot trip it.
 */
const NATURAL_PERSON_NOUN = String.raw`person|individual|adult|natural\s+person|resident|citizen|widow|widower|majority|(?:un)?married\s+(?:man|woman|person)|single\s+(?:man|woman|person)`;
/**
 * The roles this reader accepts. It is NOT {@link ONE_SIDED_ROLE}: that list is
 * shared with the readers that also see ENTITY parties, and widening it there
 * makes the paren reader shadow `PARTY_DECL` with a differently-normalized name
 * — "Vertex Systeme GmbH (the 'Vendor')" registered with its suffix where
 * `PARTY_DECL` registers it without. A human being is never a GmbH, so this
 * reader can take the commercial roles the shared list must leave out.
 */
const NATURAL_PERSON_ROLE = String.raw`${ONE_SIDED_ROLE}|Vendor|Customer|Client|Contractor|Consultant|Licensor|Licensee|Company|Executive`;
/**
 * A party named with a FOREIGN entity suffix, declaring its role in the same
 * breath.
 *
 * `ENTITY_TYPES` is a US list with three European strays (GmbH, AG, PLC), and
 * a cross-border agreement is the ordinary case rather than the exotic one. A
 * mutual NDA between a Delaware corporation and 'Vantablack Therapeutics AS
 * ("Vantablack")' reported ONE party: the Norwegian side was invisible, and a
 * party that is invisible takes its role with it — every rule that compares an
 * obligor against the party set then reads a mutual agreement as one-sided.
 *
 * The suffixes cannot go in `ENTITY_TYPES`, where the role parenthetical is
 * OPTIONAL: "AS", "SA", "BV", "NV", "SL" and "KK" are ordinary words or
 * abbreviations, and an ALL-CAPS instrument would manufacture a party out of
 * every "SUCH AS". Requiring the parenthetical to follow the suffix IMMEDIATELY
 * is what makes them safe — no prose reads "… AS (\"Vantablack\")".
 */
const FOREIGN_ENTITY_SUFFIX = String.raw`A/S|AS|ASA|AB|Oyj|Oy|ApS|B\.V\.|BV|N\.V\.|NV|S\.A\.S\.|SAS|S\.A\.|SA|S\.p\.A\.|SpA|S\.r\.l\.|Srl|S\.L\.|SL|SARL|S\.à\s?r\.l\.|KGaA|GmbH|K\.K\.|KK|Pte\.?\s+Ltd\.?|Pty\.?\s+Ltd\.?|Sdn\.?\s+Bhd\.?`;
/**
 * A trailing foreign entity suffix, for reconciling the two spellings the
 * readers can produce for one party. Built from {@link FOREIGN_ENTITY_SUFFIX}
 * so there is one list, not two that drift.
 */
const FOREIGN_SUFFIX_TAIL = new RegExp(
  // Every literal dot in the list is made OPTIONAL. `cleanPartyName` strips a
  // trailing period, so the stored name is "Delta Logistiek B.V" while the list
  // spells `B\.V\.` — an exact match never fired and the B.V. party stayed
  // split in two.
  String.raw`(?<![\s,])[\s,]+(?:${FOREIGN_ENTITY_SUFFIX.replace(/\\\./g, String.raw`\.?`)})\.?$`,
  "i",
);

const FOREIGN_ENTITY_ROLE_PARTY = new RegExp(
  String.raw`([A-Z][\w&.'’-]{0,80}(?:\s+[A-Z][\w&.'’-]{0,80}){0,5})\s+(${FOREIGN_ENTITY_SUFFIX})\s*\(\s*(?:(?:the|each|collectively,?|together|individually|(?:${DEFINITION_LEAD_WORD}),?)\s+){0,6}["“”']([^"”'’)]{1,60})["“”']\s*\)`,
  "g",
);

/**
 * A person described by ADDRESS, the way a company is described by its state
 * and entity type: "Samuel J. Ortega of 418 Maple Avenue, Madison, Wisconsin
 * 53703 ("Seller") sells … to Leah M. Brandt of 92 Lakeview Drive, … ("Buyer")".
 * A clean vehicle bill of sale reported "No parties identified". The address
 * must open with a street number, and the name is case-SENSITIVE — every word
 * capitalized — so "sells and transfers to" cannot join it.
 */
const ADDRESSED_PERSON_ROLE_PARTY = new RegExp(
  String.raw`([A-Z][\w&.'’-]{0,80}(?:\s+[A-Z][\w&.'’-]{0,80}){1,4})\s*,?\s+(?:of|residing\s+at|whose\s+address\s+is)\s+\d[^)(]{0,160}?\(\s*(?:(?:${DEFINITION_LEAD_WORD}),?\s+){0,4}(?:the\s+)?["“”'’](${NATURAL_PERSON_ROLE})["“”'’][^)]{0,60}\)`,
  "g",
);

/**
 * The ENGLISH party clause: "Fernhollow Analytics Limited, incorporated and
 * registered in England and Wales with company number 11234567 whose
 * registered office is at 22 Bridge Street, Cambridge CB2 1UA ("Fernhollow")".
 * "Limited" is not a US entity type, so a clean English NDA found one party
 * (through "Ltd"), without its defined name, and STRUCT-006 reported the other
 * party's legal name as an undefined term. The registration clause is
 * required, which ordinary prose never carries.
 *
 * The comma before "incorporated", the capitals of "LIMITED", the company
 * number set in its own parentheses, and the defined name itself are all
 * optional: the standard precedent writes "HARROW MILLING LIMITED incorporated
 * and registered in England and Wales with company number 01234567 …", and a
 * mutual NDA often names no role at all. The gap to the role may not cross a
 * ";" or the next numbered party, so a roleless first party cannot take the
 * second party's role.
 *
 * An LLP is "a limited liability partnership incorporated in …", not "a
 * company", and a firm's name carries an ampersand ("HARROW & PARTNERS LLP").
 */
const REGISTERED_COMPANY_PARTY = new RegExp(
  String.raw`(?<![\w&.'’-])([A-Z][\w&.'’-]*(?:\s+(?:&\s+)?[A-Z][\w&.'’-]*){0,6}\s+(?:Limited|LIMITED|Ltd\.?|LTD\.?|PLC|plc|LLP))(?:\s*,?\s*(?:an?\s+(?:company|limited\s+liability\s+partnership|public\s+limited\s+company|private\s+company(?:\s+limited\s+by\s+shares)?)\s+)?(?:incorporated|registered)\b)(?:(?:(?!\s+and\s+\(\d)[^();]|\((?!\d{1,2}\))[^()]{0,60}\)){0,240}?\(\s*(?:(?:${DEFINITION_LEAD_WORD}),?\s+){0,4}(?:the\s+)?["“”'‘’]([^"“”'‘’)]{1,40})["“”'‘’]\s*\))?`,
  "g",
);

/**
 * A COMPANY described by its ADDRESS, the way a person is: "HARROW MILLING
 * LIMITED (company number 1234567) of 1 Queen Street, Auckland (the
 * 'Supplier')" — the New Zealand and Australian precedent, with no
 * "incorporated". `REGISTRATION_NUMBER` blanks the bracketed number before
 * any pattern runs, so what is left is a suffixed name, "of" and an address,
 * and `ADDRESSED_PERSON_ROLE_PARTY` reads that shape only for a natural
 * person's roles. The corporate suffix is what makes any role safe to take
 * here; the party was reported missing altogether.
 */
const ADDRESSED_COMPANY_PARTY = new RegExp(
  String.raw`(?<![\w&.'’-])([A-Z][\w&.'’-]*(?:\s+(?:&\s+)?[A-Z][\w&.'’-]*){0,6}\s+(?:Limited|LIMITED|Ltd\.?|LTD\.?|PLC|plc|LLP|Pty\.?\s+Ltd\.?|PTY\.?\s+LTD\.?))\s*,?\s+(?:of|whose\s+(?:registered\s+)?(?:office|address)\s+is\s+at|having\s+its\s+registered\s+office\s+at)\s+[^();]{0,160}?\(\s*(?:(?:${DEFINITION_LEAD_WORD}),?\s+){0,4}(?:the\s+)?["“”'‘’]([^"“”'‘’)]{1,40})["“”'‘’]\s*\)`,
  "g",
);

const NATURAL_PERSON_ROLE_PARTY = new RegExp(
  String.raw`([A-Z][\w&.'’-]{0,80}(?:\s+[A-Z][\w&.'’-]{0,80}){0,5})\s*,\s*(?:an?|the)\s+(?:${NATURAL_PERSON_NOUN})\b[^)(]{0,240}?\(\s*(?:(?:${DEFINITION_LEAD_WORD}),?\s+){0,4}(?:the\s+)?["“”'’](${NATURAL_PERSON_ROLE})["“”'’][^)]{0,60}\)`,
  "gi",
);

/** True when the text offers no case contrast, so capitalization is not evidence. */
function isAllCapsText(text: string): boolean {
  return /[A-Z]/.test(text) && text === text.toUpperCase();
}

/**
 * A role-first preamble names the party as `<Role>, <Legal Name>`: "between
 * Covered Entity, Acme Health LLC, a Delaware limited liability company
 * (\"Covered Entity\"), and Business Associate, Globex Services Inc." The
 * label is not part of the name, and keeping it produced parties literally
 * named "Covered Entity, Acme Health LLC" — a string that appears nowhere else
 * in the document, so every rule matching a party surface against the text
 * missed it. The comma is required, so a company whose name simply starts with
 * a role word ("Trustee Services LLC") is untouched.
 */
const LEADING_ROLE = new RegExp(String.raw`^(${PARTY_ROLE_LABEL})\s*,\s*(?=[A-Z])`, "i");

/**
 * A lead-in that DISCLAIMS the very relationship its "between" names —
 * "does not constitute a contract between", "creates no partnership between",
 * "nothing herein forms a joint venture between". Scoped to the tail of the
 * lead-in so an earlier unrelated negation in the paragraph does not suppress
 * a real preamble.
 */
/**
 * A disclaimer of the relationship, tested against everything before the
 * candidate name. `NEGATED_PREAMBLE` is the same idea for `BETWEEN_RE`, but it
 * deliberately refuses to cross the word "between" — there the lead ends
 * before it. Here the names sit AFTER the connective, so the lead contains it.
 */
/**
 * How far back a per-match guard reads.
 *
 * Each of these asks a question about the text BEFORE a match — is this
 * occurrence inside a disclaimed relationship, does a preamble lead into this
 * "between", which party declaration is nearest before this d/b/a — and each
 * used to slice the whole preceding document to ask it. That is O(n) per match,
 * and a preamble naming many parties is an ordinary contract: 480 KB of party
 * list spent twelve SECONDS here.
 *
 * A window is also the more correct reading. `DISCLAIMED_RELATIONSHIP` cannot
 * cross a `.`, `;` or newline, so it can only fire within one sentence, and a
 * disclaimer four thousand characters earlier suppressing a party here was
 * never the intent — it is a preamble lead, not the whole instrument.
 */
const LEAD_WINDOW = 4000;

const DISCLAIMED_RELATIONSHIP =
  /\b(?:not|no|nothing|never|neither)\b[^.;\n]{0,120}?\b(?:constitute|create|form|imply|establish|give\s+rise\s+to|amount\s+to)\w*/i;

const NEGATED_PREAMBLE =
  /\b(?:not|no|nothing|never|neither)\b(?:[^.;\n](?!\bbetween\b)){0,80}(?:constitute|create|form|imply|establish|give\s+rise\s+to|amount\s+to)\w*(?:[^.;\n](?!\bbetween\b)){0,40}$/i;

/**
 * The signature-block labels whose VALUE is a person's name. All four of
 * "By:", "Name:", "Title:" and "Date:" mark a signature-block line, but only
 * the first two carry a name after them.
 * Stripping any of the four and registering what followed turned the
 * execution date of a signed form into a party: a contributor license
 * agreement ending in "Date: May 14, 2026" reported one party, named
 * "May 14, 2026" — which also masked the true finding that the form names
 * no parties the extractor can read.
 */
// "|" is a signature TABLE's colon: "Name | Aurelie Vandenbroucke" is the
// "Name:" cell beside its value.
const SIGNATURE_NAME_LINE = /^(?:By|Name)\s*[:|]?\s*/i;

/**
 * Every "By:" / "Name:" segment in a signature paragraph, not just the
 * leading one. Two-column e-signature blocks flatten to one line with
 * both parties' "By:"/"Name:" fields; capturing each segment recovers
 * the second party the leading-anchored regex drops. (v7 §7.)
 */
// The letters are UNICODE: `[A-Z][\w…]` stopped at "Sj" in "Annika Sjöberg",
// the terminator lookahead failed, and the signer was skipped — while the same
// block laid out one line per paragraph registered her. And a CONFORMED
// signature repeats the printed name ("By: /s/ Desmond Achterberg Desmond
// Achterberg Chief Executive Officer"), which left no terminator within five
// words; the repetition itself now ends the name.
const SIGNATURE_FIELD =
  /(?<![\p{L}\p{N}_])(?:By|Name)\s*[:|]\s*(?:\/s\/\s*)?(\p{Lu}[\p{L}\p{N}_.'’-]*(?:\s+\p{Lu}[\p{L}\p{N}_.'’-]*){0,4}?)(?=\s+(?:By|Name|Title|Date|its)(?![\p{L}\p{N}_])|[,;]|\t|\s{2,}|$|\s+\1(?![\p{L}\p{N}_]))/gu;

/**
 * "doing business as" / "d/b/a" operating name following a legal name.
 * Capture both names; the operating name becomes the party's `dba`.
 */
const DBA_RE =
  /\b(?:d\/b\/a|d\.b\.a\.|dba|doing business as)\s+["“”']?([A-Z][\w&.,'’-]*(?:\s+[A-Z][\w&.,'’-]*){0,5})/gi;

/**
 * The first-person self-declaration that opens a PERSONAL INSTRUMENT.
 *
 * "I, Eleanor Marguerite Harper, of 412 Sycamore Lane, Columbus, Ohio, being
 * of sound mind and memory, make, publish, and declare this to be my Last Will
 * and Testament." Every will, codicil, affidavit, declaration under penalty of
 * perjury, power of attorney, self-proving affidavit, and acknowledgment opens
 * this way, and the extractor recognized none of them: a document with one
 * party and no "between" reported **no party at all**.
 *
 * The consequence is not a missing row in a table. STRUCT-006 subtracts the
 * PARTY NAMES from its undefined-Title-Case candidates, so a well-drafted will
 * was told that its executor and its residuary beneficiary — "Thomas Aurelio
 * Harper", "Nadia Harper Okonkwo" — are terms it forgot to define. Every rule
 * that reasons about who the parties are was reading an empty list.
 *
 * The declaration VERB is required, and the list is the operative-language
 * one: an "I" that merely narrates ("I understand that…", "I have reviewed…")
 * is not a party declaration. The name is bounded to four words and must be
 * Title-Case, and the address clause that usually follows is skipped by
 * allowing an "of …" run before the verb.
 */
const SELF_DECLARATION_VERB = String.raw`make|makes|made|publish|declare|declares|hereby\s+declare|revoke|nominate|appoint|constitute|give|devise|bequeath|certify|state|depose|swear|affirm|acknowledge|being\s+(?:first\s+)?duly\s+sworn|being\s+of\s+sound\s+mind`;
const SELF_DECLARATION = new RegExp(
  String.raw`(?:^|[.;]\s+)I,\s+([A-Z][\w.'’-]*(?:\s+[A-Z][\w.'’-]*){1,3}),` +
    String.raw`(?:[^.;]{0,240}?)\b(?:${SELF_DECLARATION_VERB})\b`,
  "m",
);

export function extractParties(tree: DocumentTree): Party[] {
  const partyMap = new Map<string, Party>();
  const allText: { text: string; pos: (start: number, end: number) => DocPosition }[] = [];

  // The FIRST HEADING is read as a line, the way pasted text gives it. A
  // letter's letterhead — "BRIGHTWATER & OSEI LLP" — set in larger type is a
  // PDF's first heading, and with paragraphs alone the engagement letter
  // reported "No parties identified" for the firm that wrote it.
  const firstSection = tree.sections[0];
  const firstHeading = (firstSection?.heading ?? "").trim();
  if (firstSection && firstHeading) {
    allText.push({
      text: firstHeading,
      pos: (start, end) => ({ section_id: firstSection.id, start, end }),
    });
  }

  forEachParagraph(tree, (ctx) => {
    allText.push({
      // A company's REGISTRATION NUMBER sits between its name and the rest of
      // the party clause — "Harbourview Health Group Pty Ltd (ABN 12 345 678
      // 901) of 200 George Street, Sydney NSW 2000 (the "Customer")" — and
      // every reader that joins a name to its role stopped at it, so the
      // Customer lost its role. Blanked to spaces of the same length, so every
      // offset still points at the document.
      text: ctx.text.replace(REGISTRATION_NUMBER, (m) => " ".repeat(m.length)),
      pos: (start, end) => ({
        section_id: ctx.section.id,
        paragraph_id: ctx.paragraph.id,
        start: ctx.start + start,
        end: ctx.start + end,
      }),
    });
  });

  // Determine the preamble: first 25% by paragraph count.
  // A purely proportional window collapses on short documents: a four-paragraph
  // agreement scans only paragraph 1 — usually the title — so a preamble
  // sitting in paragraph 2 is never read and the document reports "could not
  // identify the parties" while naming them in plain sight. The preamble is a
  // fixed feature of the front matter, not a proportion of the body, so give it
  // a floor of the first few paragraphs.
  //
  // A paragraph COUNT is a fact about the layout, not about the document. The
  // same option-grant notice arrives as twenty-one paragraphs with its blank
  // lines and as six without them — a PDF copy-paste, where each numbered
  // section runs into its heading — and a quarter of six is one paragraph
  // past the preamble. The grant reported "No parties identified" while
  // naming the company, its state, and its defined role in plain sight. So
  // the window is also floored in CHARACTERS: enough paragraphs to cover the
  // front matter however the text happens to be chunked.
  const preambleCount = Math.max(
    3,
    Math.ceil(allText.length * 0.25),
    paragraphsCovering(allText, PREAMBLE_CHAR_FLOOR),
  );

  for (let i = 0; i < preambleCount && i < allText.length; i += 1) {
    // TWO PEOPLE WITH ONE ROLE. "Gregory T. Whitfield and Anne M. Whitfield
    // (together, "Seller") and Rosa Delgado ("Buyer")" is how a married couple
    // sells a house, and the between-reader split it at the first "and": one
    // party "Gregory T. Whitfield" with no role, and one named "Anne M.
    // Whitfield (together, "Seller") and Rosa Delgado". A nanny agreement's
    // employing couple swallowed the nanny the same way. Each person is
    // registered with the shared role, and the group is blanked (same length)
    // so the readers below see only the other party.
    {
      const entry = allText[i]!;
      let masked = entry.text;
      COLLECTIVE_GROUP.lastIndex = 0;
      let cg: RegExpExecArray | null;
      while ((cg = COLLECTIVE_GROUP.exec(entry.text)) !== null) {
        const role = cg[3]!.trim();
        const first = cleanPartyName(cg[1] ?? "");
        const second = cleanPartyName(cg[2] ?? "");
        // "Harold and Miriam Castellano" share the surname.
        const surname = /\s(\S+)$/.exec(second)?.[1];
        const firstFull = first && !/\s/.test(first) && surname ? `${first} ${surname}` : first;
        for (const name of [firstFull, second]) {
          if (!name || isBoilerplateName(name)) continue;
          registerParty(partyMap, name, {
            role,
            position: entry.pos(cg.index, cg.index + cg[0].length),
          });
        }
        masked =
          masked.slice(0, cg.index) +
          " ".repeat(cg[0].length) +
          masked.slice(cg.index + cg[0].length);
      }
      entry.text = masked;
    }
    const { text, pos } = allText[i]!;
    PARTY_DECL.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = PARTY_DECL.exec(text)) !== null) {
      // Every other extraction path runs its captured name through
      // cleanPartyName; this one did not, so the name char-class baked a
      // trailing comma in ("Acme Corp,") and the same entity registered twice —
      // once dirty here, once cleanly from the `between` preamble, since
      // registerParty keys on the lowercased name.
      // A COVER BLOCK opens with the instrument's own title, and the name
      // run walks straight through it: "OPERATING AGREEMENT OF HARBOR POINT
      // VENTURES LLC / a Delaware limited liability company" registered a
      // party literally named "OPERATING AGREEMENT OF HARBOR POINT VENTURES
      // LLC" — which then stood beside the real party and made RISK-002 read
      // the indemnity as running one way.
      const rawName = cleanPartyName(
        (m[1] ?? "").replace(TITLE_BEFORE_NAME, "").replace(PREAMBLE_LEADIN_BEFORE_NAME, ""),
      );
      const state = m[2];
      // "Pty Ltd" / "Pte. Ltd." is ONE entity type — an Australian proprietary
      // company, a Singapore private company — and the name run took "Pty"
      // as the last word of the name: "Coastline Analytics Pty" of type "Ltd".
      const proprietary = /^(.*?)\s+(Pty|Pte)\.?$/i.exec(rawName);
      const name =
        proprietary && /^(?:ltd\.?|limited)$/i.test(m[3] ?? "") ? proprietary[1]! : rawName;
      const entity =
        proprietary && name !== rawName ? `${proprietary[2]} ${m[3]!.replace(/\.$/, "")}` : m[3];
      const role = m[4];
      if (!name || isBoilerplateName(name)) continue;
      // "individual" DESCRIBES a person only with its article or comma, or a
      // role — "Alex Smith, an individual". Bare, it is the adjective: "that
      // Party's individual property" registered a party named "Party's".
      if (/^individual$/i.test(entity ?? "") && !role && !/(?:,|\ban?)\s*individual\b/i.test(m[0]))
        continue;
      // A DISCLAIMED relationship names the entities precisely to say they are
      // NOT in one: "Nothing in this Agreement creates a partnership among
      // Acme Corp, Beta LLC, and Gamma Inc." `BETWEEN_RE` has always been
      // guarded this way; this path never was, because it could not read an
      // upper-case entity abbreviation at all and so never reached such a
      // sentence.
      if (DISCLAIMED_RELATIONSHIP.test(text.slice(Math.max(0, m.index - LEAD_WINDOW), m.index)))
        continue;
      // COUNSEL named in prose is not a contracting party: a prenup's "Yusuf
      // is represented by Castellano Family Law LLC" registered the law firm.
      if (
        /\b(?:represented\s+by|counsel\s+(?:to|for)|attorneys?\s+for)\s*$/i.test(
          text.slice(Math.max(0, m.index - 40), m.index),
        )
      )
        continue;
      registerParty(partyMap, name, {
        role,
        entity_type: entity,
        jurisdiction_of_formation: state,
        position: pos(m.index, m.index + m[0].length),
      });
    }
    const roleLabeled = isAllCapsText(text) ? ROLE_LABELED_PARTY_CAPS : ROLE_LABELED_PARTY;
    roleLabeled.lastIndex = 0;
    let rm: RegExpExecArray | null;
    while ((rm = roleLabeled.exec(text)) !== null) {
      const name = cleanPartyName(rm[1] ?? "");
      const role = rm[2];
      if (!name || isBoilerplateName(name)) continue;
      // The place a company was FORMED sits right before the role it defines:
      // "Northshore Analytics Inc., a corporation incorporated under the laws
      // of Ontario (the "Employer")" registered a party named "Ontario" with
      // the Employer's role. A jurisdiction is never the party.
      if (FORMATION_LEAD.test(text.slice(Math.max(0, rm.index - 60), rm.index))) continue;
      registerParty(partyMap, name, {
        role,
        position: pos(rm.index, rm.index + rm[0].length),
      });
    }
    // A natural person named with a descriptive clause before the role.
    NATURAL_PERSON_ROLE_PARTY.lastIndex = 0;
    let nm: RegExpExecArray | null;
    while ((nm = NATURAL_PERSON_ROLE_PARTY.exec(text)) !== null) {
      const name = cleanPartyName(nm[1] ?? "");
      if (!name || isBoilerplateName(name)) continue;
      registerParty(partyMap, name, {
        role: nm[2],
        position: pos(nm.index, nm.index + nm[0].length),
      });
    }
    REGISTERED_COMPANY_PARTY.lastIndex = 0;
    let rc: RegExpExecArray | null;
    while ((rc = REGISTERED_COMPANY_PARTY.exec(text)) !== null) {
      const name = cleanPartyName(rc[1] ?? "");
      if (!name || isBoilerplateName(name)) continue;
      registerParty(partyMap, name, {
        role: rc[2],
        position: pos(rc.index, rc.index + rc[0].length),
      });
    }
    ADDRESSED_COMPANY_PARTY.lastIndex = 0;
    let ac: RegExpExecArray | null;
    while ((ac = ADDRESSED_COMPANY_PARTY.exec(text)) !== null) {
      const name = cleanPartyName(ac[1] ?? "");
      if (!name || isBoilerplateName(name)) continue;
      registerParty(partyMap, name, {
        role: ac[2],
        position: pos(ac.index, ac.index + ac[0].length),
      });
    }
    ADDRESSED_PERSON_ROLE_PARTY.lastIndex = 0;
    let am: RegExpExecArray | null;
    while ((am = ADDRESSED_PERSON_ROLE_PARTY.exec(text)) !== null) {
      const name = cleanPartyName(am[1] ?? "");
      if (!name || isBoilerplateName(name)) continue;
      registerParty(partyMap, name, {
        role: am[2],
        position: pos(am.index, am.index + am[0].length),
      });
    }
    FOREIGN_ENTITY_ROLE_PARTY.lastIndex = 0;
    let fm: RegExpExecArray | null;
    while ((fm = FOREIGN_ENTITY_ROLE_PARTY.exec(text)) !== null) {
      const name = cleanPartyName(fm[1] ?? "");
      if (!name || isBoilerplateName(name)) continue;
      registerParty(partyMap, name, {
        role: fm[3],
        entity_type: (fm[2] ?? "").toUpperCase().replace(/[.\s]/g, ""),
        position: pos(fm.index, fm.index + fm[0].length),
      });
    }
    DBA_RE.lastIndex = 0;
    let dm: RegExpExecArray | null;
    while ((dm = DBA_RE.exec(text)) !== null) {
      const dba = cleanPartyName(dm[1] ?? "");
      // The pattern needs its `i` flag for the case-varying "d/b/a" marker,
      // which also weakens the capture's leading `[A-Z]` to "any letter" — so
      // "doing business as a regional carrier" would register "a regional
      // carrier" as an operating NAME. Restore the anchor explicitly.
      if (!dba || !/^[A-Z]/.test(dba)) continue;
      // Attach to the party whose declaration ends nearest before the
      // d/b/a phrase (the legal name it operates under).
      const before = text.slice(Math.max(0, dm.index - LEAD_WINDOW), dm.index);
      PARTY_DECL.lastIndex = 0;
      let pm: RegExpExecArray | null;
      let legal = "";
      while ((pm = PARTY_DECL.exec(before)) !== null) {
        // Must match how the party was REGISTERED above (cleaned), or this
        // partyMap lookup misses and the d/b/a silently fails to attach.
        const cand = cleanPartyName(pm[1] ?? "");
        if (cand && !isBoilerplateName(cand)) legal = cand;
      }
      const target = legal ? partyMap.get(legal.toLowerCase()) : undefined;
      if (target && !target.dba) target.dba = dba;
    }
    // Take the first `between` in the paragraph that a preamble lead-in
    // introduces — not simply the first one, or a fee sentence sitting above
    // the real preamble would consume the paragraph's only reading.
    BETWEEN_RE.lastIndex = 0;
    let betweenMatch: RegExpExecArray | null;
    let weakMatch: RegExpExecArray | null = null;
    // A document TITLE names the two ROLES, never the two parties: "AGREEMENT
    // BETWEEN OWNER AND ARCHITECT FOR DESIGN SERVICES" is the AIA B101 title,
    // and reading it as the party clause registered "OWNER" and "ARCHITECT FOR
    // DESIGN SERVICES" as the contracting entities. A title is a short
    // standalone line closing with no sentence punctuation; a preamble is a
    // sentence and ends in a period, so this cannot swallow one.
    if (isDocumentTitleLine(text)) continue;
    while ((betweenMatch = BETWEEN_RE.exec(text)) !== null) {
      const lead = text.slice(Math.max(0, betweenMatch.index - LEAD_WINDOW), betweenMatch.index);
      // A DISCLAIMED relationship is the opposite of a preamble: "THIS
      // CERTIFICATE DOES NOT CONSTITUTE A CONTRACT BETWEEN THE ISSUING
      // INSURER(S) … AND THE CERTIFICATE HOLDER" names the two roles precisely
      // to say they are NOT contracting parties. Reading it as a preamble
      // registered both as parties.
      if (NEGATED_PREAMBLE.test(lead)) continue;
      if (!hasPreambleLead(lead)) continue;
      // A bare INSTRUMENT NOUN before "between" is the shape of a TITLE, and
      // the title is commonly restated at the head of the preamble sentence:
      // "This Agreement Between Owner and Architect (this \"Agreement\") is
      // made as of April 6, 2026 between Harrowgate ... and Vessel & Roark
      // ...". That restatement beat the REAL party clause later in the very
      // same sentence and published a party named 'Architect (this
      // "Agreement") is made as of April 6'.
      //
      // So a weak lead is remembered but not taken: if a later `between` in
      // the paragraph carries a full preamble lead ("by and between", "is made
      // as of ... between"), that one is the party clause. Only when none does
      // is the weak reading used, which is the "This Agreement between X and Y
      // is dated ..." form it was added for.
      if (STRONG_PREAMBLE_LEAD.test(lead)) break;
      if (!weakMatch) weakMatch = betweenMatch;
    }
    if (!betweenMatch) betweenMatch = weakMatch;
    if (betweenMatch) {
      const { name: a, role: roleA } = splitNameAndRole(betweenMatch[1] ?? "");
      const { name: b, role: roleB } = splitNameAndRole(betweenMatch[2] ?? "");
      if (a) {
        registerParty(partyMap, a, {
          ...(roleA ? { role: roleA } : {}),
          position: pos(betweenMatch.index, betweenMatch.index + (betweenMatch[1]?.length ?? 0)),
        });
      }
      if (b) {
        registerParty(partyMap, b, {
          ...(roleB ? { role: roleB } : {}),
          position: pos(
            betweenMatch.index + (betweenMatch[1]?.length ?? 0) + 5,
            betweenMatch.index + betweenMatch[0].length,
          ),
        });
      }
    }
    // A three-or-more party "among" preamble, introduced the same way a
    // preamble introduces "between". Each list member is registered; entity
    // descriptors and boilerplate fall out in cleanPartyName / isBoilerplateName.
    AMONG_RE.lastIndex = 0;
    // A middle initial's period is masked (same length, so every index still
    // points into `text`) before the list is read; see MIDDLE_INITIAL_DOT.
    const amongText = text.replace(MIDDLE_INITIAL_DOT, "\u2024");
    let amongMatch: RegExpExecArray | null;
    while ((amongMatch = AMONG_RE.exec(amongText)) !== null) {
      const lead = text.slice(Math.max(0, amongMatch.index - LEAD_WINDOW), amongMatch.index);
      if (NEGATED_PREAMBLE.test(lead)) continue;
      if (!hasPreambleLead(lead)) continue;
      const listStart = amongMatch.index + amongMatch[0].indexOf(amongMatch[1] ?? "");
      const list = text.slice(listStart, listStart + (amongMatch[1] ?? "").length);
      for (const member of list.split(AMONG_SEP)) {
        const { name, role } = splitNameAndRole(member);
        if (!name || isBoilerplateName(name) || BARE_ENTITY_SUFFIX.test(name)) continue;
        const at = text.indexOf(member, listStart);
        registerParty(partyMap, name, {
          ...(role ? { role } : {}),
          position: at >= 0 ? pos(at, at + member.length) : pos(amongMatch.index, amongMatch.index),
        });
      }
      break; // one preamble per paragraph
    }
  }

  // Labeled party lines, anywhere in the document — an SCC annex or an IDTA
  // table has no preamble to scan, and its "Parties" block may sit well past
  // the first quarter.
  for (const { text, pos } of allText) {
    // The first-person self-declaration a personal instrument opens with, and
    // that a self-proving affidavit repeats at the end — so every paragraph is
    // scanned, not just the preamble window.
    const selfDecl = SELF_DECLARATION.exec(text);
    if (selfDecl) {
      const name = cleanPartyName(selfDecl[1] ?? "");
      if (name && !isBoilerplateName(name)) {
        registerParty(partyMap, name, {
          position: pos(selfDecl.index, selfDecl.index + selfDecl[0].length),
        });
      }
    }
    LABELED_PARTY.lastIndex = 0;
    let lm: RegExpExecArray | null;
    while ((lm = LABELED_PARTY.exec(text)) !== null) {
      const role = (lm[1] ?? "").replace(/\s+/g, " ").trim();
      const name = cleanPartyName(lm[2] ?? "");
      if (!name || isBoilerplateName(name)) continue;
      registerParty(partyMap, name, {
        role,
        position: pos(lm.index, lm.index + lm[0].length),
      });
    }
  }

  // Signature blocks: the last 15% of paragraphs, floored in CHARACTERS the
  // same way the preamble window above is, and for the same reason read from
  // the other end. A FRACTION OF THE PARAGRAPH COUNT is not a measure of how
  // far into a document you are — it is a measure of how finely the document
  // happens to be chunked, and that is precisely what a layout transform
  // changes. `option-grant.txt` is twenty-one paragraphs as written and
  // thirty-two when every line becomes its own paragraph; its "By: /s/
  // Rosalind Achebe" sits at index 17 of 21 (inside the window) and at index
  // 25 of 32 (outside it), so the signer vanished from a document whose text
  // had not changed by one character. Sixteen specimens lost a signature-block
  // individual this way.
  //
  // The floor is a page and a half, which covers a signature block plus the
  // exhibit or notary tail that commonly follows it and pushes it back out of
  // a naive fraction.
  const sigStart = Math.min(
    Math.floor(allText.length * 0.85),
    allText.length - paragraphsCoveringFromEnd(allText, SIGNATURE_CHAR_FLOOR),
  );
  for (let i = sigStart; i < allText.length; i += 1) {
    const { text, pos } = allText[i]!;
    if (SIGNATURE_NAME_LINE.test(text)) {
      // Only the FIRST label is stripped, so on a two-column block the rest of
      // the line — including the second signer's own "By:" field — came along
      // and registered as one party named "Jane Roe By: John Doe". Cut at the
      // next label so this path yields just its own column's name. That also
      // recovers a signer whose name is too long for `SIGNATURE_FIELD`'s
      // five-word cap, which otherwise skipped the column entirely.
      const after = text
        .replace(SIGNATURE_NAME_LINE, "")
        .replace(/\s+(?:By|Name|Title|Date)\s*:.*$/i, "")
        .trim();
      if (after && /[A-Z]/.test(after) && !/^_+$/.test(after)) {
        const name = cleanPartyName(after);
        if (name) {
          registerParty(partyMap, name, { position: pos(0, text.length) });
        }
      }
    }
    // Two-column / tabular signature blocks: pick up every "By:"/"Name:"
    // field on the line, including the second party's column.
    SIGNATURE_FIELD.lastIndex = 0;
    let sm: RegExpExecArray | null;
    while ((sm = SIGNATURE_FIELD.exec(text)) !== null) {
      const name = cleanPartyName(sm[1] ?? "");
      if (name && !isBoilerplateName(name)) {
        registerParty(partyMap, name, {
          position: pos(sm.index, sm.index + sm[0].length),
        });
      }
    }
  }

  // A role-first preamble ("between Covered Entity, Acme Health LLC, …, and
  // Business Associate, Globex Services Inc.") also matches the `between` path
  // at the comma, so the ROLE registers as if it were a second party. Fold any
  // party whose whole name is another party's role into that party — a
  // two-party BAA reports two parties, not four.
  for (const [key, p] of [...partyMap]) {
    const owner = [...partyMap.values()].find(
      (q) => q !== p && q.role && q.role.toLowerCase() === p.name.toLowerCase(),
    );
    if (!owner) continue;
    owner.positions.push(...p.positions);
    partyMap.delete(key);
  }

  // A COVER BLOCK's entity descriptor, standing in its own paragraph.
  //
  // The mirror image of every other repair in this file. Elsewhere ingest
  // JOINED two lines and a name run read past its end; here ingest did NOT
  // join them and the extractor cannot reach across. A plan of dissolution
  // opens with "Alderbrook Instruments, Inc." over "A Delaware corporation"
  // over "Adopted by the Board of Directors on June 2, 2026". Written with
  // blank lines between those, ingest joins the block into one paragraph and
  // the name pattern reads the descriptor; written without them — which is
  // what a PDF copy-paste produces — each line is its own paragraph and the
  // descriptor is simply lost, taking `jurisdiction_of_formation` with it. The
  // party is still found, so nothing looks wrong: a Delaware corporation is
  // recorded as having no state of formation at all.
  //
  // A paragraph that is NOTHING BUT a descriptor is narrowly decidable — the
  // article, the state, the qualifiers and the type are all closed
  // vocabularies and the anchors require the whole paragraph to be consumed.
  // The fill is additive: it only supplies fields the party does not already
  // have, so a descriptor read from the joined form always wins and this
  // cannot overwrite anything.
  for (let i = 1; i < allText.length; i += 1) {
    const dm = STANDALONE_DESCRIPTOR.exec(allText[i]!.text.trim());
    if (!dm) continue;
    const above = allText[i - 1]!.text;
    // The party this describes is the one named in the line above it. Take the
    // LONGEST matching name, so "Alderbrook Instruments, Inc" is preferred
    // over a short-form alias that is a prefix of it.
    let target: Party | undefined;
    for (const party of partyMap.values()) {
      if (!above.includes(party.name)) continue;
      if (!target || party.name.length > target.name.length) target = party;
    }
    if (!target) continue;
    target.jurisdiction_of_formation = target.jurisdiction_of_formation ?? dm[1];
    target.entity_type = target.entity_type ?? dm[2];
  }

  // Resolve alias / role chains: a short form, an upper-cased variant,
  // the defined role, and any d/b/a name all point at one entity.
  for (const party of partyMap.values()) {
    const aliases = computeAliases(party);
    if (aliases.length > 0) party.aliases = aliases;
  }

  // Record every additional occurrence of each known party name.
  for (const party of partyMap.values()) {
    const needle = new RegExp(`\\b${escapeRegExp(party.name)}\\b`, "g");
    for (const { text, pos } of allText) {
      needle.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = needle.exec(text)) !== null) {
        party.positions.push(pos(m.index, m.index + m[0].length));
      }
    }
    // Deduplicate by start offset.
    const seen = new Set<number>();
    party.positions = party.positions.filter((p) => {
      if (seen.has(p.start)) return false;
      seen.add(p.start);
      return true;
    });
  }

  // "Harrowgate Finishing Systems, Inc." and "Harrowgate Finishing Systems"
  // are one party. Two branches captured the preamble name with and without
  // its corporate suffix, and every rule that TALLIES BY PARTY — RISK-002's
  // indemnity symmetry among them — read the bare form as a third party with
  // no obligations. Collapse only when one form carries a suffix and the other
  // carries none; "Acme Holdings, Inc." and "Acme Holdings LLC" stay distinct.
  const byBare = new Map<string, Party>();
  for (const party of partyMap.values()) {
    const bare = bareEntityName(party.name);
    if (bare === party.name.toLowerCase()) continue;
    byBare.set(bare, party);
  }
  for (const [key, party] of [...partyMap.entries()]) {
    const suffixed = byBare.get(key);
    if (!suffixed || suffixed === party) continue;
    suffixed.role = suffixed.role ?? party.role;
    suffixed.entity_type = suffixed.entity_type ?? party.entity_type;
    suffixed.jurisdiction_of_formation =
      suffixed.jurisdiction_of_formation ?? party.jurisdiction_of_formation;
    suffixed.positions.push(...party.positions);
    partyMap.delete(key);
  }

  return [...partyMap.values()];
}

/** The party name with its trailing corporate suffix removed, lower-cased. */
function bareEntityName(name: string): string {
  return name
    .toLowerCase()
    .replace(
      // "P.C." and "P.A." carry their periods as often as not ("Fenwick
      // Family Dental, P.C." stood beside "Fenwick Family Dental"), and a
      // proprietary company's suffix is two words ("Pty Ltd", "Pte. Ltd.").
      /,?\s+(?:(?:pty|pte)\.?\s+(?:ltd|limited)|inc|incorporated|llc|l\.l\.c|ltd|limited|corp|corporation|co|company|lp|l\.p|llp|plc|gmbh|pllc|pc|p\.c|pa|p\.a|na|n\.a)\.?$/,
      "",
    )
    .trim();
}

/**
 * A field label INSIDE a name: `Ridgeline Constructors LLC Issued by:`.
 *
 * A field block reaches the extractor as one paragraph — ingest joins a short
 * label line to the line under it — so a name run that starts in one field can
 * run straight through the next field's label and swallow its value. Five
 * specimens carried a party named for two entities at once ("Ridgeline
 * Constructors LLC Issued by: Cascadia Surety and Casualty Company") or for an
 * entity and an unrelated fact ("Sentinel Ridge Insurance Company Effective
 * date of endorsement: January 1"). No legal name carries an interior label,
 * so the colon is where the name ended.
 *
 * The label is the SHORTEST run of words ending at that colon whose first word
 * is capitalized, up to four: "Agency", not "Media Group LLC Agency", and
 * "Issued by", because "by" alone is not where a label starts. Taking the
 * longest run instead ate three words of Brightwater Media Group's name.
 *
 * The kept head must be at least TWO words. A LEADING label is a different
 * shape and is already read as the party's role — "Named Insured: Ridgeline
 * Constructors LLC" — and cutting there would leave a party named "Named".
 */
function stripInteriorFieldLabel(name: string): string {
  const colon = name.search(/:\s/);
  if (colon <= 0) return name;
  const before = name.slice(0, colon).split(/\s+/);
  for (let words = 1; words <= Math.min(4, before.length - 1); words++) {
    const label = before.slice(before.length - words);
    if (!/^[A-Z]/.test(label[0] ?? "")) continue;
    const head = before.slice(0, before.length - words).join(" ");
    return head.split(/\s+/).length >= 2 ? head : name;
  }
  return name;
}

/**
 * The same name twice: `Anneke Vosberg Anneke Vosberg`.
 *
 * A conformed signature block writes the name on the `/s/` line and again on
 * the printed-name line under it, and the join makes one run of it. Both
 * halves must be at least two words — a two-word repeat could be a real name
 * ("Baker Baker"), and no name in the corpus is one.
 */
function collapseDoubledName(name: string): string {
  const words = name.split(/\s+/);
  if (words.length < 4 || words.length % 2 !== 0) return name;
  const half = words.length / 2;
  const front = words.slice(0, half).join(" ");
  return front === words.slice(half).join(" ") ? front : name;
}

/**
 * Undo what a joined field block did to a name, at the one place every path
 * registers one. Both repairs are about a name run that did not stop where the
 * document's layout says it stopped.
 */
function repairFieldRun(name: string): string {
  return collapseDoubledName(stripInteriorFieldLabel(name));
}

function registerParty(
  map: Map<string, Party>,
  name: string,
  extras: {
    role?: string;
    entity_type?: string;
    jurisdiction_of_formation?: string;
    position?: DocPosition;
  },
): void {
  // 🚨 THE CLEANING BELONGS TO THE FUNNEL, NOT TO THE CALLERS. Seventeen call
  // sites each ran `cleanPartyName` on their own candidate, and this — the one
  // place every party enters the map — ran only two of its steps. A reader
  // that passed a raw candidate therefore registered an UNCLEANED name beside
  // the clean one: `estoppel-certificate.txt` published both "Fennimore Yards
  // Owner LLC" and "Fennimore Yards Owner LLC, as landlord" as two parties.
  // Running it here makes the pipeline unconditional; it is a sequence of
  // strips, so a second pass over an already-clean name changes nothing.
  const clean = cleanPartyName(repairFieldRun(name));
  // `cleanPartyName` returns "" for a candidate that is not a name at all.
  if (!clean) return;
  // 🚨 The key ignores a trailing FOREIGN entity suffix, because two readers see
  // the same party and spell it differently: `FOREIGN_ENTITY_ROLE_PARTY` strips
  // the suffix into `entity_type` ("Nordic Freight" + `AB`) while the generic
  // role-labelled reader keeps it ("Nordic Freight AB"). Keyed on the exact
  // name, those are two parties — so a two-party agreement with a foreign
  // counterparty reported THREE, and every rule that reasons about the party
  // set saw a phantom beside the real one. `dpa-defined-term.txt` carries it
  // today: "Meridiaan Zorgtechnologie" and "Meridiaan Zorgtechnologie B.V".
  //
  // Exactly the failure the preamble reader's own comment describes a few
  // hundred lines up — a phantom standing beside the real party and making
  // RISK-002 read an indemnity as one-sided — reached by a different route.
  //
  // Only the foreign suffixes, and only at the END: this is the list the
  // stripping reader itself uses, so the two spellings it can produce are
  // exactly the two this reconciles. It is not a general "same company"
  // matcher, which would merge "Acme Holdings" into "Acme".
  const key = clean.toLowerCase().replace(FOREIGN_SUFFIX_TAIL, "");
  const existing = map.get(key);
  if (existing) {
    // The document's own spelling wins. Two readers produce one party under two
    // names ("Nordic Freight" and "Nordic Freight AB"); merging on the shorter
    // key is what removes the phantom, but the NAME a report shows should be
    // the one the contract writes, not the one a reader happened to strip.
    if (clean.length > existing.name.length) existing.name = clean;
    existing.role = existing.role ?? extras.role;
    existing.entity_type = existing.entity_type ?? extras.entity_type;
    existing.jurisdiction_of_formation =
      existing.jurisdiction_of_formation ?? extras.jurisdiction_of_formation;
    if (extras.position) existing.positions.push(extras.position);
    return;
  }
  map.set(key, {
    id: `party-${map.size + 1}`,
    name: clean,
    role: extras.role,
    entity_type: extras.entity_type,
    jurisdiction_of_formation: extras.jurisdiction_of_formation,
    positions: extras.position ? [extras.position] : [],
  });
}

/**
 * Build the alternate surface forms that refer to the same entity:
 * a short form (the leading distinctive word of a multi-word legal
 * name), an all-caps variant, the defined role, and the d/b/a name.
 * Excludes the canonical name itself and dedupes.
 */
function computeAliases(party: Party): string[] {
  const out: string[] = [];
  const add = (s: string | undefined): void => {
    if (!s) return;
    const v = s.trim();
    if (v && v.toLowerCase() !== party.name.toLowerCase() && !out.includes(v)) out.push(v);
  };
  if (party.role) add(party.role);
  if (party.dba) add(party.dba);
  // Short form: leading word(s) before a corporate suffix, tolerant of
  // trailing punctuation ("Acme Corp.," → "Acme"; "Globex International
  // Ltd." → "Globex International").
  const base = trimEnd(party.name, /[\s.,;]/);
  const short = base.replace(
    // Bounded leading separator (`{1,8}`, not `+`): a `[\s,]+…$` trim backtracks
    // O(n²) on a long comma/whitespace run that does not reach the suffix (a
    // ReDoS on a hostile party name); no real name has > 8 separator chars
    // before its corporate suffix, so this is byte-identical and now linear.
    /[\s,]{1,8}(?:Corp|Corporation|Inc|LLC|L\.L\.C\.|Ltd|Limited|Co|Company|GmbH|AG|PLC|LP|LLP|PLLC)\b\.?$/i,
    "",
  );
  if (short && short !== base && /\s/.test(base)) {
    add(short);
    const firstWord = short.split(/\s+/)[0];
    if (firstWord && firstWord.length >= 3) add(firstWord);
  }
  // All-caps variant ("ACME") when the name is mixed-case single-token-ish.
  const upper = party.name.toUpperCase();
  if (upper !== party.name && party.name.length <= 24) add(upper);
  return out;
}

/** A trailing defined-role parenthetical: `Alex Smith ("Employee")`. */
/**
 * The quoted role at the END of a preamble party phrase. The article before
 * the quote is the ordinary form and was not admitted, so `and the undersigned
 * subscriber (the "Subscriber")` yielded no party at all: a securities
 * subscription agreement had only one of its two sides, and OBLI-002 reported
 * that only the Company indemnified — in a section where each side indemnifies
 * the other, sentence by sentence.
 */
const ROLE_PAREN = new RegExp(
  String.raw`\(\s*(?:(?:the|a|an|each|collectively(?:,)?|together|individually|(?:${DEFINITION_LEAD_WORD}),?)\s+){0,6}["“”']([^"”'’)]+)["“”']\s*\)\s*[,;]?\s*$`,
);

/**
 * The COLLECTIVE parenthetical: `Antonia Pike (each, a "Principal" and
 * together, the "Principals")`. `ROLE_PAREN` requires the quoted role to be the
 * whole parenthetical, so this shape fell through to `cleanPartyName`, whose
 * ", a …" descriptor strip cut the phrase mid-parenthesis and registered a
 * party named `Antonia Pike (each`. The role is the FIRST quoted term.
 */
const ROLE_PAREN_COLLECTIVE =
  /\(\s*(?:each|collectively|together)\b[^"“”'’)]{0,20}?["“”'’]([^"”'’)]+)["“”'’]/;

/**
 * Words that mark a descriptive phrase as naming a PARTY rather than an
 * instrument — "the individual or entity accepting this EULA" versus "any
 * Statement of Work".
 */
const PARTY_DESCRIPTOR =
  /\b(?:individual|entity|person|persons|company|corporation|partnership|party|parties|undersigned|customer|client|purchaser|buyer|seller|licensee|licensor|employee|contractor|subscriber|user)\b/i;

/**
 * Split a preamble party phrase into its name and its defined role.
 *
 * `PARTY_DECL` already captures the role for entities, because it anchors on an
 * entity-type suffix ("a Delaware corporation"). A natural person has no such
 * suffix, so `Alex Smith ("Employee")` only ever reached the `between` path,
 * which kept the whole parenthetical inside the name — yielding a party literally
 * named `Alex Smith ("Employee")` and losing the role that identifies them.
 */
function splitNameAndRole(raw: string): { name: string; role?: string } {
  const trimmed = raw.trim();
  const m = ROLE_PAREN.exec(trimmed) ?? ROLE_PAREN_COLLECTIVE.exec(trimmed);
  if (!m) return { name: cleanPartyName(trimmed) };
  const role = m[1]?.trim();
  const name = cleanPartyName(trimmed.slice(0, m.index));
  // A counterparty is often identified ONLY by role, with no usable name —
  // `… and the individual or entity accepting this EULA ("End User")`. The
  // descriptive phrase is not a name (cleanPartyName rejects it), but the
  // document plainly does name that party: "End User". Dropping the whole
  // party left its role looking like an undefined term to STRUCT-006 and left
  // its obligations unattributable.
  //
  // The phrase must actually DESCRIBE A PARTY, though. `between` also matches
  // ordinary prose about documents — "any conflict between this MSA and any
  // Statement of Work ("SOW")" — and taking the parenthetical there invents a
  // party named "SOW", which then skews every rule that tallies by party.
  if (!name && role && PARTY_DESCRIPTOR.test(trimmed)) return { name: role, role };
  return { name, ...(role ? { role } : {}) };
}

/**
 * The nouns a document uses to name ITSELF or one of its organs, in the
 * ALL-CAPS register of a cover page or a litigation caption.
 *
 * `ingestPaste` joins a cover block's lines into one paragraph with spaces, so
 * a title sitting above the entity it is about arrives as a single run —
 * "ARTICLES OF ORGANIZATION" / "OF" / "LAUREL RIDGE PROVISIONS, LLC" becomes
 * "ARTICLES OF ORGANIZATION OF LAUREL RIDGE PROVISIONS, LLC". The entity-name
 * pattern then anchors on the FIRST capitalized token it sees, walks the whole
 * heading, and registers a party named after the document. Twelve such names
 * stood across the corpus, and they are not harmless: `report/docx.ts` prints
 * the party table verbatim, so a lawyer's report named a party "ARTICLES OF
 * ORGANIZATION OF LAUREL RIDGE PROVISIONS", and the rules that compare a
 * phrase against the party set (STRUCT-006) or tally it (RISK-002) counted it
 * as real.
 *
 * The dividing line is CASE, and it is sharp: every one of the twelve junk
 * names is ALL-CAPS, and every legitimate corpus name carrying the same "of"
 * connector is mixed-case — "The Board of Trustees of Calloway State
 * University", "Larkfield Institute of Technology", "The Regents of Calloway
 * State University". An ALL-CAPS heading is where a document names itself; a
 * legal name that happens to contain "of" is written the way its charter
 * writes it.
 *
 * Case alone is not enough, because a document written ENTIRELY in capitals
 * (the corpus has one) puts real names in the same register, and "BANK OF
 * AMERICA" must survive. So the prefix must ALSO contain one of these nouns —
 * a word that names a paper or a corporate body, never a business. The two
 * signals together have no false positive in 979 extracted party names.
 */
const HEADING_NOUN =
  "ARTICLES|CERTIFICATE|BYLAWS|CHARTER|BOARD|COMMITTEE|MINUTES|RESOLUTION|" +
  "RESOLUTIONS|CONSENT|DEPOSITION|PRODUCTION|INSPECTION|DEFENSES|FINANCING|" +
  "INTERROGATORIES|SUBPOENA|COMPLAINT|PETITION|MOTION|DOCUMENTS|ORGANIZATION|" +
  "INCORPORATION|FORMATION|DISSOLUTION";

/**
 * The heading, up to and including the connector that hands off to the name.
 *
 * The look-ahead requires a {@link HEADING_NOUN} somewhere in the run before
 * the connector; the run itself is greedy, so "ARTICLES OF ORGANIZATION OF X"
 * backtracks to the LAST connector and yields "X" rather than "ORGANIZATION OF
 * X".
 */
const ALLCAPS_HEADING_PREFIX = new RegExp(
  String.raw`^(?=[A-Z\s&.,'’-]*?\b(?:${HEADING_NOUN})\b)` +
    String.raw`[A-Z][A-Z&.'’-]*(?:\s+[A-Z][A-Z&.'’-]*)*\s+(?:OF|TO)\s+(?=[A-Z])`,
);

/**
 * The same heading where the hand-off is a COMMA rather than a connector — a
 * litigation caption's "REQUEST FOR PRODUCTION OF DOCUMENTS, FALLBROOK FREIGHT
 * SYSTEMS, LLC". This one is anchored on the noun itself rather than run
 * greedily, because a comma is also what a real name puts before its suffix:
 * greedy, "NORTHLAND MERCANTILE BANK, N.A." would be cut down to "N.A.".
 *
 * The second hand-off is a CASE change with no punctuation at all — "REQUEST
 * FOR PRODUCTION OF DOCUMENTS Plaintiff Larkspur Timber Supply, LLC", where
 * the caption shouts and the name that follows does not. The same anchoring
 * argument applies: the token immediately before the mixed-case word must be
 * one of the nouns, so an ordinary "ACME Holdings" is untouched.
 */
const ALLCAPS_HEADING_COMMA = new RegExp(
  String.raw`^(?:[A-Z][A-Z&.'’-]*\s+)*(?:${HEADING_NOUN})(?:\s*,\s+(?=[A-Z])|\s+(?=[A-Z][a-z]))`,
);

/**
 * A litigation caption names the party by its ROLE first — "PRODUCTION OF
 * DOCUMENTS TO DEFENDANT NORTHWIND COMPOSITES, INC.", "Defendant Halstead
 * Laboratories". {@link LEADING_ROLE} cannot reach these: it requires the
 * comma a preamble writes after the role ("Landlord, Cedar Point Holdings
 * LLC") and a caption writes none.
 *
 * Unlike the two heading rules above this one is case-INSENSITIVE, because the
 * same junk stands in both registers — a caption shouts it, a privilege log's
 * body writes it plainly — and none of these eight words is ever part of a
 * business name, so the ALL-CAPS safety argument that {@link HEADING_NOUN}
 * needs does not apply here.
 */
const LITIGATION_ROLE_PREFIX =
  /^(?:plaintiffs?|defendants?|petitioners?|respondents?|appellants?|appellees?|movants?|claimants?)\s+(?=[A-Z])/i;

/**
 * Cut a document's own title, or a caption's role word, off the front of a
 * name. Idempotent, and applied at BOTH ends: `cleanPartyName` runs it so the
 * d/b/a path's `partyMap` lookup is spelled the way the party was registered,
 * and `registerParty` runs it so the producers that build a name without
 * `cleanPartyName` — the labeled-party and preamble readers — are covered too.
 */
function stripHeadingPrefix(n: string): string {
  return stripCredentials(
    stripTitleCaseLeadIn(
      stripAllCapsRoleLabel(
        n
          .replace(ALLCAPS_HEADING_PREFIX, "")
          .replace(ALLCAPS_HEADING_COMMA, "")
          .replace(LITIGATION_ROLE_PREFIX, ""),
      ),
    ),
  );
}

/** {@link CREDENTIAL_SUFFIX}, applied until no credential is left. */
function stripCredentials(n: string): string {
  let out = n;
  for (let prev = ""; prev !== out; ) {
    prev = out;
    out = out.replace(CREDENTIAL_SUFFIX, "");
  }
  return out;
}

/**
 * A person's name absorbed into the FIRM's name on the line below it.
 *
 * The same ingest join once more, and the last shape the corpus still shows:
 * an appellate brief signs "Devarshi Nandakumar" over "HOLLOWAY & NANDAKUMAR
 * LLP", a complaint "Yusuf Adeyemi" over "KEARNS & WHITLOCK LLP", and the
 * paragraph the extractor sees is the two joined. The party published was
 * "Devarshi Nandakumar HOLLOWAY & NANDAKUMAR" — an attorney and their firm
 * read as one entity.
 *
 * The principle, not a rule fitted to three specimens: **a legal name does not
 * switch out of Title Case into SHOUTING part-way through.** Where it appears
 * to, the shouted run is a different line that ingest joined on, and the entity
 * begins there.
 *
 * The exception the corpus insists on is the name's own tail — a suffix or an
 * initialism is routinely capitalized inside an otherwise Title-Case name
 * ("Wexley DO GP II", "Lumen Diagnostics JV, LLC", "Halewood UK", "Naomi K.
 * Osterhout, M.D"). Every one of those capitalized tokens is THREE LETTERS OR
 * FEWER, and every firm name this is aimed at has one of four or more
 * ("HOLLOWAY", "KEARNS", "WHITLOCK"). Measured over all 70 corpus party names
 * that contain any Title-Case-then-capitals transition, the four-letter floor
 * separates the three junk names from the sixty-seven real ones exactly.
 */
const TITLE_CASE_LEAD_IN = /^(?:[A-Z][a-z][\w.'’-]*\s+)+(?=[A-Z]{4})/;

function stripTitleCaseLeadIn(n: string): string {
  return n.replace(TITLE_CASE_LEAD_IN, "");
}

/**
 * A field label SHOUTED on its own line, above the name it labels.
 *
 * The same ingest join as {@link HEADING_NOUN}, one step down: an ACORD
 * certificate writes "PRODUCER" on one line and "Ashgrove Insurance Brokers,
 * LLC" on the next, a change order writes "CONTRACTOR" over "Bramble
 * Construction Group, Inc.", and the paragraph the extractor sees is the two
 * joined by a space. {@link LEADING_ROLE} cannot reach any of them: it
 * requires the comma a preamble writes after the role ("Landlord, Cedar Point
 * Holdings LLC") and a field block writes none.
 *
 * Two guards keep this off real names, and BOTH are needed, because "Company",
 * "Client" and "Provider" are ordinary first words of a business name:
 *
 *  - the label must be written in CAPITALS, which is what makes it a field
 *    label rather than the first word of the name under it; and
 *  - the word after it must be MIXED case, so the boundary is visible. That
 *    is also what keeps this off a document set entirely in capitals, where
 *    "CONTRACTOR SHALL MAINTAIN INSURANCE" would otherwise lose its subject.
 *
 * The label is matched case-insensitively and then required to equal its own
 * upper-casing. 🚨 Do NOT build the shouted form as
 * `PARTY_ROLE_LABEL.toUpperCase()`: the pattern contains `\s+`, which
 * upper-cases into `\S+` and silently turns a whitespace class into
 * "any non-space".
 */
const ALLCAPS_ROLE_LABEL = new RegExp(String.raw`^(${PARTY_ROLE_LABEL})\s+(?=[A-Z][a-z])`, "i");

function stripAllCapsRoleLabel(n: string): string {
  const m = ALLCAPS_ROLE_LABEL.exec(n);
  const label = m?.[1];
  if (!m || !label || label !== label.toUpperCase()) return n;
  return n.slice(m[0].length);
}

const EXECUTIVE_TITLE_PREFIX =
  /^(?:[A-Z][\w.'’-]*\s+){0,4}(?:Chief\s+(?:Executive|Financial|Operating|Legal|Technology|Information|Revenue|Marketing|People)\s+Officer|Vice\s+President|General\s+Counsel|Managing\s+(?:Director|Member|Partner))\s+(?=[A-Z])/;

/** "X and Y (together, the "Role")" — two parties sharing one defined role. */
const COLLECTIVE_GROUP =
  /(?<![\w&.'’-])([A-Z][\w.'’-]*(?:\s+[A-Z][\w.'’-]*){0,3})\s+and\s+([A-Z][\w.'’-]*(?:\s+[A-Z][\w.'’-]*){0,3})(?:,?\s+(?:of|residing\s+at)\s+[^()]{0,160}?)?\s*\(\s*(?:together|collectively|jointly)\s*,?\s+(?:the\s+)?["“]([^"”]{1,40})["”]\s*\)/g;

/** The words that introduce where a company was formed. */
const FORMATION_LEAD =
  /\b(?:laws?\s+of(?:\s+the)?|(?:incorporated|organi[sz]ed|registered|formed|existing|domiciled)\s+(?:in|under)(?:\s+the\s+laws\s+of(?:\s+the)?)?)\s*$/i;

/** "(ABN 12 345 678 901)", "(Company No. 11234567)" — a registration number. */
// …or unbracketed, the way an Australian party line often sets it: "Harrow
// Milling Pty Ltd ABN 12 345 678 901 of 1 George Street" lost "Pty Ltd".
const REGISTRATION_NUMBER =
  /\((?:ABN|ACN|ARBN|NZBN|CRN|UEN|EIN|[Cc]ompany\s+(?:[Nn]o\.?|[Nn]umber|[Rr]egistration)|[Rr]egistration\s+(?:[Nn]o\.?|[Nn]umber)|[Rr]egistered\s+(?:[Nn]o\.?|[Nn]umber))\b[^)]*\)|\b(?:ABN|ACN|ARBN)\s+\d{2,3}(?:\s?\d{3}){2,3}\b/g;

/**
 * A RECITAL LEAD IS NOT PART OF THE NAME THAT FOLLOWS IT. A note opens "FOR
 * VALUE RECEIVED, Vanterra Mechanical Services, LLC … promises to pay", and a
 * guaranty "… IN FAVOR OF NORTHLAND MERCANTILE BANK, N.A." — fixed boilerplate
 * standing immediately before the party, so the name run began inside the
 * recital and five specimens published a party called "VALUE RECEIVED,
 * Kirkbride Ceramics LLC" or "FAVOR OF NORTHLAND MERCANTILE BANK, N.A".
 *
 * ⚠️ Unlike the sentence-boundary case (see `cleanPartyName`), which side
 * carries the name IS decidable here: a recital lead is a fixed phrase and the
 * party always follows it. Only phrases that can only be a lead are listed —
 * "AGREED TO EXTEND CREDIT TO Odegaard Millwork" is left in the ledger,
 * because its wording varies with the instrument and no fixed phrase bounds it.
 */
const RECITAL_LEAD = /^.*?(?:FOR\s+)?VALUE\s+RECEIVED,\s*|^.*?(?:IN\s+)?FAVOR\s+OF\s+/i;

/**
 * "Fennimore Yards Owner LLC, as landlord" — the role an appositive assigns a
 * party is not part of its legal name, exactly as the possessive appositive
 * ", its general partner" is not (see `cleanPartyName`). The role vocabulary
 * is `PARTY_ROLE_LABEL`, not a second copy of it.
 */
const ROLE_APPOSITIVE = new RegExp(String.raw`,\s*as\s+(?:${PARTY_ROLE_LABEL})\s*$`, "i");

/**
 * An ADDRESS TAIL is not a party. A signature or notice block writes "Austin,
 * Texas 78701" and the name run reached the last line of it, so the appendix
 * published parties called "Texas 78701", "New York 10004" and "Michigan
 * 49684". `US_STATE` is the state vocabulary this file already owns.
 */
const STATE_AND_ZIP = new RegExp(String.raw`^${US_STATE}\s+\d{5}(?:-\d{4})?$`, "i");

/**
 * A STREET ADDRESS after the name it belongs to: "Northbridge Cloud Ltd, 88
 * Superior Avenue, Dublin 2, Ireland". The existing address strips require the
 * document to say "of" / "residing at" / "whose address is"; an SCC annex
 * writes the address straight after a comma and says nothing.
 *
 * ⚠️ The COMMA is what makes this safe: a number inside the name itself has
 * none before it, so "GRANDVIEW HOLDINGS 447 LLC" survives.
 */
const TRAILING_STREET = /,\s*\d+\s+[A-Z][\s\S]*$/;

/**
 * A DATE is not a party: a notice's "Re:" line and a guaranty's recital both
 * put one where a name is read from, and the appendix published parties called
 * "January 1, 2025" and "June 30". The month vocabulary is `monthNumber`'s, in
 * `absolute-date.ts`, rather than a second month table here.
 */
const BARE_DATE = /^([A-Za-z]+)\.?\s+\d{1,2}(?:st|nd|rd|th)?(?:,?\s*\d{4})?$/;

function isBareDate(n: string): boolean {
  const m = BARE_DATE.exec(n);
  return m !== null && monthNumber(m[1]!) !== undefined;
}

/**
 * A ROLE LABEL ON A NUMBERED SECTION, with the party under it: sweepstakes
 * rules open "1. Sponsor. Harrowgate Coffee Roasters, Inc., 118 Kestrel
 * Lane …", and the name run began at the label, publishing a party called
 * "Sponsor. Harrowgate Coffee Roasters".
 *
 * `ALLCAPS_ROLE_LABEL` already reads the field-block form of this ("PRODUCER"
 * over a name); that one requires CAPITALS to tell a label from the first word
 * of a name. Here the FULL STOP does it, which is why this form can be read in
 * title case where that one cannot. The vocabulary is `PARTY_ROLE_LABEL`.
 */
const ROLE_LABEL_SENTENCE = new RegExp(String.raw`^(?:${PARTY_ROLE_LABEL})\.\s+(?=[A-Z])`, "i");

/**
 * AN ADDRESS BEFORE THE NAME, closed by its state: a certificate's "Re:" line
 * reads "… 88 Larkfield Road, Longmont, Colorado. Ellery Development Partners,
 * LLC and Bramble Construction Group, Inc. are included as additional
 * insureds", and the run started at the street and swallowed the state.
 *
 * ⚠️ A state name followed by a FULL STOP is what bounds it, so this cannot
 * reach a name that merely contains a state word — "The Regents of Calloway
 * State University" has no state name and no full stop — and it only ever
 * removes a PREFIX, so the party on the far side is what survives.
 */
const ADDRESS_PREFIX = new RegExp(
  // A COMMA in the prefix is what marks it as an address rather than a
  // sentence: "Larkfield Road, Longmont, Colorado." The street NUMBER is not
  // required, because the run routinely starts after it — on `coi.txt` the
  // "88" sits before where the name run began.
  //
  // 🚨 The first run must stop at the FIRST comma. As `[^.]*,[^.]*` both runs
  // could hold commas, so on a run of them the engine tried every split point
  // and failed the state alternation at each: QUADRATIC — 128 ms at 5,000
  // commas, 5,791 ms at 40,000, and the reason fuzz-boundary's comma/party case
  // kept missing its budget. Choosing the first comma accepts exactly the same
  // prefixes, since any prefix that has a comma has a first one.
  String.raw`^[^.,]*,[^.]*\b${US_STATE}\.\s+(?=[A-Z])`,
  "i",
);

/**
 * A LITIGATION CAPTION'S addressee line: "REQUEST NO. ONE, TO DEFENDANT
 * PACIFIC RIDGE PROPERTY MANAGEMENT" is a discovery request numbered and
 * directed at a party, and the name is what follows the party word.
 */
const CAPTION_ADDRESSEE =
  /^.*\bto\s+(?:defendant|plaintiff|respondent|petitioner|counter-?defendant|counter-?claimant)s?\s+(?=[A-Z])/i;

/**
 * A UNIT DESIGNATION is part of an address, not a party: "Apartment 3B".
 * Rejected whole, because nothing precedes or follows it that is a name.
 */
const UNIT_DESIGNATION =
  /^(?:apartment|apt\.?|unit|suite|ste\.?|floor|fl\.?|room|rm\.?|no\.?|#)\s*[\w-]{1,6}$/i;

/**
 * A trailing phrase the name run continued into. Both are fixed phrases that
 * cannot appear inside a legal name, which is what makes the cut decidable
 * where a sentence boundary is not:
 *
 *   "Counterparty with respect to its subject matter"  → Counterparty
 *   "Lender dated January 20"                          → Lender
 *
 * ⚠️ "dated" needs the space in front of it. "Consolidated Edison" contains
 * the letters and has no space, so it is untouched.
 */
const TRAILING_PHRASE = /\s+(?:with\s+respect\s+to|dated)\s+.+$/i;

/**
 * A CITY AND STATE is an address line, not a party. `guaranty-payment-
 * individual.txt` published "Evanston, Illinois" AS ITS GUARANTOR — a phantom
 * holding the role that identifies the real one — and `STATE_AND_ZIP` could
 * not see it because that line carries no ZIP.
 *
 * ⚠️ A MUNICIPALITY really is a party, and "City of Evanston, Illinois" is how
 * it is named, so the governmental forms are carved out rather than caught.
 */
const CITY_AND_STATE = new RegExp(
  String.raw`^(?!(?:the\s+)?(?:city|county|town|township|village|borough|parish|state|commonwealth|district)\s+of\b)[A-Z][\w.'’-]*(?:\s+[A-Z][\w.'’-]*){0,3},\s*${US_STATE}$`,
  "i",
);

/**
 * The preamble's "BY", glued to the signer it introduces: an ALL-CAPS guaranty
 * reads "IS MADE AS OF SEPTEMBER 30, 2026 BY MARTIN R. ODEGAARD" and the name
 * run kept the preposition, publishing a guarantor called "BY MARTIN R.
 * ODEGAARD".
 *
 * ⚠️ Matched in CAPITALS ONLY, and that is the whole safety of it: "By Design,
 * Inc." is a real company name, and a title-case "By" could be the first word
 * of one. A SHOUTED "BY" is the preamble's.
 */
const PREAMBLE_BY = /^BY\s+(?=[A-Z])/;

/**
 * A PERSON DESCRIPTOR IS NOT A NAME. An ALL-CAPS guaranty reads "BY MARTIN R.
 * ODEGAARD, AN INDIVIDUAL RESIDING IN HENNEPIN COUNTY, MINNESOTA (THE
 * \"GUARANTOR\")": the descriptor strip takes that off the signer's own name,
 * but a second reader took the text before the role parenthetical as a party
 * in its own right, so the document published "INDIVIDUAL RESIDING IN
 * HENNEPIN COUNTY, MINNESOTA" as a GUARANTOR beside the man himself.
 *
 * ⚠️ Deliberately NOT `PARTY_DESCRIPTOR`, which this file already owns: that
 * one asks whether a phrase CONTAINS a descriptor word, for deciding when a
 * role may stand in as a name, and it lists "company", "corporation" and
 * "client" — rejecting on it would delete most of the corpus. This asks
 * whether the candidate IS nothing but a descriptor, which is why it is
 * anchored at both ends: "Person Group LLC" continues past the noun and is
 * untouched.
 */
const DESCRIPTOR_ONLY =
  /^(?:an?\s+)?(?:individual|natural\s+person|person|entity)(?:\s+(?:residing|domiciled|located|situated|organi[sz]ed|incorporated)\b.*)?$/i;

function cleanPartyName(raw: string): string {
  let n = trimEdges(raw.trim(), /["“”'’\s]/);
  // A LETTER's address block arrives as one line — "Ms. Carla Benton / Chief
  // Executive Officer / Benton Precision Machining, Inc." — and the name run
  // walked from the addressee through her title into the company, registering
  // "Benton Chief Executive Officer Benton Precision Machining". A multi-word
  // executive title followed by more of a name is where the company begins.
  n = n.replace(EXECUTIVE_TITLE_PREFIX, "");
  // A document's own title is not one of its parties.
  n = stripHeadingPrefix(n);
  // See RECITAL_LEAD: the recital a note opens with is not part of the name
  // that follows it. The three siblings below each strip a PREFIX the name run
  // started inside — a section's role label, an address closed by its state,
  // and a litigation caption's addressee line.
  n = n
    .replace(PREAMBLE_BY, "")
    .replace(RECITAL_LEAD, "")
    .replace(ROLE_LABEL_SENTENCE, "")
    .replace(ADDRESS_PREFIX, "")
    .replace(CAPTION_ADDRESSEE, "");
  // Strip a role label the preamble put in FRONT of the legal name.
  n = n.replace(LEADING_ROLE, "");
  // Strip trailing entity descriptor like ", a Delaware corporation".
  n = n.replace(/,\s*(?:a|an)\s+.+$/i, "");
  // The same descriptor written as a RELATIONSHIP rather than a type. A
  // two-tier signature block names the entity that signs FOR the party —
  // "TALLGRASS INDUSTRIAL HOLDINGS LP" over "By: Tallgrass Industrial GP LLC,
  // its general partner" — and the appositive belongs to the block, not to the
  // general partner's name. Four specimens published a party called
  // "Tallgrass Industrial GP LLC, its general partner". No legal name carries
  // a possessive appositive, so the comma is where the name ended.
  n = n.replace(/,\s*(?:its|their)\s+.+$/i, "");
  // A person's ADDRESS is their descriptor, the way a company's state and type
  // are: "DEVON ACHEBE of 88 Beech Row, Manchester M4 5CD" registered a party
  // under the street name. Requires the street NUMBER, so "Bank of America" and
  // "University of Chicago" keep their "of".
  n = n.replace(/,?\s+(?:of|residing\s+at|whose\s+address\s+is)\s+\d.*$/i, "");
  // …and an address that opens on the floor or suite rather than the street
  // number, as an Australian or UK office address does: "Coastline Analytics
  // Pty Ltd of Level 12, 60 Martin Place, Sydney NSW 2000".
  n = n.replace(/,?\s+of\s+(?:Level|Suite|Unit|Floor|Ste\.?|Flat)\s+\d.*$/i, "");
  // A company's REGISTRATION NUMBER is its descriptor too: "Harbourview
  // Health Group Pty Ltd (ABN 12 345 678 901)" registered a second party
  // beside "Harbourview Health Group", because the number blocked the merge.
  n = n
    .replace(REGISTRATION_NUMBER, "")
    .replace(/\s{2,}/g, " ")
    .trim();
  // A person's PROFESSIONAL CREDENTIAL is not part of their name, for the same
  // reason a corporate suffix is not part of an entity's. A signature block
  // writes "By: /s/ Ruth Okonjo" over "Name: Ruth Okonjo, M.D.", and where a
  // layout keeps those two lines apart the extractor registered the SAME
  // PERSON TWICE, under two spellings. Stripped in a loop because a signer
  // routinely carries more than one ("Anneke Vosberg, Ph.D., P.E.").
  //
  // `P.A.` and `P.C.` are deliberately absent: both are professional-entity
  // forms (Professional Association, Professional Corporation) and belong to
  // the name, not to the person.
  n = stripCredentials(n);
  // A name never carries an UNMATCHED open parenthesis. The descriptor strip
  // above can cut inside a parenthetical it did not open.
  if ((n.match(/\(/g) ?? []).length > (n.match(/\)/g) ?? []).length) {
    n = n.slice(0, n.lastIndexOf("(")).trim();
  }
  // 🚨 A NAME DOES NOT RUN INTO THE NEXT SENTENCE. `DETERMINER_ONLY` below
  // already rejects a name that IS a bare article — but where the name run
  // started inside a heading it reached the article on the far side of the
  // full stop and kept it, and five specimens published a party whose last
  // word was the first word of the following sentence: `Trust Agreement. The`,
  // `Purposes. The`, `Name. This`, `No Members. The`, `New Hanover County,
  // North Carolina. The`.
  //
  // ⚠️ Only the TRAILING article is cut, not everything after the full stop.
  // Which side of a sentence boundary carries the name is not decidable from
  // the punctuation: on `Sponsor. Harrowgate Coffee Roasters` the party is the
  // side AFTER it, on `Larkfield Road, Longmont, Colorado. Ellery Development
  // Partners` likewise, and on `Dr. Owen Pryce` the full stop belongs to an
  // honorific and there is no boundary at all. Dropping either side by rule
  // would lose a real party on some document, which is worse than printing a
  // fragment, so this takes only what IS decidable. The rest is measured and
  // recorded in `tests/integration/party-name-shape.test.ts`.

  // See ROLE_APPOSITIVE. Applied HERE, not beside `RECITAL_LEAD` above: the
  // appositive is only at the END of the candidate once the other comma
  // descriptors have come off. A lease's "Re:" line hands over "Fennimore
  // Yards Owner LLC, as landlord, and Brightwater Analytics, Inc., as tenant,
  // for Suite 700 …", where an anchored pattern matches nothing at all.
  n = n.replace(ROLE_APPOSITIVE, "");
  // See TRAILING_STREET: an address written straight after a comma.
  n = n.replace(TRAILING_STREET, "");
  // See TRAILING_PHRASE: a fixed phrase the run continued into.
  n = n.replace(TRAILING_PHRASE, "");
  n = n.replace(/\.\s+(?:the|this|that|these|those|such|a|an|no|it)\s*$/i, "");
  n = trimEnd(n, /[.,;]/);
  if (n.length < 2 || n.length > 80) return "";
  if (!/[A-Z]/.test(n.charAt(0))) return "";
  // See STATE_AND_ZIP / isBareDate: neither is a name, so neither is a party.
  if (
    STATE_AND_ZIP.test(n) ||
    isBareDate(n) ||
    UNIT_DESIGNATION.test(n) ||
    CITY_AND_STATE.test(n) ||
    DESCRIPTOR_ONLY.test(n)
  )
    return "";
  return n;
}

/**
 * A bare DETERMINER is never a party name. The multi-word entity types
 * ("Limited Partnership") can be written sentence-initially about the entity
 * rather than to name it — "The Limited Partnership shall maintain books" —
 * and the name run then captures the article alone.
 */
const DETERMINER_ONLY = /^(?:the|a|an|this|that|each|any|all|such|its|our|their|no)$/i;

/**
 * A post-nominal credential a signer writes after their name. See
 * `cleanPartyName` for why `P.A.`/`P.C.` are not here.
 */
const CREDENTIAL_SUFFIX =
  /,\s*(?:M\.?D|D\.?O|D\.?D\.?S|D\.?M\.?D|D\.?V\.?M|Ph\.?D|Psy\.?D|J\.?D|LL\.?M|Esq|P\.?E|R\.?N|N\.?P|C\.?P\.?A|C\.?F\.?A|AIA|MBA|PharmD)\.?\s*$/i;

function isBoilerplateName(name: string): boolean {
  const lower = name.toLowerCase();
  return (
    DETERMINER_ONLY.test(lower) ||
    lower === "agreement" ||
    lower === "parties" ||
    lower === "preamble" ||
    lower.startsWith("the agreement") ||
    lower === "effective date"
  );
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
