import type { DocPosition } from "../../extract/types.js";
import { truncate, truncateQuote } from "../text.js";
import { PAGE_FURNITURE } from "../../ingest/page-furniture.js";
import type { RuleContext, Severity } from "../finding.js";
import { findSource, findStatuteCitation, makeFinding } from "../finding.js";
import { SELF_NAMED_NOUN_ALT } from "../../extract/instrument-nouns.js";
import { forEachParagraph, forEachSection, SENTENCE_END } from "../../extract/walk.js";
import type { ClassifiedParagraph } from "../../extract/types.js";
import type { SourceCitation } from "../../dkb/types.js";

/**
 * Shared helpers used by the launch rules. Each helper is a pure function
 * over RuleContext so rules stay short, declarative, and easy to audit.
 */

export type ParagraphHit = {
  text: string;
  match: RegExpExecArray;
  position: DocPosition;
};

/**
 * A table-of-contents entry: heading text, dot leaders, page number.
 *
 * A TOC is not a clause, and every negotiated agreement long enough to need
 * one has one. Reading it as document text let the TOC SATISFY presence
 * rules: appending nothing but
 *
 *   ARTICLE 4 INDEMNIFICATION ..................... 15
 *   ARTICLE 5 LIMITATION OF LIABILITY ............. 21
 *
 * to an agreement that contains neither clause silenced RISK-001, RISK-005,
 * IPDATA-001, TERM-002, and TERM-005 at once — five clauses reported present
 * because the front matter lists them.
 *
 * The dot leader is the signal, and it is one no prose produces: four dots
 * or more, so an ellipsis before a number ("shall indemnify Customer ... 30
 * days after notice") is not mistaken for one. Two entries
 * are required, or one in a short paragraph, so that a paragraph carrying a
 * real clause alongside a stray leader is still read.
 */
// The dot run is BOUNDED. `\.{4,}` is greedy, so on a paragraph that is one
// long run of periods it consumes to the end from every start position and then
// gives the dots back one at a time — quadratic, and this helper is on the path
// of every presence rule in the catalog. Twenty thousand periods took twenty-one
// SECONDS end to end and sixty thousand took three minutes, and a table of
// contents with dot leaders is the most ordinary document there is. A leader is
// at most a line wide.
const TOC_ENTRY = /\.{4,200}\s*\d+\s*(?=$|[^\w])/g;
const TOC_SHORT_PARAGRAPH = 160;

/**
 * The same list with a SECTION locator instead of a page number — the index
 * of defined terms a large agreement carries alongside its TOC:
 *
 *   Indemnified Party        Section 7.1
 *   Termination for Cause    Section 9.3
 *
 * which silenced RISK-001 and TERM-002. Three entries are required, and the
 * paragraph must carry no sentence punctuation once section numbers are set
 * aside — a real clause listing three cross-references ("as set forth in
 * Section 7.1, Section 8.2, and Section 9.3.") ends in a period and is read
 * normally.
 */
const SECTION_LOCATOR = /\b(?:(?:Section|Sec\.)|Clause)\s+\d+(?:\.\d+)*\b/g;
const SECTION_NUMBER = /(?<!\d)\d+(?:\.\d+)+|(?<!\d)\d+/g;
const TOC_MIN_SECTION_ENTRIES = 3;

function isLocatorIndex(text: string): boolean {
  SECTION_LOCATOR.lastIndex = 0;
  const entries = text.match(SECTION_LOCATOR)?.length ?? 0;
  if (entries < TOC_MIN_SECTION_ENTRIES) return false;
  SECTION_NUMBER.lastIndex = 0;
  return !/[.,;:!?]/.test(text.replace(SECTION_NUMBER, ""));
}

export function isTableOfContents(text: string): boolean {
  TOC_ENTRY.lastIndex = 0;
  const entries = text.match(TOC_ENTRY)?.length ?? 0;
  if (entries >= 2 || (entries === 1 && text.length <= TOC_SHORT_PARAGRAPH)) return true;
  return isLocatorIndex(text);
}

/**
 * A recital: "WHEREAS, the parties intend that all intellectual property
 * created under this Agreement be owned by Customer".
 *
 * Recitals state what the parties WANT the agreement to do. They are not
 * operative and create no obligation, which is exactly why a presence rule
 * must not read one as the clause it recites. Three whereas-clauses promising
 * an indemnity, an IP allocation, a liability cap, and a termination regime
 * silenced RISK-001, IPDATA-001, RISK-005, TERM-002, and TERM-005 on an
 * agreement whose body contained none of them.
 *
 * "WHEREAS" at the head of the paragraph is the marker, and it is
 * unambiguous — no operative clause opens with it.
 */
const RECITAL_OPENER = /^\s*["'‘’“”(]?\s*WHEREAS\b/i;

export function isRecital(text: string): boolean {
  return RECITAL_OPENER.test(text);
}

/** Front matter that lists clauses instead of stating them. */
export function isNonOperative(text: string): boolean {
  return isTableOfContents(text) || isRecital(text);
}

/** Find the first paragraph where `re` matches; returns the match + position. */
/**
 * The paragraph a hit was found in, quoted so the quote CONTAINS the match.
 *
 * 🚨 Rules quote `truncate(hit.text, N)` — the paragraph's FIRST N characters —
 * while `hit.position` locates the match. When the match sits beyond character
 * N the two describe different language, and the report quotes a clause that
 * does not contain the thing it is flagging. Measured over the specimen
 * corpus: **94 of 1,116 findings that carry a quoted excerpt**, across 17
 * rules. SARIF makes it worst, because it sets `region.charOffset` from the
 * position and `snippet.text` from the excerpt, so a code-scanning annotation
 * highlights one clause and displays another — and SARIF's own spec says a
 * snippet is the content of its region.
 *
 * So the window follows the match instead of the paragraph's opening.
 *
 * A window that starts mid-paragraph says so with a leading ellipsis, and
 * steps back to a word boundary so the quote does not begin mid-word.
 *
 * 🚨 **AND IT NO LONGER ENDS MID-WORD EITHER.** This used to say the common
 * case returns `truncate(hit.text, limit)` byte for byte — true, and that was
 * the whole problem: `truncate` cuts at the character limit, so the END of the
 * quote landed wherever it fell. `architect-agreement.txt` showed "…survival
 * clause … for convenience the license is conditioned on payment of the fees
 * ea…" and "…through t…". The start boundary was guarded here from the
 * beginning; the end was guarded nowhere, in any of the three excerpt paths.
 * `truncateQuote` is the same function with the tail snapped back to a word,
 * and the byte-identity promise is deliberately gone.
 */
/**
 * ⚠️ A word-boundary backup must never cut into the MATCH. `truncateQuote`
 * retreats to the last space before the limit, and when the match ends within
 * a word of that limit the retreat removes part of the very language the
 * finding is about — which is the one thing this function exists to prevent.
 * `excerpt-span-agreement.test.ts` caught exactly that on TERM-001 /
 * `channel-referral-agreement.txt` the moment the quote became word-aware. So
 * the backup is taken only when what survives still covers the match; a match
 * that reaches the limit keeps the hard cut, mid-word and honest about it.
 */
function quoteCovering(text: string, limit: number, mustKeep: number): string {
  const backed = truncateQuote(text, limit);
  // `- 1` for the ellipsis the truncation adds.
  return backed.length - 1 >= mustKeep ? backed : truncate(text, limit);
}

export function hitExcerpt(hit: ParagraphHit, limit: number): string {
  const matchEnd = hit.match.index + hit.match[0].length;
  // The common case: the match is already inside the quoted prefix.
  if (matchEnd <= limit) return quoteCovering(hit.text, limit, matchEnd);

  // Keep some of what comes before the match — a limit is rarely read without
  // its subject — then let `truncate` mark the tail if there is more after.
  const LEAD = 60;
  let start = Math.max(0, hit.match.index - LEAD);
  if (start > 0) {
    const space = hit.text.indexOf(" ", start);
    // Snap forward to the next word boundary, but never past the match itself.
    if (space >= 0 && space < hit.match.index) start = space + 1;
  }
  const head = start > 0 ? "…" : "";
  // The match's end, in the sliced window's own coordinates.
  return head + quoteCovering(hit.text.slice(start), limit - head.length, matchEnd - start);
}

export function firstParagraphMatch(ctx: RuleContext, re: RegExp): ParagraphHit | null {
  let hit: ParagraphHit | null = null;
  forEachParagraph(ctx.tree, (p) => {
    if (hit) return;
    if (isNonOperative(p.text)) return;
    const r = new RegExp(re.source, re.flags.includes("g") ? re.flags : re.flags + "g");
    r.lastIndex = 0;
    const m = r.exec(p.text);
    if (!m) return;
    hit = {
      text: p.text,
      match: m,
      position: {
        section_id: p.section.id,
        paragraph_id: p.paragraph.id,
        start: p.start + m.index,
        end: p.start + m.index + m[0].length,
      },
    };
  });
  return hit;
}

/**
 * Negators that flip a trigger phrase to its disclaiming form. Checked in a
 * short window immediately before a match — "shall NOT auto-renew", "NO waiver
 * of…", "does NOT contain a non-compete", "NOTHING shall be CONSTRUED AS a
 * covenant not to compete", "shall not be subject to arbitration".
 */
// "disclaims" is deliberately NOT a bare negator: a warranty-disclaimer rule
// fires on "disclaims all warranties" as the PRESENCE it wants. But "disclaims
// any obligation / duty / liability to <trigger>" is an unambiguous negation of
// that trigger — scoped to those object nouns so it never suppresses a warranty
// or other disclaimer that IS the finding.
const NEGATION_BEFORE =
  /\b(?:not|no|never|neither|nor|without|excludes?|excluding|nothing|waives?|waiver\s+of|waive\s+any\s+right\s+to)\b|\bconstrued\s+(?:as|to)\b|\bdisclaims?\s+(?:any\s+|all\s+)?(?:obligation|duty|responsibilit(?:y|ies)|liabilit(?:y|ies))\b/i;

/**
 * Like {@link firstParagraphMatch}, but SKIPS a match that is negated — one
 * preceded within ~50 chars (in the same clause) by a negator. A trigger-phrase
 * rule that fires on the *disclaimed* form of its own clause ("shall not
 * auto-renew" → "auto-renewal present") is a confident false accusation, the
 * worst honesty failure for an always-on rule. Returns the first UN-negated
 * match so a paragraph carrying both a disclaimer and a real clause still fires
 * on the real one. Honesty-first: an ambiguous negation suppresses the finding
 * (a missed flag is safer than a false one).
 */
/**
 * A subordinate clause that opens a sentence and closes at a comma — "If
 * Lessee gives no notice, …", "Unless Customer objects within 30 days, …".
 * Bounded so it cannot swallow a clause containing its own sentence break.
 */
const SENTENCE_INITIAL_CONDITION =
  /^\s*(?:if|unless|when|whenever|where|provided\s+that|in\s+the\s+event\s+(?:of|that)|to\s+the\s+extent\s+that)\b[^,.;]{0,160},\s*/i;

export function firstUnnegatedParagraphMatch(
  ctx: RuleContext,
  re: RegExp,
  window = 50,
  /**
   * Reject a match the caller can see is not the thing, and keep scanning.
   * Returning the first hit and testing it afterwards is a trap: a document
   * whose first mention is a definitional aside then hides every real
   * occurrence behind it.
   */
  skip?: (paragraph: string, matchIndex: number) => boolean,
): ParagraphHit | null {
  let hit: ParagraphHit | null = null;
  forEachParagraph(ctx.tree, (p) => {
    if (hit) return;
    const r = new RegExp(re.source, re.flags.includes("g") ? re.flags : re.flags + "g");
    let m: RegExpExecArray | null;
    while ((m = r.exec(p.text)) !== null) {
      const from = Math.max(0, m.index - window);
      // Confine the negator search to the current clause (after the last
      // sentence/clause break before the match), so a negation in a prior
      // sentence never suppresses a genuine trigger.
      // The clause is bounded by the SHARED sentence scan, not by a literal
      // "." split: "shall not, per Sec. 5 hereof, automatically renew" lost its
      // negator at the abbreviation and was reported as a live auto-renewal.
      // Still floored at the `window` slice, so a distant negation in the same
      // sentence cannot reach forward and suppress a genuine trigger.
      const clause = p.text
        .slice(Math.max(from, clauseStartBefore(p.text, m.index)), m.index)
        // A sentence-initial SUBORDINATE clause carries its negation inside
        // the CONDITION, not over the main clause that follows the comma: "If
        // Lessee gives NO notice, the Schedule renews on a month-to-month
        // basis" is a live holdover renewal, and the negator search read the
        // "no" and suppressed it. Dropping the condition is scoped as tightly
        // as the reading is: the slice must BEGIN with the subordinator, so a
        // negation that governs the main clause — "shall not, if Customer
        // gives notice, automatically renew" — is untouched, and so is a main
        // clause with a negation of its own.
        .replace(SENTENCE_INITIAL_CONDITION, "");
      if (!NEGATION_BEFORE.test(clause) && !skip?.(p.text, m.index)) {
        hit = {
          text: p.text,
          match: m,
          position: {
            section_id: p.section.id,
            paragraph_id: p.paragraph.id,
            start: p.start + m.index,
            end: p.start + m.index + m[0].length,
          },
        };
        return;
      }
      if (m[0].length === 0) r.lastIndex += 1;
    }
  });
  return hit;
}

/**
 * Markers that a clause or obligation is ABSENT / DISCLAIMED rather than
 * present: "does not include a X clause", "contains no X", "shall not [do X]",
 * "need not", "no obligation to X", "not be required to X". Used by
 * presence-detector rules ("X clause present") so they do not fire on a
 * document's explicit statement that X is NOT present — a confident false
 * accusation, the worst honesty failure for an always-on rule.
 *
 * Deliberately SPECIFIC — "not" must attach to an inclusion/action verb
 * ("does not include", "shall not use", "need not") or an explicit absence
 * phrase — NOT a bare "aux + not". A genuine operative clause routinely carries
 * an unrelated negator ("Neither party shall be liable … force majeure",
 * "Employee agrees not to disparage", "the breach would not result in a
 * material adverse effect") and must still fire; only language negating the
 * clause's PRESENCE or the actor's OBLIGATION to do the thing suppresses.
 *
 * The `nothing herein …` branch matches the disclaimer idiom every carve-out
 * uses — "nothing herein waives any right to participate in a class action",
 * "nothing in this Code restricts protected activity". The subject itself is
 * the negator, so no verb-level "not" ever appears and the branches above all
 * miss it; anchored to the end of the pre-trigger slice so it only suppresses
 * the trigger the disclaimer actually governs.
 *
 * `commit` joins the inclusion/action verbs because that is the verb a
 * negotiated framework agreement uses to disclaim the very term a presence
 * detector looks for: "This Agreement does not commit Shipper to tender any
 * minimum volume" was reported as a minimum-commitment clause, quoting the
 * sentence that denies one.
 *
 * The final `no\s*$` branch matches a bare "no" sitting immediately before the
 * trigger ("no residuals clause is granted", "grants no source-code escrow") —
 * the determiner negates the trigger noun itself. Anchored to the end of the
 * pre-trigger slice, so it only fires on "no <trigger>", never on an unrelated
 * "no" earlier in the sentence, and never on "not"/"no-hire" (no trailing
 * whitespace-to-trigger).
 */
const CLAUSE_ABSENCE =
  /\b(?:(?:do(?:es)?|shall|will|may|must)\s+not\s+(?:include|contain|provide\s+for|provide|require|impose|create|permit|allow|grant|obligate|commit|contemplate|use)|(?:contain|include)s?\s+no\b|ha[sv]e\s+no\b|need\s+not\b|no\s+(?:obligation|provision|provisions|requirement|right|duty)\b|no\s+(?:party|one|person|entity)\s+(?:is|are|shall\s+be|will\s+be|has|have)\s+(?:required|obligated|liable|responsible|any\s+obligation)\b|(?:is|are)\s+not\s+(?:required|obligated|permitted|entitled)\b|not\s+(?:be\s+(?:required|obligated|permitted|entitled|held|deemed|subject|construed)|have\s+(?:the\s+)?right)|exclude(?:s|d)?\s+(?:any\s+|all\s+)?$|nothing\s+(?:herein|contained\s+herein|in\s+th(?:is|ese)\s+[\w\s]{0,24}?)\s*(?:shall|will|may|does|is)?\s*(?:require|obligate|provide\s+for|provide|contain|include|contemplate|create|impose|grant|permit|allow|entitle)?s?\s*(?:for\s+)?(?:[\w\s]{0,24}?\s+to\s+)?$|no\s*$)/i;

/**
 * Index of the first character of the sentence/clause containing `at`.
 *
 * The ONE reverse boundary scan for this file. `enclosingSentence` already got
 * this right — it walks the shared, abbreviation-aware `SENTENCE_END` rather
 * than looking for a literal ". " — but two sibling helpers kept their own
 * hand-rolled `lastIndexOf(". ")` / `split(/[.;]\s|\n/)` versions, which stop
 * at the period in "Sec. 5", "Art. 28" or "No. 5". Both of those helpers exist
 * to FIND A NEGATION before the trigger, so truncating there dropped the
 * negation and let the rule fire on drafting that had plainly disclaimed the
 * clause — a confident false accusation, the failure this file's own comments
 * call the worst honesty failure for an always-on rule.
 *
 * Sharing one scan is the point: copies of this boundary rule keep drifting —
 * this was the third and fourth found in the file, and a repo-wide sweep then
 * turned up two more inside individual rules (CHOICE-007, IPDATA-009) using a
 * BARE `lastIndexOf(".")`, which stops even at the "." in "Section 5.2". Hence
 * the export: a single definition cannot drift from itself.
 */
export function clauseStartBefore(text: string, at: number): number {
  // ONE backward scan, stopping at the first boundary of any kind — which is
  // by definition the nearest, i.e. the same value the previous
  // `Math.max(dot, lastIndexOf("; "), lastIndexOf("\n"))` produced.
  //
  // Cost follows the DISTANCE BACK TO THE BOUNDARY, not the length of the
  // document, and that is the whole point. Running `SENTENCE_END` forward from
  // index 0, or calling `lastIndexOf` on a string that contains no ";" or
  // newline at all, is O(n) per call — and these helpers call this once per
  // regex match inside a loop over every match in the paragraph, so the scan
  // became super-linear overall: a 94,000-character paragraph took 190ms, and
  // doubling the input roughly quintupled the time. This repo guarantees no
  // super-linear blowup on adversarial input, and the paste limit allows a
  // single very large paragraph.
  //
  // The period test uses a STICKY regex so the result is identical to matching
  // `SENTENCE_END` at that index: `y` anchors the test at exactly `i`, and the
  // lookbehind still sees the whole string.
  const bound = new RegExp(SENTENCE_END, "y");
  for (let i = at - 1; i >= 0; i--) {
    const c = text[i];
    if (c === "\n") return i + 1;
    if (c === ";" && text[i + 1] === " ") return i + 1;
    if (c === ".") {
      bound.lastIndex = i;
      if (bound.test(text)) return i + 1;
    }
  }
  return 0;
}

/**
 * True when the trigger at `matchIndex` sits in a sentence whose text BEFORE
 * the match disclaims the clause's presence (see {@link CLAUSE_ABSENCE}).
 * Scoped to the enclosing sentence (cut at the last `.`/`;`/newline before the
 * match) so a disclaimer in a prior sentence never suppresses a genuine clause
 * in this one. Honesty-first: a presence-detector that would fire on the
 * disclaimed form suppresses instead — a missed flag is safer than a false one.
 */
/**
 * A clause that REJECTS residuals names the same word as one that grants them.
 *
 * "7.3 Residuals. Nothing in this Agreement grants a residuals right, and
 * neither Party may use the other's Confidential Information on the basis that
 * its personnel retained it in unaided memory" is the discloser-favourable
 * drafting a residuals detector exists to ask for, and it was reported as a
 * residuals clause — twice, by two different rules, because the repair reached
 * NDA-D-009 and left OBLI-009 with the same blindness. {@link
 * isPresenceDisclaimed} cannot see it: the paragraph's first match is the
 * section HEADING, which has nothing before it at all, and the disclaimer in
 * the next sentence is not adjacent to the trigger it governs.
 *
 * Bounded to a single sentence, so a genuine residuals clause in a paragraph
 * that happens to contain an unrelated "not" still fires.
 */
export const RESIDUALS_REJECTED: readonly RegExp[] = [
  /\b(?:no|not|never|nothing|reject(?:s|ed)?|disclaim(?:s|ed)?|waive[sd]?)\b[^.]{0,120}?\b(?:residuals?|unaided\s+memory)\b/i,
  /\b(?:residuals?|unaided\s+memory)\b[^.]{0,80}?\b(?:is|are|shall\s+be|will\s+be|must\s+be)\s+(?:expressly\s+)?(?:not|no)\b/i,
];

/** True when `text` rejects a residuals right rather than granting one. */
export function rejectsResiduals(text: string): boolean {
  return RESIDUALS_REJECTED.some((re) => re.test(text));
}

export function isPresenceDisclaimed(paragraph: string, matchIndex: number): boolean {
  const before = paragraph.slice(clauseStartBefore(paragraph, matchIndex), matchIndex);
  return CLAUSE_ABSENCE.test(before);
}

/**
 * The single sentence of `paragraph` containing `matchIndex` — bounded by the
 * `.`/`;`/newline before it and the next `.`/`;`/newline after. Lets a rule
 * tally modifiers/subjects within one clause without absorbing an unrelated
 * neighbouring sentence in the same paragraph.
 */
export function enclosingSentence(paragraph: string, matchIndex: number): string {
  // A "." ends a sentence only when it is followed by whitespace + a capital
  // letter/digit (the start of the next sentence) or by the string end. A period
  // inside "vendor.com" / "160.103" (no following space) OR a corporate-suffix /
  // Latin abbreviation followed by a lowercase word ("Inc. shall", "Corp. will",
  // "C.F.R. requires", "5 p.m. deadline") is NOT a boundary — so the clause the
  // caller asked about is not silently truncated at the abbreviation. The
  // backward scan mirrors the forward one: `lastIndexOf(". ")` would have
  // stopped at "Inc. ", so it is replaced by a capital/digit-aware reverse scan.
  const start = clauseStartBefore(paragraph, matchIndex);
  const rel = paragraph.slice(matchIndex).search(new RegExp(`[;\\n]|${SENTENCE_END}`));
  const end = rel === -1 ? paragraph.length : matchIndex + rel + 1;
  return paragraph.slice(start, end);
}

/**
 * The sentence a pattern matched in, for a finding's DESCRIPTION.
 *
 * 🚨 Forty rules printed `hit.match[0]` — the regex's own span — as the line
 * under a finding's title, so the description began and ended wherever the
 * pattern happened to: "On termination, the Supplier shall return or destroy
 * the Customer's confidential" (TERM-007 stops at its data-object noun),
 * "property insurance on the Equipment for its full replacement value, naming
 * Lessor as loss payee, and (b) commercial general liability insurance of at
 * least $1,000,000" (RISK-010, mid-list). A reader sees a sentence cut off.
 *
 * The enclosing sentence, held to 280 characters at a word boundary with a
 * trailing ellipsis when it is longer — so the text is still one the document
 * contains, and says so when it is shortened.
 */
export function matchedSentence(text: string, match: { 0: string; index?: number }): string {
  const at = match.index ?? 0;
  const sentence = enclosingSentence(text, at).trim();
  // A sentence the pattern ran past (a cross-sentence window) keeps the match.
  const base =
    sentence.length >= match[0].trim().length && sentence.includes(match[0].trim())
      ? sentence
      : match[0].trim();
  if (base.length <= 280) return base;
  // 🚨 The window used to start at offset ZERO — the sentence's first 280
  // characters — so a long sentence whose match falls later was quoted without
  // the language the finding is about. Same defect as the paragraph-prefix
  // excerpt that `hitExcerpt` exists to fix, one layer in. Follow the match.
  const inBase = base.indexOf(match[0].trim());
  const anchor = inBase >= 0 ? inBase : 0;
  const LEAD = 60;
  const cut = excerptWindow(base, anchor, Math.min(anchor, LEAD), 280 - Math.min(anchor, LEAD));
  const head = base.startsWith(cut) ? "" : "…";
  return `${head}${cut.replace(/(?<![\s,;:])[\s,;:]+$/, "")}…`;
}

/** Returns true if any classified paragraph belongs to `category`. */
export function hasCategory(ctx: RuleContext, category: string): boolean {
  return ctx.extracted.classified.some((c) => c.category === category);
}

/** First paragraph classified into `category`, with its position. */
export function firstByCategory(
  ctx: RuleContext,
  category: string,
): { classification: ClassifiedParagraph; text: string; position: DocPosition } | null {
  const cls = ctx.extracted.classified.find((c) => c.category === category);
  if (!cls) return null;
  type Found = { text: string; position: DocPosition };
  let found: Found | null = null;
  forEachParagraph(ctx.tree, (p) => {
    if (found) return;
    if (p.paragraph.id !== cls.paragraph_id) return;
    found = {
      text: p.text,
      position: {
        section_id: p.section.id,
        paragraph_id: p.paragraph.id,
        start: p.start,
        end: p.end,
      },
    };
  });
  if (!found) return null;
  const f = found as Found;
  return { classification: cls, text: f.text, position: f.position };
}

/** Collect every regex match across the document, with positions. */
export function allMatches(ctx: RuleContext, re: RegExp): ParagraphHit[] {
  const out: ParagraphHit[] = [];
  forEachParagraph(ctx.tree, (p) => {
    const r = new RegExp(re.source, re.flags.includes("g") ? re.flags : re.flags + "g");
    let m: RegExpExecArray | null;
    while ((m = r.exec(p.text)) !== null) {
      out.push({
        text: p.text,
        match: m,
        position: {
          section_id: p.section.id,
          paragraph_id: p.paragraph.id,
          start: p.start + m.index,
          end: p.start + m.index + m[0].length,
        },
      });
      // A zero-width match (e.g. a rule regex like `/x?/` or `/\b/`) does not
      // advance `lastIndex`, so without this the loop spins forever — a
      // synchronous hang of the tab, exactly the unbounded work spec-v8 §5
      // forbids. Step past it.
      if (m[0].length === 0) r.lastIndex += 1;
    }
  });
  return out;
}

/** Resolve a list of source ids to SourceCitation objects (drops nulls). */
export function resolveCitations(ctx: RuleContext, ids: readonly string[]): SourceCitation[] {
  return ids
    .map((id) => findStatuteCitation(ctx.dkb, id) ?? findSource(ctx.dkb, id))
    .filter((s): s is NonNullable<typeof s> => Boolean(s));
}

/** Short signature for rule files: one-shot finding factory with citations. */
export function emit(
  ctx: RuleContext,
  rule: import("../finding.js").Rule,
  args: {
    severity?: Severity;
    title: string;
    description: string;
    excerpt: string;
    explanation: string;
    recommendation?: string;
    position: DocPosition;
    /**
     * The authority THIS finding rests on, when it is not the rule's own. A
     * branch that asserts no law — "no usury comparison applies" — should not
     * print the rule's usury statute as its authority.
     */
    dkb_citations?: readonly string[];
    /**
     * An authority this product read ITSELF, held in a source module rather
     * than the DKB.
     *
     * 🚨 Why this exists. `resolveCitations` looks an id up in the DKB and
     * nothing else, so a rule whose authority is not a DKB node could not
     * produce a structured citation at all — it could only name the statute in
     * prose and bake the read date into a sentence. Measured at 9.1005.0:
     * `READ-001`'s `source_citations` was `[]` while a DKB-backed finding
     * carried a dated citation.
     *
     * That silently broke a promise the product makes elsewhere. The
     * "verify currency (retrieved <date>)" label (`fix-legal-authority-currency`)
     * is computed over every finding's `source_citations`, so a pack that
     * carries none can never be labelled stale, however old its reading is.
     * The readability statutes, the mandated texts, the court profiles and the
     * deadline profiles are all read by hand into source modules, and every
     * one of them was outside the currency check.
     */
    citations?: readonly SourceCitation[];
  },
): import("../finding.js").Finding {
  return makeFinding({
    rule,
    severity: args.severity,
    title: args.title,
    description: args.description,
    excerptText: args.excerpt,
    explanation: args.explanation,
    recommendation: args.recommendation,
    position: args.position,
    source_citations: [
      ...resolveCitations(ctx, args.dkb_citations ?? rule.dkb_citations),
      ...(args.citations ?? []),
    ],
  });
}

/** Convenience: position at the very start of the document. */
export function topPosition(ctx: RuleContext): DocPosition {
  return { section_id: ctx.tree.sections[0]?.id ?? "", start: 0, end: 0 };
}

/**
 * Expand a survival clause's numbered section list into the text of the
 * sections it names. "Sections 2, 5, 7, and 9 survive termination" keeps
 * everything in those sections alive, but a keyword test against the survival
 * sentence alone reported the categories those sections carry as un-named —
 * telling a drafter whose survival list includes the assignment section that
 * it "does not name IP ownership". Paste-ingested documents have no section
 * outline, so the numbers resolve against paragraphs opening "N. Title", the
 * same way the cross-reference resolver reads them.
 */
export function expandSurvivalSectionRefs(ctx: RuleContext, survivalText: string): string {
  // The separator must absorb the Oxford ", and" — a single-token separator
  // stopped the capture at "8" in "Sections 4, 5, 7, 8, and 15".
  // EVERY section list in the survival text, not just the first. A survival
  // clause is frequently spread over more than one paragraph — the
  // confidentiality section says "this Section survives for seven years", the
  // termination section says "Sections 5, 6, 9, 10, 11, 12 … survive" — and
  // the joined text is scanned in document order. Taking the first match meant
  // an unrelated cross-reference in the earlier paragraph ("Nothing in this
  // Section limits the publication rights in Section 11") became the whole
  // incorporated list, so the operative enumeration was never read and
  // TEMP-012 reported the indemnity as unnamed in a clause that names it.
  // A PARENTHETICAL QUALIFIER after an item does not end the list. "Sections 2
  // (as to amounts accrued), 4, 5, 8, and 12 survive" is ordinary drafting —
  // the survival clause qualifies how much of a section survives — and a
  // separator that admitted only ",", "and" and "&" stopped the capture dead at
  // "2", so every section after the first parenthetical was invisible. The
  // qualifier is dropped before the numbers are split out, so a numeral inside
  // it ("(other than Section 2.3)") cannot be mistaken for a listed section.
  // The lead-in is a WORD (Section/Sec./Clause/Article/Art.) or the SECTION
  // SYMBOL (§ / §§): "§§ 5, 7, and 9 survive" is the same enumeration as
  // "Sections 5, 7, and 9 survive", and reading only the word form made the
  // survival list notation-sensitive — the exact EMP-023 class, here across
  // TEMP-006/007/012.
  const LIST =
    /(?:\b(?:Sections?|Secs?\.|Clauses?|Articles?|Arts?\.)\s+|§§?\s*)(\d+(?:\.\d+)*(?:\s*\([^()]{0,80}\))?(?:(?:\s*(?:,|and|&)\s*)+\d+(?:\.\d+)*(?:\s*\([^()]{0,80}\))?)*)/gi;
  // "Articles" belongs beside them. A long-form agreement divides itself into
  // Articles and its survival clause names them — "Articles 4, 6, 8 and 9
  // survive termination" — and a list that reads only Sections and Clauses
  // incorporated nothing there, so TEMP-006/007/012 judged the survival clause
  // on its own sentence rather than on the obligations it names.
  // A RANGE is as common as an enumeration — "Sections 2 through 5 and Section
  // 7 survive", "Sections 9-12 survive" — and the enumeration pattern reads
  // only its first endpoint, so the sections in between were never
  // incorporated.
  const RANGE =
    /(?:\b(?:Sections?|Secs?\.|Clauses?|Articles?|Arts?\.)\s+|§§?\s*)(\d+)\s*(?:through|thru|to|[-–—])\s*(\d+)\b/gi;
  const nums = new Set<string>();
  LIST.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = LIST.exec(survivalText)) !== null) {
    for (const n of m[1]!
      .replace(/\([^()]*\)/g, " ")
      .split(/[^0-9.]+/)
      .filter(Boolean))
      nums.add(n);
  }
  RANGE.lastIndex = 0;
  let r: RegExpExecArray | null;
  while ((r = RANGE.exec(survivalText)) !== null) {
    const from = Number(r[1]);
    const to = Number(r[2]);
    // Bounded so a malformed or reversed range cannot spin.
    if (Number.isFinite(from) && Number.isFinite(to) && to > from && to - from <= 60) {
      for (let n = from; n <= to; n += 1) nums.add(String(n));
    }
  }
  if (nums.size === 0) return survivalText;
  const named: string[] = [];
  // A BARE numbered heading line ("10. LIMITATION OF LIABILITY", its body in
  // the paragraphs below) incorporates those paragraphs too, up to the next
  // numbered paragraph — the paste-path twin of the heading case below.
  let capturing = false;
  forEachParagraph(ctx.tree, (p) => {
    if (capturing && !/^\s*\d+(?:\.\d+){0,3}[.)]?\s/.test(p.text)) {
      named.push(p.text);
      return;
    }
    capturing = false;
    // The delimiter after the clause number is OPTIONAL. "6.3 Confidentiality."
    // — number, space, heading — is the dominant modern form, and requiring a
    // "." or ")" right after the digits meant no paragraph in such a document
    // was ever incorporated: a survival clause reading "Sections 6, 7 and 8.2
    // survive" was told it names neither the confidentiality section (6.3) nor
    // the indemnity (8.2) that it incorporates by number. The uppercase
    // lookahead keeps a sentence that merely opens on a numeral out.
    const label = /^\s*(?:\u00A7\u00A7?\s*)?(\d+(?:\.\d+){0,3})[.)]?\s+(?=[A-Z"\u201C(])/.exec(
      p.text,
    )?.[1];
    // A reference to Section 6 incorporates 6.1, 6.2 and 6.3 — the survival
    // clause names the SECTION, and the obligations live in its subsections.
    if (label && (nums.has(label) || [...nums].some((n) => label.startsWith(`${n}.`)))) {
      named.push(p.text);
      capturing = p.text.length <= 80 && !/[.;:]\s+\S/.test(p.text.replace(/^\s*[\d.]+\s*/, ""));
    }
  });
  // In a DOCX the number is in the section's HEADING ("9. CONFIDENTIALITY")
  // and the paragraphs under it carry none, so a survival list naming Section
  // 9 incorporated nothing and TEMP-007 / TEMP-012 reported confidentiality
  // missing from a list that names it. A matching heading brings its section.
  forEachSection(ctx.tree, (s) => {
    const label =
      /^\s*(?:(?:Section|Sec\.|Article|Art\.|Clause)\s+|\u00A7\u00A7?\s*)?(\d+(?:\.\d+){0,3})[.)]?\s+(?=[A-Z"\u201C(])/i.exec(
        s.heading ?? "",
      )?.[1];
    if (!label || !(nums.has(label) || [...nums].some((n) => label.startsWith(`${n}.`)))) return;
    named.push(s.heading!, ...s.paragraphs.map((p) => p.runs.map((r) => r.text).join("")));
  });
  return named.length > 0 ? `${survivalText}\n${named.join("\n")}` : survivalText;
}

/**
 * Build express-disclaimer patterns for a presence rule's `denied_if`.
 *
 * `topic` is a regex source fragment naming the required clause (e.g.
 * `"ofac|sanctions\\s+screening"`). The frames below wrap it in the ways a
 * document actually disclaims an obligation. The word gap refuses to cross
 * a conditional connective, so a COMPLIANT sentence that pairs a negation
 * with the topic — "no customer shall be onboarded WITHOUT OFAC screening"
 * — is not read as a denial.
 */
export function expressDenial(topic: string): RegExp[] {
  const t = `(?:${topic})`;
  // Up to three filler words — four was measured to be too many: "this
  // Agreement shall not become effective until the REVOCATION PERIOD expires"
  // (the compliant OWBPA drafting) then reads as a denial of the revocation
  // right. The gap refuses to cross a conditional
  // connective ("...not onboard a customer WITHOUT OFAC screening"), a
  // temporal one ("data shall not be RETAINED AFTER the deletion-or-return
  // obligation is discharged" — the negation governs retention, not the
  // deletion clause), or a
  // scope verb ("this policy does not APPLY TO OFAC screening by third
  // parties"), because neither sentence denies that the clause exists.
  // The gap also refuses to cross a CAUSATIVE — "Vendor shall not PERMIT any
  // subprocessor or model provider to use Customer Data to train a model" is a
  // negative covenant about what a subprocessor may do, and it was read as the
  // addendum denying that it discloses its subprocessors at all. A causative
  // makes the topic the subject of an embedded clause, not the object of the
  // negation, so the sentence never denies that the clause exists.
  // ("permitted" / "allowed" stay out of the PARTICIPLE list below for a
  // different reason — see the note there.)
  const gap = String.raw`(?:(?!\b(?:without|unless|except|absent|failing|prior|after|before|until|once|upon|following|appl(?:y|ies)|affect|affects|limit|limits|waive|waives|relieve|relieves|supersede|supersedes|alter|alters|modify|modifies|excuse|excuses|prevent|prevents|preclude|precludes|restrict|restricts|withhold|withholds|withholding|deny|denies|denying|refuse|refuses|refusing|impair|impairs|delay|delays|obstruct|obstructs|interfere|interferes)\b)\w+[\s,]+){0,3}`;
  // "contain" and "include" are how an INSTRUMENT denies carrying a clause —
  // "this trust contains no spendthrift provision" — as against the conduct
  // verbs, which are how a party denies doing something.
  const verb =
    "(?:perform|conduct|provide|maintain|require|undertake|implement|operate|run|have|has|make|exercise|exercises|grant|grants|contain|contains|include|includes)";
  // Past participles a denial lands on. Deliberately excludes "permitted" /
  // "allowed": "failure to file a SAR is not permitted" is a PROHIBITION of
  // the failure, i.e. the compliant drafting, not a denial of the clause.
  const done =
    "(?:required|performed|conducted|maintained|provided|undertaken|implemented|applicable|filed|retained|kept|screened|collected|identified|obtained|established|withdrawn|revoked|honored|honoured|granted|issued|suspended|available|offered|encrypted|appointed|designated|reviewed|notified|exchanged|delivered|attached|bound|deleted|destroyed|returned)";
  // A conditional connective AFTER the topic turns the sentence into a
  // REQUIREMENT, not a denial: "may not engage a subcontractor WITHOUT a
  // written contract" demands the contract, it does not disclaim it. The gap's
  // blocked list cannot see this one, because the connective trails the topic.
  // The window is 120 characters, not 40. The HIPAA subcontractor covenant —
  // the exact drafting § 164.502(e)(1)(ii) asks for — spells the definition out
  // inline: "shall not engage a further subcontractor THAT WILL CREATE,
  // RECEIVE, MAINTAIN OR TRANSMIT PHI without a written agreement that binds
  // that subcontractor to the same restrictions". That is 52 characters from
  // the topic to "without", and at 40 the guard could not see it: the sentence
  // demanding the flow-down was reported at CRITICAL as the agreement
  // DISCLAIMING it, which tells the reader the document says the opposite of
  // what it says. `[^.]` keeps the widened window inside the one sentence.
  const tail = String.raw`(?![^.]{0,120}?\b(?:without|unless|except)\b)`;
  // A CAUSATIVE with an object and an infinitive is not a denial: "Vendor
  // shall not PERMIT any subprocessor or model provider TO USE Customer Data
  // to train a model" is a negative covenant about what a subprocessor may do,
  // and "this indemnity does not REQUIRE Contractor TO INDEMNIFY any party for
  // that party's own negligence" is the anti-indemnity CARVE-OUT the statutes
  // demand — the very drafting CON-006's own recommendation asks for. In both,
  // the topic is the verb of an embedded clause, not the object of the
  // negation. The infinitive is what distinguishes them from a real denial
  // with a direct object ("does not require OFAC screening"), which still
  // reads as one.
  const notCausative = String.raw`(?!(?:permit|permits|permitting|allow|allows|allowing|authori[sz]\w+|caus\w+|enabl\w+|requir\w+|oblig\w+|compel\w*)\s+(?:\w+[\s,'’-]+){1,6}?to\s+)`;
  return [
    // "does not perform OFAC screening" / "is not required to conduct AML training"
    new RegExp(
      String.raw`\b(?:do|does|did|shall|will|must|is|are|was|were|has|have|had|can|may|need)\s+not\s+(?:be\s+)?${notCausative}${gap}${t}${tail}`,
      "i",
    ),
    // "cannot revoke this authorization"
    new RegExp(String.raw`\bcan\s?not\s+(?:be\s+)?${notCausative}${gap}${t}`, "i"),
    // "is not required to ensure that any subcontractor agrees in writing".
    // The obligation verb and its object push the topic past the word gap, but
    // "not required to" is itself a strong denial marker, so the topic only has
    // to appear later in the SAME sentence.
    new RegExp(
      String.raw`\b(?:is|are|was|were|shall|will|must|does|do|has|have)\s+not\s+(?:be\s+)?(?:required|obligated|obliged)\s+to\b[^.]{0,60}?${t}`,
      "i",
    ),
    // "performs no OFAC screening" / "maintains no SAR procedures"
    new RegExp(String.raw`\b${verb}(?:s|es|ed)?\s+no\s+${gap}${t}`, "i"),
    // "OFAC screening is not required" / "consent may not be withdrawn"
    new RegExp(
      String.raw`\b${t}\b[^.]{0,80}?\b(?:is|are|shall\s+be|will\s+be|shall|will|may|can|must)\s+not\s+(?:be\s+)?${done}`,
      "i",
    ),
    // "consent cannot be withdrawn"
    new RegExp(String.raw`\b${t}\b[^.]{0,80}?\bcan\s?not\s+(?:be\s+)?${done}`, "i"),
    // "no OFAC screening is performed" / "no financial disclosure was exchanged"
    new RegExp(
      String.raw`\bno\s+${gap}${t}\b[^.]{0,80}?\b(?:is|are|was|were|shall\s+be|will\s+be|must\s+be|has\s+been|have\s+been)\s+${done}`,
      "i",
    ),
  ];
}

/**
 * A document that amends a parent agreement, recognized by its ratification
 * clause.
 *
 * An amendment, addendum, or amended-and-restated schedule changes named terms
 * and leaves everything else where it was: "Except as expressly modified by
 * this Amendment, the Lease remains in full force and effect and is ratified
 * and confirmed." That sentence is the drafting convention for saying so, and
 * it is the whole reason the document does not restate governing law, the
 * liability cap, the indemnity, the IP allocation, or the termination
 * machinery — the parent still supplies all of them.
 *
 * Reporting those as absent is a false accusation with no answer: the only
 * drafting change that would satisfy it is restating the parent agreement
 * inside its own amendment, which no one does and no reviewer wants. The
 * always-on absence checks consult this and stay silent.
 *
 * Deliberately narrow. It is NOT "the document mentions another agreement" —
 * every commercial contract incorporates exhibits by reference, and a DPA
 * incorporates the Standard Contractual Clauses; matching those would switch
 * the checks off across the catalog. It is the ratification sentence
 * specifically, which only an amending document carries. No corpus fixture
 * contains one.
 */
/**
 * The ADDENDUM lead-in: a document that says outright it supplements, or is
 * made a part of, a NAMED parent instrument. "This Business Associate
 * Agreement … supplements the Revenue Cycle Services Agreement between the
 * parties dated January 12, 2026" is how every HIPAA BAA, DPA, and security
 * addendum opens, and none of them allocates intellectual property, caps
 * liability, or states its own termination path — those live in the parent.
 *
 * Narrow in the same way as its siblings: the parent must be a NAMED,
 * capitalized instrument. "This Agreement supplements the parties' prior
 * understanding" names nothing and does not match, and neither does an
 * ordinary contract that merely mentions an exhibit.
 */
const SUPPLEMENTS_PARENT =
  /\b(?:supplements?|supplemented|amends\s+and\s+supplements|is\s+(?:attached\s+to\s+and\s+)?(?:hereby\s+)?made\s+a\s+part\s+of)\s+(?:that\s+certain\s+)?the\s+(?:[A-Z][\w&.-]*\s+){1,5}(?:Agreement|Lease|Contract|MSA)\b/;

// The same-sentence span is `[^.]` so it cannot run past the sentence that
// carries the ratification, EXCEPT across a period that is followed by a digit
// — a date abbreviation ("Jun. 3, 2025"), a numbered reference ("No. 5"), a
// clause number ("§ 3.1") — which is a false sentence boundary, never a real
// one (a sentence terminator is followed by a capital or the end, essentially
// never a digit). Without this, "all terms of the Contract dated Jun. 3, 2025
// remain in full force" lost its ratification and the amendment's suppressed
// absence checks all fired, reporting the governing law and indemnity that
// live in the parent as missing.
const RATIFIES_PARENT =
  /(?:except\s+as\s+(?:expressly\s+|otherwise\s+){0,2}(?:modified|amended|changed|provided|set\s+forth)|all\s+other\s+(?:terms|provisions|covenants)\b)(?:[^.]|\.(?=\s*\d)){0,160}?(?:remains?|(?:shall|will|must)\s+remain|continues?|(?:shall|will|must)\s+continue|are\s+unchanged|is\s+unchanged)\s+(?:unchanged\s+and\s+)?in\s+full\s+force|in\s+all\s+other\s+respects(?:[^.]|\.(?=\s*\d)){0,100}?(?:ratified|confirmed|unchanged)/i;

/**
 * The other half of the same shape: a document ISSUED UNDER a named parent.
 *
 * A statement of work, order form, addendum, or companion agreement is not an
 * amendment — it adds rather than changes, so it carries no ratification
 * clause — but it is subordinate in exactly the same way: "This Statement of
 * Work is entered into under and subject to the Master Services Agreement
 * dated February 12, 2024", and, where the two disagree, "the MSA controls".
 * The parent supplies governing law, the liability cap, the indemnity, the IP
 * allocation, and the termination machinery, and the child says so.
 *
 * Both halves require a NAMED parent — a capitalized instrument title, or an
 * order-of-precedence clause in which the other document controls. That is
 * what keeps it from matching an ordinary agreement: a standalone contract
 * never says another agreement governs it.
 */
// The parent is named by its ACRONYM as often as by its full title, and the
// verb is as often a bare "governed by". An ORDER FORM opens "This Order Form
// is GOVERNED BY THE MSA" and lists the master agreement in its header block —
// and both halves of the old pattern missed it, so a $940,800 order form was
// told at `critical` that it had no indemnification clause, and then that it
// had no governing law, no IP ownership, no limitation of liability, and no
// effect-of-termination clause. All five are clauses of the MSA, and reporting
// them has no answer short of restating the master inside its own order form.
//
// `PARENT_CONTROLS` below already admits "MSA" as a parent noun; this is the
// same list, and the acronyms are capitalised, so a lowercase "under the
// agreement" still names no instrument.
// The document must say that IT is issued under the parent — the same
// discipline `INCORPORATED_INTO_PARENT` above states as "the document must call
// ITSELF the exhibit", and this sibling did not have it.
//
// The docstring above claims "a standalone contract never says another
// agreement governs it", and a membership interest purchase agreement disproves
// it by saying "under the Escrow Agreement" once, in passing, about a related
// document. That single phrase was standing down SEVEN absence checks — the
// governing law, the IP allocation, the indemnity, the liability cap, and the
// termination machinery of a standalone acquisition agreement — on the theory
// that some other document supplied them. An intercreditor agreement did the
// same on "under the Senior Credit Agreement".
//
// A document that really is subordinate names itself first: "THIS STATEMENT OF
// WORK is entered into … under the Master Services Agreement", "THIS ORDER FORM
// is governed by the MSA". A document whose conflict clause says the parent
// controls is still caught by `PARENT_CONTROLS` below, which needs no
// self-reference.
// The gap admits an ABBREVIATION period, because a statement of work numbers
// itself: "This Statement of Work No. 4 (\"SOW\") is entered into under and
// subject to the Master Services Agreement dated March 9, 2024". `[^.;]` stops
// at the period in "No.", so the commonest SOW opening there is reached none of
// this machinery, and the SOW was told it has no governing law, no IP
// allocation, no liability cap, no venue and no effect-of-termination clause —
// five clauses of the MSA it names in its first sentence. A period followed by
// a capital across a space still ends the run, so it cannot cross into the next
// sentence.
// Two more spellings of the same claim, and the ones a data processing
// agreement uses: "THIS DATA PROCESSING AGREEMENT forms part of, and IS
// SUBJECT TO, the Master Services Agreement dated March 16, 2026". Neither
// "forms part of" nor "is subject to" was a connector here, so a complete DPA
// was told it has no governing law, no liability cap, no indemnity, no IP
// allocation, no venue and no termination-for-cause clause — six clauses of
// the agreement it names in its first sentence, and six rules that all consult
// this one helper. The comma-delimited pair between them is admitted too,
// because that is how the sentence is punctuated.
// 🚨 THE SELF-NAMING OPENING IS SHOUTED AND THE DOCUMENT AROUND IT IS NOT.
// "THIS DATA PROCESSING AGREEMENT (this "DPA") forms part of, and is subject
// to, the Master Services Agreement" is the universal drafting convention, and
// this pattern is case-SENSITIVE — deliberately, because the PARENT has to be
// a named instrument. `isAllCaps` only case-folds when the WHOLE document
// shouts, which is not this document. So the two halves are treated
// separately now: the instrument NAMES itself in either case, and the parent it
// names must still be capitalized.
//
// The shouted spellings are built from the plain words, never by
// upper-casing the pattern SOURCE — `\s+`.toUpperCase() is `\S+`, which
// silently turns a whitespace class into "any non-space".

const ISSUED_UNDER_PARENT = new RegExp(
  String.raw`\b(?:This|THIS)\s+(?:[A-Z][\w&.-]*\s+){0,4}(?:${SELF_NAMED_NOUN_ALT})\b(?:[^.;]|\.(?!\s+[A-Z])){0,160}?\b(?:under|pursuant\s+to|issued\s+under|governed\s+by(?:\s+the\s+terms\s+of)?|forms?\s+(?:a\s+)?part\s+of|(?:is|are)\s+subject\s+to)\s*,?\s*(?:and\s+(?:is\s+|are\s+)?(?:subject\s+to|governed\s+by)\s*,?\s*)?(?:that\s+certain\s+)?the\s+(?:(?:[A-Z][\w&.-]*\s+){1,5}(?:Agreement|Lease|Contract|AGREEMENT|LEASE|CONTRACT)|MSA|SOW|IRA|SPA|LPA)\b`,
);
const PARENT_CONTROLS =
  // Case-SENSITIVE by design: the parent has to be a NAMED instrument, which
  // is what `[A-Z]` and the capitalized "Agreement" enforce. Only the leading
  // conflict phrase is case-folded, by hand, because it opens a sentence.
  // The order-of-precedence clause is written with the VERB as often as with
  // the noun — "If this SOW conflicts with the MSA, the MSA controls" — and a
  // noun-only opening reached none of them.
  /\b(?:[Ii]n\s+the\s+event\s+of\s+(?:any\s+)?(?:a\s+)?conflict|[Tt]o\s+the\s+extent\s+of\s+(?:any\s+)?conflict|[Ii]f\s+there\s+is\s+(?:any\s+)?conflict|[Ii]f\s+(?:this|the)\s+[\w\s]{0,40}?conflicts?\s+with|[Ww]here\s+(?:this|the)\s+[\w\s]{0,40}?conflicts?\s+with)[^.]{0,140}?\bthe\s+(?:[A-Z][\w&.-]*\s+){0,4}(?:Agreement|Lease|Contract|MSA)\s*(?:controls|prevails|governs|(?:shall|will|must)\s+control|(?:shall|will|must)\s+prevail|(?:shall|will|must)\s+govern|takes\s+precedence)/;

/**
 * The SIXTH half: an order form that incorporates a NAMED STANDARD FORM.
 *
 * A digital advertising insertion order says "This Insertion Order
 * incorporates the IAB Standard Terms and Conditions for Internet Advertising
 * … Version 3.0", and the standard form is where the governing law, the IP
 * allocation, the indemnity, the liability cap, and the termination rights
 * live. Without this the IO drew six findings for clauses it deliberately does
 * not restate — the same shape as an amendment, with a published form in place
 * of a named parent agreement.
 *
 * Case-SENSITIVE on the form's NAME, which is what keeps an ordinary
 * "incorporates the terms of the attached schedule" out: a standard form is
 * named in title case ("IAB Standard Terms", "AIA Document A201", "NAESB Base
 * Contract"), and the noun that closes it is the give-away.
 */
const INCORPORATES_STANDARD_FORM =
  /\b(?:incorporates|is\s+subject\s+to|are\s+subject\s+to|is\s+governed\s+by)\s+(?:the\s+)?(?:[A-Z][\w&.()-]*\s+){1,6}(?:Standard\s+Terms|Terms\s+and\s+Conditions|General\s+Conditions|Master\s+Terms|Standard\s+Form|Uniform\s+Terms)\b/;

/**
 * The SEVENTH half: a REGULATOR-ISSUED form adopted in full.
 *
 * An executed EU SCC set or UK IDTA adopts the Commission's or the ICO's text
 * unamended and completes the annexes. The vocabulary those forms define —
 * Appropriate Safeguards, Approved Addendum, General Authorisation, Restricted
 * Transfer — is defined THERE, and an IDTA was told it uses six Title-Case
 * terms it never defines, every one of them the ICO's own. Different shape from
 * `INCORPORATES_STANDARD_FORM` above, which reads a commercial form named in
 * title case ("the IAB Standard Terms and Conditions"): a regulator's form is
 * named, adopted, and stated to be unamended, in any order, in one sentence —
 * the ICO writes "The Mandatory Clauses are incorporated in full" and the
 * Commission writes "the parties adopt the standard contractual clauses … in
 * full". All three parts are required, so a DPA that merely says the parties
 * "will enter into the SCCs if a transfer occurs" borrows nothing.
 */
const REGULATOR_FORM_NAME =
  /\b(?:standard\s+contractual\s+clauses|(?:commission\s+)?implementing\s+decision\s*\(?eu\)?\s*2021\/914|international\s+data\s+transfer\s+addendum|idta|mandatory\s+clauses|approved\s+addendum)\b/i;
const REGULATOR_FORM_ADOPTED =
  /\b(?:adopt(?:s|ed)?|incorporat(?:e|es|ed)|enter(?:s|ed)?\s+into|agree\s+to|appl(?:y|ies)|form\s+part\s+of)\b/i;
const REGULATOR_FORM_UNAMENDED =
  /\b(?:in\s+full|in\s+(?:their|its)\s+entirety|without\s+(?:any\s+)?(?:amendment|modification|change)|unamended|unmodified)\b/i;

export function adoptsRegulatorFormInFull(text: string): boolean {
  return text
    .split(/[.;]/)
    .some(
      (sentence) =>
        REGULATOR_FORM_NAME.test(sentence) &&
        REGULATOR_FORM_ADOPTED.test(sentence) &&
        REGULATOR_FORM_UNAMENDED.test(sentence),
    );
}

/**
 * The third half of the same shape: an EXHIBIT, schedule, or annex that says
 * it is incorporated into a named parent.
 *
 * "This Exhibit is incorporated into and forms part of the Subcontract dated
 * May 4, 2026" is the recital every such document opens on, and an exhibit
 * dropped in on its own is one of the commonest things a reviewer uploads. It
 * carries no ratification clause (it changes nothing) and is not "issued
 * under" its parent (it is part of it), so neither half above saw it: a FAR
 * flowdown exhibit was reported for having no governing law, no venue, no IP
 * allocation, no indemnity, no liability cap, and no termination clause. All
 * six live in the subcontract the exhibit is attached to.
 *
 * The document must call ITSELF the exhibit — an agreement that incorporates
 * its own exhibits says "each Exhibit is incorporated into this Agreement",
 * where the parent is "this", not "the <Named> Agreement", and does not match.
 */
const INCORPORATED_INTO_PARENT =
  // The exhibit names ITSELF: "This INFORMATION SECURITY Exhibit is attached
  // to and incorporated into the Master Services Agreement dated October 12,
  // 2024". A vendor security exhibit, a data processing schedule, a service
  // level annex — each opens on its own name, and requiring the bare noun
  // immediately after "This" saw none of them. The capitalized run keeps the
  // test on a document that calls itself the exhibit.
  /\bThis\s+(?:[A-Z][\w&.-]*\s+){0,4}(?:Exhibit|Schedule|Annexure|Annex|Appendix|Attachment)\b[^.]{0,80}?(?:\b(?:is|are)\s+(?:hereby\s+)?(?:attached\s+to\s+and\s+)?(?:incorporated\s+(?:into|in)\b|attached\s+to\s+and\s+(?:made\s+)?(?:a\s+)?part\s+of\b|(?:made\s+)?(?:a\s+)?part\s+of\b|forms?\s+(?:a\s+)?part\s+of\b)|\bforms?\s+(?:a\s+)?part\s+of\b)[^.]{0,80}?\bthe\s+(?:[A-Z][\w&.-]*\s+){0,5}(?:Agreement|Lease|Contract|Sub-?contract|Sub-Contract|Sub-?lease|Order|Note|Plan|Policy)s?\b/;

/**
 * The same recital, in a document that IS separately signed.
 *
 * An addendum, a rider, and a work letter say exactly what an exhibit says —
 * "This Artificial Intelligence Addendum is incorporated into and forms part
 * of the Master Services Agreement dated August 4, 2023" — and the parent
 * supplies governing law, the liability cap, the indemnity, the IP allocation
 * and the termination machinery just the same. They are kept out of
 * {@link INCORPORATED_INTO_PARENT} because that one also answers "is this
 * document separately executed", and these are: suppressing the signature and
 * party checks on them would be wrong.
 */
const SIGNED_RIDER_INTO_PARENT = new RegExp(
  INCORPORATED_INTO_PARENT.source.replace(
    "(?:Exhibit|Schedule|Annexure|Annex|Appendix|Attachment)",
    "(?:Addendum|Addenda|Rider|Supplement|Work\\s+Letter)",
  ),
);

/**
 * Whether the document is an exhibit / schedule / annex that says it is
 * incorporated into a named parent instrument. Narrower than
 * {@link amendsParentAgreement}: the checks that read execution and party
 * identification use this one, because an amendment IS separately signed by
 * both parties and an exhibit is not.
 */
/**
 * The qualifier a drafter drops between a modal and its verb.
 *
 * "Tenant shall, AT ITS SOLE COST AND EXPENSE, maintain commercial general
 * liability insurance of $2,000,000 per occurrence"; "Seller shall, IN
 * ACCORDANCE WITH APPLICABLE LAW, indemnify Buyer". The obligor, the
 * obligation and the verb are all exactly where they were — only a
 * comma-delimited adverbial has been inserted between two of them, and every
 * recognizer that required the verb to sit immediately after the modal read
 * none of them. Fifty-nine specimens moved a finding when one was injected.
 *
 * The second half is the same qualifier with no commas at all — "shall
 * PROMPTLY pay", "shall AT ALL TIMES maintain", "shall IMMEDIATELY notify" —
 * which moved a finding on fifty-two more specimens. RISK-011 has carried a
 * hand-curated five-adverb list for this since it was written, which is the
 * shape of a list that needs a sixth adverb forever.
 *
 * Bounded three ways so it stays a qualifier and cannot become a clause. The
 * comma form is anchored on BOTH sides, capped at sixty characters, and
 * `[^.;]` keeps it inside one clause. The bare form takes at most THREE
 * lowercase words, so "shall have the right to indemnify" (four) and "shall
 * use commercially reasonable efforts to indemnify" (five) are still outside
 * it, and a capitalized party name can never be swallowed.
 *
 * **And it refuses a NEGATION.** "shall NOT indemnify", "shall NEVER pay",
 * "shall in NO event be liable" are the opposite of the obligation these
 * recognizers look for, and a bare-word slot that admitted them would turn
 * every one of these rules into a false accusation. That is exactly why
 * RISK-011's list was curated rather than open.
 *
 * The whole group is optional, so the adjacent form still matches.
 */
export const MODAL_QUALIFIER = String.raw`(?:,\s*[^.;]{0,60}?,|(?:\s+(?!not\b|never\b|no\b|nor\b)[a-z][\w'’-]*){1,3})?\s+`;

/**
 * The ways a document says a party is bound to do something — one owner.
 *
 * The obligation EXTRACTOR has read every one of these for a long time (its own
 * `MODALS` list), and the RULES did not: each carried its own alternation, and
 * those alternations stopped at different places. Measured 2026-09-08 over the
 * 185 specimens that write an obligation, rewriting `shall` as each synonym:
 *
 * | spelling | documents that lost a finding |
 * |---|---|
 * | `agrees to` | 0 — already in every list |
 * | `is required to` | 30 (fixed 9.596.0) |
 * | `is obligated to` | 30 |
 * | `undertakes to` | 36 |
 * | `covenants to` | 36 |
 * | `is obliged to` (the UK form) | 26 RISK-011, 25 OBLI-002 (fixed 9.946.0) |
 *
 * The same four rules every time. Four scattered edits per new synonym is how a
 * list that exists four times ends up disagreeing with itself, which is what
 * `shared-vocabulary.test.ts` exists to stop — so the vocabulary lives here and
 * the next synonym is a one-line change in one place.
 *
 * ⚠️ **Only forms that take a bare infinitive belong here.** "is responsible
 * for" reads as an obligation to a person and does NOT: a drafter writes
 * "responsible for indemnify**ing**", so slotting it before a bare verb matches
 * English nobody writes. Measuring it that way produced a loss that looked real
 * and was not.
 *
 * A rule needing more (RISK-011's `hereby`) composes: `(?:${OBLIGATION_MODAL}|hereby)`.
 */
export const OBLIGATION_MODAL = String.raw`(?:shall|will|must|(?:is|are)\s+(?:required|obligated|obliged)\s+to|agrees?\s+to|undertakes?\s+to|covenants?\s+(?:and\s+agrees?\s+)?to)`;

export { PAGE_FURNITURE };

export function isIncorporatedExhibit(ctx: RuleContext): boolean {
  return INCORPORATED_INTO_PARENT.test(documentTextOf(ctx)) || headedAsExhibitToParent(ctx);
}

/**
 * The same statement made in the HEADING: "EXHIBIT B TO THE MASTER SERVICES
 * AGREEMENT". It is as plain as "incorporated into", and it is the only place
 * many exhibits say it — the recital form was read and this one was not, so
 * an exhibit headed this way was told it had no governing law, no indemnity
 * and no termination clause. Read from the document's opening lines only: the
 * same words in the body are a cross-reference to some other exhibit.
 */
const EXHIBIT_HEADED_TO_PARENT =
  /^\s*(?:exhibit|schedule|annexure|annex|appendix|attachment)\s+\w[\w.-]{0,6}\s+to\s+(?:the\s+|that\s+certain\s+)?\S[^.\n]{0,120}?\b(?:agreement|contract|sub-?contract|lease|sub-?lease|licen[sc]e|order|terms|policy|plan|indenture|msa|sow)\b/i;

/** How many opening lines may carry the exhibit heading (a legend can sit above it). */
const EXHIBIT_HEADING_LINES = 3;

export function headedAsExhibitToParent(ctx: Pick<RuleContext, "tree">): boolean {
  const lines: string[] = [];
  for (const section of ctx.tree.sections) {
    if (lines.length >= EXHIBIT_HEADING_LINES) break;
    if (section.heading && section.heading.trim()) lines.push(section.heading.trim());
    for (const p of section.paragraphs) {
      if (lines.length >= EXHIBIT_HEADING_LINES) break;
      lines.push(p.runs.map((r) => r.text).join(""));
    }
  }
  return lines.slice(0, EXHIBIT_HEADING_LINES).some((line) => EXHIBIT_HEADED_TO_PARENT.test(line));
}

function documentTextOf(ctx: Pick<RuleContext, "tree">): string {
  const parts: string[] = [];
  const walk = (sections: RuleContext["tree"]["sections"]): void => {
    for (const section of sections) {
      for (const p of section.paragraphs) for (const r of p.runs) parts.push(r.text);
      walk(section.children);
    }
  };
  walk(ctx.tree.sections);
  return parts.join(" ");
}

/**
 * The fourth half: a companion document that takes its VOCABULARY from a named
 * parent.
 *
 * "Capitalized terms used but not defined in this Agreement have the meanings
 * given in the Purchase Agreement" is the recital every earnout, escrow, side
 * letter, disclosure schedule, and ancillary carries, and it says the same
 * thing the other three do — the parent supplies what this document does not.
 * An earnout agreement was reported for having no IP allocation, no liability
 * cap, no termination-for-cause path, and no effect-of-termination clause; all
 * four live in the purchase agreement whose definitions it borrows.
 *
 * A standalone contract never says this of itself: it defines its own terms.
 * The parent must be NAMED (a capitalized instrument title), which is what
 * keeps this off an ordinary internal cross-reference.
 */
const BORROWS_DEFINITIONS_FROM_PARENT =
  // The leading literal OPENS the sentence, so it has to admit the capital:
  // "Capitalized terms used but not defined in this Addendum have the meanings
  // given in the Purchase Agreement" is how every one of these is written, and
  // this test has no `i` flag — by design, because the parent must be a NAMED
  // instrument. It could therefore never match a sentence-initial occurrence,
  // which is nearly all of them. Case-folded by hand, exactly as PARENT_CONTROLS
  // folds its own leading phrase.
  // The parent is named by its ACRONYM as often as by its full title — "the
  // meanings given in the MSA" — and the same acronym list `ISSUED_UNDER_PARENT`
  // carries belongs here for the same reason.
  /\b[Cc]apitali[sz]ed\s+terms?\b[^.]{0,120}?\bnot\s+(?:otherwise\s+)?defined\b[^.]{0,160}?\b(?:have|has|(?:shall|will|must)\s+have)\s+the\s+meanings?\b[^.]{0,80}?\bthe\s+(?:(?:[A-Z][\w&.-]*\s+){1,5}(?:Agreement|Lease|Contract|Indenture|Plan|Note)|MSA|SOW|IRA|SPA|LPA|DPA)\b/;

/**
 * Whether the document is subordinate to a named parent agreement — either
 * because it amends and ratifies one, or because it is issued under one.
 */
/**
 * Capitalization is evidence only in a document that uses mixed case.
 *
 * Three of the parent tests are case-SENSITIVE by design: the parent has to be
 * a NAMED instrument, and `[A-Z]` plus a capitalized "Agreement" is what
 * enforces that. An old-form guaranty, bond, or power of attorney is set in
 * capitals from the caption to the signature — "UNDER A LOAN AND SECURITY
 * AGREEMENT DATED AS OF SEPTEMBER 30, 2026" — so every one of them lost the
 * signal and was reported for having no IP allocation, no indemnity, no
 * termination-for-cause path, and no effect-of-termination clause. All four
 * live in the loan agreement it guarantees.
 *
 * Where the document offers no case contrast, the case-sensitive form cannot
 * be satisfied and the case-blind twin is used instead. A mixed-case document
 * still gets the strict test.
 */
function isAllCaps(text: string): boolean {
  return /[A-Z]/.test(text) && text === text.toUpperCase();
}

function caseBlind(re: RegExp): RegExp {
  return new RegExp(re.source, re.flags.includes("i") ? re.flags : `${re.flags}i`);
}

/**
 * True when a document takes its VOCABULARY from a parent instrument: it
 * ratifies the parent's remaining terms, it is incorporated into the parent,
 * or it says outright that its capitalized terms are defined there.
 *
 * Narrower than {@link amendsParentAgreement}, deliberately. That helper also
 * counts a document ISSUED under a named parent, which is not the same claim:
 * a membership interest purchase agreement that pays an escrow amount "to be
 * held under the Escrow Agreement" is a standalone deal document naming an
 * ancillary, and suppressing its undefined-term check would hide the five
 * terms it really does leave undefined.
 */
/**
 * True when the SENTENCE around a match merely describes a covenant to be
 * signed in some OTHER instrument, rather than imposing one here.
 *
 * A conflict-of-interest waiver letter tells its clients that "the scope and
 * duration of the non-competition covenants each of you will sign" may affect
 * them differently. That is a topic the letter raises, not a covenant the
 * letter imposes, and the letter was reported as containing a non-compete.
 */
export function describesCovenantElsewhere(paragraph: string, matchIndex: number): boolean {
  const sentence = enclosingSentence(paragraph, matchIndex);
  return (
    /\b(?:will|shall|must|to)\s+(?:be\s+)?(?:sign|signs|signed|execute|executes|executed|enter\s+into|entered\s+into)\b|\b(?:contained|set\s+forth|included|provided)\s+in\s+the\s+[A-Z]/.test(
      sentence,
    ) || NAMED_AS_A_PROVISION.test(sentence)
  );
}

/**
 * The other way an advice letter raises a covenant: by NAMING it as one of the
 * provisions still to be negotiated.
 *
 * The guard above reads the shape where the letter says the covenant will be
 * SIGNED elsewhere. A conflict waiver more often lists it among the terms the
 * clients are opposed on — "the vesting schedule, the buy-sell price, … and
 * the scope of any non-competition covenant are all provisions on which what
 * is favorable to one of you is unfavorable to the other" — and PERS-001 and
 * PERS-005 both read that as a covenant the letter imposes.
 *
 * The predicate is the test, not the noun: a sentence whose verb says the
 * matched thing IS a provision, a term, or an issue is describing it. An
 * operative covenant never says that about itself.
 */
const NAMED_AS_A_PROVISION =
  /\b(?:is|are)\s+(?:all\s+|both\s+|each\s+|among\s+the\s+)?(?:provisions?|terms?|clauses?|matters?|issues?|questions?|topics?|subjects?)\b/i;

/**
 * The fifth half: a document that ASSUMES another instrument's obligations.
 *
 * An assignment and assumption steps one party into another's place under a
 * lease, a note, or a contract, and it uses that instrument's vocabulary
 * throughout without redefining a word of it. An assignment of a Virginia
 * retail lease was told that Base Rent, Additional Rent and Retail Lease are
 * terms it forgot to define — three terms the lease it assumes exists to
 * define, and which no drafting change could answer short of restating the
 * lease inside its own assignment.
 *
 * Neither of the two tells is a thing a standalone contract says about itself.
 * The first names a ROLE the assuming party did not hold AND the instrument it
 * held it under: "assumes and agrees to perform all of the obligations OF THE
 * TENANT UNDER THE LEASE". The second is the substitution said outright: "as
 * if Assignee were the original tenant named in it".
 *
 * Both halves are wanted. An asset purchase agreement says "the Buyer shall
 * assume only the liabilities expressly set forth on Schedule 2.4 and shall
 * not assume any other liabilities OF THE SELLER" — the role without the
 * instrument — and it is a standalone deal document that defines its own
 * vocabulary. Accepting the role alone stood down its undefined-term check.
 */
const ASSUMES_PARENT_OBLIGATIONS =
  /\bassum(?:e|es|ed|ing|ption\s+of)\b[^.;]{0,140}?\bobligations\s+of\s+the\s+(?:tenant|lessee|sublessee|landlord|lessor|borrower|obligor|debtor|maker|seller|purchaser|buyer|contractor|sub-?contractor|licensee|licensor|franchisee|assignor|transferor|member|partner|employer)\b[^.;]{0,80}?\bunder\s+the\s+(?:[A-Z][\w&.-]*\s+){0,4}(?:Lease|Sub-?lease|Agreement|Contract|Note|Indenture|Mortgage|Plan)\b|\bas\s+if\s+\w[^.;]{0,80}?\bwere\s+(?:the\s+)?(?:an\s+)?original\s+(?:tenant|lessee|borrower|party|signatory|contractor|licensee|member|partner)\b/;

export function borrowsParentVocabulary(ctx: Pick<RuleContext, "tree">): boolean {
  const text = documentTextOf(ctx);
  return (
    RATIFIES_PARENT.test(text) ||
    INCORPORATED_INTO_PARENT.test(text) ||
    headedAsExhibitToParent(ctx) ||
    SIGNED_RIDER_INTO_PARENT.test(text) ||
    BORROWS_DEFINITIONS_FROM_PARENT.test(text) ||
    INCORPORATES_STANDARD_FORM.test(text) ||
    ASSUMES_PARENT_OBLIGATIONS.test(text) ||
    adoptsRegulatorFormInFull(text)
  );
}

/**
 * The GOVERNING-LAW clause, as a presence-pattern set.
 *
 * Six rulesets have now been found carrying their own narrower copy of this —
 * CHOICE-001, NDA-D-017/018, MNA-019, DPA-046, GOV-042 and EQT-009 — and every
 * one of them missed the same thing: the ADJECTIVAL form. "Delaware law
 * governs this Agreement" and "governed by New York law" name the jurisdiction
 * as an adjective on the word "law" rather than as "the laws OF X", and a
 * short agreement writes it that way far more often than a long one does.
 *
 * `src/extract/jurisdictions.ts` has read both forms since v1 and reads ten
 * more besides; a rule that only needs to know whether the clause is PRESENT
 * should prefer `ctx.extracted.jurisdictions`, as CHOICE-001 does. This exists
 * for the presence rules that cannot, so that the seventh copy is this one.
 *
 * The adjectival branches are case-SENSITIVE because the jurisdiction is a
 * proper noun; under `i` the leading `[A-Z]` would match any word at all.
 */
export const GOVERNING_LAW_PRESENT: readonly RegExp[] = [
  /governing\s+law/i,
  /governed\s+by\s+the\s+laws/i,
  /\b[A-Z][A-Za-z]+(?:\s+[A-Z][A-Za-z]+)?\s+law\s+(?:governs?|applies|controls?|(?:shall|will|must)\s+(?:govern|apply|control))/,
  /\bgoverned\s+by\s+[A-Z][A-Za-z]+(?:\s+[A-Z][A-Za-z]+)?\s+law\b/,
];

/**
 * The lines of a document that SHOUT, joined.
 *
 * `isAllCaps` asks the question of the whole document, and a contract that
 * shouts one clause is not an all-caps document. But a shouted LINE offers no
 * case contrast either — every test the case-sensitive patterns make of it is
 * unsatisfiable — so the case-blind twin is the right reading of that line and
 * of nothing else. Found when the shouted-clause relation upper-cased the
 * preamble of a DPA (its first line says "an Ohio limited liability company",
 * which is what the transform keys on) and six absence findings came back:
 * "forms part of … the Master Services Agreement" had become "FORMS PART OF …
 * THE MASTER SERVICES AGREEMENT" and stopped being read as a parent reference.
 */
function shoutedTextOf(ctx: RuleContext): string {
  const shouted: string[] = [];
  const walk = (sections: RuleContext["tree"]["sections"]): void => {
    for (const section of sections) {
      for (const p of section.paragraphs) {
        const t = p.runs.map((r) => r.text).join(" ");
        if (/[A-Z]/.test(t) && t === t.toUpperCase()) shouted.push(t);
      }
      walk(section.children);
    }
  };
  walk(ctx.tree.sections);
  return shouted.join("\n");
}

/**
 * An AMENDMENT of a named instrument, and nothing broader: its own title says
 * "Amendment", and its body ratifies the instrument it changes ("except as
 * amended by this Amendment, the Agreement remains in full force and effect").
 *
 * The router reads an amendment's title whole, so "First Amendment to Credit
 * Agreement" runs under the credit-agreement family — and every presence check
 * in that family then reported the instrument's clauses as missing from a
 * two-page document that by design restates none of them: six CRITICAL
 * findings ("Interest rate / margin clause missing", "Events of default …
 * missing") on a credit amendment, two on an amendment to a securities
 * purchase agreement.
 *
 * Narrower than {@link amendsParentAgreement} on purpose. That one is also true
 * of a statement of work issued under an MSA or a DPA that forms part of one,
 * and those carry content of their own that their checks must still read. A
 * title alone would catch an "Amendment and Restatement Agreement", which is
 * the whole instrument again and is excluded by name; the ratification alone
 * would catch a severability clause ("all other provisions shall remain in
 * full force"). Both are needed.
 */
export function amendsNamedParent(ctx: RuleContext): boolean {
  const first = ctx.tree.sections[0];
  const head = [
    first?.heading ?? "",
    ctx.tree.sections[1]?.heading ?? "",
    first?.paragraphs[0]?.runs.map((r) => r.text).join(" ") ?? "",
  ]
    .join(" ")
    .slice(0, 300);
  return (
    /\bamendment\b/i.test(head) &&
    !/\bamendment\s+(?:and|&)\s+restatement\b/i.test(head) &&
    RATIFIES_PARENT.test(documentTextOf(ctx))
  );
}

export function amendsParentAgreement(ctx: RuleContext): boolean {
  const text = documentTextOf(ctx);
  const named = isAllCaps(text)
    ? [caseBlind(ISSUED_UNDER_PARENT), caseBlind(PARENT_CONTROLS)]
    : [ISSUED_UNDER_PARENT, PARENT_CONTROLS];
  const shouted = isAllCaps(text) ? "" : shoutedTextOf(ctx);
  return (
    RATIFIES_PARENT.test(text) ||
    SUPPLEMENTS_PARENT.test(text) ||
    named.some((re) => re.test(text)) ||
    (shouted.length > 0 &&
      [caseBlind(ISSUED_UNDER_PARENT), caseBlind(PARENT_CONTROLS)].some((re) =>
        re.test(shouted),
      )) ||
    INCORPORATED_INTO_PARENT.test(text) ||
    headedAsExhibitToParent(ctx) ||
    SIGNED_RIDER_INTO_PARENT.test(text) ||
    BORROWS_DEFINITIONS_FROM_PARENT.test(text) ||
    INCORPORATES_STANDARD_FORM.test(text)
  );
}

/**
 * A context window around a match, snapped to word boundaries.
 *
 * The excerpt is what a reader actually sees — in the fix list, the HTML
 * report, and the DOCX — and a raw `slice(index - 30, index + 280)` cuts
 * whatever happens to be there: "n (11) paid holidays per contract year",
 * "perty in the ordinary course", "ter requires, and we will use reasonable
 * efforts", "al Statements. The Financial Statements attached as Schedule".
 * Sweeping the twenty-eight specimens found that on nine of them. A finding
 * that quotes half a word reads as a broken tool, whatever it says next.
 *
 * The window is widened, never narrowed: each edge moves outward to the
 * nearest boundary, by at most a word's length, so no matched text is lost.
 */
const WORD_SNAP_MAX = 24;

export function excerptWindow(text: string, index: number, before: number, after: number): string {
  let start = Math.max(0, index - before);
  let end = Math.min(text.length, index + after);
  // Move the start LEFT off a partial word.
  const limitStart = Math.max(0, start - WORD_SNAP_MAX);
  while (start > limitStart && /\w/.test(text[start - 1] ?? "") && /\w/.test(text[start] ?? "")) {
    start -= 1;
  }
  // Move the end RIGHT off a partial word.
  const limitEnd = Math.min(text.length, end + WORD_SNAP_MAX);
  while (end < limitEnd && /\w/.test(text[end - 1] ?? "") && /\w/.test(text[end] ?? "")) {
    end += 1;
  }
  return text.slice(start, end).trim();
}

/**
 * The first DENYING sentence in the document, with its position.
 *
 * Four byte-identical copies of this shipped — `_regulated-rule.ts`,
 * `v4/_helpers.ts`, and the BAA and NDA-deep helper modules, the last two
 * renamed `findBaaDenial` / `findNdaDenial` and otherwise character-for-
 * character the same. A denial is the predicate that decides whether a clause
 * the document APPEARS to carry has actually been disclaimed, so a repair to
 * one copy and not the other three would change what three rule packs believe
 * about the same sentence. One copy now.
 *
 * The pattern is recompiled with the `g` flag whether or not it carried one,
 * because `exec` on a non-global regex ignores `lastIndex` — and the reset
 * before it is what keeps a caller's own global pattern from resuming
 * mid-paragraph on the next document.
 */
export function findDenial(
  ctx: RuleContext,
  patterns: readonly RegExp[],
): { sentence: string; position: DocPosition } | null {
  let found: { sentence: string; position: DocPosition } | null = null;
  forEachParagraph(ctx.tree, (p) => {
    if (found) return;
    for (const re of patterns) {
      const r = new RegExp(re.source, re.flags.includes("g") ? re.flags : re.flags + "g");
      r.lastIndex = 0;
      const m = r.exec(p.text);
      if (m) {
        found = {
          sentence: enclosingSentence(p.text, m.index).trim(),
          position: {
            section_id: p.section.id,
            paragraph_id: p.paragraph.id,
            start: p.start + m.index,
            end: p.start + m.index + m[0].length,
          },
        };
        return;
      }
    }
  });
  return found;
}

/**
 * The first paragraph matching any BAD pattern, skipping a paragraph that also
 * states the same thing in its compliant form.
 *
 * The BAA and NDA-deep language rules carried this scan character for
 * character, and `findDenial`'s four copies sat beside them. It is the
 * counterpart of that one: `findDenial` looks for a sentence that DISCLAIMS a
 * clause, this looks for a paragraph that states a clause badly, and both
 * decide what a rule pack believes about a sentence.
 *
 * `exclude_if` returns from the PARAGRAPH, not from the scan — a document that
 * says the compliant thing once and the bad thing later still fires on the
 * later one.
 */
export function firstBadPatternHit(
  ctx: RuleContext,
  badPatterns: readonly RegExp[],
  excludeIf?: readonly RegExp[],
): { text: string; position: DocPosition; match: string } | null {
  let hit: { text: string; position: DocPosition; match: string } | null = null;
  forEachParagraph(ctx.tree, (p) => {
    if (hit) return;
    for (const re of badPatterns) {
      const r = new RegExp(re.source, re.flags.includes("g") ? re.flags : re.flags + "g");
      r.lastIndex = 0;
      const m = r.exec(p.text);
      if (m) {
        if (excludeIf?.some((ex) => ex.test(p.text))) return;
        hit = {
          text: p.text,
          match: m[0],
          position: {
            section_id: p.section.id,
            paragraph_id: p.paragraph.id,
            start: p.start + m.index,
            end: p.start + m.index + m[0].length,
          },
        };
        return;
      }
    }
  });
  return hit;
}

/**
 * A LETTERED LIST UNDER ONE MODAL. "Service Provider shall not (a) Sell or
 * Share the Personal Information; (b) retain, use, or disclose it for any other
 * purpose; or (c) combine it with other personal information" is how a US
 * state-privacy addendum is drafted, and every presence pattern wants the modal
 * next to its verb — the "(a)" broke the first item and items (b) and (c) have
 * no modal at all. A clean CCPA addendum was told at `critical` that it
 * prohibits neither selling nor combining. The modal is distributed over the
 * list; the presence check reads this form AS WELL AS the text as written, so
 * nothing that matched before stops matching.
 */
export function distributeListModal(text: string): string {
  return text.replace(
    /\b((?:shall|will|may|must)(?:\s+not)?)\s*:?\s*\((?:a|i|1)\)\s*([^.]*)/gi,
    (_m, modal: string, rest: string) =>
      `${modal} ${rest.replace(/\((?:[a-z]|[ivx]{1,4}|\d{1,2})\)\s*/gi, `${modal} `)}`,
  );
}

/** A party described by its formation: "a Colorado corporation", "a Delaware limited liability company". */
const ENTITY_FORMATION = String.raw`\ban?\s+(?:[A-Z][a-z]+\s+){1,2}(?:corporation|limited\s+liability\s+company|limited\s+partnership|general\s+partnership|professional\s+corporation|nonprofit\s+corporation|business\s+trust)\b`;

/**
 * The claims that make a dispute an INDIVIDUAL's: employment, wages, personal
 * injury, emotional distress, discrimination. "employees" alone is not one —
 * every release lists "officers, directors, employees and agents".
 */
export const INDIVIDUAL_CLAIM: readonly RegExp[] = [
  /\bemployment\b/i,
  /\b(?:back\s+pay|front\s+pay|wages?|overtime|severance)\b/i,
  /\b(?:personal|bodily|physical)\s+injur/i,
  /\bemotional\s+distress\b|\bpain\s+and\s+suffering\b/i,
  /\bdiscriminat|\bharassment\b|\bretaliation\b|\bwrongful\s+(?:termination|discharge|death)\b/i,
  /\b(?:title\s+vii|ADEA|FLSA|ADA|FEHA)\b/i,
];

/**
 * A document an individual is part of — an individual party or an
 * individual's claim — or one that does not show otherwise. It is NOT one
 * only on an AFFIRMATIVE showing: two parties described by their formation
 * ("a Colorado corporation", "a Colorado limited liability company") and no
 * individual signal, so a bare document still counts. Used as an
 * `applicable_if` list (any match applies).
 */
export const INDIVIDUAL_SETTLEMENT: readonly RegExp[] = [
  ...INDIVIDUAL_CLAIM,
  /\ban\s+individual\b/i,
  /\bresiding\s+(?:in|at)\b/i,
  new RegExp(String.raw`^(?![\s\S]*${ENTITY_FORMATION}[\s\S]*${ENTITY_FORMATION})`, "i"),
];

/** True when `text` shows two entity parties and no individual (see {@link INDIVIDUAL_SETTLEMENT}). */
export function betweenEntitiesOnly(text: string): boolean {
  return !INDIVIDUAL_SETTLEMENT.some((re) => re.test(text));
}
