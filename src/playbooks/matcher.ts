/**
 * Deterministic playbook matcher (spec §19, build step 8).
 *
 * The matcher scores the document against every playbook's
 * `match_features` and returns the highest-scoring playbook. If no
 * playbook scores above {@link MATCH_THRESHOLD}, the fallback id
 * (`generic-fallback`) is returned. All matching is case-insensitive
 * and substring-based on whitespace-normalized text.
 *
 * Scoring is referentially transparent: no randomness, no time, no IO.
 */

import type { ClassifiedParagraph, ExtractedData } from "../extract/types.js";
import {
  GENERIC_FALLBACK_ID,
  MATCH_THRESHOLD,
  MATCH_WEIGHTS,
  type Playbook,
  type PlaybookMatchAlternative,
  type PlaybookMatchResult,
} from "./types.js";
import { dropLegends } from "../extract/legends.js";

/**
 * The title-ish corpus the playbook matcher scores `title_keywords` against.
 *
 * `matchPlaybook` documents this as "the first heading plus the preamble
 * paragraph". The pipeline had been passing only the first section's
 * heading, with `?? file.name` as the fallback — and `??` catches null and
 * undefined, not the **empty string** the tree builder actually produces for
 * a document with no styled heading. Every plain-text or pasted document,
 * and every DOCX whose title is bold body text rather than a Heading style,
 * therefore reached the matcher with an empty title.
 *
 * The consequence was silent and large: title keywords are the single
 * biggest contributor to a playbook score (0.3, against 0.2 per
 * distinguishing phrase), so a document that names itself in its first line
 * lost that entire signal. A short, unambiguous engagement letter scored
 * 0.4 and fell to `generic-fallback`; the same text with the title seen
 * scores 0.7 and routes correctly.
 *
 * The preamble is capped because it is a *title* corpus, not a body one:
 * an unbounded first paragraph would let an incidental mention of another
 * family's title keyword outrank the document's own name.
 */
export const TITLE_PREAMBLE_CHARS = 240;

/**
 * How far into the document a letter's subject line may sit and still be
 * read as its title. A letter reaches its "Re:" line only after the
 * letterhead, the date, a delivery legend, and the recipient's address
 * block — several paragraphs, but always near the top. The bound keeps a
 * "Re:" appearing deep in the body (a quoted piece of correspondence, an
 * exhibit) from being mistaken for the document's own subject.
 *
 * A PARAGRAPH COUNT is a fact about the layout, not about the document. The
 * same letter arrives as six paragraphs with its blank lines and as sixteen
 * without them, and a construction preliminary notice is required by statute
 * to be addressed to the owner AND the construction lender — two address
 * blocks over a letterhead, a delivery legend, and a date. An Ohio Notice of
 * Furnishing reached its "Re:" line at paragraph sixteen when double-spaced
 * and fell to `generic-fallback`, having routed correctly in its original
 * layout: the same words, a different export.
 *
 * So the window is bounded BOTH ways and stops at whichever comes second —
 * enough paragraphs for three address blocks, and enough characters that the
 * body cannot be reached however the lines were laid out.
 */
export const TITLE_SUBJECT_SCAN_PARAGRAPHS = 24;

/**
 * The character bound on the same window. A letterhead, a delivery legend, a
 * date, and three address blocks run well under this; a document's body does
 * not begin inside it.
 */
export const TITLE_SUBJECT_SCAN_CHARS = 1200;

/**
 * A letter states its title in its subject line, not in a heading.
 *
 * `titleCorpus` reads the first heading plus the first paragraph, which is
 * right for a document whose name is at the top — and exactly wrong for a
 * letter, whose first paragraph is the sender's letterhead. A reservation-
 * of-rights letter reached the matcher as "Meridian Casualty Insurance
 * Company Claims Department 4400 Harbor Point Drive", matched no title
 * keyword of any playbook, scored 0.4 on two distinguishing phrases, and
 * fell to `generic-fallback` — while the line the drafter wrote to say what
 * the document IS, "Re: Reservation of Rights — Claim No. …", was never
 * looked at. Every letter-shaped family has the same hole: the WARN notice,
 * the demand letter, the litigation hold, the preliminary lien notice, the
 * termination-of-representation letter.
 *
 * "Re:" and "Subject:" are the conventions; "In re:" is the caption form.
 * The test is anchored to the start of the paragraph so a mid-sentence
 * "with respect to" or a defined term ending in "re" cannot trigger it.
 */
// "|" is a TABLE's colon: a letter whose header block is a Word table
// flattens "Re:" in one cell and the subject in the next to "Re | …".
const SUBJECT_LINE = /^\s*(?:re|subject|in\s+re)\s*[:|]\s*(\S.*)$/is;

/**
 * The same subject line, inside a MEMO HEADER BLOCK.
 *
 * An internal memorandum states its title in "RE:" like a letter, but puts it
 * at the bottom of a four-line block:
 *
 *   TO:    All employees of the Commercial Lending Group
 *   FROM:  Deirdre Salazar, General Counsel
 *   DATE:  July 6, 2026
 *   RE:    Litigation Hold Notice — Ridgeway Partners LLC v. Broadmoor …
 *
 * Pasted and plain-text ingest joins the lines of a block with spaces, so the
 * whole header arrives as ONE paragraph beginning "TO:" — and {@link
 * SUBJECT_LINE}, anchored to the start of the paragraph, never reaches the
 * "RE:". A litigation hold notice scored 0.4 and fell to `generic-fallback`,
 * where it was told at `critical` that it has no signature block. Every memo
 * -shaped family has the hole: the litigation hold, the internal escalation,
 * the compliance advisory.
 *
 * Anchored on a preceding memo field label, so a mid-sentence "with respect
 * to" or a defined term ending in "re" still cannot trigger it.
 */
const MEMO_HEADER_SUBJECT =
  /^\s*(?:to|from|date|cc|bcc)\s*[:|][\s\S]{0,400}?\bre\s*[:|]\s*(\S[^\n]*)/i;

/**
 * The document's first lines, in order, bounded and trimmed.
 *
 * A section's heading is emitted ahead of its paragraphs because a filing's
 * caption may arrive either way: pasted or plain text puts the court line in
 * the first paragraph, while a DOCX that styles it reaches the tree as a
 * heading. Both are the document's first line, and the caption walk has to
 * see it in both shapes.
 */
type LeadingSection = {
  heading?: string;
  paragraphs: readonly { runs: readonly { text: string }[] }[];
  children?: readonly LeadingSection[];
};

function leadingLines(sections: readonly LeadingSection[]): string[] {
  const out: string[] = [];
  let chars = 0;
  const push = (text: string): boolean => {
    if (out.length >= TITLE_SUBJECT_SCAN_PARAGRAPHS || chars >= TITLE_SUBJECT_SCAN_CHARS) {
      return false;
    }
    const trimmed = text.trim();
    out.push(trimmed);
    chars += trimmed.length;
    return true;
  };
  // In document order, SUBSECTIONS included. A DOCX ingest can infer a short
  // line as a sub-heading — a letter's "2210 West Fulton Street" — and nest
  // what follows under it, and a walk of the top level alone skipped the
  // "Re: Demand for Payment" line that names the letter.
  const walk = (list: readonly LeadingSection[]): boolean => {
    for (const section of list) {
      const heading = (section.heading ?? "").trim();
      if (heading.length > 0 && !push(heading)) return false;
      for (const paragraph of section.paragraphs) {
        if (!push(paragraph.runs.map((r) => r.text).join(""))) return false;
      }
      if (section.children && !walk(section.children)) return false;
    }
    return true;
  };
  walk(sections);
  return out;
}

/**
 * The subject line as a FALLBACK, found anywhere in the opening block.
 *
 * Both readers above are anchored to the start of a paragraph, and a letter's
 * "Re:" line is only at the start of one when the ingest happens to split it
 * there. Text copied out of a PDF keeps its line breaks and loses its blank
 * lines, so the letterhead, the addressee, the "Re:" line, and the salutation
 * arrive as ONE paragraph — and an offer letter whose subject line says
 * "Re: Offer of Employment — Director, Assay Development" lost it.
 *
 * "Re" is matched case-SENSITIVELY and must be followed by a colon, which is
 * what keeps it off "more:", "therefore:", and an ordinary mid-sentence word.
 * The capture stops at the salutation or the first sentence break, so it takes
 * the subject and not the letter.
 */
const SUBJECT_ANYWHERE = /(?:^|[\s\n])Re\s*[:|]\s*([^\n]{1,120}?)(?=\s+Dear\b|\s*[.;]|$)/;

function subjectLine(
  sections: readonly {
    heading?: string;
    paragraphs: readonly { runs: readonly { text: string }[] }[];
  }[],
): string {
  const lines = leadingLines(sections);
  for (const text of lines) {
    const m = SUBJECT_LINE.exec(text) ?? MEMO_HEADER_SUBJECT.exec(text);
    if (m) return m[1]!.trim().slice(0, TITLE_PREAMBLE_CHARS);
  }
  for (const text of lines) {
    const m = SUBJECT_ANYWHERE.exec(text);
    if (m) return m[1]!.trim().slice(0, TITLE_PREAMBLE_CHARS);
  }
  return "";
}

/**
 * A court filing names itself BELOW its caption.
 *
 * The first paragraph of a filing is the court ("IN THE UNITED STATES
 * DISTRICT COURT FOR THE NORTHERN DISTRICT OF ILLINOIS"), followed by the
 * party block, the docket number, and the judge — and only then the line that
 * says what the document is. So the preamble the matcher reads is the name of
 * a courthouse, which is identical for a complaint, an answer, a motion to
 * compel, and a set of interrogatory responses.
 *
 * The cost is the same as the letterhead's: a defendant's responses and
 * objections to interrogatories matched no title keyword, scored 0.6 on
 * "plaintiff", "venue", and "jury" — three words every filing contains — and
 * routed to `complaint`, which then reported at `critical` that the document
 * had no jurisdictional statement, no demand for relief, and no jury demand.
 * It is a discovery response. It is not supposed to have any of them.
 *
 * The caption's shape is a strong convention, so the scaffolding is skipped
 * rather than the title guessed: a party name (an uppercase line ending in a
 * comma), a bare role designation, and the docket/judge line are each
 * recognizable, and the first paragraph that is none of them is the filing's
 * title. Engaged only when the document opens on a court line, so nothing that
 * is not a filing is touched.
 */
const CAPTION_COURT = /^[^.]{0,160}\bcourt\b[^.]{0,80}$/i;
// The trailing guard is a negative lookahead, not `\b`: a line holding the
// bare versus mark — "v." — ends on a period, and `\b` needs a word character
// on one side of the position, so the commonest caption line there is never
// matched. It only shows when each line is its own paragraph, which is what a
// double-spaced filing gives; a Washington set of interrogatories then handed
// the matcher "v." as its title.
const CAPTION_ROLE =
  /^\s*(?:v\.|vs\.|-v-|plaintiffs?|defendants?|petitioners?|respondents?|appellants?|appellees?|movants?|debtors?|intervenors?|claimants?|cross-?(?:claimants?|defendants?)|third-?party\s+(?:plaintiffs?|defendants?))(?![A-Za-z])[\s,.:;)-]*$/i;
// The court block's venue line. Federal practice puts a "FOR THE" in front of
// it — "FOR THE NORTHERN DISTRICT OF ILLINOIS" — which the bare one-word lead
// could not read, so a Rule 26(f) joint report re-routed to `litigation-hold`
// the moment its court block arrived as three paragraphs instead of one.
//
// STATE practice writes it half a dozen
// ways: "IN AND FOR KING COUNTY", "COUNTY OF LOS ANGELES", "PARISH OF
// ORLEANS", "THIRD JUDICIAL DISTRICT". None of them names a "court" and none
// is a party line, so the walk stopped on the venue and handed the matcher a
// county as the filing's title — which is exactly what a Washington set of
// interrogatories does the moment each of its lines is its own paragraph.
const CAPTION_COURT_DIVISION =
  /^\s*(?:for\s+the\s+)?(?:[A-Za-z]+\s+){0,3}(?:district|circuit)\s+of\b|\bdivision\s*$|^\s*in\s+and\s+for\b|^\s*(?:the\s+)?(?:county|parish|borough|city|state|commonwealth)\s+of\b|\b(?:county|parish)\s*$|^\s*[A-Za-z]+\s+judicial\s+(?:district|circuit)\b/i;
const CAPTION_DOCKET =
  /\b(?:case|civil\s+action|index|docket|cause|file)\s+no\b|\bhon\.|\bjudge\b/i;
/**
 * The docket line written BARE, which is how most state courts write it:
 * "No. 26-2-04188-1 SEA". The qualifier the pattern above requires — "Case
 * No.", "Civil Action No." — is federal practice and a minority of state
 * practice. A Washington set of interrogatories stopped the caption walk on
 * its own docket line.
 *
 * A number must follow, and the walk is engaged only under a court line, so a
 * title beginning with the word "No" is untouched.
 */
const CAPTION_BARE_DOCKET = /^\s*nos?\.\s*\d/i;
/**
 * A party-role designation closing a side of the caption — ", Defendants." —
 * wherever it sits in a one-paragraph caption.
 */
const ROLE_DESIGNATION =
  /,?\s*(?:plaintiffs?|defendants?|petitioners?|respondents?|appellants?|appellees?|movants?|debtors?|intervenors?|claimants?)\s*[.,;]/i;

/**
 * The docket number or the judge's line, wherever it sits.
 *
 * A judge's name is Title Case and a filing's title is not, so the name run
 * requires a lowercase second letter: without it, "Hon. Marisol Aguirre-Vance
 * JOINT INITIAL STATUS" was swallowed whole and the title lost its first three
 * words. Splitting on it
 * leaves the filing's title as the last segment when a whole caption arrives
 * as one paragraph.
 */
const DOCKET_LINE = /(?:(?:case|civil\s+action|index|docket|cause|file)\s+)?nos?\.\s*\S+/i;

/**
 * The judge's line. Case-SENSITIVE, and deliberately: the name run is
 * `[A-Z][a-z]` so it stops at a filing's ALL-CAPS title. Under the `i` flag
 * `[A-Z]` matches a lowercase letter too, so "Hon. Marisol Aguirre-Vance
 * JOINT INITIAL" was swallowed whole and the title lost its first two words.
 */
const JUDGE_LINE =
  /[Hh]on(?:orable)?\.?\s+(?:[A-Z][a-z][\w.'’-]*\s*){1,4}|[Mm]agistrate\s+[Jj]udge\s+(?:[A-Z][a-z][\w.'’-]*\s*){1,4}/;

/** A docket number trailing the party block on the same line. */
const TRAILING_DOCKET =
  /\s*\b(?:(?:case|civil\s+action|index|docket|cause|file)\s+)?nos?\.\s*\d[\w.-]*(?:\s+[A-Z0-9-]{1,8})*\s*$/i;
/**
 * The caption's party block arriving as ONE paragraph, which is what happens
 * whenever the ingest does not give each line its own: "HOLLIS MARINE SUPPLY,
 * INC., Plaintiff, v. CASCADE PORT SERVICES, LLC, Defendant." The role test
 * above is anchored at the START of a line and cannot see a block that merely
 * ENDS on one, so the walk handed the matcher both parties' names as the
 * filing's title.
 *
 * The COMMA before the role is what makes it the caption's and not a title's:
 * "PLAINTIFF'S FIRST SET OF INTERROGATORIES TO DEFENDANT" ends on the same
 * word and names the document, and skipping it lost the title all over again.
 */
const CAPTION_PARTY_BLOCK =
  /,\s*(?:plaintiffs?|defendants?|petitioners?|respondents?|appellants?|appellees?|movants?|debtors?|intervenors?|claimants?|cross-?(?:claimants?|defendants?)|third-?party\s+(?:plaintiffs?|defendants?))\s*[.,;:)\s-]*$/i;

function captionTitle(paragraphs: readonly string[]): string {
  // The DOCKET NUMBER sits above the court in an appellate caption — a
  // Supreme Court petition opens "No. 26-1147" and names the court on the
  // next line. Requiring the court on the FIRST line threw the whole caption
  // away, and a petition for a writ of certiorari, whose own title keyword is
  // exactly that phrase, fell to `generic-fallback`.
  let head = 0;
  while (head < paragraphs.length && head < 2 && CAPTION_BARE_DOCKET.test(paragraphs[head]!)) {
    head += 1;
  }
  if (head >= paragraphs.length || !CAPTION_COURT.test(paragraphs[head]!)) return "";
  for (const text of paragraphs.slice(head + 1)) {
    if (text.length === 0) continue;
    if (CAPTION_ROLE.test(text)) continue;
    // A caption that arrived as ONE paragraph carries the docket and the judge
    // MID-line, with the filing's title after them: "… Defendant. Case No.
    // 1:26-cv-04412 Hon. Marisol Aguirre-Vance JOINT INITIAL STATUS REPORT AND
    // RULE 26(f) DISCOVERY PLAN". Skipping the whole line because it mentions
    // a docket threw the title away with it, and a Rule 26(f) report re-routed
    // to `litigation-hold` the moment its blank lines went.
    // Split on the docket AND on a party-role designation: a one-paragraph
    // caption can carry the parties on either side of the docket, and taking
    // only what follows the docket handed the matcher a defendant's name.
    const afterDocket =
      (text.split(DOCKET_LINE).pop() ?? "")
        .split(JUDGE_LINE)
        .pop()
        ?.split(ROLE_DESIGNATION)
        .pop()
        ?.trim() ?? "";
    if (
      afterDocket !== text &&
      afterDocket.length >= 12 &&
      /^[A-Z]/.test(afterDocket) &&
      !CAPTION_ROLE.test(afterDocket) &&
      !afterDocket.endsWith(",")
    ) {
      return afterDocket.slice(0, TITLE_PREAMBLE_CHARS);
    }
    if (CAPTION_DOCKET.test(text) || CAPTION_BARE_DOCKET.test(text)) continue;
    // The docket sits on the same LINE as the party block whenever the ingest
    // does not separate them — "… LLC, Defendant. No. 26-2-04188-1 SEA" — so
    // the party-block test, which reads the end of the line, has to see past
    // it. Only the scaffolding tests read the trimmed form; the title returned
    // is always the line as written.
    const withoutDocket = text.replace(TRAILING_DOCKET, "").trim();
    if (CAPTION_PARTY_BLOCK.test(withoutDocket) || CAPTION_ROLE.test(withoutDocket)) continue;
    // The court block runs over several lines — "UNITED STATES DISTRICT COURT"
    // / "NORTHERN DISTRICT OF CALIFORNIA" / "SAN FRANCISCO DIVISION" — and only
    // the first names a "court". When each line is its own paragraph the walk
    // stopped on the district line and handed the matcher a venue as the
    // filing's title.
    if (CAPTION_COURT_DIVISION.test(text)) continue;
    // A party name in the caption block. The test used to also require the
    // line to be entirely uppercase, which a caption with more than one party
    // on a side is not: "CORVUS SYSTEMS CORPORATION and MARISOL ANDRADE,"
    // carries a lowercase "and", so the walk stopped there and handed the
    // matcher the defendants' names as the filing's title. A stipulated
    // protective order captioned that way routed to `mutual-nda` at 0.9 and
    // was told it had no governing law, no liability cap, no IP allocation,
    // and no termination-for-cause clause. It is a court order.
    //
    // The comma alone is the test now: a document's title never ends in one,
    // and a party line, a role designation, and an entity descriptor ("ACME
    // CORP., a Delaware corporation,") all do. The walk is engaged only under
    // a court line, and skipping every line still lands on the first line that
    // is not caption scaffolding — the title.
    if (text.endsWith(",")) continue;
    // A party line CONTINUED onto the next line — "CORVUS SYSTEMS CORPORATION
    // and" / "MARISOL ANDRADE," — carries the conjunction instead of the
    // comma, so the comma test above lets it through and the walk hands the
    // matcher a defendant's name as the filing's title. No document title ends
    // in "and".
    if (/\b(?:and|&)\s*$/i.test(text)) continue;
    return text.slice(0, TITLE_PREAMBLE_CHARS);
  }
  return "";
}

/**
 * Longest a line may be and still read as a title rather than a sentence.
 */
const TITLE_LINE_CHARS = 120;

/**
 * A RECORDED instrument names itself below the recorder's block.
 *
 * Every deed, deed of trust, easement, lien, and release that goes to a county
 * recorder opens on the same scaffolding — who asked for the recording, where
 * to mail the instrument back, an escrow or parcel number, and the reserved
 * white space:
 *
 *   Recording requested by and when recorded return to:
 *   Ashfield Title Company, 1900 Wazee Street, Suite 500, Denver, CO 80202
 *   Space above this line for recorder's use
 *   GENERAL WARRANTY DEED
 *
 * The matcher read the title-company address as the document's title. A
 * general warranty deed — the commonest recorded instrument there is — matched
 * no title keyword of any playbook, scored 0.2, and fell to
 * `generic-fallback`, so not one of the deed checks ran on it. This is the
 * sixth shape of the same defect the letterhead, the court caption, the
 * execution stamp, the exhibit marker, and the securities legend each had.
 *
 * Like the caption walk, it is engaged only when the document OPENS on a
 * recording line, and it skips only lines it can recognize as scaffolding —
 * the recorder's reserved space and anything address-shaped — before taking
 * the first title-shaped line as the instrument's name.
 */
const RECORDING_HEADER =
  /^\s*(?:(?:when\s+)?recorded?\s*[,:]?\s*(?:please\s+)?return\s+to|recording\s+requested\s+by|after\s+recording\s*,?\s*(?:please\s+)?return\s+to|mail\s+(?:tax\s+statements?|recorded\s+\w+)\s+to|prepared\s+by\s+and\s+return\s+to)\b/i;
const RECORDER_RESERVED_SPACE =
  /space\s+(?:above|below)\s+this\s+line|for\s+recorder['’]?s?\s+use|reserved\s+for\s+(?:the\s+)?recorder/i;
const ADDRESS_SHAPED =
  /\b\d{5}(?:-\d{4})?\b|\b(?:street|st\.|avenue|ave\.|road|rd\.|drive|dr\.|boulevard|blvd\.|suite|ste\.|floor|parkway|pkwy|lane|highway|hwy)\b|\bp\.?\s?o\.?\s+box\b|\battn\b|\bescrow\s+(?:no|number)\b|\bapn\b|\b(?:assessor['’]?s?\s+)?parcel\s+(?:no|number|id)\b/i;

/**
 * The recorder's INDEX fields, which sit in the same block as the return-to
 * address: "Reference number of related document: 20190412000733",
 * "Auditor's File No. 9812440", "Recording No. 2026-0041188". None carries a
 * ZIP or a street suffix, so the address test cannot see them, and a
 * Washington quitclaim deed whose lines each had their own paragraph stopped
 * the walk on one of them and fell to `generic-fallback`.
 */
const RECORDER_INDEX_FIELD =
  /\b(?:reference|recording|document|instrument|(?:auditor|clerk|recorder)['’]?s?\s+file|tax\s+parcel|folio)\s+(?:no|nos|number|numbers|id)\b/i;

function recordedInstrumentTitle(paragraphs: readonly string[]): string {
  if (paragraphs.length === 0 || !RECORDING_HEADER.test(paragraphs[0]!)) return "";
  // The block must be PASSED before the title is taken. Where each line of the
  // return-to address is its own paragraph, the first title-shaped line is the
  // title company's NAME — "Ashfield Title Company" carries no ZIP and no
  // street suffix, so nothing else here recognizes it — and a general warranty
  // deed was handed its escrow agent as its own name. An address line or the
  // recorder's reserved space is what marks the end of the block, and every
  // recorded instrument has at least one.
  let passedBlock = false;
  for (const text of paragraphs.slice(1)) {
    if (text.length === 0) continue;
    // A second header opens a second block: CC&Rs carry both "Recording
    // requested by:" and "When recorded return to:", and the return-to firm's
    // name was taken as the declaration's own.
    if (RECORDING_HEADER.test(text)) {
      passedBlock = false;
      continue;
    }
    if (
      RECORDER_RESERVED_SPACE.test(text) ||
      ADDRESS_SHAPED.test(text) ||
      RECORDER_INDEX_FIELD.test(text)
    ) {
      passedBlock = true;
      continue;
    }
    if (!passedBlock) continue;
    if (titleShaped(text)) return text.slice(0, TITLE_PREAMBLE_CHARS);
    return "";
  }
  return "";
}

/**
 * True if `line` is shaped like a document title: short, two or more words,
 * no sentence-ending punctuation, and set in caps or Title Case. Used to
 * decide whether the line UNDER the preamble is the document's own name or
 * the first sentence of its body.
 */
function titleShaped(line: string | undefined): boolean {
  if (!line) return false;
  const t = line.trim();
  if (t.length === 0 || t.length > TITLE_LINE_CHARS) return false;
  if (/[.;:,]$/.test(t)) return false;
  // A document's title is not a street address. "Ashfield Title Company, 1900
  // Wazee Street, Suite 500, Denver, Colorado 80202" is Title Case throughout,
  // carries no terminal punctuation, and reads as a title to every other test
  // here — and it is the line directly above the name of every recorded
  // instrument and below the letterhead of every letter.
  if (ADDRESS_SHAPED.test(t)) return false;
  const words = t.split(/\s+/);
  if (words.length < 2) return false;
  if (!/[A-Za-z]/.test(t)) return false;
  if (t === t.toUpperCase()) return true;
  // Title Case: every word of three or more letters starts capitalized, but
  // for the function words a title keeps in lower case — "Terms and
  // Conditions of Sale", "Agreement for the Sale of Goods".
  return words.every(
    (w) =>
      w.length < 3 || !/^[a-z]/.test(w) || /^(?:and|the|for|with|from|under|into|upon)$/.test(w),
  );
}

/**
 * An exhibit's heading names its PARENT after "to": "EXHIBIT B TO THE MASTER
 * SERVICES AGREEMENT". Read as a title, that line routed a service level
 * schedule to the master services family and ran thirty of its checks over an
 * attachment. The label stays; the parent's name goes. Whatever follows a
 * colon or a dash is the exhibit's own name — "SCHEDULE 2 TO THE LEASE:
 * RULES AND REGULATIONS" — and is kept.
 *
 * Only the five attachment nouns. An "Amendment to" or "Addendum to" a named
 * agreement is a document with a family of its own, and its title is read
 * whole.
 */
const EXHIBIT_PARENT =
  /^(\s*(?:exhibit|schedule|annexure|annex|appendix|attachment)\s+\w[\w.-]{0,6})\s+to\s+(?:the\s+|that\s+certain\s+)?[^:—–\n]*/i;

export function dropExhibitParent(line: string): string {
  return line.replace(EXHIBIT_PARENT, "$1");
}

/** From the first reference to another instrument onward. */
const PARENT_REFERENCE =
  /\b(?:under\s+(?:and\s+subject\s+to\s+)?(?:the|that|this|a|an)\b|subject\s+to\s+the|pursuant\s+to|governed\s+by|issued\s+under|in\s+connection\s+with)\b[\s\S]*$/i;

export function titleCorpus(
  tree: {
    sections: readonly {
      heading?: string;
      paragraphs: readonly { runs: readonly { text: string }[] }[];
    }[];
  },
  fallback: string,
  flattened = false,
): string {
  // An UNTITLED first section followed by headings is how a DOCX lays out
  // what a pasted document gives as lines: a letterhead, a company name or a
  // securities legend as paragraphs, and the document's own name — "PRIVACY
  // NOTICE", "EMPLOYEE HANDBOOK", "WARRANT TO PURCHASE SHARES OF SERIES A
  // PREFERRED STOCK" — styled as the next HEADING. Everything below reads the
  // first section only, so eight specimens rendered as DOCX lost their title:
  // four fell to generic-fallback (the warrant's corpus became its filename)
  // and four routed to a neighbouring family. Read such a document the way
  // the paste path does, its leading headings and paragraphs as one run.
  //
  // An EMPTY first section is the same shape: "EXHIBIT C" or "EXECUTION
  // VERSION" set as a heading with nothing under it, and the document's name —
  // "FEDERAL ACQUISITION REGULATION FLOWDOWN CLAUSES", "CREDIT AGREEMENT" — as
  // the heading after it. Read alone, the corpus was "EXHIBIT C", and a PDF
  // flow-down routed to a BAA.
  const firstSection = tree.sections[0];
  const untitledFirst =
    (firstSection?.heading ?? "").trim().length === 0 &&
    tree.sections.slice(1).some((s) => (s.heading ?? "").trim().length > 0);
  // …and so is one that holds only TITLE lines: "HALCYON INSTRUMENTS, INC."
  // as the heading over "2026 EQUITY INCENTIVE PLAN", with the grant's own
  // name — "NOTICE OF STOCK OPTION GRANT" — as the next heading. Read alone,
  // the grant routed to the Plan.
  const laterHeading =
    tree.sections.length > 1 ||
    ((firstSection as { children?: readonly unknown[] } | undefined)?.children?.length ?? 0) > 0;
  // A legend set as the first heading — "CONFIDENTIAL — FOR DISCUSSION
  // PURPOSES ONLY" over a term sheet's "SUMMARY OF TERMS …" — is no title.
  const legendFirst =
    (firstSection?.heading ?? "").trim().length > 0 &&
    dropLegends([(firstSection?.heading ?? "").trim()]).length === 0;
  const emptyFirst =
    legendFirst ||
    (!!firstSection &&
      (firstSection.paragraphs.length === 0 ||
        (laterHeading &&
          firstSection.paragraphs.every((p) => titleShaped(p.runs.map((r) => r.text).join(""))))));
  if (!flattened && (untitledFirst || emptyFirst)) {
    const lines = leadingLines(tree.sections);
    return titleCorpus(
      { sections: [{ heading: "", paragraphs: lines.map((text) => ({ runs: [{ text }] })) }] },
      fallback,
      true,
    );
  }
  const first = tree.sections[0];
  const heading = dropExhibitParent((first?.heading ?? "").trim());
  const paragraphs = (first?.paragraphs ?? []).slice(0, TITLE_SUBJECT_SCAN_PARAGRAPHS).map((p) =>
    dropExhibitParent(
      p.runs
        .map((r) => r.text)
        .join("")
        .trim(),
    ),
  );
  const stripped = dropLegends(paragraphs);
  // The preamble names the document — and then, as often as not, the
  // instrument it hangs from: "This Statement of Work No. 4 is entered into
  // … under and subject to the Master Services Agreement". The second name
  // is a reference, not an identity. Under a title HEADING (a PDF or DOCX)
  // the preamble is the first body paragraph, so a statement of work read
  // "master services agreement" as a title and routed to msa-general; pasted,
  // its first paragraph was the title line and the reference never entered.
  const preamble = (stripped[0] ?? "").slice(0, TITLE_PREAMBLE_CHARS).replace(PARENT_REFERENCE, "");
  // A document's identity is sometimes TWO lines: a header naming the
  // instrument that governs it, and below that the document's own name.
  // Every equity award carries the shape — "HALCYON INSTRUMENTS, INC. 2026
  // EQUITY INCENTIVE PLAN" above "NOTICE OF STOCK OPTION GRANT" — and the
  // header is not a legend to drop, because the Plan document itself opens on
  // the identical line. Read on one line, a grant notice routed to
  // `equity-incentive-plan` and was checked against the Plan's compliance
  // matrix: it was told at `critical` that it stated no share reserve, and at
  // `warning` that it stated no evergreen, no capitalization adjustment, no
  // change-in-control treatment, no amendment triggers, and no clawback hook.
  // Those are provisions of the Plan. A grant notice has none of them and is
  // not supposed to.
  //
  // Only a title-SHAPED second line is taken, so an ordinary agreement whose
  // second paragraph is body prose contributes nothing.
  // A RUN of title-shaped lines, not just one. The identity can be three lines
  // deep — "HALCYON INSTRUMENTS, INC." / "2026 EQUITY INCENTIVE PLAN" /
  // "NOTICE OF STOCK OPTION GRANT" — and it arrives that way whenever the
  // ingest gives each line its own paragraph, which is what a document with no
  // blank lines does. Reading only the second line lost the grant notice's own
  // name and routed it to the Plan.
  const subtitleLines: string[] = [];
  // Under a HEADING the first paragraph is body text unless it is itself a
  // title line, and a run of title lines must start there: a 10-K's "ITEM
  // 1A. RISK FACTORS" heading over "Investing in our common stock …" took
  // the next sub-heading, "Risks Related to Our Business", as its subtitle.
  const runOpen = heading.length === 0 || titleShaped(stripped[0]);
  for (let i = 1; runOpen && i <= 2; i += 1) {
    if (!titleShaped(stripped[i])) break;
    subtitleLines.push(stripped[i]!.slice(0, TITLE_PREAMBLE_CHARS));
  }
  const subtitle = subtitleLines.join(" ");
  const subject = subjectLine(tree.sections);
  const caption = captionTitle(dropLegends(leadingLines(tree.sections)));
  const recorded = recordedInstrumentTitle(dropLegends(leadingLines(tree.sections)));
  // The name recovered from BEHIND the scaffolding leads the corpus.
  //
  // A letter, a filing, and a recorded instrument all state their own name
  // somewhere other than the first line — after the letterhead, under the
  // caption, below the recorder's block — and each of the three walks above
  // recovers it. Appending it after the preamble left the SCAFFOLDING at the
  // opening of the corpus, and the opening position is where a title keyword
  // earns the second credit that carries a document over the 0.5 threshold
  // (see {@link longestOpeningKeyword}). A Washington quitclaim deed reached
  // the matcher as "Recording requested by and when recorded return to: Calder
  // & Vance, PLLC 615 Second Avenue … QUITCLAIM DEED" and earned one credit
  // for a name it states in full at the top of its own first page.
  //
  // The scaffolding stays in the corpus — it is where a filing's court and a
  // deed's parcel live — it just no longer stands in front of the title.
  //
  // A document that already leads with a styled HEADING is untouched: the
  // heading is its name, stated in the first position, and a "Re:" line under
  // it is a subject, not a title.
  const recovered = [subject, caption, recorded].filter((p) => p.length > 0);
  // Under a title HEADING the first paragraph is body text, and it names the
  // document only when it says so — "This Statement of Work …". Otherwise it
  // is whatever follows the title: a conflict-of-interest policy's "Pemberton
  // Ridge Land Conservancy A Colorado nonprofit corporation" read as a title
  // and routed the policy to nonprofit bylaws. Pasted, that block was never
  // in the corpus — the title line was the first paragraph.
  const headingPreamble =
    /^\s*(?:this|these)\b/i.test(preamble) || titleShaped(preamble) ? preamble : "";
  const parts = (
    heading.length > 0
      ? [heading, headingPreamble, subtitle, ...recovered]
      : [...recovered, preamble, subtitle]
  ).filter((p) => p.length > 0);
  return parts.length > 0 ? parts.join(" ") : fallback;
}

export type MatchInput = {
  /**
   * A title-ish corpus drawn from the document — typically the first
   * heading plus the preamble paragraph. Title-keyword features are
   * matched against this string, case-insensitively.
   */
  title?: string;
  /**
   * Distinguishing-phrase and negative-feature features are matched
   * against this whole-document text. If absent, the matcher falls
   * back to the title.
   */
  body_text?: string;
};

type ScoredPlaybook = {
  playbook: Playbook;
  /** Raw additive score before clamping; used for ranking. */
  raw_score: number;
  /** Score clamped to [0, 1] for external display. */
  score: number;
  matched_title_keywords: string[];
  matched_required_clauses: string[];
  matched_distinguishing_phrases: string[];
  matched_negative_features: string[];
};

/**
 * Pick the best playbook for the document.
 *
 * Weights per spec §26 step 8:
 *  - title keyword match: +0.3 each
 *  - required clause match: +0.4 each
 *  - distinguishing phrase match: +0.2 each
 *  - negative feature match: -0.1 each
 *
 * Each contribution is normalized by the count of that feature type on
 * the playbook so a playbook with many required clauses does not
 * automatically outscore one with few. The final score is bounded to
 * [0, 1] after summation, then compared to {@link MATCH_THRESHOLD}.
 *
 * Ties are broken lexicographically by playbook id for determinism.
 */
/**
/**
 * Shortest final token of a phrase whose same-word extension still reads as an
 * INFLECTION of that token rather than as a different one. Below this, the end
 * of the phrase is anchored to a word boundary.
 */
const INFLECTABLE_TOKEN_MIN_LENGTH = 5;

/**
 * Longest feature string still treated as an ACRONYM for matching purposes.
 * "psa", "eula", "g701", "daca" are the forms a document actually prints; a
 * longer string is a phrase, and a phrase's substring match is what lets
 * "conflicts of interest" find "Conflicts of Interest Policy".
 */
/**
 * Longest feature still treated as an ACRONYM — matched at a word boundary
 * rather than as a phrase, and (in `familyIsPresent`) too ambiguous to declare
 * a family present on its own. Exported so the candidate selector applies the
 * same definition rather than inventing a second one.
 */
export const ACRONYM_MAX_LENGTH = 5;

/** Whether a match feature is a bare acronym by that definition. */
export function isAcronymFeature(feature: string): boolean {
  const f = feature.trim().toLowerCase();
  return f.length > 0 && f.length <= ACRONYM_MAX_LENGTH && /^[a-z0-9][a-z0-9.-]*$/.test(f);
}

/**
 * Match a feature string against a corpus.
 *
 * Features are matched as plain substrings, which is right for a phrase and
 * wrong for an acronym: `change-order` listed **"co"**, which appears inside
 * "Company", "Contract", "Counsel", and "Cost", so it collected a title
 * keyword's 0.3 from almost any document. The same shape sits in "sig"
 * (inside "assignment", "signature"), "spa" (inside "space"), "apa" (inside
 * "apartment"), "ccr" (inside "accrue"), and "safe" (inside "safeguard" and
 * "safe harbor") — a class the catalog acquired one acronym at a time.
 *
 * A short feature is therefore matched on word boundaries. "CO" standing
 * alone in a change order's title still matches; "Company" no longer does.
 */
/**
 * Drop apostrophes so a feature and the document can be compared.
 *
 * Two things defeat a plain substring match, and both are invisible:
 *
 *  - **Word writes the CURLY apostrophe.** Thirty catalog features carry the
 *    straight one — "investors' rights agreement", "attorneys' eyes only",
 *    "finder's fee", "defendant's answer" — and none of them can match a DOCX,
 *    which spells it U+2019. `apostrophe-tolerance.test.ts` has fenced the
 *    RECOGNIZER regexes against this since it was found there; the catalog's
 *    features are plain strings and were never swept.
 *  - **The possessive is optional in the drafter's own spelling.** California's
 *    lien statute and the statutory notice it prescribes both write "mechanics
 *    lien"; Texas writes "mechanic's lien". Only one of the two could match.
 *
 * Removing the apostrophe entirely settles both: "mechanic's" and "mechanics"
 * normalize to the same token, and the curly and straight spellings do too.
 */
function stripApostrophes(text: string): string {
  return text.replace(/['’‘\u02BC]/g, "").replace(/[\u2010-\u2015]/g, "-");
}

/**
 * What a contract calls ITSELF, folded the way {@link foldAttachmentNouns}
 * folds what it calls its attachments.
 *
 * A consulting engagement is a "Consulting Agreement" in an American file and
 * a "Consulting Contract" in an English one, and the catalog's title keywords
 * are written with the American word. Restating every specimen's instrument
 * noun as "Contract" RE-ROUTED 36 of 221 — and not to near neighbours: a
 * processor DPA became a set of document requests, a marketing services
 * agreement became a DPA, an SBA loan agreement became a revocable living
 * trust, a UK facility agreement became a unilateral NDA. The playbook decides
 * the entire rule set, so a title word is the highest-leverage synonym there
 * is.
 *
 * Only this ONE pair folds. `INSTRUMENT_NOUN` also lists Lease, Deed, Note,
 * Order Form and SOW, and those are not synonyms for an agreement in this
 * catalog — each names a distinct instrument with a playbook of its own, and
 * folding them would merge families that differ on purpose. "Subcontract" and
 * "contractor" are untouched: the word boundary is inside them.
 */
function foldInstrumentNouns(text: string): string {
  return text.replace(/\bcontracts\b/gi, "agreements").replace(/\bcontract\b/gi, "agreement");
}

/**
 * The six nouns a contract uses for the thing it staples to the back.
 *
 * An American vendor security addendum is an "Information Security EXHIBIT";
 * the same instrument drafted in London, Delhi or Brussels is an Annexure, an
 * Annex or an Appendix. Retitle it and the family's own title keyword stops
 * matching, and it falls from `vendor-security-addendum` at confidence 1 to
 * `incident-notification` at 0.6 — a different playbook and a different set of
 * findings. A set of disclosure schedules retitled as annexes fell to
 * `generic-fallback` outright.
 *
 * Folded on BOTH sides, exactly as the apostrophe and the hyphen are, so a
 * feature written with any of the six matches a document written with any
 * other. The nouns are interchangeable as a matter of drafting convention, and
 * `src/extract/attachment-kinds.ts` is where the engine's other five readers of
 * them now agree.
 */
function foldAttachmentNouns(text: string): string {
  return text.replace(
    /\b(?:schedules|schedule|annexures|annexure|annexes|annex|appendices|appendix|attachments|attachment|exhibits)\b/gi,
    (m) => (/s$|ices$|es$/.test(m) && m !== "annex" ? "exhibits" : "exhibit"),
  );
}

/**
 * The two spellings of a word an English-speaking drafter may use.
 *
 * The sibling of {@link foldAttachmentNouns}, and the same argument: a
 * "Trade Mark Licence Agreement" drafted in London is the same instrument as
 * the "Trademark License Agreement" drafted in New York, and the family's own
 * title keyword stops matching on the strength of one letter. Measured over
 * the specimen corpus by rewriting all 312 documents in Commonwealth spelling
 * and diffing the routing: FOUR documents changed playbook outright —
 * `trademark-license` → `copyright-license`, `patent-license` → `eula`,
 * `eula` → `copyright-license`, `npp-acknowledgment` → `hipaa-npp` — and
 * every finding that appeared or vanished in that rewrite traced back to one
 * of those four re-routes. A document routed to the wrong playbook is checked
 * with the wrong rules, which is a worse failure than any single rule missing.
 *
 * Folded on BOTH sides, exactly as the apostrophe, the hyphen and the
 * attachment nouns are, so a feature written either way matches a document
 * written either way. It never has to be decided which spelling is "right" —
 * the fold only merges two spellings of the SAME word into one bucket.
 *
 * `-ise` is folded by an explicit stem list rather than by a blanket
 * `ise` → `ize`. English is full of `-ise` words that are not Commonwealth
 * variants of anything — advise, premise, exercise, franchise, merchandise,
 * compromise, supervise, enterprise, otherwise, promise, and `license`
 * itself — and a blanket rule would rewrite every one of them into a
 * non-word.
 */
const IZE_STEMS =
  "amortis|analys|authoris|capitalis|categoris|characteris|civilis|collateralis|customis|" +
  "emphasis|equalis|finalis|formalis|generalis|harmonis|initialis|itemis|jeopardis|legalis|" +
  "maximis|memorialis|minimis|modernis|nationalis|normalis|optimis|organis|paralys|penalis|" +
  "prioritis|privatis|publicis|rationalis|realis|recognis|scrutinis|specialis|stabilis|" +
  "standardis|subsidis|summaris|sympathis|utilis|visualis";

const IZE_RE = new RegExp(
  String.raw`\b(${IZE_STEMS})(e|es|ed|ing|ation|ations|able|er|ers)\b`,
  "g",
);

/** Commonwealth spellings with no shared stem shape, folded one at a time. */
const SPELLING_PAIRS: ReadonlyArray<readonly [RegExp, string]> = [
  [/\blicence(s)?\b/g, "license$1"],
  [/\backnowledgement(s)?\b/g, "acknowledgment$1"],
  [/\bdefence(s)?\b/g, "defense$1"],
  [/\boffence(s)?\b/g, "offense$1"],
  [/\bjudgement(s)?\b/g, "judgment$1"],
  [/\bcentre(s)?\b/g, "center$1"],
  [/\bprogramme(s)?\b/g, "program$1"],
  [/\b(lab|hon|fav|behavi|endeav|neighb|col|harb|rig|vig|val)our(s|ed|ing|able|ed)?\b/g, "$1or$2"],
  [/\bfulfil(ment|ments|led|ling)?\b/g, "fulfill$1"],
  [/\benrolment(s)?\b/g, "enrollment$1"],
  [/\binstalment(s)?\b/g, "installment$1"],
];

function foldSpelling(text: string): string {
  let out = text.replace(
    IZE_RE,
    (_m, stem: string, suffix: string) => stem.slice(0, -1) + "z" + suffix,
  );
  for (const [re, rep] of SPELLING_PAIRS) out = out.replace(re, rep);
  return out;
}

/**
 * The folded form of a catalog feature, memoized.
 *
 * A document's corpus is folded ONCE, in {@link buildCorpus}. A feature is
 * folded on every comparison — and the matcher compares every feature of every
 * playbook against every document, so the fold sits in the hottest loop there
 * is. Running the `-ise` alternation there un-memoized made the catalog's
 * shadowing sweep 3.5x slower (4.6s to 16.1s) and timed it out on a loaded
 * runner. The feature set is the catalog's own, so the cache is bounded by it.
 */
const FOLDED_FEATURE = new Map<string, string>();

function foldFeature(raw: string): string {
  const hit = FOLDED_FEATURE.get(raw);
  if (hit !== undefined) return hit;
  const folded = foldSpelling(foldInstrumentNouns(foldAttachmentNouns(stripApostrophes(raw))));
  FOLDED_FEATURE.set(raw, folded);
  return folded;
}

/**
 * The three spellings of a compound a drafter may use, precomputed once for
 * the whole corpus.
 *
 * The hyphen is optional in legal English and every family carries at least
 * one compound that is written all three ways: "non-disclosure agreement",
 * "nondisclosure agreement", "non disclosure agreement"; "anti-money-
 * laundering policy" and "anti-money laundering policy"; "attorney-in-fact"
 * and "attorney in fact"; "by-laws" and "bylaws". A hundred and thirty-six
 * catalog features carry a hyphen, and each could match exactly one of the
 * three.
 *
 * Spaces are never removed — only hyphens are — so no comparison can join two
 * words that the document keeps apart. That is what keeps a feature like "a
 * lien" from matching "alien".
 */
type Corpus = { plain: string; noHyphen: string; spaced: string };

function buildCorpus(text: string): Corpus {
  const plain = foldSpelling(foldInstrumentNouns(foldAttachmentNouns(stripApostrophes(text))));
  return {
    plain,
    noHyphen: plain.replace(/-/g, ""),
    spaced: plain.replace(/-/g, " "),
  };
}

/**
 * Compiled-pattern cache for {@link matchesIn}.
 *
 * The catalog holds ~1,800 features and every one is tested against every
 * document, so an uncached `new RegExp` here compiles the same few thousand
 * patterns for each document analyzed. The patterns are a pure function of the
 * feature text, carry only the `i` flag (no `g`, so no `lastIndex` state to
 * leak between calls), and the key space is bounded by the catalog — a plain
 * `Map` is safe and the win is large.
 */
const PATTERN_CACHE = new Map<string, RegExp>();

function cachedPattern(source: string): RegExp {
  let re = PATTERN_CACHE.get(source);
  if (!re) {
    re = new RegExp(source, "i");
    PATTERN_CACHE.set(source, re);
  }
  return re;
}

/** What may follow a phrase whose last token is short: a plural, then no word character. */
const SHORT_TOKEN_END = /(?:es|s)?(?![a-z0-9])/y;

/**
 * Whether `pin` occurs in `hay` at the start of a word and, when `end` is
 * given, is followed by what that sticky pattern allows.
 *
 * The same test as `(?<![a-z0-9])<pin><end>`, found by `indexOf` instead. A
 * pattern that opens with a lookbehind is tried at every character of the
 * document, and this runs for every phrase in the catalog on every document:
 * written as a regex, it made the test suite outgrow its CI time limits.
 * Both sides must already be lower-cased, as every corpus here is.
 */
function includesAtWordStart(hay: string, pin: string, end?: RegExp): boolean {
  for (let at = hay.indexOf(pin); at !== -1; at = hay.indexOf(pin, at + 1)) {
    if (at > 0 && /[a-z0-9]/.test(hay.charAt(at - 1))) continue;
    if (!end) return true;
    end.lastIndex = at + pin.length;
    if (end.test(hay)) return true;
  }
  return false;
}

/**
 * A GAP in a feature: "amendment to the … trust" reads up to this many words
 * where the ellipsis stands.
 *
 * A trust amendment is titled with the trust's own name between its two
 * words — "SECOND AMENDMENT TO THE HARROWGATE FAMILY REVOCABLE LIVING TRUST" —
 * so `trust-amendment` listed "amendment to" and "amendment to the" as its
 * names, and those are the names of every amendment there is. On the first
 * EDGAR routing sample it took 15 commercial amendments: to a sublease, a
 * promissory note, a registration rights agreement, a merger agreement's
 * investment agreement. The gap lets a family say what it amends.
 */
const FEATURE_GAP = " … ";
const FEATURE_GAP_WORDS = 6;

function matchesIn(corpus: Corpus, feature: string): boolean {
  const needle = foldFeature(feature.toLowerCase());
  if (needle.length === 0) return false;
  if (needle.includes(FEATURE_GAP)) {
    const source = needle
      .split(FEATURE_GAP)
      .map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))
      .join(String.raw`(?:\s+\S+){0,${FEATURE_GAP_WORDS}}?\s+`);
    const re = cachedPattern(String.raw`(?:^|[^a-z0-9])${source}(?![a-z0-9])`);
    return re.test(corpus.plain) || re.test(corpus.spaced);
  }
  const variants: Array<[string, string]> = [
    [corpus.plain, needle],
    [corpus.noHyphen, needle.replace(/-/g, "")],
    [corpus.spaced, needle.replace(/-/g, " ")],
  ];
  for (const [hay, pin] of variants) {
    if (pin.length === 0) continue;
    const escaped = pin.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    if (pin.length > ACRONYM_MAX_LENGTH || !/^[a-z0-9][a-z0-9.-]*$/.test(pin)) {
      // A PHRASE is allowed to be a prefix of a longer one, and to extend
      // INSIDE its own last word: that is how "conflicts of interest" finds
      // "Conflicts of Interest Policy" and "stenographic" finds
      // "stenographically".
      //
      // But when the last token is SHORT, a same-word extension is a
      // different token, not an inflection of this one — and "annex i",
      // "annex ii" and "annex iii" therefore all matched the single phrase
      // "Annex III". An AI policy citing Annex III of the EU AI Act collected
      // three transfer-clause signals out of one sentence and tied the SCC
      // Module 2 family, which shares nothing else with it. The same shape
      // sits in "clause 8" (matching "clause 80") and "module 2".
      //
      // A short token still PLURALIZES, though — "hourly rate" has to find
      // "hourly rates" — so that one extension stays allowed. A roman numeral
      // and a digit are unaffected by it.
      //
      // A phrase still STARTS at a word. Neither branch said so, and "at will"
      // — the at-will employment signal — was found in every "thAT WILL",
      // "side a" in "inSIDE A", "s 1" in "tlS 1.2".
      const lastToken = pin.split(/\s+/).pop() ?? "";
      if (lastToken.length >= INFLECTABLE_TOKEN_MIN_LENGTH) {
        if (includesAtWordStart(hay, pin)) return true;
        continue;
      }
      if (includesAtWordStart(hay, pin, SHORT_TOKEN_END)) return true;
      continue;
    }
    if (cachedPattern(`(?:^|[^a-z0-9])${escaped}(?![a-z0-9])`).test(hay)) return true;
  }
  return false;
}

/**
 * Exported for `apostrophe-tolerance.test.ts`, which sweeps the whole shipped
 * catalog for a feature that cannot match its own spelling. The guard has to
 * probe the comparison itself: a one-feature document scores below the routing
 * threshold, so the match result names no features to assert on.
 */
export function matchesFeature(corpusRaw: string, feature: string): boolean {
  return matchesIn(buildCorpus(corpusRaw.toLowerCase()), feature);
}

/**
 * The same comparison, bound to one corpus so a caller testing MANY features
 * against ONE text folds the text once instead of once per feature.
 *
 * `selectSecondaryFamilies` tests every keyword of all 255 extended playbooks
 * against the same title and body; `matchesFeature` would rebuild the folded
 * corpus for each. It is also the reason this is exported at all — the
 * candidate selector had written its own `title.includes(keyword)` instead,
 * and a raw substring test is not this comparison. `"co"` is inside
 * "company", `"cla"` inside "clause", `"sig"` inside "signature", and every
 * one of those activated a whole family's rule pack.
 */
export function featureMatcher(corpusRaw: string): (feature: string) => boolean {
  // 🚨 Lower-cased FIRST, exactly as `matchPlaybook` does at its own call. The
  // acronym branch of `matchesIn` is a case-insensitive regex, but the phrase
  // branch is a bare `hay.includes(pin)` against a lower-cased needle — so a
  // corpus left in its original case silently matches no phrase at all.
  // Omitting this dropped 65 of 312 specimens out of their own family's
  // candidate set and into `generic-fallback`: "COMPLAINT" does not contain
  // "complaint". A helper that folds one side and not the other is worse than
  // no helper.
  const corpus = buildCorpus(corpusRaw.toLowerCase());
  return (feature) => matchesIn(corpus, feature);
}

/**
 * How many words a title keyword needs before it reads as a document's proper
 * NAME rather than a noun that appears in one. Hyphens split, so
 * "cease-and-desist" and "design-build agreement" are counted as written
 * rather than as one token.
 */
const PROPER_NAME_WORDS = 3;

/**
 * A keyword the document OPENS with is the document's own name.
 *
 * A title keyword is worth 0.3 against a 0.5 threshold, so a document whose
 * heading is exactly its family's name — "PROMISSORY NOTE", "CODICIL",
 * "WARRANTY DEED", "MERGER AGREEMENT" — scored 0.3 and fell to
 * `generic-fallback` unless a distinguishing phrase happened to fire.
 * `bare-title-reach` measured that at 86 of 266 families, and the failure had
 * the same shape every time: the bare title matched exactly one keyword.
 *
 * The matcher could not tell those apart from a document that merely MENTIONS
 * the phrase somewhere in its first twenty-four paragraphs — "as set forth in
 * the Promissory Note", "the Escrow Agreement dated the date hereof". A phrase
 * in the opening position is a document announcing what it is; anywhere else
 * it is a document referring to something else. That is the strongest title
 * signal there is, and it scored the same as the weakest.
 *
 * It earns the same double credit as a proper name, capped at 2× exactly as
 * before.
 */
function openingKeywordLength(title: Corpus, keyword: string): number {
  // Folded exactly as the corpus is (see {@link foldAttachmentNouns}). This
  // compares against `title.spaced`, which IS folded, so a needle that is not
  // stops matching and the family silently loses the opening-position credit —
  // which is worth double, and halved a correctly routed family's score.
  const needle = foldFeature(keyword.toLowerCase()).replace(/-/g, " ").trim();
  // An ACRONYM in the opening position does not name the document. "DPA",
  // "BAA", "MSA", and "CO" open four, two, three, and two families' documents
  // respectively, and a probe titled "DPA — Multi-State US" was taken by
  // `dpa-controller-processor` on the strength of three letters. Only a phrase
  // earns the credit — the same line the feature matcher already draws.
  if (needle.length <= ACRONYM_MAX_LENGTH && /^[a-z0-9][a-z0-9. ]*$/.test(needle)) return 0;
  if (needle.length === 0) return 0;
  // "FORM OF VOTING AGREEMENT" is a voting agreement: EDGAR files a template
  // under its own name with "Form of" in front, and the prefix cost the name
  // its opening position.
  const head = title.spaced.trimStart().replace(/^form\s+of\s+/, "");
  if (!head.startsWith(needle)) return 0;
  // The keyword must END where a word ends, so "guaranty" does not claim the
  // opening of a document titled "Guarantyship Waiver".
  const next = head.charAt(needle.length);
  if (next !== "" && /[a-z0-9]/.test(next)) return 0;
  return needle.length;
}

/**
 * Only the LONGEST name the document opens with earns the credit.
 *
 * Families nest. "Business Associate Agreement" opens a `baa` document and the
 * first three words of a `baa-subcontractor` one; "Data Processing Agreement"
 * opens four different DPAs. Awarding the opening credit to every family whose
 * keyword fits moved nine documents off `generic-fallback` and onto a SIBLING
 * family — a tie the general scoring then broke by something other than the
 * name, so a subcontractor BAA was checked as a BAA and a US privacy notice as
 * a GDPR one. A document opens with exactly one name: the longest one that
 * fits. That is the family it belongs to.
 */
function longestOpeningKeyword(title: Corpus, playbooks: readonly Playbook[]): number {
  let longest = 0;
  const owners = new Map<number, Set<string>>();
  for (const pb of playbooks) {
    for (const kw of pb.match_features.title_keywords) {
      const len = openingKeywordLength(title, kw);
      if (len === 0) continue;
      if (len > longest) longest = len;
      const at = owners.get(len) ?? new Set<string>();
      at.add(pb.id);
      owners.set(len, at);
    }
  }
  // A name TWO families claim is not a name that identifies one of them.
  // `indemnification-agreement` and `director-indemnification-agreement` both
  // list "indemnification agreement"; `privacy-notice-us` and
  // `privacy-notice-gdpr` both list "privacy notice". Doubling both leaves the
  // tie to be broken by something other than the name, and the sibling won
  // four times out of nine. Where the opening name is shared, nobody earns it.
  return (owners.get(longest)?.size ?? 0) === 1 ? longest : 0;
}

/**
 * A name that sits INSIDE a longer name is not the document's own name.
 *
 * `longestOpeningKeyword` already says this about the opening position: a
 * document opens with exactly one name, the longest one that fits. The same is
 * true anywhere in the title, and until this it was not enforced — a keyword of
 * three or more words earns the proper-name double credit unconditionally, so
 * a family that read PART of the title tied the family that read ALL of it and
 * won the tie on the alphabet.
 *
 * That is how "ASSIGNMENT AND ASSUMPTION OF LEASE" went to
 * `assignment-and-assumption-agreement` on "assignment and assumption",
 * "RESIDENTIAL PURCHASE AND SALE AGREEMENT" to `real-estate-psa` on "purchase
 * and sale agreement", "INTERNATIONAL DATA TRANSFER AGREEMENT" to
 * `data-sharing-agreement` on "data transfer agreement", and "CONFLICT OF
 * INTEREST WAIVER" — a waiver signed by two clients — to `coi-policy`, the
 * company's own conflicts POLICY.
 *
 * Two rules, one doctrine:
 *
 *  - Within a family, nested matches are ONE name, not two. A subcontractor
 *    agreement family matching both "subcontract" and "subcontractor
 *    agreement" has read one name at two lengths; counting it twice collected
 *    the full title cap on a single signal.
 *  - Across families, a keyword strictly CONTAINED in another family's matched
 *    keyword loses the double credit. It is the genus; the containing keyword
 *    is the species, and the species is what the document is called.
 *
 * Containment is the test, not raw length: a title that names two things
 * ("MASTER SERVICES AGREEMENT AND STATEMENT OF WORK") has two independent
 * names in it, and neither is inside the other.
 */
function maximalKeywords(matched: readonly string[]): string[] {
  return matched.filter((kw) => !matched.some((other) => other !== kw && other.includes(kw)));
}

function isProperName(keyword: string): boolean {
  return (
    keyword
      .trim()
      .split(/[\s-]+/)
      .filter((w) => w.length > 0).length >= PROPER_NAME_WORDS
  );
}

/**
 * Ranking tolerance for {@link matchPlaybook}. Scores are sums of decimal
 * tenths, so anything below this is float noise, not a difference.
 */
const SCORE_EPSILON = 1e-9;

export function matchPlaybook(
  extracted: ExtractedData,
  classified: ClassifiedParagraph[],
  available: readonly Playbook[],
  input: MatchInput = {},
): PlaybookMatchResult {
  const title = buildCorpus((input.title ?? "").toLowerCase());
  const body = buildCorpus((input.body_text ?? input.title ?? "").toLowerCase());
  const present_categories = new Set(classified.map((c) => c.category));
  const defined_terms = new Set(extracted.definitions.entries.map((e) => e.term.toLowerCase()));

  const opening_len = longestOpeningKeyword(title, available);

  // Every family's matched title keywords, collapsed to the maximal ones, so
  // the credit below can ask whether some OTHER family read more of this
  // title. See {@link maximalKeywords}.
  // Two SPELLINGS of one name are one match.
  //
  // `employment-at-will-us` declares both "employment agreement" and
  // "employment contract" as its own names, which is right — they are the same
  // instrument — and once the instrument noun folds they became the same
  // string. Counted twice, that family read two title keywords where
  // `executive-employment` read one, and the count is the primary sort key, so
  // a document titled "Executive Employment Agreement" reached the at-will
  // family instead of its own. Dedupe on the folded form: the credit belongs to
  // the NAME, not to the number of ways the catalog spells it.
  const matched_by_playbook = available.map((pb) => {
    const seen = new Set<string>();
    return pb.match_features.title_keywords.filter((kw) => {
      if (!matchesIn(title, kw)) return false;
      const folded = foldFeature(kw.toLowerCase());
      if (seen.has(folded)) return false;
      seen.add(folded);
      return true;
    });
  });
  const maximal_anywhere = new Set(matched_by_playbook.flatMap(maximalKeywords));
  const insideALongerName = (kw: string): boolean => {
    for (const other of maximal_anywhere) {
      if (other.length > kw.length && other.includes(kw)) return true;
    }
    return false;
  };

  const scored: ScoredPlaybook[] = available.map((playbook, index) => {
    const f = playbook.match_features;

    const matched_title_keywords = matched_by_playbook[index]!;
    const matched_required_clauses = f.required_clauses.filter(
      (cat) => present_categories.has(cat) || defined_terms.has(cat.toLowerCase()),
    );
    const matched_distinguishing_phrases = f.distinguishing_phrases.filter((p) =>
      matchesIn(body, p),
    );
    const matched_negative_features = f.negative_features.filter((n) => matchesIn(body, n));

    // Per-match additive scoring, with each feature category capped so
    // playbooks with many keywords don't auto-dominate playbooks with
    // few. Title and required-clause contributions cap at 2x their
    // weight; distinguishing phrases cap at 3x to reward several
    // independent textual hits.
    // A document's PROPER NAME counts as two title keywords.
    //
    // The cap below was written to let two independent title signals outweigh
    // one, and in practice a document can never collect them: a family's
    // `title_keywords` are ALTERNATIVE NAMES for the same instrument —
    // "consulting agreement", "consultancy agreement", "advisory agreement" —
    // and a document is titled exactly one of them. The title, the single
    // strongest identity signal there is, therefore topped out at 0.3 against
    // a 0.5 threshold, which means **the title alone could never route a
    // document**. Every document had to find a required clause or two
    // distinguishing phrases as well, and `bare-title-reach.test.ts` measured
    // the consequence: 135 of 266 families did not recognise a document titled
    // exactly their own name.
    //
    // The discriminator is the keyword's own specificity. A three-word keyword
    // is a document's proper name — "expert witness retention agreement",
    // "declaration of covenants", "requests for production" — and nothing else
    // is called that. A one- or two-word keyword is a noun that a dozen
    // families' documents contain: "charter", "endorsement", "msa", "master
    // agreement", "trust agreement", "provider agreement". Only the first kind
    // earns the second count, so the generic ones cannot start outbidding the
    // specific family that owns the document.
    const title_credit = maximalKeywords(matched_title_keywords).reduce(
      (n, kw) =>
        n +
        ((isProperName(kw) ||
          (opening_len > 0 && openingKeywordLength(title, kw) === opening_len)) &&
        !insideALongerName(kw)
          ? 2
          : 1),
      0,
    );
    const tkw_score = Math.min(
      title_credit * MATCH_WEIGHTS.title_keyword,
      MATCH_WEIGHTS.title_keyword * 2,
    );
    // ONE required clause, not two.
    //
    // `required_clauses` are classifier CATEGORIES — "term",
    // "termination-for-cause", "indemnification", "confidentiality-obligation",
    // "ip-ownership" — and the generic commercial families list three apiece.
    // Any agreement with a confidentiality section, a term, and a statement of
    // work therefore collected 0.8 for them, which is the largest single block
    // in the score and enough on its own to beat a specialised family that
    // matched its own title and three phrases of its own register.
    //
    // That is how `independent-contractor` took an FTC endorsement agreement,
    // `consulting-agreement` and then `mutual-nda`, `msa-general` and `sow`
    // took a joint development agreement, and `msa-general` took a copyright
    // licence — each fixed by hand, one negative feature at a time, before the
    // cause was measured.
    //
    // Lowering the cap to one was run against the whole suite: all 166
    // specimens still route to the family they are pinned to, all 365 golden
    // fixtures are unchanged, and 10,284 tests pass. The second required
    // clause was contributing nothing correct anywhere — it only let a generic
    // family outbid a specific one.
    const req_score = Math.min(
      matched_required_clauses.length * MATCH_WEIGHTS.required_clause,
      MATCH_WEIGHTS.required_clause * 1,
    );
    const dist_score = Math.min(
      matched_distinguishing_phrases.length * MATCH_WEIGHTS.distinguishing_phrase,
      MATCH_WEIGHTS.distinguishing_phrase * 3,
    );
    const neg_penalty = matched_negative_features.length * MATCH_WEIGHTS.negative_feature;

    const raw = tkw_score + req_score + dist_score + neg_penalty;
    const score = clamp(raw, 0, 1);

    return {
      playbook,
      raw_score: raw,
      score,
      matched_title_keywords,
      matched_required_clauses,
      matched_distinguishing_phrases,
      matched_negative_features,
    };
  });

  scored.sort((a, b) => {
    // Compare scores at display precision, not at IEEE-754 precision.
    //
    // The weights are decimal tenths, and three distinguishing phrases
    // (0.2 × 3 = 0.6000000000000001) are not equal to two title keywords
    // (0.3 × 2 = 0.6). A trademark coexistence agreement therefore lost to
    // `mutual-nda-deep` — which matched "each party", "either party",
    // "irreparable harm" — by one part in 10^16, and every tiebreak below
    // was unreachable in exactly the cases it was written for. Both scores
    // were reported to the user as 0.6.
    if (Math.abs(b.raw_score - a.raw_score) > SCORE_EPSILON) return b.raw_score - a.raw_score;
    // Tiebreak 1: prefer non-deprecated over deprecated. Lets a
    // `*-deep` successor outrank its legacy v2 sibling when both
    // score identically.
    const aDep = a.playbook.deprecated === true;
    const bDep = b.playbook.deprecated === true;
    if (aDep !== bDep) return aDep ? 1 : -1;
    // Tiebreak 2: prefer the family the document's TITLE named.
    //
    // A trademark coexistence agreement tied `mutual-nda-deep` at 0.6 — the
    // coexistence family on two title keywords, the NDA family on four
    // phrases every bilateral agreement carries ("each party", "either
    // party", "injunctive relief", "irreparable harm") — and lost the tie to
    // the alphabet. It was then audited as a mutual NDA and reported nine
    // critical omissions, every one of them a clause no coexistence
    // agreement has.
    //
    // The title is the document saying what it is. When two families score
    // the same, the one that read the title is the better guess.
    if (b.matched_title_keywords.length !== a.matched_title_keywords.length) {
      return b.matched_title_keywords.length - a.matched_title_keywords.length;
    }
    // Tiebreak 3: lexicographic id for determinism.
    return a.playbook.id.localeCompare(b.playbook.id, "en");
  });

  // A DEPRECATED playbook must not beat its own successor.
  //
  // `docs/adding-a-playbook.md` says the deprecation metadata "lets a successor
  // playbook (e.g. `mutual-nda-deep`) outrank its legacy v2 sibling", and the
  // tiebreak above is the whole of that mechanism — so it fires only on an
  // EXACT score tie, which never happens between these two. The legacy family
  // carries `required_clauses`, worth 0.4 each against a title keyword's 0.3,
  // and its successor carries none; `mutual-nda` therefore scored 1.0 against
  // `mutual-nda-deep`'s 0.9 on a plain two-party NDA and won outright. The
  // consequence is not a label: NDA-D-001..023 and the unilateral ruleset are
  // scoped to the `*-deep` families, so **the most common contract there is
  // received no NDA-specific analysis at all** on the auto-routed path. A
  // deliberately deficient NDA — no exclusions, no defined Confidential
  // Information, an obligation that "lasts forever" — drew seven findings and
  // not one of them about any of that.
  //
  // The promotion is conservative: it applies only when the named successor is
  // itself a candidate that clears the threshold on its own merits. A
  // successor that does not recognise the document leaves the legacy family in
  // place, which is what keeps a sidecar-pinned fixture working.
  const promoteSuccessor = (): void => {
    const first = scored[0];
    if (!first || first.playbook.deprecated !== true) return;
    const successorId = first.playbook.superseded_by;
    if (!successorId) return;
    const at = scored.findIndex((s) => s.playbook.id === successorId);
    if (at <= 0 || scored[at]!.score < MATCH_THRESHOLD) return;
    const [successor] = scored.splice(at, 1);
    scored.unshift(successor!);
  };
  promoteSuccessor();

  const top = scored[0];
  const alternatives: PlaybookMatchAlternative[] = scored.slice(1, 4).map((s) => ({
    playbook_id: s.playbook.id,
    confidence: round3(s.score),
    raw_confidence: round3(s.raw_score),
  }));

  if (
    !top ||
    top.playbook.id === GENERIC_FALLBACK_ID ||
    top.score < MATCH_THRESHOLD ||
    onlyCommonWords(top)
  ) {
    return {
      playbook_id: GENERIC_FALLBACK_ID,
      confidence: top ? round3(top.score) : 0,
      raw_confidence: top ? round3(top.raw_score) : 0,
      alternatives: top
        ? scored
            .slice(0, 3)
            .filter((s) => s.playbook.id !== GENERIC_FALLBACK_ID)
            .map((s) => ({
              playbook_id: s.playbook.id,
              confidence: round3(s.score),
              raw_confidence: round3(s.raw_score),
            }))
        : [],
      reasoning:
        top && top.score >= MATCH_THRESHOLD && onlyCommonWords(top)
          ? `Best score was ${top.playbook.id} at ${round3(top.score)}, on common words in the body alone (${quote(top.matched_distinguishing_phrases)}) with no title or required clause; using ${GENERIC_FALLBACK_ID}.`
          : buildFallbackReasoning(top),
    };
  }

  return {
    playbook_id: top.playbook.id,
    confidence: round3(top.score),
    raw_confidence: round3(top.raw_score),
    alternatives,
    reasoning: buildReasoning(top),
  };
}

/**
 * A route the BODY alone decided, on words any long contract contains.
 *
 * Three distinguishing phrases clear the threshold on their own (3 × 0.2), and
 * that is right for a short document whose phrases are its register — "table of
 * authorities", "alternate payee", "30(b)(6)". It is not right when the phrases
 * are single dictionary words and the document runs to a hundred pages: on the
 * first EDGAR routing sample, 118 exhibits were routed with no title match and
 * no required clause on three such words. A credit agreement went to `answer`
 * on "admits", "denies" and "paragraph"; an employment contract to
 * `durable-poa-financial` on "principal", "incapacity" and "appoint"; 28
 * exhibits to `loan-agreement` on "commitment", "borrower" and "facility".
 *
 * So a route with neither a title keyword nor a required clause needs at least
 * two SPECIFIC phrases: more than one word, or a token that is not a word at
 * all. Without them the document falls back, which says "not recognized"
 * instead of reviewing it against another family's checks.
 */
const SPECIFIC_PHRASES_FOR_A_BODY_ROUTE = 2;

function isSpecificPhrase(phrase: string): boolean {
  const p = phrase.trim();
  return /\s/.test(p) || !/^[a-z]+$/i.test(p);
}

function onlyCommonWords(top: ScoredPlaybook): boolean {
  return (
    top.matched_title_keywords.length === 0 &&
    top.matched_required_clauses.length === 0 &&
    top.matched_distinguishing_phrases.filter(isSpecificPhrase).length <
      SPECIFIC_PHRASES_FOR_A_BODY_ROUTE
  );
}

function clamp(n: number, lo: number, hi: number): number {
  if (n < lo) return lo;
  if (n > hi) return hi;
  return n;
}

function round3(n: number): number {
  return Math.round(n * 1000) / 1000;
}

function buildReasoning(s: ScoredPlaybook): string {
  const parts: string[] = [];
  parts.push(`Selected ${s.playbook.id} (score ${round3(s.score)}).`);
  if (s.matched_title_keywords.length > 0) {
    parts.push(`Title matched: ${quote(s.matched_title_keywords)}.`);
  }
  if (s.matched_required_clauses.length > 0) {
    parts.push(`Required clauses present: ${quote(s.matched_required_clauses)}.`);
  }
  if (s.matched_distinguishing_phrases.length > 0) {
    parts.push(`Distinguishing phrases: ${quote(s.matched_distinguishing_phrases)}.`);
  }
  if (s.matched_negative_features.length > 0) {
    parts.push(`Negative features penalized: ${quote(s.matched_negative_features)}.`);
  }
  return parts.join(" ");
}

function buildFallbackReasoning(top: ScoredPlaybook | undefined): string {
  if (!top) {
    return `No playbooks supplied; using ${GENERIC_FALLBACK_ID}.`;
  }
  if (top.playbook.id === GENERIC_FALLBACK_ID) {
    return `Top-scoring entry is the fallback itself (${round3(top.score)}); using ${GENERIC_FALLBACK_ID}.`;
  }
  return `Best score was ${top.playbook.id} at ${round3(top.score)}, below the ${MATCH_THRESHOLD} threshold; using ${GENERIC_FALLBACK_ID}.`;
}

function quote(items: string[]): string {
  return items.map((i) => `"${i}"`).join(", ");
}
