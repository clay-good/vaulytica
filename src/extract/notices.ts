/**
 * Where a document says notices go, and whether it says it.
 *
 * One reading, shared by the contract abstract's `notice_addresses` cell and
 * by STRUCT-020, so the column and the finding never disagree about which
 * sentence is the notices clause.
 */
import type { DocumentTree } from "../ingest/types.js";
import { forEachParagraph, type ParagraphContext } from "./walk.js";

/**
 * A notice SENT somewhere: "notices ... to the address(es)", "at the address",
 * "addressed to". The notice must be the communication, so the sentences
 * {@link NOT_A_SENDING} names are excluded. The span crosses an abbreviation's
 * period ("Art. 24 of the Lease", "Sec. 4(b)"): a period before a digit, a
 * parenthesis or a lowercase word does not end the sentence.
 */
export const NOTICE_TO =
  /\bnotices?\b(?:[^.]|\.(?=\s*[\d(a-z])){0,200}?\b(?:(?:to|at)\s+(?:the|its|their|each\s+party['’]s|such)\s+(?:\w+\s+){0,2}?address(?:es)?\b|addressed\s+to\b)/i;

/**
 * Not the notices clause: a notice the document is NAMED for or one a party is
 * excused from ("without notice"), and notice OF an event sent to strangers to
 * the instrument (a dissolution's creditors).
 */
export const NOT_A_SENDING =
  /\b(?:privacy|less|more|advance|prior|reasonable|without|preliminary)\s+notice\b|\bnotice\s+of\s+(?:the\s+)?[a-z]+\s+to\s+all\b/i;

/** "beneath the signatures", "below each party's signature", "on the signature page". */
const TO_SIGNATURES =
  /\b(?:beneath|below|under)\s+(?:the\s+|each\s+party['’]s\s+|their\s+|its\s+|the\s+parties['’]\s+)?signatures?\b|\bon\s+the\s+signature\s+pages?\b/i;
/** "first written above", "stated above", "in the preamble". */
const TO_ABOVE = /\babove\b|\bin\s+the\s+preamble\b/i;
/** "set out below", "the addresses below". */
const TO_BELOW = /\bbelow\b/i;

/** Where a signature block begins: a signature line, a rule, or the testimonium. */
const SIGNATURE_START = /^\s*(?:By\s*:|\/s\/|_{4,})|\bIN\s+WITNESS\s+WHEREOF\b/im;

/**
 * An address a notice could be sent to: an email address, a street address,
 * a post-office box, a city with its state and ZIP, or a filled "Address:" line.
 */
const ADDRESS = new RegExp(
  [
    String.raw`[\w.+-]+@[\w-]+\.[\w.]+`,
    String.raw`\b\d{1,6}\s+(?:[A-Z][\w.'’-]*\s+){1,4}(?:Street|St\.?|Avenue|Ave\.?|Road|Rd\.?|Boulevard|Blvd\.?|Drive|Dr\.?|Lane|Ln\.?|Way|Place|Pl\.?|Court|Ct\.?|Parkway|Pkwy\.?|Highway|Hwy\.?|Plaza|Square|Circle|Terrace|Trail|Row|Marks|Center|Centre)\b`,
    String.raw`\bP\.?\s?O\.?\s+Box\s+\d+`,
    String.raw`\b[A-Z][a-z]+,?\s+(?:[A-Z]{2}|[A-Z][a-z]+)\s+\d{5}(?:-\d{4})?\b`,
    // The other branches lean on capitals, so the regex takes no "i" flag; the
    // label carries its own case.
    String.raw`^\s*(?:[Nn]otice\s+)?(?:[Aa]ddress|ADDRESS)\s*:\s*[^\s_]`,
  ].join("|"),
  "m",
);

/**
 * A region with its shouted words in title case, so "1400 BELLAMY AVENUE,
 * PROVIDENCE" reads as the address it is. Tested BESIDE the region, never
 * instead of it: title case turns a state code ("RI") into a word.
 */
function unshouted(text: string): string {
  return text.replace(/\b([A-Z])([A-Z'’-]+)\b/g, (_, a: string, b: string) => a + b.toLowerCase());
}

/** The sentences of a paragraph, each with its offset in the paragraph. */
function sentencesOf(text: string): { sentence: string; at: number }[] {
  const out: { sentence: string; at: number }[] = [];
  const re = /(?<=[.;])\s+(?=[A-Z("“])/g;
  let from = 0;
  for (const m of text.matchAll(re)) {
    out.push({ sentence: text.slice(from, m.index), at: from });
    from = m.index + m[0].length;
  }
  out.push({ sentence: text.slice(from), at: from });
  return out;
}

/** True when `sentence` sends notices somewhere. */
export function isNoticeSending(sentence: string): boolean {
  return NOTICE_TO.test(sentence) && !NOT_A_SENDING.test(sentence);
}

export type NoticeAddressGap = {
  /** The notices sentence, verbatim. */
  sentence: string;
  /** Where it sends notices: the signature block, above it, or below it. */
  points_to: "the signatures" | "above" | "below";
  paragraph: ParagraphContext;
  /** Offset of the sentence in the flat document. */
  start: number;
};

/**
 * The first notices sentence that sends notices to addresses stated
 * ELSEWHERE in the document — beneath the signatures, above, or below — when
 * that part of the document states no address. A sentence that names the
 * address itself, or points to a schedule or an account the document does
 * not carry, is not checked: only what the document says it contains.
 */
export function noticeAddressGap(tree: DocumentTree): NoticeAddressGap | null {
  const paragraphs: ParagraphContext[] = [];
  forEachParagraph(tree, (p) => paragraphs.push(p));
  for (let i = 0; i < paragraphs.length; i++) {
    const p = paragraphs[i]!;
    for (const { sentence, at } of sentencesOf(p.text)) {
      if (!isNoticeSending(sentence)) continue;
      // Only the first notices sentence is the clause; later ones repeat it.
      const points_to = TO_SIGNATURES.test(sentence)
        ? "the signatures"
        : TO_ABOVE.test(sentence)
          ? "above"
          : TO_BELOW.test(sentence)
            ? "below"
            : null;
      if (points_to === null) return null;
      let region: string;
      if (points_to === "the signatures") {
        const first = paragraphs.findIndex((q, j) => j > i && SIGNATURE_START.test(q.text));
        region =
          first < 0
            ? ""
            : paragraphs
                .slice(first)
                .map((q) => q.text)
                .join("\n");
      } else if (points_to === "above") {
        region = [...paragraphs.slice(0, i).map((q) => q.text), p.text.slice(0, at)].join("\n");
      } else {
        region = [
          p.text.slice(at + sentence.length),
          ...paragraphs.slice(i + 1).map((q) => q.text),
        ].join("\n");
      }
      if (ADDRESS.test(region) || ADDRESS.test(unshouted(region))) return null;
      return { sentence: sentence.trim(), points_to, paragraph: p, start: p.start + at };
    }
  }
  return null;
}
