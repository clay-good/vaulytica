import type { DocumentTree, IngestResult, Paragraph, Run, Section } from "./types.js";
import { countWords, noTextWarning, normalize } from "./normalize.js";
import { numberingLabels, paragraphKey } from "./docx-numbering.js";
import { sizeResolver } from "./docx-sizes.js";
import { capsParagraphs } from "./docx-caps.js";
import { sha256Hex } from "./hash.js";
import { assertDocumentBytes } from "./limits.js";
import { countRevisions, docxNotices } from "./docx-notices.js";
import { withRevisionsRejected } from "./docx-revisions.js";
import { languageFields } from "./language.js";

/**
 * Ingest a DOCX file using mammoth.js. DOCX preserves real heading styles
 * (Heading 1..6 → h1..h6 in mammoth's default style map), so the resulting
 * tree has accurate heading levels — much better than the heuristic
 * extraction we have to do for PDFs.
 *
 * We use mammoth's `convertToHtml` rather than `extractRawText` so we keep
 * heading structure and basic formatting (bold/italic). We then parse the
 * HTML ourselves with a DOM parser (browser-native; the test environment
 * must provide one — happy-dom does).
 *
 * The implementation is split into:
 *
 * - {@link ingestDocx} — high-level entry point taking a `File` (browser).
 * - {@link ingestDocxBuffer} — variant taking an `ArrayBuffer` directly, so
 *   tests can drive it from Node without a `File` polyfill.
 * - {@link parseDocxHtml} — pure HTML → DocumentTree, exported for testing.
 */

/** The slice of mammoth's document model the numbering transform touches. */
type MammothNode = {
  type?: string;
  value?: string;
  children?: MammothNode[];
  numbering?: unknown;
  /** A paragraph's or run's style; a run's own size in points (`w:sz`). */
  styleId?: string | null;
  fontSize?: number | null;
};

type MammothLike = {
  convertToHtml: (
    input: { arrayBuffer: ArrayBuffer; buffer?: Uint8Array },
    options?: { transformDocument?: (doc: unknown) => unknown },
  ) => Promise<{
    value: string;
    messages: Array<{ type: string; message: string }>;
  }>;
  transforms?: {
    paragraph: (fn: (p: MammothNode) => MammothNode) => (doc: unknown) => unknown;
  };
};

/** A paragraph's text in mammoth's model. */
function mammothText(node: MammothNode): string {
  if (node.type === "text") return node.value ?? "";
  return (node.children ?? []).map(mammothText).join("");
}

/** The paragraph's first text node, to carry the label. */
function firstText(node: MammothNode): MammothNode | undefined {
  if (node.type === "text") return node;
  for (const c of node.children ?? []) {
    const t = firstText(c);
    if (t) return t;
  }
  return undefined;
}

async function loadMammoth(): Promise<MammothLike> {
  // Dynamic import keeps the dependency out of the main bundle until we
  // actually need it, and lets tests stub the module.
  const mod = (await import("mammoth")) as unknown as { default?: MammothLike } & MammothLike;
  return (mod.default ?? mod) as MammothLike;
}

/**
 * Which reading of a redline to take. `accepted` is what mammoth reads and
 * what every ingest has always returned; `rejected` is the draft as it stood
 * before the tracked changes (docx-revisions.ts). A document without tracked
 * changes reads the same either way.
 */
export type DocxReading = { revisions?: "accepted" | "rejected" };

export const UNREADABLE_DOCX =
  "This Word file could not be opened. It may be damaged, empty, or not really a .docx. Open it in Word or Google Docs and save it as .docx again, then come back.";

/**
 * A zip ends with an end-of-central-directory record (PK\x05\x06) within its
 * last 65,557 bytes (22 bytes plus a comment of at most 65,535). It is the
 * first thing the zip reader looks for, so a file without one can only fail
 * there.
 */
export function isZipContainer(buf: ArrayBuffer): boolean {
  const b = new Uint8Array(buf);
  for (let i = b.length - 22; i >= Math.max(0, b.length - 65_557); i -= 1) {
    if (b[i] === 0x50 && b[i + 1] === 0x4b && b[i + 2] === 0x05 && b[i + 3] === 0x06) return true;
  }
  return false;
}

export async function ingestDocx(file: File, options: DocxReading = {}): Promise<IngestResult> {
  const buf = await file.arrayBuffer();
  return ingestDocxBuffer(buf, options);
}

export async function ingestDocxBuffer(
  source: ArrayBuffer,
  options: DocxReading = {},
): Promise<IngestResult> {
  assertDocumentBytes(source.byteLength); // spec-v8 §7 — reject before parsing
  // A .docx is a zip. Without this check, an empty or misnamed file reached
  // the zip library and the user read its message ("Can't find end of central
  // directory : is this a zip file ?", with a link to its documentation).
  if (!isZipContainer(source)) throw new Error(UNREADABLE_DOCX);
  const rejected = options.revisions === "rejected";
  const buf = rejected ? withRevisionsRejected(source) : source;
  const warnings: string[] = [];
  const mammoth = await loadMammoth();
  // mammoth resolves to two builds: the browser build's `openZip` reads
  // `arrayBuffer`, but the Node build (lib/unzip.js, used by the headless
  // `vaulytica analyze` CLI) reads only `path`/`buffer`/`file` and rejects a
  // bare `arrayBuffer` with "Could not find file in options". Supply a Node
  // `Buffer` when the runtime has one (it shares memory with `buf`, no copy);
  // the browser build has no `Buffer` and reads `arrayBuffer` as before.
  const input: { arrayBuffer: ArrayBuffer; buffer?: Uint8Array } = { arrayBuffer: buf };
  if (typeof Buffer !== "undefined") input.buffer = Buffer.from(buf);
  // Word's automatic numbering, written into each numbered paragraph's text
  // as Word displays it, and the list flag dropped: see docx-numbering.ts.
  const labels = numberingLabels(buf);
  // The smallest point size each paragraph is set in, when the file states it
  // (docx-sizes.ts), keyed by its text as the tree will carry it.
  const sizes = sizeResolver(buf);
  const paragraphSizes = new Map<string, Array<number | undefined>>();
  const recordSize = (p: MammothNode): void => {
    const runs: MammothNode[] = [];
    const walk = (n: MammothNode): void => {
      if (n.type === "run") runs.push(n);
      else for (const c of n.children ?? []) walk(c);
    };
    walk(p);
    const set = runs.filter((r) => mammothText(r).trim());
    if (set.length === 0) return;
    const each = set.map((r) => sizes.size(r, p.styleId));
    const min = each.every((x) => x !== undefined) ? Math.min(...(each as number[])) : undefined;
    const key = paragraphKey(mammothText(p));
    paragraphSizes.set(key, [...(paragraphSizes.get(key) ?? []), min]);
  };
  const transformDocument = mammoth.transforms
    ? mammoth.transforms.paragraph((p) => {
        let out = p;
        if (labels.size > 0 && p.numbering) {
          const label = labels.get(paragraphKey(mammothText(p)))?.shift();
          const head = label ? firstText(p) : undefined;
          if (label && head) {
            head.value = `${label} ${head.value ?? ""}`;
            out = { ...p, numbering: null };
          }
        }
        recordSize(out);
        return out;
      })
    : undefined;
  const result = await mammoth.convertToHtml(input, transformDocument ? { transformDocument } : {});
  // mammoth returns the ALL-CHANGES-ACCEPTED text of a redline (unless the
  // rejected reading was asked for, rewritten above), and emits
  // Word's hidden text as ordinary text, both silently. Say so.
  warnings.push(...docxNotices(countRevisions(source), rejected ? "rejected" : "accepted"));
  for (const m of result.messages) {
    if (m.type === "warning" || m.type === "error") {
      warnings.push(`mammoth: ${m.message}`);
    }
  }

  const tree = parseDocxHtml(result.value);
  const normalized = normalize(tree);
  attachSizes(normalized, paragraphSizes);
  // Which paragraphs Word DISPLAYS in capitals. Mammoth drops `w:caps`, so it
  // is read from the OOXML and matched by the paragraph's text.
  attachCaps(normalized, capsParagraphs(source));

  const language = languageFields(normalized, warnings);
  const word_count = countWords(normalized);
  warnings.push(...noTextWarning(word_count));

  return {
    tree: normalized,
    source: "docx",
    word_count,
    ...language,
    sha256: await sha256Hex(source),
    warnings,
  };
}

/** Give each paragraph the smallest size it is set in, where the file states one. */
/** Mark the paragraphs the file sets in capitals, keyed by their text. */
function attachCaps(tree: DocumentTree, caps: ReadonlySet<string>): void {
  if (caps.size === 0) return;
  const walk = (sections: Section[]): void => {
    for (const s of sections) {
      for (const p of s.paragraphs) {
        const text = p.runs
          .map((r) => r.text)
          .join("")
          .replace(/\s+/g, " ")
          .trim();
        if (text && caps.has(text)) p.displayed_caps = true;
      }
      walk(s.children);
    }
  };
  walk(tree.sections);
}

function attachSizes(tree: DocumentTree, sizes: Map<string, Array<number | undefined>>): void {
  const walk = (sections: Section[]): void => {
    for (const s of sections) {
      for (const p of s.paragraphs) {
        const size = sizes.get(paragraphKey(p.runs.map((r) => r.text).join("")))?.shift();
        if (size !== undefined) p.min_size_pt = size;
      }
      walk(s.children);
    }
  };
  walk(tree.sections);
}

/**
 * Parse the HTML produced by mammoth into a DocumentTree. Mammoth's default
 * output is a flat list of `<h1>..<h6>`, `<p>`, `<ul>`, `<ol>`, `<table>`,
 * and inline `<strong>` / `<em>` / `<u>`. We handle the common cases and
 * fall back to treating unknown elements as paragraphs.
 *
 * Pure function: same HTML in ⇒ same DocumentTree out.
 */
export function parseDocxHtml(html: string): DocumentTree {
  const doc = parseHtmlDocument(html);
  const root: Section = { id: "", heading: "", level: 1, paragraphs: [], children: [] };
  const sections: Section[] = [root];
  const stack: Section[] = [root];

  let promoted = false;

  const pushSection = (heading: string, level: number): void => {
    while (stack.length > 1 && stack[stack.length - 1]!.level >= level) {
      stack.pop();
    }
    // Once the first heading has REPLACED the synthetic root, the bottom of the
    // stack is a real section, and the loop above never pops it: every later
    // heading of the same level became its child. A DOCX that opens on a
    // Heading-1 title collapsed into one top-level section.
    if (promoted && stack.length === 1 && stack[0] !== root && stack[0]!.level >= level) {
      const section: Section = { id: "", heading, level, paragraphs: [], children: [] };
      sections.push(section);
      stack[0] = section;
      return;
    }
    const parent = stack[stack.length - 1]!;
    const section: Section = { id: "", heading, level, paragraphs: [], children: [] };
    if (!promoted && parent === root && parent.paragraphs.length === 0) {
      // First heading replaces the synthetic root.
      sections.length = 0;
      sections.push(section);
      stack.length = 0;
      stack.push(section);
      promoted = true;
    } else if (parent === root) {
      sections.push(section);
      stack.push(section);
    } else {
      parent.children.push(section);
      stack.push(section);
    }
  };

  const styledLevelByDepth = new Map<number, number>();

  /**
   * WORD'S AUTOMATIC NUMBERING. A clause numbered by a list style carries no
   * "1." in its text, and mammoth gives the list as `<ol>` — a NEW `<ol>`
   * after every paragraph that interrupts it. Numbered by position within
   * each `<ol>`, a contract whose clauses each have body text below them read
   * "1. Definitions", "1. Services", "1. Fees", "2. Term", and every
   * "Section 3" pointed at the wrong clause. Word continues a list across an
   * interruption unless told to restart, so the top-level count does too,
   * restarting only at an exhibit or schedule.
   *
   * A sub-clause is a list nested in its parent's item, and it was flattened
   * into the parent with neither a number nor a space: "1. Services.Provider
   * shall perform … Section 4.Provider shall meet …". Each nested item is its
   * own paragraph, numbered under its parent ("2.1", "2.2").
   */
  //
  // An interrupted SUB-clause list comes back from mammoth wrapped in an empty
  // bullet — `<ul><li><ol><li>…</li></ol></li></ul>` — so depth, not the tag
  // of the outer list, says which level a number belongs to, and the count at
  // each level carries across the document.
  let counters: number[] = [];
  const emitList = (list: Element, depth: number): void => {
    const ordered = list.tagName.toLowerCase() === "ol";
    for (const li of Array.from(list.children)) {
      if (li.tagName.toLowerCase() !== "li") continue;
      let prefix = "• ";
      if (ordered) {
        counters[depth] = (counters[depth] ?? 0) + 1;
        counters.length = depth + 1;
        for (let k = 0; k < depth; k++) counters[k] ??= 1;
        prefix = depth === 0 ? `${counters[0]}. ` : `${counters.join(".")} `;
      }
      const own = collectInlineRuns(li, "", true);
      if (
        own
          .map((r) => r.text)
          .join("")
          .trim()
      )
        appendParagraph(collectInlineRuns(li, prefix, true));
      for (const nested of Array.from(li.children)) {
        const t = nested.tagName.toLowerCase();
        if (t === "ol" || t === "ul") emitList(nested, depth + 1);
      }
    }
  };

  const appendParagraph = (runs: Run[]): void => {
    if (runs.length === 0) return;
    const paragraph: Paragraph = { id: "", runs };
    stack[stack.length - 1]!.paragraphs.push(paragraph);
  };

  const body = doc.body ?? doc;
  // Pre-scan, so the first numbered heading — often typed plain, before any
  // styled sibling — already knows its siblings' level.
  for (const node of Array.from(body.childNodes)) {
    if (node.nodeType !== 1) continue;
    const m = /^h([1-6])$/.exec((node as Element).tagName.toLowerCase());
    if (!m) continue;
    const depth = /^(\d+(?:\.\d+){0,3})\.?\s/
      .exec(((node as Element).textContent ?? "").trim())?.[1]
      ?.split(".").length;
    if (depth !== undefined && !styledLevelByDepth.has(depth)) {
      styledLevelByDepth.set(depth, Number(m[1]));
    }
  }
  for (const node of Array.from(body.childNodes)) {
    if (node.nodeType !== 1) continue; // skip text/comment at body level
    const el = node as Element;
    const tag = el.tagName.toLowerCase();
    const headingMatch = /^h([1-6])$/.exec(tag);
    if (headingMatch) {
      const text = (el.textContent ?? "").trim();
      const level = Number(headingMatch[1]);
      // Remember the level a STYLED numbered heading of each depth uses, so a
      // sibling typed as a plain paragraph ("7. Hours of Work; Timekeeping."
      // between Heading-1 "6." and "8.") is inferred at the same level rather
      // than nested under its neighbour.
      const depth = /^(\d+(?:\.\d+){0,3})\.?\s/.exec(text)?.[1]?.split(".").length;
      if (depth !== undefined) styledLevelByDepth.set(depth, level);
      if (/^(?:EXHIBIT|Exhibit|SCHEDULE|Schedule|APPENDIX|Appendix|ANNEX|Annex)\b/.test(text)) {
        counters = [];
      }
      pushSection(text, level);
      continue;
    }
    if (tag === "ul" || tag === "ol") {
      emitList(el, 0);
      continue;
    }
    if (tag === "table") {
      // Flatten each row to one paragraph; cells separated by " | ".
      for (const row of Array.from(el.querySelectorAll("tr"))) {
        const cells = Array.from(row.children).map((c) => (c.textContent ?? "").trim());
        const text = cells.join(" | ");
        if (text) appendParagraph([makeTextRun(text)]);
      }
      continue;
    }
    // Default: paragraph-like.
    const runs = collectInlineRuns(el, "");
    // Heuristic: a paragraph whose entire text starts with a numbered
    // prefix like `3.2 Title` (dotted-decimal, single dot or more,
    // followed by a Title-Cased phrase) and consists of just that
    // heading-shaped line is almost certainly a section heading that
    // the drafter typed by hand instead of applying a Heading style.
    // Mammoth emits those as `<p>` not `<hN>`, so the cross-ref
    // resolver and signature-block scanner never see the structure.
    // Promote them based on dot depth: `3` → level 2, `3.2` → level 3,
    // `3.2.1` → level 4, with `Article N` and `ARTICLE N` mapped to
    // level 1.
    const paragraphText = runs
      .map((r) => r.text)
      .join("")
      .trim();
    const numbered = detectNumberedHeading(paragraphText);
    if (numbered) {
      const depth = /^(\d+(?:\.\d+){0,3})\.?\s/.exec(paragraphText)?.[1]?.split(".").length;
      pushSection(
        paragraphText,
        (depth !== undefined && styledLevelByDepth.get(depth)) || numbered.level,
      );
      continue;
    }
    appendParagraph(runs);
  }

  // Drop the synthetic root ONLY when it is genuinely empty (the paste-path
  // guard, fix-ingest-preamble-integrity). The old `!promoted` condition
  // fired precisely when the root held real content — the contract preamble
  // (title, parties, recitals, effective date) typed before the first
  // heading — and silently deleted it from every scan.
  if (sections.length > 1 && sections[0] === root && root.paragraphs.length === 0) {
    sections.shift();
  }
  return { type: "document", sections };
}

function collectInlineRuns(el: Element, prefix: string, skipLists = false): Run[] {
  const runs: Run[] = [];
  if (prefix) runs.push(makeTextRun(prefix));
  const walk = (node: Node, bold: boolean, italic: boolean, underline: boolean): void => {
    if (node.nodeType === 3) {
      const text = (node as Text).data;
      if (!text) return;
      runs.push({
        id: "",
        text,
        start: 0,
        end: 0,
        formatting: bold || italic || underline ? { bold, italic, underline } : undefined,
      });
      return;
    }
    if (node.nodeType !== 1) return;
    const child = node as Element;
    const tag = child.tagName.toLowerCase();
    // A nested list is emitted as paragraphs of its own (see emitList).
    if (skipLists && (tag === "ol" || tag === "ul")) return;
    const nextBold = bold || tag === "strong" || tag === "b";
    const nextItalic = italic || tag === "em" || tag === "i";
    const nextUnderline = underline || tag === "u";
    for (const c of Array.from(child.childNodes)) walk(c, nextBold, nextItalic, nextUnderline);
  };
  for (const c of Array.from(el.childNodes)) walk(c, false, false, false);
  return runs;
}

function makeTextRun(text: string): Run {
  return { id: "", text, start: 0, end: 0 };
}

/**
 * Parse an HTML fragment into a Document. Uses `DOMParser` if available
 * (browsers, happy-dom, jsdom) — otherwise throws a typed error directing
 * the caller to configure a DOM environment.
 */
/**
 * Detect numbered-heading-shaped paragraphs (`3.2 Invoicing and
 * Payment`, `ARTICLE III. Services`, `Section 14.2 — Jurisdiction`).
 * Returns the inferred section level when the paragraph looks like a
 * heading, or `null` to leave it as ordinary body text.
 *
 * Heuristic constraints (kept conservative to avoid false promotions):
 *   - Length ≤ 120 characters (real headings are short)
 *   - No sentence-ending period followed by lower-case text
 *   - The numeric prefix is followed by at least one Title-Case
 *     word, OR is wrapped in ALL CAPS (`ARTICLE III. SERVICES`)
 */
const ADDRESS_LINE =
  /\b\d{5}(?:-\d{4})?\b|\b(?:Street|St\.|Avenue|Ave\.|Road|Rd\.|Drive|Dr\.|Boulevard|Blvd\.?|Suite|Ste\.|Floor|Parkway|Pkwy|Lane|Ln\.|Highway|Hwy|P\.?\s?O\.?\s+Box)\b/i;

/**
 * A street name that ENDS an address line: "88 Foundry Row", "88 Elm Court".
 * Kept to the line's end and to an undotted number, because "Close", "Way"
 * and "Place" open real headings ("4. Close of Escrow").
 */
const STREET_TAIL =
  /^\d+\s+[A-Z][\w'’ -]{0,60}\b(?:Row|Court|Ct\.?|Place|Pl\.?|Way|Square|Circle|Terrace|Plaza|Trail|Alley|Crescent|Mews|Wharf|Quay)\s*$/;

export function detectNumberedHeading(text: string): { level: number } | null {
  if (!text || text.length > 120) return null;
  if (/\.\s+[a-z]/.test(text)) return null; // sentence-shaped
  // A run-in clause is a heading AND its sentence: "Section 3.1. General
  // Powers. The affairs of the corporation are managed by its Board of
  // Directors." The sentence opens on a capital, so the test above passed it,
  // and six bylaw sections became headings that swallowed their own text —
  // the outline then reported Article III's sections 2 and 4–8 missing.
  const afterNumber = text.replace(
    /^\s*(?:(?:article|section|clause)\s+)?(?:\d+(?:\.\d+)*|[IVXLCDM]+)\.?\s*/i,
    "",
  );
  if (/[.;:]\s+[A-Z][a-z'’]*\s+[a-z]/.test(afterNumber)) return null;
  // Dotted-decimal: 1, 1.2, 1.2.3, optional trailing dot or em-dash.
  // Commas belong in a heading: "1. INVENTORY, PLACEMENTS, AND IMPRESSIONS".
  // Without them every comma-bearing numbered heading stayed body text, and
  // the outline reported sections 1, 2 and 5 of an insertion order missing.
  const dotted = /^(\d+(?:\.\d+){0,3})\.?\s+[—–-]?\s*[A-Z][A-Za-z0-9'’&/ (),-]{1,100}$/.exec(text);
  // An ADDRESS line is number-and-capitalized-words too: "1400 Preston Road,
  // Suite 620", "440 North Wells Street" were promoted to sections 1400 and
  // 440, and the outline reported 1,399 sections missing. Below 100 the
  // street name decides: "88 Foundry Row" became section 88 of an engagement
  // letter, which "skipped 1..87".
  if (
    dotted &&
    (ADDRESS_LINE.test(text) ||
      STREET_TAIL.test(text) ||
      (!/^\d+\./.test(text) && Number(dotted[1]) >= 100))
  ) {
    return null;
  }
  if (dotted) {
    const dots = (dotted[1]!.match(/\./g) ?? []).length;
    return { level: Math.min(2 + dots, 6) };
  }
  // Article / Section / § N
  const articleRoman = /^(?:ARTICLE|Article)\s+([IVXLCDM]+|\d+)\b/.exec(text);
  if (articleRoman) return { level: 1 };
  const sectionPrefix = /^(?:Section|SECTION|§)\s+(\d+(?:\.\d+){0,3})\b/.exec(text);
  if (sectionPrefix) {
    const dots = (sectionPrefix[1]!.match(/\./g) ?? []).length;
    return { level: Math.min(2 + dots, 6) };
  }
  return null;
}

function parseHtmlDocument(html: string): Document {
  if (typeof DOMParser === "undefined") {
    throw new Error(
      "ingest/docx: DOMParser is not available. In the browser this is built-in; in tests, set the Vitest environment to 'happy-dom' or 'jsdom'.",
    );
  }
  return new DOMParser().parseFromString(
    `<!doctype html><html><body>${html}</body></html>`,
    "text/html",
  );
}
