/**
 * The contract abstract and the inventory (add-contract-abstract-inventory).
 *
 * The first table every diligence builds by hand: one row per agreement, with
 * its type, parties, effective date, term, renewal, governing law, forum and
 * cap. Every one of those facts is already extracted for every document; this
 * module only PROJECTS them, with the section each was read from, and a blank
 * where the extractor found nothing — never a guess.
 *
 * Render-side and namespaced: nothing here enters `result_hash`.
 * `inventory_hash` is its own SHA-256 over the canonical rows, so the same
 * folder yields the same inventory on any machine. Nothing relative to the
 * clock enters it; an expiry is printed only when the document's own dates
 * resolve it.
 */

import type { EngineRun } from "../engine/finding.js";
import { stableStringify } from "../engine/runner.js";
import { extractAll } from "../extract/index.js";
import { sectionLabels } from "../extract/sections.js";
import type { DocumentTree } from "../ingest/types.js";
import { flattenText } from "../ingest/types.js";
import { sha256Hex } from "../ingest/hash.js";
import type { ExtractedData } from "../extract/types.js";
import { titleCorpus } from "../playbooks/matcher.js";
import { resolveAnchors } from "./critical-dates.js";
import { ABSTRACT_STATEMENT } from "./disclaimers.js";
import { csvField } from "./exports.js";
import { resolveJurisdictionId } from "../dkb/jurisdiction-ids.js";
import { isPersonalName, withoutFilledDate } from "../engine/rules/structural/_signature-name.js";

/** One cell: the value as the document states it, and where it was read. */
export type AbstractCell = { value: string; section?: string };

export type AbstractParty = { name: string; role?: string; formation?: string; section?: string };

export type DocumentAbstract = {
  file: string;
  /** The type the document routed to; `unmatched` when none did. */
  document_type: string;
  document_type_label: string;
  title: string;
  parties: AbstractParty[];
  effective_date?: AbstractCell;
  /** The auto-renewal clause as TEMP-004 reads it; absent when none was found. */
  renewal?: AbstractCell;
  governing_law?: AbstractCell;
  forum?: AbstractCell;
  /** Capped / uncapped / no cap clause, as the liability rules read it; absent when they did not run. */
  liability_cap?: AbstractCell;
  /**
   * The sentence that says whether the instrument itself may be assigned,
   * verbatim and truncated. QUOTED, not classified: "Buyer may assign to an
   * affiliate" beside "neither party may assign without consent" is a reading
   * a person makes, and a label that misread it would be a wrong fact in the
   * one table a diligence trusts.
   */
  assignment?: AbstractCell;
  /**
   * The sentence that caps an indemnity, or takes one outside the liability
   * cap ("These limits do not apply to … indemnification obligations"),
   * verbatim and truncated. Quoted for the reason `assignment` is: "capped
   * at the Purchase Price" and "limited to the net proceeds" are caps no
   * dollar reader finds, and a carve-out is the answer, not a blank.
   */
  indemnity_cap?: AbstractCell;
  /**
   * The sentence that says where notices go, verbatim and truncated: "to the
   * addresses stated beneath the signatures", "to the addresses on Schedule
   * A". Quoted, not counted: the documents that state where notices go
   * mostly point elsewhere in the document, and whether an address is there
   * is a reading a person makes (a count of street lines would count a
   * lease's premises).
   */
  notice_addresses?: AbstractCell;
  /** `mentioned` when that sentence names a change of control, a merger or a sale of substantially all assets. */
  change_of_control?: AbstractCell;
  /**
   * Signature lines: each conformed signature ("/s/ Name", side by side or
   * after a label) and each blank "By: ____" / "Signature: ____" slot.
   * "4 signed" or "1 signed, 2 blank"; absent when there are none. A bare
   * rule is not counted (it is as often a date field), nor a "By: X GP, its
   * general partner" line, which is the entity a person below signs for.
   */
  signatories?: AbstractCell;
  word_count: number;
  /** Pages, where the source has fixed pages (a PDF); absent for Word and pasted text. */
  page_count?: number;
  result_hash: string;
};

/** A file that could not be read, listed so the inventory accounts for every input. */
export type NotAnalyzed = { file: string; reason: string };

export type Inventory = {
  statement: string;
  rows: DocumentAbstract[];
  not_analyzed: NotAnalyzed[];
  /** For each column, how many rows carry a value — a rarely filled column is visible as such. */
  coverage: Record<string, number>;
  /** SHA-256 over the canonical rows. Independent of every `result_hash`. */
  inventory_hash: string;
};

const FALLBACK = "generic-fallback";

const SIGNED = /(?:^|\s)\/s\//g;
const BLANK_SLOT = /(?:^|\s)(?:by|signature)\s*:\s*_{4,}/gi;
/** A line of bare rules, and what was printed under them (ingest joins the two). */
const RULE_LINE = /^((?:_{4,}\s*)+)(.*)$/;
const RULE_LABEL = /\b(?:signature|witness|notary\s+public)\b/gi;

/**
 * Blank slots on lines of bare rules. A rule is a signature slot when what is
 * under it says so ("Signature", "Witness", "Notary Public") or is the
 * signer's printed name; "Date" or "Printed name" under it is a field, not a
 * signature. Never more slots than rules on the line.
 */
function ruleSlots(text: string): number {
  let n = 0;
  for (const line of text.split("\n")) {
    const m = RULE_LINE.exec(line.trim());
    if (!m) continue;
    const rules = m[1]!.match(/_{4,}/g)!.length;
    const under = m[2]!.trim();
    const labels = under.match(RULE_LABEL)?.length ?? 0;
    n += Math.min(rules, labels || (isPersonalName(withoutFilledDate(under)) ? 1 : 0));
  }
  return n;
}

function signatoriesOf(text: string): AbstractCell | undefined {
  const signed = text.match(SIGNED)?.length ?? 0;
  const blank = (text.match(BLANK_SLOT)?.length ?? 0) + ruleSlots(text);
  if (signed + blank === 0) return undefined;
  const parts = [...(signed ? [`${signed} signed`] : []), ...(blank ? [`${blank} blank`] : [])];
  return { value: parts.join(", ") };
}

/** The abstract of one analyzed document. Pure in its inputs. */
export async function buildDocumentAbstract(input: {
  file: string;
  tree: DocumentTree;
  run: EngineRun;
  playbookName: string;
  /**
   * The row's title. Omitted, it is the document's own name as routing reads
   * it — so the CLI and the browser, which both omit it, write the same row.
   */
  title?: string;
  /** The extraction already made for this tree, when the caller has it. */
  extracted?: ExtractedData;
  /** The source's page count, which only a PDF ingest reports. */
  pageCount?: number;
}): Promise<DocumentAbstract> {
  const { tree, run } = input;
  const extracted =
    input.extracted ?? extractAll(tree, { jurisdictionLookup: resolveJurisdictionId });
  const labelOf = sectionLabels(tree);
  const clauseOf = clauseNumbers(tree);
  // Where a cell was read: the section's heading when the document has one,
  // else the clause number its paragraph (or the nearest numbered paragraph
  // above it) starts with — a pasted document carries its headings as
  // numbered paragraphs, and "§ 9.2" is what a reader can find.
  const at = (position: { section_id?: string; paragraph_id?: string } | undefined) => {
    const section = labelOf(position?.section_id) ?? clauseOf(position?.paragraph_id);
    return section ? { section } : {};
  };

  const parties = extracted.parties.slice(0, 12).map((p) => ({
    name: p.name,
    ...(p.role ? { role: p.role } : {}),
    ...(p.jurisdiction_of_formation ? { formation: p.jurisdiction_of_formation } : {}),
    ...at(p.positions[0]),
  }));

  // The defined Effective Date when the document has one; else the date its
  // preamble says it is made, entered into or dated ("made as of June 3, 2026").
  const effective =
    resolveAnchors(extracted, tree).get("effective date") ?? preambleDate(tree, extracted);

  const text = flattenText(tree);
  const signatories = signatoriesOf(text);

  const finding = (id: string) => run.findings.find((f) => f.rule_id === id);
  const renewalFinding = finding("TEMP-004");
  const renewal: AbstractCell | undefined = renewalFinding
    ? {
        value: renewalFinding.title,
        ...(renewalFinding.excerpt.section_label
          ? { section: renewalFinding.excerpt.section_label }
          : {}),
      }
    : undefined;

  const law = extracted.jurisdictions.find((j) => j.clause_kind === "governing-law");
  const venue = extracted.jurisdictions.find(
    (j) => j.clause_kind === "venue" || j.clause_kind === "arbitration-seat",
  );

  const ranRule = (id: string) => run.execution_log.some((e) => e.rule_id === id && e.ran === true);
  const uncapped = finding("RISK-009");
  const noCap = finding("RISK-005");
  const liability_cap: AbstractCell | undefined = uncapped
    ? {
        value: "uncapped",
        ...(uncapped.excerpt.section_label ? { section: uncapped.excerpt.section_label } : {}),
      }
    : noCap
      ? { value: "no cap clause found" }
      : ranRule("RISK-005")
        ? { value: "capped" }
        : undefined;

  const assigned = assignmentSentence(tree);
  const assignment: AbstractCell | undefined = assigned
    ? { value: assigned.sentence, ...at({ paragraph_id: assigned.paragraphId }) }
    : undefined;
  const noticed = firstSentence(tree, (s) => NOTICE_TO.test(s) && !NOT_A_SENDING.test(s));
  const notice_addresses: AbstractCell | undefined = noticed
    ? { value: noticed.sentence, ...at({ paragraph_id: noticed.paragraphId }) }
    : undefined;
  const indemnified = indemnityCapSentence(tree);
  const indemnity_cap: AbstractCell | undefined = indemnified
    ? { value: indemnified.sentence, ...at({ paragraph_id: indemnified.paragraphId }) }
    : undefined;
  const change_of_control: AbstractCell | undefined =
    assigned && CHANGE_OF_CONTROL.test(assigned.sentence)
      ? { value: "mentioned", ...at({ paragraph_id: assigned.paragraphId }) }
      : undefined;

  const matched = run.playbook_id !== FALLBACK;
  return {
    file: input.file,
    document_type: matched ? run.playbook_id : "unmatched",
    document_type_label: matched ? input.playbookName : "No type matched",
    title: input.title ?? titleCorpus(tree, input.file).split("\n")[0]!.trim().slice(0, 160),
    parties,
    ...(effective ? { effective_date: { value: effective } } : {}),
    ...(renewal ? { renewal } : {}),
    ...(law ? { governing_law: { value: law.raw_text, ...at(law.position) } } : {}),
    ...(venue
      ? {
          forum: {
            value:
              venue.clause_kind === "arbitration-seat"
                ? `${venue.raw_text} (arbitration)`
                : venue.raw_text,
            ...at(venue.position),
          },
        }
      : {}),
    ...(liability_cap ? { liability_cap } : {}),
    ...(assignment ? { assignment } : {}),
    ...(change_of_control ? { change_of_control } : {}),
    ...(indemnity_cap ? { indemnity_cap } : {}),
    ...(notice_addresses ? { notice_addresses } : {}),
    ...(signatories ? { signatories } : {}),
    word_count: text.split(/\s+/).filter(Boolean).length,
    ...(input.pageCount !== undefined ? { page_count: input.pageCount } : {}),
    result_hash: run.result_hash,
  };
}

/** The columns, in order, and how each reads a row. Shared by the CSV and the coverage count. */
const COLUMNS: ReadonlyArray<[string, (a: DocumentAbstract) => string]> = [
  ["file", (a) => a.file],
  ["document_type", (a) => a.document_type],
  ["document_type_label", (a) => a.document_type_label],
  ["title", (a) => a.title],
  ["parties", (a) => a.parties.map((p) => (p.role ? `${p.name} (${p.role})` : p.name)).join("; ")],
  ["effective_date", (a) => a.effective_date?.value ?? ""],
  ["renewal", (a) => a.renewal?.value ?? ""],
  ["renewal_section", (a) => a.renewal?.section ?? ""],
  ["governing_law", (a) => a.governing_law?.value ?? ""],
  ["governing_law_section", (a) => a.governing_law?.section ?? ""],
  ["forum", (a) => a.forum?.value ?? ""],
  ["forum_section", (a) => a.forum?.section ?? ""],
  ["liability_cap", (a) => a.liability_cap?.value ?? ""],
  ["assignment", (a) => a.assignment?.value ?? ""],
  ["assignment_section", (a) => a.assignment?.section ?? ""],
  ["change_of_control", (a) => a.change_of_control?.value ?? ""],
  ["indemnity_cap", (a) => a.indemnity_cap?.value ?? ""],
  ["indemnity_cap_section", (a) => a.indemnity_cap?.section ?? ""],
  ["notice_addresses", (a) => a.notice_addresses?.value ?? ""],
  ["notice_addresses_section", (a) => a.notice_addresses?.section ?? ""],
  ["signatories", (a) => a.signatories?.value ?? ""],
  ["word_count", (a) => String(a.word_count)],
  ["page_count", (a) => (a.page_count === undefined ? "" : String(a.page_count))],
  ["result_hash", (a) => a.result_hash],
];

/** Every abstract in title order, the unreadable files, the coverage, and the hash. */
export async function buildInventory(
  abstracts: readonly DocumentAbstract[],
  notAnalyzed: readonly NotAnalyzed[] = [],
): Promise<Inventory> {
  const rows = [...abstracts].sort((a, b) =>
    a.title < b.title ? -1 : a.title > b.title ? 1 : a.file < b.file ? -1 : 1,
  );
  const not_analyzed = [...notAnalyzed].sort((a, b) => (a.file < b.file ? -1 : 1));
  const coverage: Record<string, number> = {};
  for (const [name, read] of COLUMNS) coverage[name] = rows.filter((r) => read(r) !== "").length;
  return {
    statement: ABSTRACT_STATEMENT,
    rows,
    not_analyzed,
    coverage,
    inventory_hash: await sha256Hex(stableStringify({ rows, not_analyzed })),
  };
}

/**
 * The inventory as CSV. Line one is the header, because a spreadsheet and the
 * CLI's stream contract both read it as one. Line two is the only non-data
 * row: what the file is, then how many rows fill each column. Then one row
 * per document, and one per file that could not be read. Every cell goes
 * through the shared formula-injection guard, because a title or a party
 * name is the document's text.
 */
export function buildInventoryCsv(inventory: Inventory): string {
  const n = inventory.rows.length;
  const lines = [
    COLUMNS.map(([name]) => csvField(name)).join(","),
    COLUMNS.map(([name], i) =>
      csvField(
        i === 0 ? `${inventory.statement} Filled, of ${n}:` : String(inventory.coverage[name] ?? 0),
      ),
    ).join(","),
    ...inventory.rows.map((r) => COLUMNS.map(([, read]) => csvField(read(r))).join(",")),
    ...inventory.not_analyzed.map((x) =>
      COLUMNS.map(([name]) =>
        csvField(
          name === "file"
            ? x.file
            : name === "document_type"
              ? "not analyzed"
              : name === "title"
                ? x.reason
                : "",
        ),
      ).join(","),
    ),
  ];
  return lines.join("\r\n") + "\r\n";
}

/** The inventory as JSON, canonical so two renders are byte-identical. */
export function buildInventoryJson(inventory: Inventory): string {
  return JSON.stringify(JSON.parse(stableStringify(inventory)), null, 2) + "\n";
}

/** A paragraph id → the clause number it, or the nearest numbered paragraph above it, starts with. */
function clauseNumbers(
  tree: DocumentTree,
): (paragraphId: string | undefined) => string | undefined {
  const byId = new Map<string, string>();
  const walk = (sections: DocumentTree["sections"]): void => {
    for (const section of sections) {
      let current: string | undefined;
      for (const p of section.paragraphs) {
        const text = p.runs.map((r) => r.text).join("");
        const m =
          /^\s{0,4}(?:(?:Section|Article|Clause)\s+)?(\d{1,3}(?:\.\d{1,3}){0,3})[.)]?\s/i.exec(
            text,
          );
        if (m) current = `§ ${m[1]}`;
        if (current) byId.set(p.id, current);
      }
      walk(section.children);
    }
  };
  walk(tree.sections);
  return (id) => (id ? byId.get(id) : undefined);
}

/** The date the preamble says the document is made, entered into or dated — its first three paragraphs. */
function preambleDate(tree: DocumentTree, extracted: ExtractedData): string | undefined {
  const first = new Set<string>();
  for (const section of tree.sections) {
    for (const p of section.paragraphs) {
      if (first.size >= 3) break;
      first.add(p.id);
    }
    if (first.size >= 3) break;
  }
  const paragraphText = new Map<string, string>();
  for (const section of tree.sections)
    for (const p of section.paragraphs) paragraphText.set(p.id, p.runs.map((r) => r.text).join(""));
  for (const d of extracted.dates) {
    if (d.type !== "absolute" || !d.iso || !first.has(d.position.paragraph_id ?? "")) continue;
    // A position is an offset into the whole document, so the date is found in
    // its own paragraph by its text.
    const text = paragraphText.get(d.position.paragraph_id ?? "") ?? "";
    const at = text.indexOf(d.raw_text);
    if (at < 0) continue;
    const before = text.slice(Math.max(0, at - 60), at);
    if (
      /\b(?:dated|as\s+of|made\s+on|entered\s+into\s+on|effective(?:\s+as\s+of|\s+on)?)\s+(?:this\s+)?$/i.test(
        before,
      )
    )
      return d.iso;
  }
  return undefined;
}

/** The instrument itself — "this Agreement", "the Lease" — as the thing assigned. */
// The instrument by the names a document calls itself. A purchase-order form
// calls each contract "an Order"; a subcontract, a letter agreement and a set
// of API terms are each "this" something the first list did not name. "An"
// introduces only an order: "assign an Assigned Contract" is the deal's
// subject matter, not the instrument.
const INSTRUMENT = String.raw`(?:(?:this|the|these)\s+(?:\w+\s+){0,2}?(?:Agreement|Lease|Sublease|Contract|Subcontract|License|Licence|Terms|Note|Guaranty|Order|letter)|(?:an?|any|each)\s+(?:Order|Purchase\s+Order|Statement\s+of\s+Work|SOW))`;
const ASSIGNS_INSTRUMENT = new RegExp(
  String.raw`\bassign(?:\s+or\s+(?:transfer|delegate))?\s+(?:\w+\s+){0,3}?${INSTRUMENT}\b|\bassign(?:\s+or\s+transfer)?\s+(?:any\s+of\s+)?(?:its|their|his|her|your|any)\s+rights(?:\s+(?:or|and)\s+(?:obligations|duties|interests?))?\s+(?:under|in)\s+${INSTRUMENT}\b|\b${INSTRUMENT}[^.]{0,60}\b(?:may|shall|will)\s+not\s+be\s+assigned|\btransfer\s+${INSTRUMENT}\b`,
  "i",
);
/** A sentence that RESTRICTS assignment — the general rule, not a one-sided permission. */
const RESTRICTS =
  /\b(?:may|shall|will|must|can)\s*not\b|\bneither\b|\bno\s+party\b|\bwithout\s+(?:the\s+)?(?:\w+(?:['’]s?)?\s+){0,4}?(?:prior\s+)?(?:written\s+)?(?:consent|approval)\b/i;
const CHANGE_OF_CONTROL =
  /\bchange\s+(?:of|in)\s+control\b|\bmerger\b|\bconsolidation\b|\b(?:sale|transfer)\s+of\s+(?:all\s+or\s+)?substantially\s+all\b/i;

/**
 * The sentence about assigning the instrument: the first that restricts it,
 * else the first that mentions it. Measured over the 363 specimens: 63 have
 * one, 57 of them the restricting rule; the rest are documents with no
 * assignment clause, which is a blank, not a guess.
 */
function assignmentSentence(
  tree: DocumentTree,
): { sentence: string; paragraphId: string } | undefined {
  let first: { sentence: string; paragraphId: string } | undefined;
  const walk = (
    sections: DocumentTree["sections"],
  ): { sentence: string; paragraphId: string } | undefined => {
    for (const section of sections) {
      for (const p of section.paragraphs) {
        const text = p.runs
          .map((r) => r.text)
          .join("")
          .replace(/\s+/g, " ");
        for (const sentence of text.split(/(?<=[.;])\s+(?=[A-Z(])/)) {
          if (!ASSIGNS_INSTRUMENT.test(sentence)) continue;
          const hit = { sentence: cut(sentence.trim(), 220), paragraphId: p.id };
          if (RESTRICTS.test(sentence)) return hit;
          first ??= hit;
        }
      }
      const inner = walk(section.children);
      if (inner) return inner;
    }
    return undefined;
  };
  return walk(tree.sections) ?? first;
}

/** An indemnity, named in the sentence itself. */
const INDEMNITY = /\bindemni(?:f|ty|ties)/i;
/**
 * A cap, or a carve-out from one. "limited to" after "not" is the list idiom
 * ("including, but not limited to"), never a cap.
 */
const CAPS =
  /\b(?:capped\s+at|(?<!\bnot\s)limited\s+to|not\s+to\s+exceed|(?:shall|will|must|may)\s+not\s+exceed|in\s+no\s+event\b[^.]{0,80}\bexceed|no\s+cap\b|(?:limit|limitation|cap)s?\s+(?:on\s+liability\s+)?(?:does|do|shall|will)\s+not\s+apply)/i;
/** A definition, which may list indemnities among what a defined amount caps. */
const DEFINES = /["“][^"”]{1,60}["”]\s+(?:means|shall\s+mean|has\s+the\s+meaning)\b/i;

/**
 * A notice SENT somewhere: "notices ... to the address(es)", "at the address",
 * "addressed to". The notice must be the communication, so "privacy notice",
 * "with less notice" and the like are excluded below.
 */
const NOTICE_TO =
  /\bnotices?\b[^.]{0,200}?\b(?:(?:to|at)\s+(?:the|its|their|each\s+party['’]s|such)\s+(?:\w+\s+){0,2}?address(?:es)?\b|addressed\s+to\b)/i;
// Not the notices clause: a notice the document is NAMED for or one the
// party is excused from ("without notice"), and notice OF an event sent to
// strangers to the instrument (a dissolution's creditors).
const NOT_A_SENDING =
  /\b(?:privacy|less|more|advance|prior|reasonable|without|preliminary)\s+notice\b|\bnotice\s+of\s+(?:the\s+)?[a-z]+\s+to\s+all\b/i;

/** The first sentence, in document order, that `test` accepts. */
function firstSentence(
  tree: DocumentTree,
  test: (sentence: string) => boolean,
): { sentence: string; paragraphId: string } | undefined {
  const walk = (
    sections: DocumentTree["sections"],
  ): { sentence: string; paragraphId: string } | undefined => {
    for (const section of sections) {
      for (const p of section.paragraphs) {
        const text = p.runs
          .map((r) => r.text)
          .join("")
          .replace(/\s+/g, " ");
        for (const sentence of text.split(/(?<=[.;])\s+(?=[A-Z("“])/)) {
          if (test(sentence)) return { sentence: cut(sentence.trim(), 220), paragraphId: p.id };
        }
      }
      const inner = walk(section.children);
      if (inner) return inner;
    }
    return undefined;
  };
  return walk(tree.sections);
}

/**
 * The first sentence that caps an indemnity or carves one out of a cap. The
 * sentence must name the indemnity itself: a general liability cap that only
 * sits under an indemnification heading is not one.
 */
function indemnityCapSentence(
  tree: DocumentTree,
): { sentence: string; paragraphId: string } | undefined {
  return firstSentence(tree, (s) => INDEMNITY.test(s) && CAPS.test(s) && !DEFINES.test(s));
}

/** At most `n` characters, cut at a word and marked. */
function cut(text: string, n: number): string {
  if (text.length <= n) return text;
  const at = text.lastIndexOf(" ", n - 1);
  return `${text.slice(0, at > 0 ? at : n - 1)}…`;
}
