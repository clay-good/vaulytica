/**
 * Findings-to-action exports (spec-v6 Part III, Steps 87–88).
 *
 * Three tool-agnostic artifacts derived purely from a completed run and
 * its extracted data:
 *
 *  1. A **fix list** — the findings as a severity-ordered checklist, in
 *     Markdown (for a comment thread / tracker) and CSV (for a sheet).
 *  2. An **obligations CSV** — the obligations ledger the engine already
 *     extracts, ready to drop into a spreadsheet or CLM.
 *  3. A **deadlines `.ics`** — extracted temporal facts and the notice
 *     deadlines the engine can compute *deterministically* (an absolute
 *     date, or a relative offset from an anchor whose definition pins a
 *     concrete date). Anything ambiguous is reported as unresolved, never
 *     guessed (spec-v6 §13: "No fabricated dates, ever.").
 *
 * Every function here is a pure function of its input: same run / same
 * extracted data → byte-identical output. No wall-clock, no randomness —
 * the same canonicalization discipline `result_hash` honors. The `.ics`
 * uses a fixed DTSTAMP and a content-derived UID so two runs on two
 * machines produce identical calendars.
 */

import { isActionable, type EngineRun, type Finding, type Severity } from "../engine/finding.js";
import { plural, truncate } from "../engine/text.js";
import { sectionLabels } from "../extract/sections.js";
import { scopeForPlaybook } from "../verticals/registry.js";
import { buildRegimeCoverage } from "../privacy/coverage.js";
import { estateFormalitiesForState } from "../dkb/estate-formalities.js";
import type { RegimeId } from "../privacy/regime-data.js";
import type { ProductionQaReport } from "../production/report.js";
import { currencyLabel, type CitationCurrency } from "./citations.js";
import type { DateReference, ExtractedData } from "../extract/types.js";
import type { DocumentTree, IngestResult } from "../ingest/types.js";
import type { CriticalDate, CriticalDatesRegister } from "./critical-dates.js";
import { deriveDate } from "./critical-dates.js";
import type { ChecklistCategory, ClosingChecklist } from "./closing-checklist.js";
import type {
  NegotiationPosture,
  NegotiationTier,
  NegotiationPositionResult,
} from "../playbooks/custom-interpreter.js";
import { definitionAnchorIso } from "../extract/absolute-date.js";

const SEVERITY_ORDER: Severity[] = ["critical", "warning", "info"];
const SEVERITY_LABEL: Record<Severity, string> = {
  critical: "Critical",
  warning: "Warning",
  info: "Info",
};

// ---------------------------------------------------------------------------
// Fix list
// ---------------------------------------------------------------------------

/** Source-authority names for a finding (deduped, in citation order). */
function citationLine(f: Finding, currency?: CitationCurrency): string {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const c of f.source_citations) {
    const s = c.source.trim();
    if (s && !seen.has(s)) {
      seen.add(s);
      const stale = currencyLabel(c, currency);
      out.push(stale ? `${s} — ${stale}` : s);
    }
  }
  return out.join("; ");
}

/**
 * Markdown-link form of the authority (spec-v8 §14): `[source](url)` when the
 * citation has a resolvable URL, the bare name otherwise — so the action-item
 * fix-list a user pastes into a ticket stays *verifiable*, not stripped to a
 * bare name as it was before v8.
 */
function citationLineMarkdown(f: Finding, currency?: CitationCurrency): string {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const c of f.source_citations) {
    const s = c.source.trim();
    if (!s || seen.has(s)) continue;
    seen.add(s);
    const url = c.source_url?.trim();
    const stale = currencyLabel(c, currency);
    const head = url ? `[${s}](${url})` : s;
    out.push(stale ? `${head} — ${stale}` : head);
  }
  return out.join("; ");
}

/** Resolvable authority URLs for a finding (deduped) — the CSV `authority_url` column. */
function citationUrls(f: Finding): string {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const c of f.source_citations) {
    const url = c.source_url?.trim();
    if (url && !seen.has(url)) {
      seen.add(url);
      out.push(url);
    }
  }
  return out.join("; ");
}

/**
 * The findings as a Markdown checklist, grouped by severity. When
 * `extracted` is supplied, a trailing "Dates to verify manually" section
 * lists temporal facts the deadlines export could not resolve, so an
 * ambiguous date becomes a manual-verify action item rather than silence
 * (spec-v6 §13).
 */
/**
 * The two facts about the ANALYSIS — never about the contract — that qualify
 * anything derived from it: what the ingest could and could not READ, and
 * whether any document family matched at all.
 *
 * `buildFixListMarkdown` has carried both since 9.490.0. The other three
 * Markdown artifacts in this file did not, and each of them is separately
 * obtainable: `analyze x.pdf --critical-dates --format dates-md > register.md`
 * hands a colleague a page of deadlines with nothing on it saying the PDF fell
 * back to OCR, or that no family matched and the findings behind it may be
 * irrelevant. The caveat reaches the person who RAN the command, on stderr; it
 * did not reach the person who receives the file.
 *
 * Optional and gated on presence, so a caller that passes nothing produces the
 * byte-identical artifact it did before this existed.
 */
export type ArtifactCaveats = {
  /** `IngestResult.warnings` — what the ingest could and could not read. */
  readonly warnings?: readonly string[];
  /** `EngineRun.classification_notice` — no document family matched. */
  readonly classification_notice?: { readonly message: string } | undefined;
};

/** Said once above the findings that carry no recommendation. */
export const OBSERVATION_NOTE =
  "Present in the document. No change needed; do not remove the clause to clear this.";

/** The caveat block, blank-line-terminated, or nothing at all. */
function caveatLines(caveats: ArtifactCaveats | undefined): string[] {
  if (!caveats) return [];
  const lines: string[] = [];
  if (caveats.warnings && caveats.warnings.length > 0) {
    for (const w of caveats.warnings) lines.push(`> **About this input.** ${w}`);
    lines.push("");
  }
  if (caveats.classification_notice) {
    lines.push(`> **Document type not recognized.** ${caveats.classification_notice.message}`);
    lines.push("");
  }
  return lines;
}

export function buildFixListMarkdown(
  run: EngineRun,
  extracted?: ExtractedData,
  currency?: CitationCurrency,
  ingest?: Pick<IngestResult, "warnings">,
): string {
  const lines: string[] = [];
  lines.push("# Vaulytica fix list");
  lines.push("");
  lines.push(`**Document:** ${run.source_file.name}`);
  lines.push(
    `**Playbook:** ${run.playbook_id} · **DKB:** ${run.dkb_version} · **Engine:** ${run.version}`,
  );
  lines.push(`**Result hash:** \`${run.result_hash}\``);
  // Asserted opt-in packs (mirrors the DOCX/HTML covers) — which optional
  // rule packs the user switched on, with the estate line naming the
  // verified formality posture when the asserted state has a catalog node.
  if (run.filing_profile) {
    lines.push(
      `**Court profile:** ${run.filing_profile.id} (${run.filing_profile.brief_kind} brief) — asserted by the user`,
    );
  }
  if (run.asserted_regimes && run.asserted_regimes.length > 0) {
    lines.push(`**Privacy regimes:** ${run.asserted_regimes.join(", ")} — asserted by the user`);
  }
  if (run.estate_checks_asserted) {
    const overlay = run.asserted_state ? estateFormalitiesForState(run.asserted_state) : undefined;
    lines.push(
      run.asserted_state
        ? `**Estate checks:** asserted by the user (--state ${run.asserted_state})${overlay ? ` — ${overlay.state_name}: ${overlay.headline} (${overlay.citation.source})` : ""}`
        : "**Estate checks:** asserted by the user (--estate-checks)",
    );
  }
  lines.push("");
  // The ingest's own caveats about what it could and could not READ, above the
  // fix list they qualify. A fix list is the artifact a reviewer pastes into a
  // ticket, and "this document was read as a redline with all changes
  // accepted" or "this PDF fell back to OCR" changes what every line below it
  // means. Every report surface carries these; this one took no `ingest` at
  // all, so it was the last one that could not.
  lines.push(
    ...caveatLines({
      warnings: ingest?.warnings,
      classification_notice: run.classification_notice,
    }),
  );
  lines.push(
    "Each checkbox below is a finding that carries a recommendation, ordered by severity. Findings that only record what the document contains are listed after them, under Observations. This list is a deterministic projection of the run — it adds no judgment beyond what the report contains.",
  );
  const scope = scopeForPlaybook(run.playbook_id);
  if (scope) {
    lines.push("");
    lines.push(`## Scope of review — ${scope.pack}`);
    lines.push("");
    lines.push(
      "This report reflects only the checks below. Where a check found nothing, that means the reviewed language was present, not that the document is compliant or complete.",
    );
    lines.push("");
    lines.push("**Reviewed for:**");
    for (const item of scope.reviewed_for) lines.push(`- ${item}`);
    lines.push("");
    lines.push("**Not reviewed for:**");
    for (const item of scope.not_reviewed_for) lines.push(`- ${item}`);
  }

  // add-privacy-notice-pack — the per-regime coverage table (found / not
  // detected), present only when the PNOT pack ran. A projection of the fired
  // PNOT findings; no wall-clock, no judgment.
  if (run.asserted_regimes && run.asserted_regimes.length > 0) {
    const fired = new Set(
      run.findings.filter((f) => f.rule_id.startsWith("PNOT-")).map((f) => f.rule_id),
    );
    const coverage = buildRegimeCoverage(run.asserted_regimes as RegimeId[], fired);
    for (const c of coverage) {
      lines.push("");
      lines.push(`## Regime coverage — ${c.regime_name} (${c.found_count}/${c.total} found)`);
      lines.push("");
      for (const item of c.items) {
        lines.push(`- [${item.found ? "x" : " "}] ${item.item}`);
      }
    }
  }

  // What to do, then what was merely seen (spec-v51 §4). A finding with a
  // recommendation is a task and gets a checkbox under its severity. One
  // without is an observation — "Force majeure clause present" — and a
  // checkbox beside it reads as an instruction to make it go away, which a
  // drafter can only do by deleting the clause.
  const detail = (f: Finding): string[] => {
    const out: string[] = [];
    const section = f.excerpt.section_label;
    if (section) out.push(`  - Section: ${section}`);
    // WHICH WORDS. A fix list is worked from, not read — and it gave a
    // section id and no clause, so the one question it exists to answer
    // ("what do I edit?") sent the reviewer back to the document to find the
    // sentence themselves. The two honest shapes are kept apart exactly as
    // the reports keep them: a finding about an ABSENCE has no clause to
    // quote, and says so rather than printing the rule's marker string.
    if (f.excerpt.end_offset > f.excerpt.start_offset) {
      out.push(`  - Clause: "${truncateExcerpt(f.excerpt.text)}"`);
    } else {
      out.push("  - About an absence — there is no clause to edit.");
    }
    if (f.explanation) out.push(`  - ${f.explanation}`);
    if (f.recommendation) out.push(`  - Recommendation: ${f.recommendation}`);
    const cites = citationLineMarkdown(f, currency);
    if (cites) out.push(`  - Authority: ${cites}`);
    return out;
  };

  for (const sev of SEVERITY_ORDER) {
    const group = run.findings.filter((f) => f.severity === sev && isActionable(f));
    lines.push("");
    lines.push(`## ${SEVERITY_LABEL[sev]} (${group.length})`);
    if (group.length === 0) {
      lines.push("");
      lines.push("_None._");
      continue;
    }
    for (const f of group) {
      lines.push("");
      lines.push(`- [ ] **${f.rule_id}** — ${f.title}`);
      lines.push(...detail(f));
    }
  }

  const observations = run.findings.filter((f) => !isActionable(f));
  if (observations.length > 0) {
    lines.push("");
    lines.push(`## Observations (${observations.length})`);
    lines.push("");
    lines.push(OBSERVATION_NOTE);
    for (const f of observations) {
      lines.push("");
      lines.push(`- **${f.rule_id}** — ${f.title} _(${SEVERITY_LABEL[f.severity].toLowerCase()})_`);
      lines.push(...detail(f));
    }
  }

  if (extracted) {
    const { unresolved } = collectDeadlines(extracted);
    if (unresolved.length > 0) {
      lines.push("");
      lines.push(`## Dates to verify manually (${unresolved.length})`);
      lines.push("");
      lines.push(
        "These dates were detected but could not be resolved to a concrete calendar date, so they are **not** in the deadlines export. Verify each by hand.",
      );
      for (const u of unresolved) {
        const where = u.section ? ` (section ${u.section})` : "";
        lines.push(`- [ ] \`${u.raw_text}\`${where} — ${u.reason}`);
      }
    }
  }

  lines.push("");
  return lines.join("\n");
}

/**
 * RFC 4180 field: quote when it contains a comma, quote, CR, or LF.
 *
 * Also neutralizes CSV formula injection (CWE-1236): a cell whose first
 * character is a spreadsheet formula trigger (`= + - @`, or a leading
 * tab/CR used to bypass) is prefixed with a single quote so Excel/Sheets
 * render it as text instead of executing it. The fix-list and obligations
 * CSVs carry verbatim clause text and custom-playbook rule titles — both
 * untrusted — so a clause like `=HYPERLINK(...)` must not become live.
 */
export function csvField(value: string): string {
  const guarded = /^[=+\-@\t\r]/.test(value) ? `'${value}` : value;
  if (/[",\r\n]/.test(guarded)) {
    return `"${guarded.replace(/"/g, '""')}"`;
  }
  return guarded;
}

function csvRow(fields: string[]): string {
  return fields.map(csvField).join(",");
}

/** The findings as a CSV, one row per finding, in the run's sorted order. */
/**
 * The clause, at a length a checklist row can hold. 300 rather than the
 * report's 900: this is a line in a to-do item, not the evidence block.
 *
 * 🚨 A QUOTE ENDS ON A WORD. This cut a raw 299 characters and the fix list
 * read "expenses incurred through t…", "This limitation does no…" and
 * "payment of the fees ea…" — a lawyer's evidence line stopping in the middle
 * of a word. `excerpt-is-evidence.test.ts` already holds the ENGINE's excerpts
 * to this, with its own 🚨 about FIN-009 quoting "ys after its due date bears a
 * late charge"; the display truncation in front of them was never held to the
 * same rule.
 *
 * ⚠️ A single token longer than the limit keeps the hard cut: there is no word
 * boundary to retreat to, and a URL or a 400-character defined term must still
 * be shown somehow. Backing up only when it leaves most of the quote intact is
 * what keeps that case from collapsing to nothing.
 */
function truncateExcerpt(text: string): string {
  const t = text.trim().replace(/\s+/g, " ");
  if (t.length <= 300) return t;
  const hard = t.slice(0, 299);
  const lastSpace = hard.lastIndexOf(" ");
  const body = lastSpace > 200 ? hard.slice(0, lastSpace) : hard;
  // Trailing punctuation before an ellipsis reads as a typo ("due,…").
  return `${body.replace(/(?<![\s,;:.])[\s,;:.]+$/, "")}…`;
}

export function buildFixListCsv(run: EngineRun, currency?: CitationCurrency): string {
  const rows: string[] = [];
  rows.push(
    csvRow([
      "severity",
      "rule_id",
      "section",
      "title",
      "explanation",
      "recommendation",
      "authority",
      "authority_url",
      // Appended, never inserted: a consumer reading by column index keeps
      // working. Empty for a finding about an absence — see the Markdown note.
      "clause",
      // What the document calls the section; `section` is the internal id.
      "section_label",
      // `yes` when the row carries a recommendation; `no` is an observation.
      "actionable",
    ]),
  );
  for (const f of run.findings) {
    rows.push(
      csvRow([
        f.severity,
        f.rule_id,
        f.excerpt.section_id ?? "",
        f.title,
        f.explanation ?? "",
        f.recommendation ?? "",
        citationLine(f, currency),
        citationUrls(f), // spec-v8 §14 — verifiable URL alongside the name
        f.excerpt.end_offset > f.excerpt.start_offset ? truncateExcerpt(f.excerpt.text) : "",
        f.excerpt.section_label ?? "",
        isActionable(f) ? "yes" : "no",
      ]),
    );
  }
  // CRLF line endings — the de-facto interchange convention for CSV.
  return rows.join("\r\n") + "\r\n";
}

/**
 * The production-QA reconciliation as a CSV (add-production-qa-pack task 6):
 * one row per Bates or privilege-log issue, in the report's order. A
 * paralegal works the list in a spreadsheet; the cells hold privilege-log
 * text, which is untrusted, so every one goes through the guarded encoder.
 * A clean reconciliation is the header alone — an empty list, not a missing
 * file.
 */
export function buildProductionQaCsv(report: ProductionQaReport): string {
  const rows = [csvRow(["code", "severity", "title", "detail"])];
  for (const f of report.findings) rows.push(csvRow([f.code, f.severity, f.title, f.detail]));
  return rows.join("\r\n") + "\r\n";
}

// ---------------------------------------------------------------------------
// Obligations CSV
// ---------------------------------------------------------------------------

/**
 * The obligations ledger as CSV: obligor, modal, action, trigger,
 * qualifier, section, source clause. Rows follow the extractor's
 * document order, which is already deterministic.
 */
/**
 * 🚨 `s1` is not a location.
 *
 * The `section` column printed `position.section_id` — the ingest tree's
 * internal id. Every one of the 363 `.txt` specimens ingests to a SINGLE
 * unheaded section, because `paste.ts` reads only Markdown headings (and
 * deliberately so: promoting a line to a heading takes it out of the paragraph
 * stream, so a false heading would blind every paragraph-based rule). So this
 * column read "s1" on all 42 rows of a complete MSA, implying the document has
 * sections and that this is one of them.
 *
 * The tree is passed so the column can carry the section's NAME, blank when
 * there is none — the pattern `buildDefinitionsCsv` has always followed, via
 * the same `sectionLabels` owner. Called without a tree the column keeps the
 * raw id, so no existing caller changes shape unannounced.
 */
export function buildObligationsCsv(extracted: ExtractedData, tree?: DocumentTree): string {
  const labelOf = tree ? sectionLabels(tree) : undefined;
  const rows: string[] = [];
  rows.push(
    csvRow(["obligor", "modal", "action", "trigger", "qualifier", "section", "source_text"]),
  );
  for (const o of extracted.obligations) {
    rows.push(
      csvRow([
        o.obligor,
        o.modal,
        o.action,
        o.trigger ?? "",
        o.qualifier ?? "",
        labelOf ? (labelOf(o.position.section_id) ?? "") : o.position.section_id,
        o.raw_text,
      ]),
    );
  }
  return rows.join("\r\n") + "\r\n";
}

// ---------------------------------------------------------------------------
// Deadlines (.ics)
// ---------------------------------------------------------------------------

export type DeadlineEvent = {
  /** ISO date (YYYY-MM-DD) the event falls on. */
  iso: string;
  /** Human summary for the calendar entry. */
  summary: string;
  /** Section the source clause lives in, when known. */
  section?: string;
  /** The raw text the date was extracted from. */
  raw_text: string;
  /**
   * What the date IS, when the document says: the anchor it pins ("Effective
   * Date") or the obligation it falls in ("pay the Subscription Fee").
   *
   * Absent for a date the document merely mentions. The calendar's SUMMARY
   * used to be the prefix plus the date's own text, so 883 of the corpus's
   * 1,722 events read "Date: April 20, 2026" ON April 20 — a title that
   * restates its own DTSTART and names nothing. Sixteen events in the whole
   * corpus said what was due.
   */
  label?: string;
  /** True when the date was computed (anchor + offset), not literal. */
  computed: boolean;
  /** True when this is a notice deadline (a "before"-an-anchor date). */
  notice: boolean;
};

export type UnresolvedDate = {
  raw_text: string;
  reason: string;
  section?: string;
};

export type DeadlinesResult = {
  events: DeadlineEvent[];
  unresolved: UnresolvedDate[];
};

function pad(n: number, w: number): string {
  return n.toString().padStart(w, "0");
}

/** Add `days` to an ISO date deterministically (UTC). */
function addDays(iso: string, days: number): string {
  const [y, mo, d] = iso.split("-").map(Number) as [number, number, number];
  const dt = new Date(Date.UTC(y, mo - 1, d));
  dt.setUTCDate(dt.getUTCDate() + days);
  return `${pad(dt.getUTCFullYear(), 4)}-${pad(dt.getUTCMonth() + 1, 2)}-${pad(dt.getUTCDate(), 2)}`;
}

function normalizeAnchor(anchor: string): string {
  return anchor.trim().toLowerCase().replace(/\s+/g, " ");
}

/**
 * Build the map from a date-anchor name (e.g. "effective date") to the
 * concrete ISO date its definition pins. Only definitions whose text
 * contains a single unambiguous absolute date contribute — this is the
 * "term + notice period" arithmetic of spec-v6 §13, never a guess.
 */
function buildAnchorMap(extracted: ExtractedData): Map<string, string> {
  const map = new Map<string, string>();
  for (const entry of extracted.definitions.entries) {
    const iso = definitionAnchorIso(entry);
    if (iso) map.set(normalizeAnchor(entry.term), iso);
  }
  return map;
}

/**
 * The ISO date each anchor pins, read backwards: what is THIS date called?
 *
 * `buildAnchorMap` answers "what date is the Effective Date"; a calendar needs
 * the inverse. Built from the same definitions and the same
 * `definitionAnchorIso` test, so the two cannot disagree — but keyed on the
 * term as the DOCUMENT writes it rather than on the normalized key, because a
 * calendar entry reading "Effective date" when the agreement says "Effective
 * Date" is quietly wrong about the document's own vocabulary. First definition
 * wins, so the result is deterministic.
 */
function anchorNameByIso(extracted: ExtractedData): Map<string, string> {
  const byIso = new Map<string, string>();
  for (const entry of extracted.definitions.entries) {
    const iso = definitionAnchorIso(entry);
    if (iso && !byIso.has(iso)) byIso.set(iso, entry.term.trim());
  }
  return byIso;
}

/** The obligation stated in each paragraph, for a date that falls inside one. */
function obligationByParagraph(extracted: ExtractedData): Map<string, string> {
  const byParagraph = new Map<string, string>();
  for (const o of extracted.obligations) {
    const id = o.position.paragraph_id;
    if (id && !byParagraph.has(id)) byParagraph.set(id, o.action);
  }
  return byParagraph;
}

/** A label fit for a calendar entry: one line, sentence-capitalized, short. */
function calendarLabel(raw: string): string | undefined {
  const text = raw
    .replace(/\s+/g, " ")
    .trim()
    .replace(/(?<![.;,:])[.;,:]+$/, "");
  if (text.length < 3) return undefined;
  const capped = truncate(text, 60).replace(/\s*…$/, "…");
  return capped.charAt(0).toUpperCase() + capped.slice(1);
}

/**
 * Resolve the engine's extracted dates into calendar events and a list of
 * dates that could not be resolved. Pure and deterministic.
 */
export function collectDeadlines(extracted: ExtractedData): DeadlinesResult {
  const anchors = buildAnchorMap(extracted);
  // What each date is CALLED, from two tables the extractor already fills.
  // Measured over the corpus: the anchor names 235 of 1,026 absolute dates and
  // a co-located obligation another 118, so a third of them stop being titled
  // with their own date. `classified` categories name none — every paragraph
  // carrying a date comes back "unclassified" — so that join is not attempted.
  const anchorNames = anchorNameByIso(extracted);
  const obligations = obligationByParagraph(extracted);
  const labelFor = (date: DateReference): string | undefined => {
    const byAnchor = date.iso ? anchorNames.get(date.iso) : undefined;
    if (byAnchor) return calendarLabel(byAnchor);
    const id = date.position.paragraph_id;
    const byObligation = id ? obligations.get(id) : undefined;
    return byObligation ? calendarLabel(byObligation) : undefined;
  };
  const events: DeadlineEvent[] = [];
  const unresolved: UnresolvedDate[] = [];

  for (const date of extracted.dates) {
    const section = date.position.section_id;
    if (date.type === "absolute") {
      if (date.iso) {
        events.push({
          iso: date.iso,
          summary: date.raw_text,
          ...(labelFor(date) ? { label: labelFor(date)! } : {}),
          section,
          raw_text: date.raw_text,
          computed: false,
          notice: false,
        });
      } else {
        unresolved.push({
          raw_text: date.raw_text,
          reason: "date present but not machine-readable",
          section,
        });
      }
      continue;
    }
    if (date.type === "relative") {
      // A disjunctive / range deadline has no single calendar date; we
      // surface it for manual verification rather than guessing a bound.
      if (date.offset_days_max !== undefined) {
        unresolved.push({
          raw_text: date.raw_text,
          reason: "range deadline — verify the controlling bound manually",
          section,
        });
        continue;
      }
      const resolved = resolveRelative(date, anchors);
      if (resolved) {
        events.push(resolved);
      } else {
        unresolved.push({
          raw_text: date.raw_text,
          reason: date.anchor
            ? `relative to "${date.anchor}", which has no defined calendar date`
            : "relative date with no resolvable anchor",
          section,
        });
      }
      continue;
    }
    if (date.type === "fiscal-period") {
      unresolved.push({
        raw_text: date.raw_text,
        reason: "fiscal period — no fixed calendar date; verify against the fiscal calendar",
        section,
      });
      continue;
    }
    // A named anchor the document itself DEFINES is not unresolved. "This
    // Agreement begins on the Effective Date" with a first line reading "made
    // as of March 16, 2026 (the \"Effective Date\")" was published as
    // **"Verify manually: Effective Date — no concrete date attached"**, on
    // the sentinel date, in the calendar a lawyer imports — while `anchors`,
    // built four lines up from the document's own definitions, held
    // `effective date → 2026-03-16` and was never consulted. 154 references
    // across 46 specimens told the user to go and check a date the tool had
    // already resolved.
    //
    // 🚨 **Case-exact, deliberately.** A defined term is capitalised by
    // drafting convention, and "the effective date **of termination**" is
    // lowercase precisely because it is NOT the defined "Effective Date" —
    // yet the extractor records `anchor: "Effective Date"` for both. Five
    // corpus references are of that shape, every one a termination date the
    // document does not fix, and resolving them would put a **wrong date** in
    // a calendar rather than an honest "verify manually". A document that
    // lowercases its own defined terms simply stays unresolved, which is the
    // safe direction to fail.
    if (date.anchor) {
      const iso = anchors.get(normalizeAnchor(date.anchor));
      if (iso && date.raw_text.trim() === date.anchor.trim()) {
        events.push({
          iso,
          summary: date.raw_text,
          // The raw text IS the anchor's name, so it needs no prefix: this
          // event used to render "Date: Effective Date".
          label: date.raw_text.trim(),
          section,
          raw_text: date.raw_text,
          computed: false,
          notice: false,
        });
        continue;
      }
    }
    // Otherwise a reference, not a dated event.
    unresolved.push({
      raw_text: date.raw_text,
      reason: "named anchor — no concrete date attached",
      section,
    });
  }

  // Deterministic order: by date, then summary, then section.
  events.sort(
    (a, b) =>
      a.iso.localeCompare(b.iso, "en") ||
      a.summary.localeCompare(b.summary, "en") ||
      (a.section ?? "").localeCompare(b.section ?? "", "en"),
  );
  unresolved.sort(
    (a, b) =>
      a.raw_text.localeCompare(b.raw_text, "en") ||
      (a.section ?? "").localeCompare(b.section ?? "", "en"),
  );
  return { events, unresolved };
}

// Calendar arithmetic is `deriveDate`'s, the critical-dates register's single
// owner: this export added the day-collapsed `offset_days`, so "twenty-four
// (24) months from the Effective Date" (June 1, 2026) became 720 days —
// 2028-05-21, not 2028-06-01 — and a business-day window was pinned to a
// calendar date the register itself refuses to guess.
function resolveRelative(date: DateReference, anchors: Map<string, string>): DeadlineEvent | null {
  if (date.anchor === undefined || date.offset_days === undefined) return null;
  const base = anchors.get(normalizeAnchor(date.anchor));
  if (!base) return null;
  const derived = deriveDate(date, base);
  if (!derived.resolved || !derived.computed_date) return null;
  const iso = derived.computed_date;
  const notice = date.offset_days < 0;
  return {
    iso,
    summary: date.raw_text,
    section: date.position.section_id,
    raw_text: date.raw_text,
    computed: true,
    notice,
  };
}

/** Escape an ICS text value per RFC 5545 §3.3.11. */
function icsEscape(value: string): string {
  return value
    .replace(/\\/g, "\\\\")
    .replace(/;/g, "\\;")
    .replace(/,/g, "\\,")
    .replace(/\r\n|\n|\r/g, "\\n");
}

/** UTF-8 octet length of a string (RFC 5545 folds by octets, not characters). */
function octetLength(value: string): number {
  return new TextEncoder().encode(value).length;
}

/** Longest prefix of `value` whose UTF-8 length ≤ `maxOctets`, split on a code-point boundary. */
function splitByOctets(value: string, maxOctets: number): [string, string] {
  const encoder = new TextEncoder();
  let octets = 0;
  let cut = 0;
  for (const ch of value) {
    const width = encoder.encode(ch).length;
    if (octets + width > maxOctets) break;
    octets += width;
    cut += ch.length;
  }
  return [value.slice(0, cut), value.slice(cut)];
}

/**
 * Fold a content line to ≤75 octets per RFC 5545 §3.1 (CRLF + space).
 * Folds on octet boundaries — pure-ASCII lines fold identically to a char split,
 * but multi-byte text (accents, currency symbols, emoji) never overruns the limit.
 */
function icsFold(line: string): string {
  if (octetLength(line) <= 73) return line;
  const out: string[] = [];
  let rest = line;
  let first = true;
  while (rest.length > 0) {
    const [head, tail] = splitByOctets(rest, first ? 73 : 72);
    out.push(first ? head : " " + head);
    rest = tail;
    first = false;
  }
  return out.join("\r\n");
}

/** Deterministic FNV-1a 32-bit hash → 8 lowercase hex chars (for UIDs). */
function fnv1a(str: string): string {
  let h = 0x811c9dc5;
  for (let i = 0; i < str.length; i += 1) {
    h ^= str.charCodeAt(i);
    h = (h + ((h << 1) + (h << 4) + (h << 7) + (h << 8) + (h << 24))) >>> 0;
  }
  return h.toString(16).padStart(8, "0");
}

// Fixed DTSTAMP — the calendar carries no generation wall-clock, so two
// machines produce byte-identical files (same discipline as result_hash).
const FIXED_DTSTAMP = "20200101T000000Z";

/**
 * Serialize the resolvable deadlines to an iCalendar (`.ics`) string.
 * All-day VEVENTs, deterministic UIDs, fixed DTSTAMP, CRLF line endings.
 * Notice deadlines (a "before"-an-anchor date) carry a DISPLAY alarm at
 * the deadline so they surface in the user's calendar.
 */
/**
 * What this calendar holds, in one sentence a calendar app will show.
 *
 * Counted from the entries actually written, so the header can never promise
 * more than the file contains. Each clause is omitted when its count is zero,
 * so a file of pure deadlines does not advertise dates it has none of.
 */
function calendarComposition(deadlines: number, stated: number, toVerify: number): string {
  const parts: string[] = [];
  if (deadlines > 0)
    parts.push(`${plural(deadlines, "deadline")} computed from the document's terms`);
  if (stated > 0) parts.push(`${plural(stated, "date")} the document states`);
  if (toVerify > 0)
    parts.push(
      // No verb, so the clause agrees at 1 and at many: "1 item … to check",
      // "6 items … to check". The repo already pins this class of slip
      // ("1 day", never "1 days").
      `${plural(toVerify, "item")} that could not be dated, to check by hand (shown on ${SENTINEL_VERIFY_DATE})`,
    );
  if (parts.length === 0) return "No dates or deadlines were found in the document.";
  const list =
    parts.length === 1
      ? parts[0]!
      : `${parts.slice(0, -1).join(", ")} and ${parts[parts.length - 1]!}`;
  return `Contains ${list}.`;
}

export function buildDeadlinesIcs(extracted: ExtractedData, tree?: DocumentTree): string {
  const { events, unresolved } = collectDeadlines(extracted);
  // 🚨 The section is named, or not mentioned. Both DESCRIPTION branches below
  // already read "…from the document" when no section is known — they were
  // simply handed the ingest tree's internal id, which is truthy, so a
  // plain-text document (one unheaded section, which is every `.txt` in the
  // corpus) produced "Extracted from section s1: April 20, 2026". Naming a
  // section implies the document has sections and that this is one of them.
  const labelOf = tree ? sectionLabels(tree) : undefined;
  const sectionOf = (id: string | undefined): string | undefined =>
    labelOf ? (labelOf(id) ?? undefined) : id;
  // 🚨 The file is named "deadlines" and it is not only deadlines.
  //
  // Of the corpus's 1,670 entries, 563 are dates the document merely STATES —
  // a signature date, an address block's date, a recital — and 823 could not
  // be dated at all. A reader who imports a calendar called "deadlines" and
  // finds a thousand entries that are not deadlines has been misled by the
  // name, and until now the file said nothing about what it held: no
  // `X-WR-CALNAME`, no `X-WR-CALDESC`, so calendar apps showed it untitled.
  //
  // Dropping the stated dates was the other option and is worse: a date the
  // document fixes is information a negotiator wants, and silently discarding
  // two thirds of an export is a bigger surprise than a mixed one that says
  // so. So the calendar DECLARES its composition, counted from what is
  // actually written below — after de-duplication, not before, or the header
  // would promise entries the file does not contain.
  //
  // `X-WR-*` are x-props, which RFC 5545 §3.8.8.2 provides for, and the three
  // calendar clients that matter (Google, Apple, Outlook) all read them.
  const body: string[] = [];
  let deadlines = 0;
  let stated = 0;

  const nextUid = icsUidFactory("");
  events.forEach((ev) => {
    const ymd = ev.iso.replace(/-/g, "");
    const ymdEnd = addDays(ev.iso, 1).replace(/-/g, "");
    // A title that restates its own DTSTART tells a reader nothing. Where the
    // document says what the date IS, that leads; the bare prefix is the
    // fallback for a date the document merely mentions.
    const prefix = ev.notice ? "Notice deadline: " : ev.computed ? "Deadline: " : "Date: ";
    // 🥇 The label ALONE, because a calendar entry already sits on its date.
    // "Effective Date: February 9, 2026" on February 9 repeats itself, and the
    // repetition also produced two events for one date — the named-anchor
    // reference and the absolute date each became an entry, titled differently.
    // Reduced to the label, the two collapse on the deduplicating UID, which is
    // the same mechanism that removed the duplicate events in 9.656.0.
    const summary = ev.label ? ev.label : prefix + ev.summary;
    const desc =
      `${ev.computed ? "Computed from " : "Extracted from "}` +
      `${sectionOf(ev.section) ? `section ${sectionOf(ev.section)}` : "the document"}: ${ev.raw_text}`;
    // The key is the event AS RENDERED — date, title, description and whether
    // it carries an alarm. Two mentions of the same date in different sections
    // stay separate, because the section is inside the description.
    //
    // 🚨 A LABELLED event keys on its date and label alone. One concept yields
    // two date records — the named-anchor reference ("the Effective Date") and
    // the absolute date it resolves to ("February 9, 2026") — and once both are
    // titled by the same label they are two calendar entries saying one thing
    // on one day. Their descriptions differ, so the full key keeps them; the
    // narrower key is applied ONLY where a label exists, so the
    // "same date, different sections" rule above is untouched for the dates
    // the document merely mentions.
    const { uid, duplicate } = nextUid(
      ev.label
        ? `${ev.iso}|${ev.label}|${ev.notice ? "a" : ""}`
        : `${ev.iso}|${prefix}${ev.summary}|${desc}|${ev.notice ? "a" : ""}`,
    );
    if (duplicate) return;
    if (ev.computed || ev.notice) deadlines += 1;
    else stated += 1;
    body.push("BEGIN:VEVENT");
    body.push(`UID:${uid}`);
    body.push(`DTSTAMP:${FIXED_DTSTAMP}`);
    body.push(`DTSTART;VALUE=DATE:${ymd}`);
    body.push(`DTEND;VALUE=DATE:${ymdEnd}`);
    body.push(icsFold(`SUMMARY:${icsEscape(summary)}`));
    body.push(icsFold(`DESCRIPTION:${icsEscape(desc)}`));
    if (ev.notice) {
      body.push("BEGIN:VALARM");
      body.push("ACTION:DISPLAY");
      body.push(icsFold(`DESCRIPTION:${icsEscape(summary)}`));
      body.push("TRIGGER:PT0S");
      body.push("END:VALARM");
    }
    body.push("END:VEVENT");
  });

  // Unresolved deadlines (no calendar date) are surfaced as all-day
  // "verify manually" events on a fixed sentinel date rather than being
  // silently dropped, each carrying its source section and the reason it
  // could not be resolved. The sentinel (the epoch DTSTAMP date) is
  // obviously artificial, so the user reads it as "needs attention," and
  // it keeps the file deterministic. (spec-v7 §17.)
  const nextVerifyUid = icsUidFactory("verify-");
  let toVerify = 0;
  unresolved.forEach((u) => {
    const ymd = SENTINEL_VERIFY_DATE.replace(/-/g, "");
    const ymdEnd = addDays(SENTINEL_VERIFY_DATE, 1).replace(/-/g, "");
    const where = sectionOf(u.section);
    const desc = `Verify manually — ${u.reason}${where ? ` (from section ${where})` : ""}: ${u.raw_text}`;
    const { uid, duplicate } = nextVerifyUid(`${u.raw_text}|${desc}`);
    if (duplicate) return;
    toVerify += 1;
    body.push("BEGIN:VEVENT");
    body.push(`UID:${uid}`);
    body.push(`DTSTAMP:${FIXED_DTSTAMP}`);
    body.push(`DTSTART;VALUE=DATE:${ymd}`);
    body.push(`DTEND;VALUE=DATE:${ymdEnd}`);
    body.push(icsFold(`SUMMARY:${icsEscape(`Verify manually: ${u.raw_text}`)}`));
    body.push(icsFold(`DESCRIPTION:${icsEscape(desc)}`));
    body.push("END:VEVENT");
  });

  const lines: string[] = [];
  lines.push("BEGIN:VCALENDAR");
  lines.push("VERSION:2.0");
  lines.push("PRODID:-//Vaulytica//Deadlines Export//EN");
  lines.push("CALSCALE:GREGORIAN");
  lines.push("X-WR-CALNAME:Vaulytica deadlines and dates");
  lines.push(
    icsFold(`X-WR-CALDESC:${icsEscape(calendarComposition(deadlines, stated, toVerify))}`),
  );
  lines.push(...body);
  lines.push("END:VCALENDAR");
  return lines.join("\r\n") + "\r\n";
}

/**
 * Content-addressed VEVENT identity, and the duplicate report that comes with
 * it.
 *
 * Every UID in this file used to be `<index>-<hash of the event's content>` —
 * a construction that states its own intent and then defeats it. The hash is
 * over exactly the fields that make two events the same event; prepending the
 * position makes two identical events two distinct entries in the user's
 * calendar. **393 of the corpus's 1,997 deadline events (19.7%, across 171 of
 * 327 documents) were exact duplicates**, one asset purchase agreement
 * contributing 15 of its 23. A contract naming the Closing Date five times is
 * one date in a calendar, not five.
 *
 * The position also made the UID unstable in the way RFC 5545 most cares
 * about. A UID is how a calendar client recognizes the SAME event on a later
 * import, so a positional one means that inserting a date near the top of a
 * revised contract re-keys every deadline below it: re-importing the revision
 * adds a second full set of events rather than updating the first.
 *
 * `fnv1a` is 32 bits, so over a few thousand events a collision between two
 * DIFFERENT events is unlikely but not impossible — and silently merging two
 * real deadlines is the one outcome a calendar must not produce. A colliding
 * key takes a numeric suffix; an identical key does not, because it is the
 * same event.
 */
function icsUidFactory(prefix: string): (key: string) => { uid: string; duplicate: boolean } {
  const byKey = new Map<string, string>();
  const byUid = new Set<string>();
  return (key: string) => {
    const seen = byKey.get(key);
    if (seen !== undefined) return { uid: seen, duplicate: true };
    const hash = fnv1a(key);
    let uid = `${prefix}${hash}@vaulytica`;
    for (let n = 2; byUid.has(uid); n += 1) uid = `${prefix}${hash}-${n}@vaulytica`;
    byKey.set(key, uid);
    byUid.add(uid);
    return { uid, duplicate: false };
  };
}

/** Fixed sentinel date for unresolved "verify manually" calendar events. */
const SENTINEL_VERIFY_DATE = "2020-01-01";

// ---------------------------------------------------------------------------
// Blob helpers (UI convenience — same pattern as report/json.ts)
// ---------------------------------------------------------------------------

export function fixListMarkdownBlob(
  run: EngineRun,
  extracted?: ExtractedData,
  currency?: CitationCurrency,
  ingest?: Pick<IngestResult, "warnings">,
): Blob {
  return new Blob([buildFixListMarkdown(run, extracted, currency, ingest)], {
    type: "text/markdown",
  });
}

export function fixListCsvBlob(run: EngineRun, currency?: CitationCurrency): Blob {
  return new Blob([buildFixListCsv(run, currency)], { type: "text/csv" });
}

export function obligationsCsvBlob(extracted: ExtractedData): Blob {
  return new Blob([buildObligationsCsv(extracted)], { type: "text/csv" });
}

export function deadlinesIcsBlob(extracted: ExtractedData): Blob {
  return new Blob([buildDeadlinesIcs(extracted)], { type: "text/calendar" });
}

// ---------------------------------------------------------------------------
// Critical-dates register (spec-v9 Thrust C, Step 163)
// ---------------------------------------------------------------------------

const KIND_LABEL: Record<CriticalDate["kind"], string> = {
  "auto-renewal-notice": "Auto-renewal notice",
  "cure-window": "Cure window",
  "opt-out-window": "Opt-out / termination window",
  "survival-end": "Survival end",
  "notice-period": "Notice deadline",
  "term-end": "Term ends",
};

/**
 * The computed critical-dates register as a Markdown table, grouped:
 * resolved deadlines (with their absolute computed date) first, then a
 * "verify manually" list for the rows whose anchor could not be resolved.
 * Pure projection of the register — no wall-clock, no "days remaining"
 * (§3 corollary 4): the absolute date is shown, never a computed age.
 */
export function buildCriticalDatesMarkdown(
  register: CriticalDatesRegister,
  caveats?: ArtifactCaveats,
): string {
  const lines: string[] = [];
  lines.push("# Vaulytica critical dates");
  lines.push("");
  lines.push(
    `**Resolved:** ${register.resolved_count} · **Verify manually:** ${register.unresolved_count} · **Register hash:** \`${register.critical_dates_hash}\``,
  );
  lines.push("");
  lines.push(
    "Each deadline below is computed from the document's own terms by calendar arithmetic (`anchor ± N`). These are the dates the document places on your calendar; they are not legal determinations that a deadline is met, missed, or binding.",
  );
  const caveatBlock = caveatLines(caveats);
  if (caveatBlock.length > 0) {
    lines.push("");
    lines.push(...caveatBlock);
  }
  // add-deadline-computation — when a court profile was asserted, name it in the
  // header so the receipt records the basis for any rolled/court-day date.
  const profileRow = register.register.find((r) => r.deadline_profile_id);
  if (profileRow) {
    lines.push("");
    lines.push(
      `**Business-day and roll-forward deadlines were computed under \`${profileRow.deadline_profile_id}\` (calendar ${profileRow.deadline_calendar_version ?? "?"}) as asserted by the user.** The filer's own count governs for any certification.`,
    );
  }

  const resolved = register.register.filter((r) => r.resolved);
  const unresolved = register.register.filter((r) => !r.resolved);

  lines.push("");
  lines.push(`## Computed deadlines (${resolved.length})`);
  if (resolved.length === 0) {
    lines.push("");
    lines.push("_None could be computed to an absolute date._");
  } else {
    lines.push("");
    lines.push("| Date | Type | Anchor | Responsible | Section | Trigger |");
    lines.push("|---|---|---|---|---|---|");
    for (const r of resolved) {
      const date = r.window ? `${r.window[0]} – ${r.window[1]}` : (r.computed_date ?? "");
      lines.push(
        `| ${date} | ${KIND_LABEL[r.kind]} | ${mdCell(r.anchor)} | ${mdCell(r.responsible || "—")} | ${mdCell(r.section ?? "—")} | ${mdCell(r.trigger)} |`,
      );
    }
  }

  if (unresolved.length > 0) {
    lines.push("");
    lines.push(`## Verify manually (${unresolved.length})`);
    lines.push("");
    lines.push(
      "These deadlines reference an anchor with no concrete calendar date in the document, so they were not computed — verify each by hand.",
    );
    // The KIND and the RESPONSIBLE party, which the resolved table above has
    // carried in its own columns from the start and this half dropped.
    //
    // Two register rows can share a trigger and differ only in kind — the same
    // clause read as both a notice period and an opt-out window — and without
    // the kind the checklist printed them as two identical checkboxes for one
    // thing to verify. The `.ics` rendering of the SAME register never had the
    // problem, because its SUMMARY leads with `KIND_LABEL`. Two renderings of
    // one register must not disagree about what it contains.
    for (const r of unresolved) {
      const where = r.section ? `section ${r.section}` : "";
      const who = r.responsible ? `responsible: ${mdCell(r.responsible)}` : "";
      const parts = [where, who].filter(Boolean).join(", ");
      const context = parts ? ` (${parts})` : "";
      lines.push(
        `- [ ] **${KIND_LABEL[r.kind]}**: \`${r.trigger}\`${context} — ${r.reason ?? "anchor unresolved"}`,
      );
    }
  }

  // add-deadline-computation (DDL follow-up) — drafting notes, present only when
  // a deadline profile was asserted.
  if (register.deadline_notes && register.deadline_notes.length > 0) {
    lines.push("");
    lines.push("## Drafting notes");
    for (const n of register.deadline_notes) {
      lines.push("");
      lines.push(`**${n.code} — ${n.title}.** ${n.detail}`);
    }
  }

  lines.push("");
  return lines.join("\n");
}

/** Escape a Markdown table cell: collapse newlines and escape the pipe. */
function mdCell(value: string): string {
  return value.replace(/\r?\n/g, " ").replace(/\|/g, "\\|").trim();
}

/**
 * The critical-dates register as an iCalendar (`.ics`). Resolved deadlines
 * are all-day VEVENTs on their computed date; a notice / opt-out / cure
 * deadline carries a DISPLAY alarm AT the deadline so it surfaces in the
 * user's calendar (a render-only reminder, not a hashed elapsed value —
 * §3 corollary 4). Unresolved rows are sentinel "verify manually" events,
 * never silently dropped. Deterministic: fixed DTSTAMP, content-derived
 * UIDs, no wall-clock.
 */
export function buildCriticalDatesIcs(register: CriticalDatesRegister): string {
  const lines: string[] = [];
  lines.push("BEGIN:VCALENDAR");
  lines.push("VERSION:2.0");
  lines.push("PRODID:-//Vaulytica//Critical Dates Export//EN");
  lines.push("CALSCALE:GREGORIAN");

  const resolved = register.register.filter((r) => r.resolved && r.computed_date);
  const nextUid = icsUidFactory("cd-");
  resolved.forEach((r) => {
    const iso = r.computed_date!;
    // A disjunctive-range deadline ("30 to 60 days after…") spans its whole
    // window; the all-day VEVENT runs [window[0], window[1]] (DTEND is
    // exclusive, so +1 on the upper bound). A single deadline is one day.
    const startIso = r.window ? r.window[0] : iso;
    const ymd = startIso.replace(/-/g, "");
    const ymdEnd = addDays(r.window ? r.window[1] : iso, 1).replace(/-/g, "");
    const summary = `${KIND_LABEL[r.kind]}: ${r.trigger}`;
    const respPart = r.responsible ? ` Responsible: ${r.responsible}.` : "";
    // add-deadline-computation — when the date was resolved under a court
    // profile, record which profile/calendar version and rule steps applied.
    const profilePart = r.deadline_profile_id
      ? ` Computed under ${r.deadline_profile_id} (calendar ${r.deadline_calendar_version ?? "?"}) as asserted by the user: ${(r.deadline_steps ?? []).map((s) => s.detail).join("; ")}.`
      : "";
    // A range deadline: state both bounds so the calendar user never mistakes
    // the earliest date for the controlling one.
    const rangePart = r.window
      ? ` Range deadline: ${r.window[0]} to ${r.window[1]} — verify the controlling bound.`
      : "";
    const desc = `Computed from ${r.section ? `section ${r.section}` : "the document"} (anchor: ${r.anchor || "—"}).${respPart}${profilePart}${rangePart} ${r.trigger}`;
    const alarm =
      r.kind === "auto-renewal-notice" || r.kind === "opt-out-window" || r.kind === "cure-window";
    const { uid, duplicate } = nextUid(`${iso}|${summary}|${desc}|${alarm ? "a" : ""}`);
    if (duplicate) return;
    lines.push("BEGIN:VEVENT");
    lines.push(`UID:${uid}`);
    lines.push(`DTSTAMP:${FIXED_DTSTAMP}`);
    lines.push(`DTSTART;VALUE=DATE:${ymd}`);
    lines.push(`DTEND;VALUE=DATE:${ymdEnd}`);
    lines.push(icsFold(`SUMMARY:${icsEscape(summary)}`));
    lines.push(icsFold(`DESCRIPTION:${icsEscape(desc)}`));
    if (alarm) {
      lines.push("BEGIN:VALARM");
      lines.push("ACTION:DISPLAY");
      lines.push(icsFold(`DESCRIPTION:${icsEscape(summary)}`));
      lines.push("TRIGGER:PT0S");
      lines.push("END:VALARM");
    }
    lines.push("END:VEVENT");
  });

  const unresolved = register.register.filter((r) => !r.resolved);
  const nextVerifyUid = icsUidFactory("cd-verify-");
  unresolved.forEach((r) => {
    const ymd = SENTINEL_VERIFY_DATE.replace(/-/g, "");
    const ymdEnd = addDays(SENTINEL_VERIFY_DATE, 1).replace(/-/g, "");
    const desc = `Verify manually — ${r.reason ?? "anchor unresolved"}${r.section ? ` (from section ${r.section})` : ""}: ${r.trigger}`;
    const { uid, duplicate } = nextVerifyUid(`${r.trigger}|${desc}`);
    if (duplicate) return;
    lines.push("BEGIN:VEVENT");
    lines.push(`UID:${uid}`);
    lines.push(`DTSTAMP:${FIXED_DTSTAMP}`);
    lines.push(`DTSTART;VALUE=DATE:${ymd}`);
    lines.push(`DTEND;VALUE=DATE:${ymdEnd}`);
    lines.push(icsFold(`SUMMARY:${icsEscape(`Verify manually: ${r.trigger}`)}`));
    lines.push(icsFold(`DESCRIPTION:${icsEscape(desc)}`));
    lines.push("END:VEVENT");
  });

  lines.push("END:VCALENDAR");
  return lines.join("\r\n") + "\r\n";
}

export function criticalDatesMarkdownBlob(register: CriticalDatesRegister): Blob {
  return new Blob([buildCriticalDatesMarkdown(register)], { type: "text/markdown" });
}

export function criticalDatesIcsBlob(register: CriticalDatesRegister): Blob {
  return new Blob([buildCriticalDatesIcs(register)], { type: "text/calendar" });
}

// ---------------------------------------------------------------------------
// Closing Checklist (spec-v9 Thrust B, Step 159)
// ---------------------------------------------------------------------------

const CHECKLIST_CATEGORY_LABEL: Record<ChecklistCategory, string> = {
  signature: "Signatures",
  attachment: "Attachments",
  formality: "Execution formalities",
  blank: "Unfilled content",
  handoff: "Pre-send cleanup",
};

const CHECKLIST_CATEGORY_ORDER: ChecklistCategory[] = [
  "signature",
  "attachment",
  "formality",
  "blank",
  "handoff",
];

/**
 * The Closing Checklist as a Markdown checklist, grouped by readiness
 * category. A re-projection of findings the report already carries (§24); it
 * reports the items left to resolve and never asserts the document is "ready
 * to sign."
 */
export function buildClosingChecklistMarkdown(
  checklist: ClosingChecklist,
  caveats?: ArtifactCaveats,
): string {
  const lines: string[] = [];
  lines.push("# Vaulytica closing checklist");
  lines.push("");
  lines.push(`**Readiness items to resolve:** ${checklist.open_count}`);
  lines.push("");
  lines.push(
    "Each item is an execution-readiness gap the engine detected — work it down before closing. This is a deterministic projection of the findings; it does not certify the document is ready to sign or validly executed.",
  );
  // Above the empty-checklist early return: "no readiness item was detected" is
  // exactly the sentence a reader most needs the input caveat beside.
  const caveatBlock = caveatLines(caveats);
  if (caveatBlock.length > 0) {
    lines.push("");
    lines.push(...caveatBlock);
  }
  if (checklist.items.length === 0) {
    lines.push("");
    lines.push(
      "_No readiness item was detected. This is not a certification that the document is ready to sign._",
    );
    lines.push("");
    return lines.join("\n");
  }
  for (const cat of CHECKLIST_CATEGORY_ORDER) {
    const group = checklist.items.filter((i) => i.category === cat);
    if (group.length === 0) continue;
    lines.push("");
    lines.push(`## ${CHECKLIST_CATEGORY_LABEL[cat]} (${group.length})`);
    lines.push("");
    for (const i of group) {
      const where = i.section ? ` _(section ${i.section})_` : "";
      lines.push(`- [ ] **${i.rule_id}** — ${i.label}${where}`);
      // The label of a reconciliation item is a COUNT; the detail names what
      // was counted, which is what makes the box tickable.
      if (i.detail) lines.push(`      ${i.detail}`);
    }
  }
  lines.push("");
  return lines.join("\n");
}

/**
 * The Closing Checklist as CSV (category, rule_id, item, detail, section).
 * Uses the
 * same RFC 4180 + formula-injection-guarded field encoder as the fix list.
 */
export function buildClosingChecklistCsv(checklist: ClosingChecklist): string {
  const rows: string[] = [];
  rows.push(csvRow(["category", "rule_id", "item", "detail", "section"]));
  for (const i of checklist.items) {
    rows.push(
      csvRow([
        CHECKLIST_CATEGORY_LABEL[i.category],
        i.rule_id,
        i.label,
        i.detail ?? "",
        i.section ?? "",
      ]),
    );
  }
  return rows.join("\r\n") + "\r\n";
}

export function closingChecklistMarkdownBlob(checklist: ClosingChecklist): Blob {
  return new Blob([buildClosingChecklistMarkdown(checklist)], { type: "text/markdown" });
}

export function closingChecklistCsvBlob(checklist: ClosingChecklist): Blob {
  return new Blob([buildClosingChecklistCsv(checklist)], { type: "text/csv" });
}

// ---------------------------------------------------------------------------
// Negotiation posture (spec-v10 Thrust B, Step 171)
// ---------------------------------------------------------------------------

const NEGOTIATION_TIER_LABEL: Record<NegotiationTier, string> = {
  ideal: "Ideal",
  acceptable: "Acceptable",
  "below-acceptable": "Below floor",
  unevaluable: "Not stated",
};

/** The cell shown for "what we found" — the evaluator detail or the unevaluable reason. */
function postureFinding(p: NegotiationPositionResult): string {
  return (p.detail ?? p.reason ?? "").trim();
}

/**
 * The negotiation posture as a Markdown table (dimension · tier · what we found
 * · guidance · section). A deterministic projection of the team's ladder
 * against the draft; advisory, never a legal conclusion (spec-v10 §3).
 */
export function buildNegotiationPostureMarkdown(
  posture: NegotiationPosture,
  caveats?: ArtifactCaveats,
): string {
  const c = posture.counts;
  const lines: string[] = [];
  lines.push("# Vaulytica negotiation posture");
  lines.push("");
  lines.push(
    `**Ideal:** ${c.ideal} · **Acceptable:** ${c.acceptable} · **Below floor:** ${c.below_acceptable} · **Not stated:** ${c.unevaluable} · **Posture hash:** \`${posture.posture_hash}\``,
  );
  lines.push("");
  lines.push(
    "Where this draft sits on your team's ladder, per dimension. Computed deterministically from your playbook's positions — it shows where you stand, not whether a term is legally adequate, enforceable, or market.",
  );
  const caveatBlock = caveatLines(caveats);
  if (caveatBlock.length > 0) {
    lines.push("");
    lines.push(...caveatBlock);
  }
  if (posture.positions.length === 0) {
    lines.push("");
    lines.push("_No negotiation positions were defined._");
    lines.push("");
    return lines.join("\n");
  }
  lines.push("");
  // Band / Met rung / Approved fallback are the schema-v3 ladder detail
  // (add-negotiation-ladder-playbooks); columns are "—" when a position does
  // not use that feature.
  lines.push(
    "| Dimension | Tier | Band | Met rung | What we found | Guidance | Approved fallback | Section |",
  );
  lines.push("|---|---|---|---|---|---|---|---|");
  for (const p of posture.positions) {
    lines.push(
      `| ${mdCell(p.dimension)} | ${NEGOTIATION_TIER_LABEL[p.tier]} | ${mdCell(p.size_band ?? "—")} | ${mdCell(p.met_rung ?? "—")} | ${mdCell(postureFinding(p) || "—")} | ${mdCell(p.guidance ?? "—")} | ${mdCell(p.approved_language ?? "—")} | ${mdCell(p.section_label ?? "—")} |`,
    );
  }
  lines.push("");
  return lines.join("\n");
}

/**
 * The negotiation posture as CSV (dimension, tier, finding, guidance, section).
 * Uses the same RFC 4180 + formula-injection-guarded encoder as the fix list —
 * a position's `dimension`/`guidance` are author-supplied and untrusted.
 */
export function buildNegotiationPostureCsv(posture: NegotiationPosture): string {
  const rows: string[] = [];
  // Additive schema-v3 columns (add-negotiation-ladder-playbooks): deal_size_band,
  // met_rung, approved_language — empty when the position does not use them.
  rows.push(
    csvRow([
      "dimension",
      "tier",
      "deal_size_band",
      "met_rung",
      "finding",
      "guidance",
      "approved_language",
      "section",
      // Appended: what the document calls the section; `section` is the id.
      "section_label",
    ]),
  );
  for (const p of posture.positions) {
    rows.push(
      csvRow([
        p.dimension,
        NEGOTIATION_TIER_LABEL[p.tier],
        p.size_band ?? "",
        p.met_rung ?? "",
        postureFinding(p),
        p.guidance ?? "",
        p.approved_language ?? "",
        p.section_id ?? "",
        p.section_label ?? "",
      ]),
    );
  }
  return rows.join("\r\n") + "\r\n";
}

export function negotiationPostureMarkdownBlob(posture: NegotiationPosture): Blob {
  return new Blob([buildNegotiationPostureMarkdown(posture)], { type: "text/markdown" });
}

export function negotiationPostureCsvBlob(posture: NegotiationPosture): Blob {
  return new Blob([buildNegotiationPostureCsv(posture)], { type: "text/csv" });
}
