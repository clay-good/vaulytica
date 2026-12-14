/**
 * Pure PROD reconciliation over a produced Bates set and a privilege log.
 * Returns plain finding DESCRIPTORS — not engine `Rule` objects — for the
 * caller to wire into the rule engine separately. No IO, no clock, never
 * throws.
 */

import type { BatesId } from "./bates.js";
import type { PrivilegeLog, PrivilegeLogEntry } from "./privilege-log.js";
import { parseBates } from "./bates.js";

export type ProdCode =
  | "PROD-001"
  | "PROD-002"
  | "PROD-003"
  | "PROD-004"
  | "PROD-010"
  | "PROD-011"
  | "PROD-012"
  | "PROD-013";

export type ProdFinding = {
  code: ProdCode;
  severity: "warning" | "info";
  title: string;
  detail: string;
};

/**
 * Format a Bates number back for display, using the separator the production
 * ITSELF uses between prefix and number.
 *
 * The separator used to be a hardcoded "_". A production of VAN000001,
 * VAN000002, VAN000005 had its gap reported as "VAN_000003\u2013VAN_000004" — a
 * Bates number that appears nowhere in the production, so an attorney
 * searching for it finds nothing while the two documents that are actually
 * missing keep their real names.
 */
function formatBates(prefix: string, number: number, padding: number, separator: string): string {
  const padded = String(number).padStart(padding, "0");
  return prefix.length > 0 ? `${prefix}${separator}${padded}` : padded;
}

/** A contiguous missing run [lo, hi] within a prefix's produced sequence. */
type GapRange = {
  prefix: string;
  lo: number;
  hi: number;
  padding: number;
  separator: string;
};

/**
 * Group Bates ids by prefix, sorted by number ascending within each group.
 * Keys are UPPERCASED so `abc_000002` and `ABC_000002` reconcile as one
 * sequence (audit finding: a case-mismatched log prefix missed a real
 * PROD-010 and raised a false PROD-011); display strings keep the
 * first-seen casing via each list's members.
 */
function groupByPrefix(bates: readonly BatesId[]): Map<string, BatesId[]> {
  const groups = new Map<string, BatesId[]>();
  for (const b of bates) {
    const key = b.prefix.toUpperCase();
    const list = groups.get(key);
    if (list) list.push(b);
    else groups.set(key, [b]);
  }
  for (const list of groups.values()) list.sort((a, b) => a.number - b.number);
  return groups;
}

/** Find missing-number gap ranges within each prefix's [min, max] span. */
function findGaps(groups: Map<string, BatesId[]>): GapRange[] {
  const gaps: GapRange[] = [];
  for (const list of groups.values()) {
    if (list.length === 0) continue;
    const first = list[0];
    if (!first) continue;
    const prefix = first.prefix;
    const padding = Math.max(...list.map((b) => b.padding));
    // The separator the group actually uses. Taken from the first member; a
    // group with mixed separators is already reported as an inconsistency.
    const separator = first.separator;
    // Walk consecutive sorted numbers — never the [min, max] integer span:
    // two filenames spanning 1e11 hung the CLI for hours under the old
    // per-integer loop (audit finding).
    // A member's span is [number, end_number ?? number] — a range filename
    // ("ACME_000123-000145.pdf") is ONE multi-page document covering every
    // number in between, so `prev` advances to the END of the span. Advancing
    // to the start instead would report the document's own interior pages as
    // a gap in the production.
    let prev = first.end_number ?? first.number;
    for (let i = 1; i < list.length; i++) {
      const b = list[i]!;
      const n = b.number;
      if (n > prev + 1) gaps.push({ prefix, lo: prev + 1, hi: n - 1, padding, separator });
      const hi = b.end_number ?? n;
      if (hi > prev) prev = hi;
    }
  }
  return gaps;
}

function formatGap(gap: GapRange): string {
  const lo = formatBates(gap.prefix, gap.lo, gap.padding, gap.separator);
  if (gap.lo === gap.hi) return lo;
  const hi = formatBates(gap.prefix, gap.hi, gap.padding, gap.separator);
  return `${lo}–${hi}`;
}

/** A parsed numeric Bates range from a log entry, when both ends resolve. */
type LogRange = { entry: PrivilegeLogEntry; prefix: string; lo: number; hi: number };

/**
 * Parse a log entry's bates_start/bates_end into a numeric range. Returns
 * `null` when the range can't be resolved (missing or unparseable ends, or
 * mismatched prefixes) — the entry is then skipped for range checks only.
 */
function parseLogRange(entry: PrivilegeLogEntry): LogRange | null {
  if (!entry.bates_start) return null;
  const start = parseBates(entry.bates_start);
  if (!start) return null;
  if (!entry.bates_end) {
    return { entry, prefix: start.prefix, lo: start.number, hi: start.number };
  }
  const end = parseBates(entry.bates_end);
  if (!end) return null;
  // One end of a range is routinely written as bare digits, the prefix being
  // understood from the other end ("ACME_000101" .. "000199"). `parseBates`
  // reports an empty prefix for that half, so a strict prefix comparison read
  // an ordinary row as a prefix MISMATCH and dropped it — which is worse than
  // a miss: with the row gone, `prodUnloggedGaps` sees a produced-set gap that
  // nothing accounts for and raises PROD-011 against a production whose log
  // covers it correctly. PROD-011 is one of the two codes `hasProductionGap`
  // exits 2 on, so a correct log failed the CI gate. A bare end inherits the
  // other end's prefix; two DIFFERENT non-empty prefixes are still a genuine
  // mismatch and still drop the row.
  const prefix = start.prefix !== "" ? start.prefix : end.prefix;
  const startPrefixOk = start.prefix === "" || start.prefix.toUpperCase() === prefix.toUpperCase();
  const endPrefixOk = end.prefix === "" || end.prefix.toUpperCase() === prefix.toUpperCase();
  // Prefixes compare case-insensitively — the same normalization the
  // produced-set lookups use (prodLogOverlapsProduced / prodUnloggedGaps).
  // A single mixed-case row ("smith_000100" .. "SMITH_000150") must not be
  // silently dropped, which would disable PROD-010 privilege-waiver detection
  // for that entire range.
  if (!startPrefixOk || !endPrefixOk) return null;
  const lo = Math.min(start.number, end.number);
  const hi = Math.max(start.number, end.number);
  return { entry, prefix, lo, hi };
}

function numericRangesOverlap(aLo: number, aHi: number, bLo: number, bHi: number): boolean {
  return aLo <= bHi && bLo <= aHi;
}

function logEntryLabel(entry: PrivilegeLogEntry): string {
  const parts: string[] = [`row ${entry.row_index}`];
  if (entry.control) parts.push(entry.control);
  if (entry.bates_start || entry.bates_end) {
    parts.push(`${entry.bates_start ?? "?"}-${entry.bates_end ?? entry.bates_start ?? "?"}`);
  }
  return parts.join(" ");
}

function prodPrefixInconsistency(groups: Map<string, BatesId[]>): ProdFinding | null {
  if (groups.size < 2) return null;
  const prefixes = [...groups.values()].map((list) => list[0]?.prefix ?? "").sort();
  return {
    code: "PROD-003",
    severity: "info",
    title: "Multiple Bates prefixes present",
    detail: `Distinct prefixes found: ${prefixes.join(", ")}. This may be legitimate (multiple custodians/volumes) — verify intentional.`,
  };
}

function prodPaddingInconsistency(groups: Map<string, BatesId[]>): ProdFinding | null {
  const offenders: string[] = [];
  for (const list of groups.values()) {
    const paddings = new Set(list.map((b) => b.padding));
    if (paddings.size > 1) {
      offenders.push(
        `${list[0]?.prefix ?? ""} (widths: ${[...paddings].sort((a, b) => a - b).join(", ")})`,
      );
    }
  }
  if (offenders.length === 0) return null;
  return {
    code: "PROD-004",
    severity: "warning",
    title: "Inconsistent Bates number padding within a prefix",
    detail: `Mixed zero-padding widths: ${offenders.join("; ")}.`,
  };
}

function prodDuplicates(bates: readonly BatesId[]): ProdFinding | null {
  const byKey = new Map<string, BatesId[]>();
  for (const b of bates) {
    const key = `${b.prefix.toUpperCase()}\0${b.number}`;
    const list = byKey.get(key);
    if (list) list.push(b);
    else byKey.set(key, [b]);
  }
  const dupes = [...byKey.values()].filter((list) => list.length > 1);
  if (dupes.length === 0) return null;
  dupes.sort((a, b) => (a[0]?.filename ?? "").localeCompare(b[0]?.filename ?? "", "en"));
  const detail = dupes
    .map(
      (list) => `${list[0]?.prefix}_${list[0]?.number}: ${list.map((b) => b.filename).join(", ")}`,
    )
    .join("; ");
  return {
    code: "PROD-002",
    severity: "warning",
    title: "Duplicate Bates numbers",
    detail: `Bates numbers assigned to more than one file: ${detail}.`,
  };
}

function prodSequenceGaps(gaps: GapRange[]): ProdFinding | null {
  if (gaps.length === 0) return null;
  const detail = gaps
    .slice()
    .sort((a, b) => (a.prefix !== b.prefix ? a.prefix.localeCompare(b.prefix, "en") : a.lo - b.lo))
    .map((g) => `${g.prefix}: ${formatGap(g)}`)
    .join("; ");
  return {
    code: "PROD-001",
    severity: "warning",
    title: "Gaps in the produced Bates sequence",
    detail: `Missing Bates numbers: ${detail}.`,
  };
}

function prodLogOverlapsProduced(
  logRanges: LogRange[],
  groups: Map<string, BatesId[]>,
): ProdFinding | null {
  const hits: string[] = [];
  for (const lr of logRanges) {
    const produced = groups.get(lr.prefix.toUpperCase()) ?? [];
    // Compare SPANS, not start numbers. A produced member can be a range
    // ("ACME_000100-000200.pdf"), and a withheld log range that lands on its
    // interior or end pages overlaps it just as much as one that lands on its
    // first page — testing `b.number` alone missed those outright and PROD-010
    // stayed silent on a genuine privilege waiver. `numericRangesOverlap` is
    // the same interval test `prodUnloggedGaps` and `prodLogOverlaps` use.
    const overlapping = produced.filter((b) =>
      numericRangesOverlap(b.number, b.end_number ?? b.number, lr.lo, lr.hi),
    );
    if (overlapping.length > 0) {
      hits.push(
        `${logEntryLabel(lr.entry)} overlaps produced ${overlapping.map((b) => b.filename).join(", ")}`,
      );
    }
  }
  if (hits.length === 0) return null;
  return {
    code: "PROD-010",
    severity: "warning",
    title: "Withheld Bates range overlaps produced Bates numbers",
    detail: hits.join("; "),
  };
}

function prodUnloggedGaps(gaps: GapRange[], logRanges: LogRange[]): ProdFinding | null {
  const uncovered: string[] = [];
  for (const gap of gaps) {
    const covered = logRanges.some(
      (lr) =>
        lr.prefix.toUpperCase() === gap.prefix.toUpperCase() &&
        numericRangesOverlap(gap.lo, gap.hi, lr.lo, lr.hi),
    );
    if (!covered) uncovered.push(`${gap.prefix}: ${formatGap(gap)}`);
  }
  if (uncovered.length === 0) return null;
  return {
    code: "PROD-011",
    severity: "info",
    title: "Produced-sequence gap missing or unlogged",
    detail: `Gaps not covered by any privilege-log entry: ${uncovered.join("; ")}.`,
  };
}

function prodLogOverlaps(logRanges: LogRange[]): ProdFinding | null {
  const hits: string[] = [];
  for (let i = 0; i < logRanges.length; i++) {
    for (let j = i + 1; j < logRanges.length; j++) {
      const a = logRanges[i];
      const b = logRanges[j];
      if (!a || !b) continue;
      // Case-insensitive, matching every other prefix comparison in this file:
      // two rows over the same range typed with inconsistent prefix casing
      // ("abc_..." vs "ABC_...") are still a duplicate/conflicting claim.
      if (a.prefix.toUpperCase() !== b.prefix.toUpperCase()) continue;
      if (numericRangesOverlap(a.lo, a.hi, b.lo, b.hi)) {
        hits.push(`${logEntryLabel(a.entry)} overlaps ${logEntryLabel(b.entry)}`);
      }
    }
  }
  if (hits.length === 0) return null;
  return {
    code: "PROD-012",
    severity: "warning",
    title: "Overlapping or duplicate privilege-log entries",
    detail: hits.join("; "),
  };
}

function prodMissingFrcp265Fields(entries: readonly PrivilegeLogEntry[]): ProdFinding | null {
  const offenders = entries.filter(
    (e) =>
      !e.privilege ||
      e.privilege.trim().length === 0 ||
      !e.description ||
      e.description.trim().length === 0,
  );
  if (offenders.length === 0) return null;
  return {
    code: "PROD-013",
    severity: "warning",
    title: "Privilege log rows missing FRCP 26(b)(5)(A) minimum fields",
    detail: `Rows missing a privilege assertion or description: ${offenders.map((e) => `row ${e.row_index}`).join(", ")}.`,
  };
}

/**
 * Reconcile a produced Bates set against a privilege log. Returns finding
 * descriptors sorted by code then detail; `[]` when the production is
 * clean. Each rule fires at most once, aggregating every instance into a
 * single finding's `detail`.
 */
export function reconcileProduction(args: {
  bates: readonly BatesId[];
  log: PrivilegeLog;
}): ProdFinding[] {
  const { bates, log } = args;
  const groups = groupByPrefix(bates);
  const gaps = findGaps(groups);
  const logRanges = log.entries.map(parseLogRange).filter((r): r is LogRange => r !== null);

  const findings: (ProdFinding | null)[] = [
    prodSequenceGaps(gaps),
    prodDuplicates(bates),
    prodPrefixInconsistency(groups),
    prodPaddingInconsistency(groups),
    prodLogOverlapsProduced(logRanges, groups),
    prodUnloggedGaps(gaps, logRanges),
    prodLogOverlaps(logRanges),
    prodMissingFrcp265Fields(log.entries),
  ];

  return findings
    .filter((f): f is ProdFinding => f !== null)
    .sort((a, b) =>
      a.code !== b.code
        ? a.code.localeCompare(b.code, "en")
        : a.detail.localeCompare(b.detail, "en"),
    );
}
