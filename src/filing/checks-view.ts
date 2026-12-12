/**
 * The tab's "Court filing rules" block (add-filing-format-lint), computed in the
 * lazy pipeline chunk like the privacy pack's regime coverage, so the eager UI
 * bundle carries only the renderer. A render-side projection of the run, outside
 * `result_hash`.
 */

import type { BriefKind } from "./run-options.js";

/**
 * What the complete state shows about the chosen court: already worded, so the
 * eager renderer in `states.ts` only escapes and lays it out.
 */
export type FilingChecksView = {
  heading: string;
  note: string;
  /** One line per FILE result, "<title> (<rule id>)", in rule order. */
  items: readonly string[];
};

/**
 * Shows the FILE-### results when the pack fired — every one, including the
 * "found" / "within the limit" infos the results page folds away, since those
 * are the answer a filer chose a court to get. When a court was chosen but the
 * document did not match a filing playbook, says the checks did not run: the
 * tab's counterpart of the CLI's `--court … the format checks did NOT run`
 * warning. No court chosen, no block.
 */
export function filingChecksView(
  run: {
    playbook_id: string;
    filing_profile?: { court_name: string; brief_kind: BriefKind };
    findings: ReadonlyArray<{ rule_id: string; title: string }>;
  },
  chosen: { profile: { court_name: string } } | undefined,
): FilingChecksView | undefined {
  if (run.filing_profile) {
    return {
      heading: `Court filing rules — ${run.filing_profile.court_name} (${run.filing_profile.brief_kind} brief), chosen by you`,
      note: "Length and required blocks against the court's cited limits, by this tool's measure. Confirm the limits against the court's current rules before you file.",
      items: run.findings
        .filter((f) => f.rule_id.startsWith("FILE-"))
        .map((f) => ({ id: f.rule_id, line: `${f.title} (${f.rule_id})` }))
        .sort((a, b) => a.id.localeCompare(b.id, "en"))
        .map((f) => f.line),
    };
  }
  if (!chosen) return undefined;
  return {
    heading: "Court filing rules — not checked",
    note: `You chose ${chosen.profile.court_name}, but this document was read as "${run.playbook_id}", not a brief, so the court's format checks did not run.`,
    items: [],
  };
}
