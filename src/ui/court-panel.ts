/**
 * Court-profile picker (add-filing-format-lint): the tab's counterpart of the
 * CLI's `--court` and `--reply`. Choosing a court holds the next brief to that
 * court's word and page limits and required filing blocks (the FILE-### pack);
 * nothing is chosen by default, because a brief does not reliably say which
 * court's rules it was written to. The pack runs only when the document matched
 * a filing playbook — any other document is unchanged, as on the CLI.
 *
 * The markup is static in `site/index.html` (so the eager bundle, which sits at
 * its first-paint budget, carries only these listeners); `court-panel.test.ts`
 * pins its options against the real profile registry. The profile itself is
 * resolved in the lazy pipeline chunk (`getCourtProfile`).
 */

import type { BriefKind } from "../filing/run-options.js";

/** The asserted court, or `undefined` for none (pack dormant). */
export type CourtAssertion = { id: string; brief_kind: BriefKind } | undefined;

export function bindCourtPanel(
  container: HTMLElement,
  opts: { onChange: (court: CourtAssertion) => void },
): void {
  const select = container.querySelector<HTMLSelectElement>('[data-role="court-profile"]');
  const reply = container.querySelector<HTMLInputElement>('[data-role="court-reply"]');
  if (!select || !reply) return;
  const notify = (e: Event): void => {
    e.stopPropagation();
    opts.onChange(
      select.value
        ? { id: select.value, brief_kind: reply.checked ? "reply" : "principal" }
        : undefined,
    );
  };
  for (const el of [select, reply]) {
    el.addEventListener("click", (e) => e.stopPropagation());
    el.addEventListener("change", notify);
  }
}
