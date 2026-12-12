/**
 * Deadline-profile picker (add-deadline-computation): the tab's counterpart of
 * the CLI's `--deadline-profile` and `--service-method`. Choosing a rule
 * resolves the critical-dates register's court-day and business-day offsets
 * under it (FRCP 6 / CCP 12); nothing is chosen by default, because a document
 * does not say which court's counting rule will govern it. It moves only the
 * register and its own `critical_dates_hash`, never `result_hash`.
 *
 * The markup is static in `site/index.html`, like the court picker, so the
 * eager bundle carries only these listeners; `deadline-panel.test.ts` pins its
 * options against the profile registry and the service methods. The profile
 * resolves in the lazy pipeline chunk (`getDeadlineProfile`).
 */

import type { ServiceMethod } from "../deadlines/profile.js";

/** The chosen rule, or `undefined` for none (offsets stay "verify manually"). */
export type DeadlineAssertion = { id: string; service_method?: ServiceMethod } | undefined;

export function bindDeadlinePanel(
  container: HTMLElement,
  opts: { onChange: (deadline: DeadlineAssertion) => void },
): void {
  const profile = container.querySelector<HTMLSelectElement>('[data-role="deadline-profile"]');
  const service = container.querySelector<HTMLSelectElement>('[data-role="deadline-service"]');
  if (!profile || !service) return;
  const notify = (e: Event): void => {
    e.stopPropagation();
    opts.onChange(
      profile.value
        ? {
            id: profile.value,
            ...(service.value ? { service_method: service.value as ServiceMethod } : {}),
          }
        : undefined,
    );
  };
  for (const el of [profile, service]) {
    el.addEventListener("click", (e) => e.stopPropagation());
    el.addEventListener("change", notify);
  }
}
