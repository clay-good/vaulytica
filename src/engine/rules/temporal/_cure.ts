import { PERIOD_COUNT, countValue } from "../../../extract/counts.js";

/**
 * Shared cure-period matcher for the sibling rules TEMP-008 (presence) and
 * TEMP-009 (length). They must agree on what counts as a breach-cure period, so
 * both import this single regex rather than maintaining parallel copies that
 * drift.
 *
 * The trigger is anchored to a breach/default so an unrelated "sole remedy" or
 * "correct the invoice" is not read as a cure period. "cure" is drafted
 * interchangeably as "remedy" / "correct"; the informal "fix" is excluded. The
 * `\b` before the verb keeps "procure such breach-free …" from matching.
 *
 * The day count sits on EITHER side of the trigger:
 *   - trigger-first: "cure such breach within thirty (30) days"
 *   - count-first:   "thirty (30) days to cure the breach", "a 5-day cure period"
 * The count is parenthesized in the standard form ("thirty (30) days"), spelled
 * out with no numeral in plain-language drafting ("a thirty-day cure period"),
 * and hyphen-joined in the adjacent form ("5-day"); `PERIOD_COUNT` reads all
 * three.
 */
// "CORRECT" IS AN ORDINARY WORD AND "CURE" IS A TERM OF ART. The verbs share
// this trigger, but not the noun list: "cure the failure" and "remedy the
// failure" presuppose a breach, while "correct the failure" is what an
// ACCEPTANCE-TESTING clause says about a failure to meet acceptance criteria —
// "Licensor shall correct the failure within twenty (20) days and Licensee
// shall retest". A complete software licence reported a material-breach cure
// period of 20 days on that sentence, when its actual cure period is the 30
// days in its termination clause. The file already drew this line for "correct
// the invoice"; a test failure is the same shape one step further.
// English drafting names the window a "REMEDY period" ("the remedy period is
// thirty (30) days"); only "cure period" was read, so the same clause had no
// cure period, or borrowed a later one.
const CURE_TRIGGER =
  "(?:cure|remed(?:y|ies))\\s+(?:such\\s+|the\\s+|any\\s+|its\\s+)?(?:breach|default|failure|violation|non[-\\s]?performance)|correct\\s+(?:such\\s+|the\\s+|any\\s+|its\\s+)?(?:breach|default|violation|non[-\\s]?performance)|opportunity\\s+to\\s+(?:cure|remedy|correct)|(?:cure|remedy)\\s+period";
// The reversed (count-first) branch also accepts a bare "to cure / remedy /
// correct" with no explicit breach noun — "shall have 90 days to cure" — which
// the count-first drafting frequently leaves implicit.
const REVERSED_ANCHOR = `to\\s+(?:cure|remed(?:y|ies)|correct)\\b|${CURE_TRIGGER}`;
const DAYS = `(${PERIOD_COUNT})[-\\s](?:business\\s+|calendar\\s+|working\\s+)?days?`;

// In the count-first branch the count must sit CLOSE to the cure phrase
// ("30-day cure period", "30 days to cure", "30 days from notice to cure") — a
// wide gap would let it grab an unrelated leading count, e.g. read "60 days
// prior written notice and a 30-day cure period" as a 60-day cure period. A
// short window keeps it locked onto the adjacent count (the real 30).
/**
 * 🥇 THE COMMONEST CURE CLAUSE IN ENGLISH PUTS THE BREACH IN THE OTHER CLAUSE.
 *
 * "Either party may terminate if the other materially breaches this Agreement
 * and FAILS TO CURE WITHIN THIRTY (30) DAYS after written notice" — the breach
 * noun sits before the conjunction, so the forward branch (which wants the noun
 * after the cure verb) sees nothing, and the count comes after, so the
 * count-first branch sees nothing either. **24 of 322 corpus specimens state a
 * cure period this way and had none read**, which also kept TEMP-009's
 * unusual-length judgment off every one of them.
 *
 * `[^.]` keeps the span inside the sentence, so the "within" belongs to the
 * cure and not to a later clause.
 */
// The count carries a qualifier as often as not — "within ten (10) BUSINESS
// days", "within thirty (30) CALENDAR days" — and 41 corpus specimens write a
// deadline that way. The deadline itself reads "no later than" as readily as
// "within".
const FAILS_TO_CURE = `(?:fail(?:s|ed|ing)?\\s+to|does\\s+not|do\\s+not)\\s+(?:cure|remedy|correct)\\b[^.]{0,40}?\\b(?:within|not?\\s+later\\s+than)\\s+(${PERIOD_COUNT})[-\\s](?:business\\s+|calendar\\s+|working\\s+)?days?`;

export const CURE_PERIOD = new RegExp(
  `\\b(?:${CURE_TRIGGER})[\\s\\S]{0,80}?${DAYS}|${DAYS}\\b[\\s\\S]{0,20}?(?:${REVERSED_ANCHOR})|${FAILS_TO_CURE}`,
  "i",
);

/**
 * The cure period's unit as the document states it. "Does not remedy it within
 * twenty (20) business days" was reported as "Cure period: 20 days" — four
 * weeks of business days printed as under three calendar weeks.
 */
export function curePeriodUnit(m: RegExpMatchArray): string {
  const unit = /\b(business|working|calendar)\s+days?\b/i.exec(m[0])?.[1]?.toLowerCase();
  return unit ? `${unit} days` : "days";
}

/** The cure-period length in days from a `CURE_PERIOD` match (either branch). */
export function curePeriodDays(m: RegExpMatchArray): number {
  return countValue(m[1] ?? m[2] ?? m[3] ?? "");
}

/**
 * Is this length outside the customary 10–60 day band?
 *
 * TEMP-009's whole test, exported so TEMP-008 can defer to it on the same
 * predicate rather than on a second guess at it. Both rules read the same
 * match and print the same number, so where the length is unusual they said
 * one thing twice on one sentence — "Cure period: 90 days" directly above
 * "Cure period of 90 days is unusual". The sibling that carries the judgment
 * is the one worth the reader's attention, so the bare presence note stands
 * down there and keeps every length TEMP-009 says nothing about.
 */
export function isUnusualCurePeriod(days: number): boolean {
  return days < 10 || days > 60;
}
