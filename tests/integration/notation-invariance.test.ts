/**
 * Notation invariance of the FINDINGS register.
 *
 * `register-format-invariance.test.ts` proves the critical-dates register
 * survives the character folds a PDF or Word export applies. This sibling makes
 * the same demand of every FINDING: a rule must read a clause the same whether
 * the drafter wrote "Section 3" or "§ 3", an em dash or a hyphen in a heading.
 *
 * The defect this exists to catch is the EMP-023 class — a recognizer that reads
 * the WORD "Section" but not the SYMBOL "§", so a compliant clause reads as
 * absent. A metamorphic sweep (rewrite the whole corpus and diff the findings)
 * found it living in SHARED machinery, not one rule: survival-section
 * incorporation (TEMP-006/007/012), the indemnity clause-boundary walk
 * (RISK-011), and the attachment list-entry separator (STRUCT-018). This guard
 * asserts the whole catalog is immune to those substitutions at once, so a
 * new rule cannot reintroduce the class.
 *
 * The month-abbreviation fold caught two more: STRUCT-002's formal execution
 * line ("this 2nd day of Feb., 2026") read only the full month, and the
 * amendment ratification recognizer's same-sentence span treated the period in
 * an abbreviated date ("dated Jun. 3, 2025") as a sentence boundary — which
 * broke the ratification and fired every absence check the amendment suppresses.
 *
 * The ISO-8601 fold ("September 15, 2028" → "2028-09-15") caught a third:
 * FIN-005's maturity-date branch read a date written with slashes
 * ("due and payable on 09/15/2028") but not the hyphenated ISO form a document
 * system exports, so a conventional note warned it stated no payment term.
 *
 * Meaning-preserving by construction: "§" is the typographic equivalent of the
 * word "Section" before a number, and an em dash and a hyphen are
 * interchangeable as a heading separator. Neither changes what any clause says,
 * so no finding may appear or disappear.
 *
 * KNOWN DEBT (Section → §): one specimen, work-for-hire, flips TEMP-006
 * "Survival clause present". Its survival clause — "On termination, Contractor
 * shall deliver all work in progress, and Sections 2, 3, 4, 5, 6, and 10
 * survive" — sits just past TEMP-006's 80-character termination→survive window,
 * and shortening "Sections" to "§§" pulls "survive" back inside it. That is a
 * window-length artifact of a length-bounded pattern, not a notation-recognition
 * gap; widening the window to admit it flips three unrelated specimens, so it is
 * recorded here rather than papered over.
 */
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";

import { describe, expect, it } from "vitest";

import { analyzeText } from "../../tools/cli/api.js";
import { loadAccuracyDeps } from "../../tools/accuracy/pipeline.js";
import { KNOWN_DEBT } from "./_known-debt.js";

const DIR = join(process.cwd(), "tests", "fixtures", "specimens");

/**
 * The full month name and the abbreviation-with-period a drafter writes for it —
 * "February" / "Feb.". May has no abbreviation, so it is absent and never
 * rewritten. The date extractor reads both forms (`extract/dates.ts` admits
 * every abbreviation with a trailing `\.?`), so a rule that reads only the full
 * name has fallen behind its own inputs.
 */
const MONTH_ABBR: ReadonlyArray<readonly [string, string]> = [
  ["January", "Jan."],
  ["February", "Feb."],
  ["March", "Mar."],
  ["April", "Apr."],
  ["June", "Jun."],
  ["July", "Jul."],
  ["August", "Aug."],
  ["September", "Sept."],
  ["October", "Oct."],
  ["November", "Nov."],
  ["December", "Dec."],
];
const abbreviateMonths = (t: string): string =>
  MONTH_ABBR.reduce((acc, [full, abbr]) => acc.replace(new RegExp(`\\b${full}\\b`, "g"), abbr), t);

/**
 * "Month D, YYYY" → ISO 8601 "YYYY-MM-DD": the same calendar date a document
 * system writes when it exports a date into a form field. The value is
 * unchanged, so no finding may move. This caught FIN-005's maturity-date branch
 * reading the slash form "09/15/2028" but not the hyphenated ISO form, warning
 * a conventional note that it stated no payment term.
 */
const MONTH_NUM: Readonly<Record<string, string>> = {
  January: "01",
  February: "02",
  March: "03",
  April: "04",
  May: "05",
  June: "06",
  July: "07",
  August: "08",
  September: "09",
  October: "10",
  November: "11",
  December: "12",
};
const isoDates = (t: string): string =>
  t.replace(
    /\b(January|February|March|April|May|June|July|August|September|October|November|December)\s+(\d{1,2})(?:st|nd|rd|th)?,\s+(\d{4})\b/g,
    (_m, mon: string, day: string, year: string) =>
      `${year}-${MONTH_NUM[mon]}-${day.padStart(2, "0")}`,
  );

/** Notational folds that must move no finding, with the floor each must reach. */
const FOLDS: Array<[string, (t: string) => string, number, readonly string[]]> = [
  [
    "Section N → § N",
    (t) => t.replace(/\bSections\s+(?=\d)/g, "§§ ").replace(/\bSection\s+(?=\d)/g, "§ "),
    150,
    KNOWN_DEBT["findings-section-symbol"].entries,
  ],
  ["em dash → hyphen", (t) => t.replace(/—/g, "-"), 80, []],
  ["full month → abbreviation", abbreviateMonths, 300, []],
  ["long-form date → ISO 8601", isoDates, 300, []],
  // The comma before a coordinating "and"/"or" — the serial comma and the
  // one before a second clause, both a matter of house style. It moved 10
  // specimens when first run: covenants filed inside a condition, a pronoun
  // or "that my Agent" not opening a clause, a subject read through a modal,
  // a listed agreement name split into "undefined terms", a two-term
  // definition lost.
  ["', and' → ' and'", (t) => t.replace(/,\s+(and|or)\s/g, " $1 "), 300, []],
  // Entity suffixes, with and without their periods. "L.L.C." moved three
  // specimens: a joint venture asked the venture it forms to sign (the
  // dotted suffix had hidden it), a franchise agreement's uncapped indemnity
  // went unreported because two parties' "limited liability company"
  // appositives read as "liability … limited", and "Section 5.4 of the
  // L.L.C. Agreement" read as an internal reference. "Inc" without its
  // period joined the label after it ("Inc Plan Year:").
  ["LLC → L.L.C.", (t) => t.replace(/\bLLC\b/g, "L.L.C."), 150, []],
  ["Inc. → Inc", (t) => t.replace(/\bInc\./g, "Inc"), 200, []],
  // The "hereinafter" definition forms. The bare one moved 31 specimens:
  // every party-role parenthetical in parties.ts admitted only an article,
  // so the roles vanished and the asymmetry checks went blind. The long form
  // also hid a defined instrument alias, an antecedent, and a payment term.
  [
    '(the "X") → (hereinafter referred to as the "X")',
    (t) => t.replace(/\(the "([A-Z][^"]{1,40})"\)/g, '(hereinafter referred to as the "$1")'),
    200,
    [],
  ],
  [
    '("X") → (hereinafter "X")',
    (t) => t.replace(/\("([A-Z][^"]{1,40})"\)/g, '(hereinafter "$1")'),
    150,
    [],
  ], // …and the two forms that no recognizer's copy of the list carried at all,
  // which moved 49 and 86 specimens. They now share DEFINITION_LEAD_WORD.
  [
    '("X") → (hereafter "X")',
    (t) => t.replace(/\("([A-Z][^"]{1,40})"\)/g, '(hereafter "$1")'),
    150,
    [],
  ],
  [
    '(the "X") → (referred to herein as the "X")',
    (t) => t.replace(/\(the "([A-Z][^"]{1,40})"\)/g, '(referred to herein as the "$1")'),
    200,
    [],
  ],
  // Single-quoted terms — the UK and Commonwealth convention — moved 105
  // specimens: the defining parentheticals in definitions.ts and the
  // instrument aliases in crossrefs.ts read double quotes only. And the
  // definition verbs other than "means" had six disagreeing copies.
  [
    "(the \"X\") → (the 'X')",
    (t) => t.replace(/\((the |hereinafter )?"([A-Z][^"]{1,40})"\)/g, "($1'$2')"),
    200,
    [],
  ],
  [
    '"X" means → "X" refers to',
    (t) => t.replace(/("[A-Z][^"]{1,40}") means\b/g, "$1 refers to"),
    80,
    [],
  ],
  [
    '"X" means → "X" is defined as',
    (t) => t.replace(/("[A-Z][^"]{1,40}") means\b/g, "$1 is defined as"),
    80,
    [],
  ],
  // The definitions section in single quotes, straight and curly, and every
  // quoted term in the document set that way. A straight apostrophe earlier in
  // the paragraph ("the Company's business. 'Good Reason' means") opened the
  // match and swallowed the real definition; the meaning-reference subject
  // read double quotes only; and 'You' and 'Your' became one term.
  [
    "\"X\" means → 'X' means",
    (t) => t.replace(/"([A-Z][^"]{1,40})"(?=\s+(?:means|shall mean|has the meaning))/g, "'$1'"),
    80,
    [],
  ],
  [
    '"X" means → ‘X’ means',
    (t) => t.replace(/"([A-Z][^"]{1,40})"(?=\s+(?:means|shall mean|has the meaning))/g, "‘$1’"),
    80,
    [],
  ],
  ["every \"X\" → 'X'", (t) => t.replace(/"([A-Z][^"\n]{1,40})"/g, "'$1'"), 250, []],
  // The English registration clause as the standard precedent writes it: no
  // comma before "incorporated", which REGISTERED_COMPANY_PARTY required, so a
  // mutual NDA whose parties name no role reported "No parties identified".
  [
    "', a company incorporated in' → ' incorporated and registered in'",
    (t) =>
      t.replace(
        /(LIMITED|Limited|PLC|LLP),? a company incorporated (and registered )?in/g,
        "$1 incorporated and registered in",
      ),
    1,
    [],
  ],
];

const findings = (r: Awaited<ReturnType<typeof analyzeText>>): string[] =>
  (r.run?.findings ?? []).map((f) => `${f.rule_id}|${f.title ?? ""}`).sort();

async function moved(
  mutate: (t: string) => string,
): Promise<{ broken: string[]; reached: number }> {
  const deps = await loadAccuracyDeps({});
  const opts = { deps } as const;
  const broken: string[] = [];
  let reached = 0;
  for (const name of readdirSync(DIR).filter((f) => f.endsWith(".txt"))) {
    const text = readFileSync(join(DIR, name), "utf8");
    const mutated = mutate(text);
    if (mutated === text) continue;
    reached++;
    const before = findings(await analyzeText(text, name, opts));
    const after = findings(await analyzeText(mutated, name, opts));
    const lost = before.filter((x) => !after.includes(x));
    const gained = after.filter((x) => !before.includes(x));
    if (lost.length || gained.length) {
      broken.push(`${name}: lost ${lost.join(";") || "-"} gained ${gained.join(";") || "-"}`);
    }
  }
  return { broken, reached };
}

describe("the findings register is notation-invariant", () => {
  it.each(FOLDS)(
    "survives %s",
    async (_label, mutate, floor, debt) => {
      const { broken, reached } = await moved(mutate);
      // A floor, so a fold cannot pass by reaching no specimen that writes the
      // notation it rewrites.
      expect(reached, "this fold reached no specimen").toBeGreaterThanOrEqual(floor);
      expect(broken).toEqual([...debt]);
    },
    600_000,
  );
});
