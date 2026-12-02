/**
 * The abbreviation list a sentence window steps over is one list.
 *
 * `src/extract/walk.ts` owns `ABBREV_BEFORE_NUMBER` — the abbreviations
 * ("No", "Sec", "Art", the months …) whose trailing period precedes a number
 * rather than ending a sentence, so a `[^.]`-style window may step over it.
 * `SENTENCE_END` and `src/extract/obligations.ts` read that constant; but about
 * forty sentence windows across the rule engine inline the identical list
 * literally — `(?:No|Nos|Art|…|Dec)` — inside a lookbehind.
 *
 * Those inline copies are a drift surface: add "pp" or "U.S." to the canonical
 * list and the inline windows keep the old one, or extend one window's copy and
 * leave the constant behind, and two readers of the same document would then
 * disagree about where a sentence ends. This guard holds every inline copy equal
 * to the canonical list, so the set can only grow in one place.
 *
 * It accepts the inlining rather than forbidding it: consolidating the ~45 sites
 * onto `${ABBREV_BEFORE_NUMBER}` is a worthwhile follow-up (one file,
 * `obligations.ts`, already imports the constant), but it is a broad,
 * behavior-preserving edit; this guard secures the invariant that matters —
 * no drift — without it.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

import { ABBREV_BEFORE_NUMBER } from "../../src/extract/walk.js";
import { DOCUMENT_READING_ROOTS, sourceFiles } from "./_recognizer-sources.js";

/**
 * An inline copy of the list: the alternation between `(?:` and `)` that opens
 * with the canonical "No|Nos" and closes with "Dec". The list carries no
 * backslashes, so this matches whether the surrounding literal is `String.raw`
 * (single backslash) or a `new RegExp` template (doubled), and `[^)]` keeps the
 * capture inside one group.
 */
const INLINE_LIST = /\(\?:(No\|Nos\|[^)]*\|Dec)\)/g;

describe("the abbreviation-before-a-number list does not drift", () => {
  it("every inline copy equals the canonical ABBREV_BEFORE_NUMBER", () => {
    const files = DOCUMENT_READING_ROOTS.flatMap((root) => sourceFiles(join(process.cwd(), root)));
    const wrong: string[] = [];
    let copies = 0;
    for (const file of files) {
      const text = readFileSync(file, "utf8");
      for (const m of text.matchAll(INLINE_LIST)) {
        copies++;
        if (m[1] !== ABBREV_BEFORE_NUMBER) {
          const rel = file.slice(file.indexOf("src/"));
          wrong.push(`${rel}: ${m[1]}`);
        }
      }
    }
    // Non-vacuity: the sweep must actually find the inline copies it guards, so
    // a refactor that moves them onto the constant lowers this floor on purpose.
    expect(copies, "found no inline copy — the matcher or the roots are broken").toBeGreaterThan(
      40,
    );
    expect(
      wrong,
      `an inline abbreviation list drifted from ABBREV_BEFORE_NUMBER (src/extract/walk.ts):\n  ${wrong.join("\n  ")}`,
    ).toEqual([]);
  });
});
