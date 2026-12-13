/**
 * A bare stem must not be satisfied by a word that merely CONTAINS it.
 *
 * RE-106 asked a sublease for attornment with `/attorn/i`, and every sublease
 * indemnity says "reasonable ATTORNeys' fees", so no sublease was ever told it
 * had no attornment clause. A sweep of every bare-stem recognizer under
 * `src/engine/rules` against the words of the specimen corpus found the same
 * shape twenty more times, each one a presence check that an unrelated word
 * could satisfy: "venue" inside reVENUE and aVENUE (PLDG-003), "jury" inside
 * inJURY (PLDG-008), "date" inside upDATE and liquiDATEd (DISC-027, HC-018,
 * INS-024), "reserve" inside pRESERVE (GOV-125), "terminat" inside
 * deTERMINATion (RE-117, HC-107, HC-126, BNK-131, IPL-018, CON-007), "draw"
 * inside withDRAW (EMP-113), "repay" inside pREPAYment (EMP-121), "train"
 * inside consTRAINt (POL-118), "vest" inside inVESTor (EQT-117, EMP-012,
 * EQT-030, EQT-037), "mediation" inside reMEDIATION (RE-039), "deposit"
 * inside DEPOSITion (RE-010). None moved a specimen — each document that has
 * the unrelated word also has the real one — which is exactly why only a
 * static check can hold the line.
 *
 * The check: for every recognizer that is a single bare word stem, no corpus
 * word may contain that stem anywhere but at its start. What remains is
 * declared below, and each is the same word with a prefix, not another word.
 */
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { recognizerSources, sourceFiles } from "./_recognizer-sources.js";

const DIR = join(process.cwd(), "tests", "fixtures", "specimens");

/** `stem ⊂ word` pairs that are the same word family behind a prefix. */
const DECLARED: ReadonlySet<string> = new Set([
  // un- / non- / re- / sub- / home- / land- / double- compounds of the word itself.
  "audit ⊂ unaudited",
  "contractor ⊂ subcontractor",
  "contractor ⊂ subcontractors",
  "credential ⊂ recredentialed",
  "disclos ⊂ nondisclosure",
  "disclos ⊂ redisclose",
  "disclos ⊂ redisclosed",
  "disclos ⊂ undisclosed",
  "exclusiv ⊂ nonexclusive",
  "exercis ⊂ unexercised",
  "name ⊂ rename",
  "name ⊂ username",
  "object ⊂ unobjectionable",
  "owner ⊂ homeowner",
  "owner ⊂ homeowners",
  "owner ⊂ landowner",
  "prorat ⊂ reprorated",
  "record ⊂ unrecorded",
  "substantiat ⊂ unsubstantiated",
  "verif ⊂ doubleverify",
  "verif ⊂ unverified",
  // `cite-rules.ts` tests "crim" against a parsed RULE citation ("Fed. R.
  // Crim. P. 32"), never against prose, so "discrimination" cannot reach it.
  "crim ⊂ discriminate",
  "crim ⊂ discrimination",
  "crim ⊂ discriminatory",
  "crim ⊂ indiscriminate",
]);

describe("a bare stem is not satisfied by a word that contains it", () => {
  it("finds no stem inside an unrelated corpus word", () => {
    const words = new Set(
      readdirSync(DIR)
        .filter((f) => f.endsWith(".txt"))
        .flatMap(
          (f) =>
            readFileSync(join(DIR, f), "utf8")
              .toLowerCase()
              .match(/[a-z]+/g) ?? [],
        ),
    );
    const found = new Set<string>();
    for (const file of sourceFiles(join(process.cwd(), "src", "engine", "rules"))) {
      if (file.endsWith(".test.ts")) continue;
      for (const r of recognizerSources(file)) {
        const m = /^\/\(?([a-z]{4,})(?:\\w\*)?\)?\/[a-z]*$/i.exec(r.text);
        if (!m) continue;
        const stem = m[1]!.toLowerCase();
        for (const w of words) if (w.indexOf(stem) > 0) found.add(`${stem} ⊂ ${w}`);
      }
    }
    expect([...found].filter((k) => !DECLARED.has(k)).sort()).toEqual([]);
    // A declared pair that no longer occurs is stale: drop it.
    expect([...DECLARED].filter((k) => !found.has(k)).sort()).toEqual([]);
  });
});
