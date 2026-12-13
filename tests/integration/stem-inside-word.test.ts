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
 * The same sweep over ALTERNATIONS of bare words found about a hundred more:
 * "cover" inside disCOVERy, "cure" inside seCURE and proCURE, "signed" inside
 * asSIGNED, "test" inside conTEST, "used" inside caUSED, "position" inside
 * dePOSITION, "title" inside enTITLEment. Every one now starts at a word
 * boundary. Where a compound IS the word — a note's "Noteholder", a sublease
 * estoppel's "Sublandlord", a minor's "grandparent" — the compound is named in
 * the pattern rather than admitted by accident.
 *
 * The check: for every recognizer that is a bare word stem, or an alternation
 * of them, no corpus word may contain a stem anywhere but at its start.
 */
import { readFileSync, readdirSync } from "node:fs";
import { join, relative } from "node:path";
import { describe, expect, it } from "vitest";
import { recognizerSources, sourceFiles } from "./_recognizer-sources.js";
import { buildContext } from "../../src/engine/_test-fixtures.js";
import type { Rule } from "../../src/engine/finding.js";
import { V3_RULES } from "../../src/engine/rules/v3/index.js";
import { V4_RULES } from "../../src/engine/rules/v4/index.js";
import { V5_RULES } from "../../src/engine/rules/v5/index.js";

const DIR = join(process.cwd(), "tests", "fixtures", "specimens");

/** `stem ⊂ word` pairs a recognizer may still match mid-word, with the reason. */
const DECLARED: ReadonlySet<string> = new Set([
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
        // One bare word, or an alternation of bare words: `/attorn/i`,
        // `/(holder|payee)/i`, `/cover|insure/i`.
        const m = /^\/\(?((?:[a-z]{4,}(?:\\w\*)?\|)*[a-z]{4,}(?:\\w\*)?)\)?\/[a-z]*$/i.exec(r.text);
        if (!m) continue;
        for (const alt of m[1]!.split("|")) {
          const stem = alt.replace("\\w*", "").toLowerCase();
          for (const w of words) if (w.indexOf(stem) > 0) found.add(`${stem} ⊂ ${w}`);
        }
      }
    }
    expect([...found].filter((k) => !DECLARED.has(k)).sort()).toEqual([]);
    // A declared pair that no longer occurs is stale: drop it.
    expect([...DECLARED].filter((k) => !found.has(k)).sort()).toEqual([]);
  });

  /**
   * The same promise for a pattern of ANY shape whose every alternative opens
   * on a letter — `/(regulation\s+z|tila|truth\s+in\s+lending)/i` — checked
   * by running it: none may start a match inside a word of the corpus. The
   * sweep that wrote this found 459 such patterns, among them "ucc" inside
   * sUCCessor (a UCC Article 9 disposition check every assignment satisfied),
   * "sar" inside necesSARy, "cip" inside prinCIPal, "ctr" inside eleCTRonic,
   * "mit" inside liMITed, "rsu" inside puRSUe and "at.will" inside "thAT WILL".
   */
  it("finds no letter-led pattern starting a match inside a word", () => {
    const corpus = readdirSync(DIR)
      .filter((f) => f.endsWith(".txt"))
      .map((f) => readFileSync(join(DIR, f), "utf8"))
      .join("\n");
    const offenders: string[] = [];
    for (const file of sourceFiles(join(process.cwd(), "src", "engine", "rules"))) {
      if (file.endsWith(".test.ts") || file.endsWith("cite-rules.ts")) continue;
      for (const r of recognizerSources(file)) {
        const lit = /^\/([\s\S]+)\/([a-z]*)$/.exec(r.text);
        if (!lit || lit[1]!.startsWith("\\b") || lit[1]!.startsWith("^") || !opensOnLetter(lit[1]!))
          continue;
        let re: RegExp;
        try {
          re = new RegExp(lit[1]!, lit[2]!.replace(/[gy]/g, "") + "g");
        } catch {
          continue;
        }
        for (const m of corpus.matchAll(re)) {
          if (m[0] && /[A-Za-z]/.test(corpus[m.index! - 1] ?? " ")) {
            offenders.push(`${relative(process.cwd(), file)}:${r.line}`);
            break;
          }
        }
      }
    }
    expect(offenders).toEqual([]);
  });
});

/** Split a pattern source into its top-level alternatives, or null if unbalanced. */
function alternatives(src: string): string[] | null {
  const out: string[] = [];
  let depth = 0;
  let cls = false;
  let start = 0;
  for (let i = 0; i < src.length; i++) {
    const c = src[i]!;
    if (c === "\\") {
      i++;
      continue;
    }
    if (cls) {
      if (c === "]") cls = false;
      continue;
    }
    if (c === "[") cls = true;
    else if (c === "(") depth++;
    else if (c === ")") depth--;
    else if (c === "|" && depth === 0) {
      out.push(src.slice(start, i));
      start = i + 1;
    }
    if (depth < 0) return null;
  }
  out.push(src.slice(start));
  return depth === 0 ? out : null;
}

/** Every alternative's first atom is a literal letter (through plain groups). */
function opensOnLetter(src: string): boolean {
  const alts = alternatives(src);
  if (!alts) return false;
  return alts.every((x) => {
    if (/^[A-Za-z]/.test(x)) return true;
    const g = /^\((?:\?:)?/.exec(x);
    if (!g || /^\(\?[=!<]/.test(x)) return false;
    let depth = 0;
    let cls = false;
    for (let i = 0; i < x.length; i++) {
      const c = x[i]!;
      if (c === "\\") {
        i++;
        continue;
      }
      if (cls) {
        if (c === "]") cls = false;
        continue;
      }
      if (c === "[") cls = true;
      else if (c === "(") depth++;
      else if (c === ")" && --depth === 0) {
        if (x[i + 1] === "?" || x[i + 1] === "*") return false;
        return opensOnLetter(x.slice(g[0].length, i));
      }
    }
    return false;
  });
}

describe("a keyword in the middle of an alternation starts at a word too", () => {
  const run = (id: string, text: string) => {
    const r = V3_RULES.find((x) => x.id === id);
    if (!r) throw new Error(`no rule ${id}`);
    const ctx = buildContext(["Addendum", text]);
    const pb = r.applies_to_playbooks?.[0];
    return r.check(pb ? { ...ctx, playbook: { id: pb, version: "1.0.0" } } : ctx);
  };

  it("ADDENDA-006 does not read SAST inside 'disaster'", () => {
    expect(run("ADDENDA-006", "Vendor shall maintain a disaster recovery plan.")).not.toBeNull();
    expect(run("ADDENDA-006", "Vendor shall run SAST scans on every release.")).toBeNull();
  });

  it("DPA-045 does not read 'termination' inside 'determination'", () => {
    expect(
      run("DPA-045", "Processor shall follow the Controller's determination of the purposes."),
    ).not.toBeNull();
    expect(
      run("DPA-045", "Upon termination, Processor shall delete all Personal Data."),
    ).toBeNull();
  });
});

describe("a short keyword ends where its word ends", () => {
  const run = (id: string, lines: [string, ...string[]]) => {
    const r = V4_RULES.find((x) => x.id === id);
    if (!r) throw new Error(`no rule ${id}`);
    const ctx = buildContext(lines);
    const pb = r.applies_to_playbooks?.[0];
    return r.check(pb ? { ...ctx, playbook: { id: pb, version: "1.0.0" } } : ctx);
  };

  it("EMP-021 does not read 'sec' at the start of 'Section'", () => {
    const head = "Separation Agreement and General Release";
    expect(
      run("EMP-021", [
        head,
        "Employer may withhold the payment under Section 4 of this Agreement.",
      ]),
    ).not.toBeNull();
    expect(
      run("EMP-021", [
        head,
        "Nothing in this Agreement prevents Employee from reporting to the SEC.",
      ]),
    ).toBeNull();
  });

  it("SET-016 does not read 'mark' at the start of 'market'", () => {
    const head = "Cease and Desist Letter";
    expect(
      run("SET-016", [head, "You are selling a competing product in our market and must stop."]),
    ).not.toBeNull();
    expect(run("SET-016", [head, "You are using our client's mark and must stop."])).toBeNull();
  });
});

describe("a keyword that is also a common word is read as the noun", () => {
  const run = (rules: readonly Rule[], id: string, lines: [string, ...string[]]) => {
    const r = rules.find((x) => x.id === id);
    if (!r) throw new Error(`no rule ${id}`);
    const ctx = buildContext(lines);
    const pb = r.applies_to_playbooks?.[0];
    return r.check(pb ? { ...ctx, playbook: { id: pb, version: "1.0.0" } } : ctx);
  };
  const TRUST = "Revocable Living Trust Agreement";

  it("EST-015 is not satisfied by the verb 'will'", () => {
    expect(
      run(V4_RULES, "EST-015", [TRUST, "The Trustee will distribute the income quarterly."]),
    ).not.toBeNull();
  });

  it("EST-015 reads the settlor's will, and property received by will", () => {
    expect(
      run(V4_RULES, "EST-015", [TRUST, "The Settlor's will leaves the residue to this Trust."]),
    ).toBeNull();
    expect(
      run(V4_RULES, "EST-015", [TRUST, "The Settlor may add property to the Trust by will."]),
    ).toBeNull();
  });

  it("DPA-038 reads 'Annex I', not 'Annex Information'", () => {
    const head = "Data Processing Addendum";
    expect(
      run(V3_RULES, "DPA-038", [head, "The Annex Information Security Measures apply."]),
    ).not.toBeNull();
    expect(
      run(V3_RULES, "DPA-038", [head, "Annex I describes the processing operations."]),
    ).toBeNull();
  });

  it("EST-008 does not read a witness from 'IN WITNESS WHEREOF'", () => {
    const head = "Last Will and Testament";
    expect(
      run(V4_RULES, "EST-008", [
        head,
        "IN WITNESS WHEREOF, I have set my hand to this instrument.",
      ]),
    ).not.toBeNull();
    expect(
      run(V4_RULES, "EST-008", [head, "Signed in the presence of the undersigned witnesses."]),
    ).toBeNull();
  });

  it("SET-124 does not read 'count' at the start of 'counterparts'", () => {
    const head = "Demand for Arbitration";
    expect(
      run(V5_RULES, "SET-124", [head, "This Demand may be executed in counterparts."]),
    ).not.toBeNull();
    expect(
      run(V5_RULES, "SET-124", [head, "Claimant asserts two counts against Respondent."]),
    ).toBeNull();
  });
});
