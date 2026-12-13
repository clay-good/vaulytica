/**
 * The same word, spelled the way the rest of the common-law world spells it.
 *
 * Session after session this repo has found that its recognizers were written
 * by someone reading an American document: "$50", "30 days", "5%". The
 * spelling of the WORDS is the same finding one layer further in. A licence
 * agreement drafted in London grants a licence, an Australian loan is repaid
 * in instalments, a Canadian policy names a compliance programme, and an
 * indemnity anywhere outside the United States covers the cost of the defence.
 * Each is the same clause a recognizer already knows; only the spelling moved.
 *
 * The metamorphic half found one on the corpus: a US Small Business
 * Administration loan whose "one hundred twenty (120) monthly INSTALMENTS"
 * made FIN-005 report that the loan states no payment term at all. One
 * specimen, because all 310 are hand-typed in American spelling — which is
 * exactly the thinness these probes exist to work around, and exactly why the
 * static half matters more here than usual. It found the other 143.
 *
 * The widening is a tolerance, not a change in what any rule MEANS: every
 * pattern still matches everything it matched before, so no rule version is
 * stamped and no fixture moved. See the same reasoning in
 * `apostrophe-tolerance` and `shall-will`.
 *
 * Deliberately NOT in the table:
 *
 *   - **judgment.** English courts spell a court's decision "judgment" too;
 *     "judgement" is the faculty of judgement, a different word.
 *   - **practice / licence as a VERB.** British English splits the noun from
 *     the verb (a solicitor holds a practising certificate and a licence to
 *     practise). Only the noun forms are widened, and "licensed", "licensee",
 *     "licensing" are spelled the same on both sides of the Atlantic.
 *   - **check.** A cheque is the payment instrument; a background check, a
 *     conflicts check and a check-in are not, and they are what the catalog
 *     actually reads.
 */
import { readFileSync, readdirSync } from "node:fs";
import { join, relative } from "node:path";
import { describe, expect, it } from "vitest";
import {
  declaredExceptions,
  maskEscapes,
  recognizerSources,
  sourceFiles,
  DOCUMENT_READING_ROOTS,
} from "./_recognizer-sources.js";
import { analyzeText } from "../../tools/cli/api.js";
import { loadAccuracyDeps } from "../../tools/accuracy/pipeline.js";

const DIR = join(process.cwd(), "tests", "fixtures", "specimens");
const SPECIMENS = readdirSync(DIR).filter((f) => f.endsWith(".txt"));

/**
 * The American spelling a recognizer must not read alone, and the pattern that
 * reads both. A source hit is forgiven when the tolerant form is already
 * present, which is what makes this a ratchet rather than a one-off sweep.
 */
const VARIANTS: [word: RegExp, tolerant: string][] = [
  // A stem is as often TRUNCATED as spelled out — `/authoriz/i`, `authoriz\\w+`,
  // `amortiz(?:ed|able)` — and the endings-only lookahead that seemed safe
  // walked straight past EMP-150, the one the corpus then caught.
  [
    /(?<![a-zA-Z])[a-z]{3,}iz(?![a-z])|(?<![a-zA-Z])[a-z]{3,}iz(?=e(?![a-z])|es(?![a-z])|ed(?![a-z])|ing|abl|ation)/,
    "i[sz]",
  ],
  [/(?<![a-zA-Z])(?:sub)?licens(?=es?(?![a-z])|[^a-z])|(?<![a-zA-Z])(?:sub)?licens$/i, "licen[cs]"],
  [/(?<![a-zA-Z])labor(?![a-zA-Z])/, "labou?r"],
  [/(?<![a-zA-Z])defense(?![a-zA-Z])/, "defen[cs]e"],
  [/(?<![a-zA-Z])offense(?![a-zA-Z])/, "offen[cs]e"],
  [/(?<![a-zA-Z])favor(?![a-zA-Z])/, "favou?r"],
  [/(?<![a-zA-Z])honor(?![a-zA-Z])/, "honou?r"],
  [/(?<![a-zA-Z])center(?![a-zA-Z])/, "cent(?:er|re)"],
  [/(?<![a-zA-Z])installments?(?![a-zA-Z])/, "instal?lment"],
  [/(?<![a-zA-Z])enrollment(?![a-zA-Z])/, "enrol?lment"],
  [/(?<![a-zA-Z])acknowledgment(?![a-zA-Z])/, "acknowledge?ment"],
  [/(?<![a-zA-Z])program(?![a-zA-Z])/, "programme?"],
  // Not a spelling but the same clause in the other drafting tradition: an
  // English contract owes "reasonable endeavours" where an American one owes
  // "reasonable efforts". Rewriting "efforts" as "endeavours" across the
  // corpus moved 34 specimens: OBLI-008 read "reasonable endeavours" as no
  // standard at all, and COMM-007 and MNA-058 reported the clause missing.
  [/(?<![a-zA-Z])efforts(?![a-zA-Z])/, "endeavou?rs"],
  // "wilful misconduct" is the English (and the Restatement's older) spelling.
  // Folding "willful" → "wilful" moved 19 specimens: RISK-006 counted one
  // fewer liability-cap carve-out on every one.
  [/(?<![a-zA-Z])willful(?:ly)?(?![a-zA-Z])/i, "wil{1,2}ful"],
];

/**
 * A hit that is NOT a spelling variant.
 *
 * The one kind there is: a US statute's PROPER NAME. California's Labor Code
 * is spelled "Labor Code" in London too — it is the name of a thing, not a
 * word the drafter chose a spelling for — so widening it to `labou?r` would
 * make the recognizer match a statute that does not exist.
 */
const NOT_A_VARIANT = declaredExceptions([
  {
    file: "src/engine/rules/v4/settlement/rules.ts",
    pattern: String.raw`\blabor\s+code`,
    why: "California Labor Code — a statute's proper name",
  },
]);

// `\bauthorize` has the letter "b" immediately in front of "authorize", so a
// lookbehind for a letter — written to keep "capsize" and "citizen" out —
// silently skips every anchored recognizer there is. That is the `\b§` defect
// of the last session in a new costume, and it is why `maskEscapes` exists.
describe("a word spelled the way the rest of the common law spells it", () => {
  it("no recognizer reads only the American spelling", () => {
    const files = [...DOCUMENT_READING_ROOTS.flatMap((r) => sourceFiles(join(process.cwd(), r)))];
    expect(files.length, "no sources found — the walk is broken").toBeGreaterThan(50);

    const blind: string[] = [];
    for (const file of files) {
      for (const { line, text } of recognizerSources(file)) {
        const masked = maskEscapes(text);
        for (const [word, tolerant] of VARIANTS) {
          if (!word.test(masked) || text.includes(tolerant)) continue;
          if (NOT_A_VARIANT.exempts(file, text)) continue;
          const key = `${relative(process.cwd(), file).replace(/\\/g, "/")}:${line}`;
          blind.push(`${key}  ${text.slice(0, 90)}`);
        }
      }
    }
    expect(blind).toEqual([]);

    // An exception that no longer fires is indistinguishable from a wrong one,
    // and a path-keyed set silently stops applying on Windows unless something
    // asserts it was USED. (`sourceFiles` returns POSIX separators for exactly
    // this reason; the relative path is normalized again here.)
    expect(
      NOT_A_VARIANT.unused(),
      "these NOT_A_VARIANT entries no longer fire — delete them",
    ).toEqual([]);
  });

  it("rewriting the corpus into Commonwealth spelling changes no finding", async () => {
    const deps = await loadAccuracyDeps({});
    // ALL-CAPS stays ALL-CAPS, Capitalised stays Capitalised.
    const carryCase = (src: string, out: string): string => {
      if (src === src.toUpperCase() && src !== src.toLowerCase()) return out.toUpperCase();
      if (src[0] === src[0]!.toUpperCase() && src[0] !== src[0]!.toLowerCase()) {
        return out[0]!.toUpperCase() + out.slice(1);
      }
      return out;
    };
    // Every rewriting carries case, ALL-CAPS included.
    //
    // The table used to spell each pair as `(D|d)efense` — a rewriting that
    // reaches the body of a document and stops at its headings. That is the
    // same blindness this file exists to hunt, wearing the guard's own
    // clothes: a title is written "TRADEMARK LICENSE AGREEMENT" and the title
    // is where routing is decided, so with ALL-CAPS left alone the relation
    // could not see a single one of the four playbook re-routes that were
    // live at the time.
    //
    // Case must be CARRIED, not flattened. A pass that wrote "2. licence
    // Grant." for "2. License Grant." stopped the heading looking like a
    // heading, unregistered the section, and drew a STRUCT-007 against a
    // reference to it — a defect manufactured by the probe, the same family
    // as the "capitalizeed" one above.
    const PAIRS: ReadonlyArray<readonly [RegExp, string]> = [
      [/\bdefense(s?)\b/gi, "defence$1"],
      [/\boffense(s?)\b/gi, "offence$1"],
      [/\blabor\b/gi, "labour"],
      [/\bfavor(s|ed|ing|able|ably)?\b/gi, "favour$1"],
      [/\bhonor(s|ed|ing|able)?\b/gi, "honour$1"],
      [/\binstallment(s?)\b/gi, "instalment$1"],
      [/\benrollment(s?)\b/gi, "enrolment$1"],
      [/\backnowledgment(s?)\b/gi, "acknowledgement$1"],
      // The NOUN. British English splits it from the verb — a solicitor holds
      // a licence and is licensed to practise — so only the noun forms move,
      // exactly as the static table above reads them.
      [/\blicense(s?)\b/gi, "licence$1"],
      [/\bcenter(s?)\b/gi, "centre$1"],
    ];
    const british = (s: string): string => {
      let out = s.replace(
        /\b(auth|recogn|organ|real|minim|maxim|util|analy|summar|penal|jeopard|character|special|prior|standard|harmon|amort|equal|final|formal|general|legal|local|normal|optim|public|stabil|subsid|capital|memor|author|itemi|notar|saniti|hospitali)iz(e|es|ed|ing|ation|ations|able)\b/gi,
        (m: string, stem: string, tail: string) =>
          carryCase(m, `${stem.toLowerCase()}is${tail.toLowerCase()}`),
      );
      for (const [re, rep] of PAIRS) {
        out = out.replace(re, (m: string, tail: string | undefined) =>
          carryCase(m, rep.replace("$1", tail ?? "")),
        );
      }
      return out;
    };

    const broken: string[] = [];
    let probed = 0;
    for (const name of SPECIMENS) {
      const text = readFileSync(join(DIR, name), "utf8");
      const mutated = british(text);
      if (mutated === text) continue;
      probed++;
      const before = await analyzeText(text, name, { deps });
      const after = await analyzeText(mutated, name, { deps });
      // Which playbook the document ROUTED to, checked before the findings.
      // A re-route is the worse failure and it hides behind the finding diff:
      // the report is not thin, it is about a different document. Four of
      // these were live — a trade mark licence read as a copyright licence, a
      // patent licence as a EULA, a EULA as a copyright licence, an HIPAA
      // notice acknowledgement as the notice itself — and every finding this
      // relation would have reported traced back to one of them, not to a
      // rule. They were invisible here because `british` did not turn a
      // license into a licence. `matcher.ts` now folds the spellings the way
      // it already folds apostrophes, hyphens and the attachment nouns.
      if (before.playbook_id !== after.playbook_id) {
        broken.push(`${name}: routed ${before.playbook_id} -> ${after.playbook_id}`);
      }
      const ids = (r: typeof before): string[] =>
        [...new Set(r.run.findings.map((f) => f.rule_id))].sort();
      const lost = ids(before).filter((id) => !ids(after).includes(id));
      const gained = ids(after).filter((id) => !ids(before).includes(id));
      if (lost.length || gained.length) {
        broken.push(`${name}: lost ${lost.join(",") || "-"} gained ${gained.join(",") || "-"}`);
      }
    }
    // The corpus is hand-typed in American spelling, so the reverse direction
    // has nothing to turn back and is not asserted. The floor is what keeps
    // this relation from passing on an empty sweep.
    expect(probed, "the corpus never carries an American-only spelling").toBeGreaterThanOrEqual(
      150,
    );
    expect(broken).toEqual([]);
  }, 300_000);
});
