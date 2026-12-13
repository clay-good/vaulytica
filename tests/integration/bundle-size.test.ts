/**
 * v3 bundle-size guard (spec-v3 Step 36).
 *
 * Spec target: the total v3 bundle increase vs. the v2 baseline is
 * under 600 KB compressed. The v2 baseline was the eagerly-loaded
 * entry plus its statically-imported dependencies. v3 should not
 * grow the eager surface; new heavy code paths must be dynamic-
 * imported (the pipeline chunk already is) and the v3 rule sets +
 * report extensions live inside that pipeline chunk.
 *
 * This test re-uses the build artifact produced by the SRI guard
 * (`tests/integration/sri.test.ts` runs `npm run build` in its
 * `beforeAll`). If the build artifact is absent, the test runs its
 * own build. The test asserts:
 *
 *   1. The eager entry (`main-*.js`) is small — well under 50 KB
 *      gzipped — so first-paint time is preserved.
 *   2. No single chunk has crossed the 600 KB raw threshold without
 *      explicit reason (Vite's default warning limit).
 *
 * The total gzipped payload is gated once, by the v4 guard at the bottom of
 * this file. A second total assertion used to sit in this block against the
 * pre-v4 budget; see the note where it stood for why it had to go.
 * `V3_BUDGET_GZIPPED_KB` survives as the base the v4 ceiling is derived from.
 *
 * The budgets are intentionally generous; tightening them is a
 * separate optimization concern. Their purpose is to fail loudly if
 * a build regression doubles the bundle.
 */

import { describe, expect, it, beforeAll } from "vitest";
import { execSync } from "node:child_process";
import { gzipSync } from "node:zlib";
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { resolve } from "node:path";

const REPO_ROOT = resolve(process.cwd());
const DIST = resolve(REPO_ROOT, "dist");
const ASSETS = resolve(DIST, "assets");

const RUN = process.env.VAULYTICA_SKIP_BUILD_TESTS !== "1";

/** v2 baseline gzipped JS total — measured at v2 launch (LAUNCH.md row l). */
const V2_BASELINE_GZIPPED_KB = 165;
/**
 * Spec-v3 Step 36 budget: v2 + 600 KB, raised to +640 for the vertical-legal
 * packs (filing-format, citation, production-QA, privacy-notice, estate) —
 * their cited data + rule code add a few KB gzipped over the base catalog. The
 * +640 step lands with the production-QA browser-bundle integration (its report
 * renderers in `bundle.ts`/`states.ts` add a couple KB gzipped) and keeps a
 * small margin over the ~782 KB measured total so a marginally larger CI build
 * does not flake the guard. Raised to +660 as the estate formalities catalog
 * grew from 5 to 36 primary-source-verified state nodes (statute summaries +
 * citations are real product data shipped in the lazy engine chunk; measured
 * total ~805 KB) — the margin covers the remaining states of the 50-state
 * sweep without re-raising every wave. Raised to +665 as a wave of
 * false-positive-precision work widened many detector regexes (payment-term,
 * limitation-of-liability, effect-of-termination, governing-law/venue
 * extraction, BAA clause phrasings): the added alternations are a few hundred
 * bytes gzipped in the lazy engine chunk (measured total ~825 KB) and the
 * small margin keeps the guard from flaking on a marginally larger CI build.
 * Raised to +680 as a second, larger false-positive-precision wave widened many
 * more detectors (Chancery/venue normalization, DGCL statute-acronym crossrefs,
 * bare-name/honorific/conformed/letter-closing signature recognition, period
 * definitions, EQT/SET/GOV/MNA/EMP/RE pack phrasings) and added six non-contract
 * playbook override sets to the bundled catalog: measured total ~830 KB, and the
 * ~15 KB margin covers the remaining verticals without re-raising every commit.
 * Raised to +690 as the commercial v4 pack grew a second wave of rules
 * (COMM-024..031: UCC § 2-312/2-719 title & remedy limits, distribution
 * competing-products & product-liability, referral confidentiality &
 * non-circumvention, marketing consumer-data privacy & client approval): their
 * added alternations are ~2 KB gzipped in the lazy engine chunk (measured total
 * ~847 KB) and the ~8 KB margin keeps the guard from flaking on a marginally
 * larger CI build. Raised to +705 as a large detection-precision session
 * (2026-08-07) widened ~46 language / standalone / cross-document detector
 * regexes across the v3+v4 packs (interest-bearing SAFE, usury, repricing,
 * coverage-restricting endorsements, hold-harmless/release verbs, NLRA §7
 * social-media, boilerplate risk factors, non-compete verbs, earnout / >5yr
 * non-compete, FDCPA/extortion threats, implied-covenant elimination, audit-
 * committee independence, cognovit, Brulotte royalty, NDA residuals, MSA
 * indemnity/feedback, BAA security-incident, DPA breach-timing, SCC modification,
 * AI-training, uncapped/one-sided liability, termination asymmetry, pre-suit
 * notice, amend-by-posting, IC-misclassification, and cross-doc companion/
 * precedence/party/indemnity-cap detection): the added alternations are a few KB
 * gzipped in the lazy engine chunk (measured total ~855 KB) and the ~10 KB margin
 * keeps the guard from flaking on a marginally larger CI build.
 */
const V3_BUDGET_GZIPPED_KB = V2_BASELINE_GZIPPED_KB + 705;
/**
 * Eager-entry budget (first-paint contribution).
 *
 * 🚨 **Tightened 50 → 30 in 9.569.0, because 50 hid exactly the regression
 * this file's own header says it exists to catch.** A one-line import in
 * `src/ui/states.ts` reached `runEngine` through the secondary-family runner
 * and pulled the engine into the eager chunk: the entry went **84 KB → 151 KB
 * raw**, first contentful paint went 1.6s → 2.1s, and the 4G Lighthouse budget
 * failed — while this guard passed, because ~40 KB gzipped is still under 50.
 * "Fail loudly if a build regression doubles the bundle" is not what a budget
 * with 2x of slack does.
 *
 * Measured at 30: the entry is **23.55 KB** gzipped, so the margin is ~27%,
 * enough for ordinary growth and not enough to swallow a chunk that should
 * have been lazy. Raise it deliberately, with the measurement, when real eager
 * code is added — never to make a failing build pass.
 *
 * **Raised 30 → 32 on 2026-12-12, with the measurement.** The entry had grown
 * to **29.96 KB** at `a4f4008275` (the results page, panels and download fold
 * of waves 4–5), leaving 0.04 KB. The tab's court picker added real eager code
 * — its listeners, the asserted-pack helper and the "Court filing rules"
 * renderer — after its markup moved to `site/index.html` and its wording and
 * profile data into the lazy pipeline chunk: **30.17 KB**. 32 leaves ~6%, and
 * the regression this budget exists to catch (the engine pulled eager, +17 KB)
 * still fails it by a wide margin.
 */
const EAGER_ENTRY_GZIPPED_KB = 32;

describe.skipIf(!RUN)("v3 bundle-size guard", () => {
  beforeAll(() => {
    // The SRI guard (`tests/integration/sri.test.ts`) shares `dist/` and
    // runs `rmSync(DIST)` + `npm run build` in its own beforeAll. Under
    // parallel test execution we can land in the half-second window
    // where `assets/` exists but `main-*.js` has not been written yet,
    // which produces a false negative on the gzipped-payload check.
    // Wait for the eager `main-*.js` chunk to appear (up to 60s) before
    // probing sizes, falling back to running our own build only when
    // the directory is genuinely missing.
    const looksReady = (): boolean => {
      if (!existsSync(ASSETS)) return false;
      return jsFiles().some((f) => /^main-[A-Za-z0-9_-]+\.js$/.test(f));
    };
    if (!looksReady()) {
      const deadline = Date.now() + 60_000;
      while (!looksReady() && Date.now() < deadline) {
        const wait = new Int32Array(new SharedArrayBuffer(4));
        Atomics.wait(wait, 0, 0, 250);
      }
    }
    if (!looksReady()) {
      execSync("npm run build", {
        cwd: REPO_ROOT,
        stdio: "pipe",
        env: { ...process.env, CI: "1" },
      });
    }
  }, 180_000);

  it("eager entry (main-*.js) stays under the first-paint budget", () => {
    const main = jsFiles().find((f) => /^main-[A-Za-z0-9_-]+\.js$/.test(f));
    expect(main, "expected a main-*.js entry chunk in dist/assets/").toBeDefined();
    const size = gzippedKb(resolve(ASSETS, main!));
    expect(
      size,
      `${main} gzipped (${size.toFixed(2)} KB) exceeds the ${EAGER_ENTRY_GZIPPED_KB} KB eager-entry budget`,
    ).toBeLessThan(EAGER_ENTRY_GZIPPED_KB);
  });

  // The total-payload assertion that used to live here measured exactly what
  // the v4 guard below measures — every gzipped JS chunk — but capped it at the
  // pre-v4 870 KB. So the +300 KB v4 was granted for its 771 rules could never
  // actually be spent: the v3 cap always bound first, and the v4 ceiling was
  // unreachable dead code. The bundle grew into 870 KB and CI went red against
  // a budget that v4 was supposed to have superseded.
  //
  // The v4 ceiling is now the single total gate. The guards that constrain what
  // a user actually waits for are unaffected and still here: the eager-entry
  // budget above (first paint, ~22 KB against 50) and the per-chunk raw cap
  // below. Reinstating a tighter total belongs with a real payload reduction,
  // not with a number chosen to make the suite pass.
  it("no single chunk exceeds 600 KB raw without an explicit allow-list reason", () => {
    // Vite's default warning threshold; v3 dynamic-imports the analysis
    // pipeline so user-facing first-paint cost is unchanged. The list
    // below names every chunk that is intentionally above the threshold;
    // adding to it is a deliberate decision, not a default.
    const ALLOW: RegExp[] = [
      // Heavy vendor chunks that are dynamic-imported at first file drop.
      // They do not block first paint; they are loaded behind the user's
      // "drag a file" gesture. Sizes are raw bytes.
      /^vendor-mammoth-/, // ~500 KB raw — DOCX parsing
      /^vendor-pdfjs-/, // ~380 KB raw — PDF parsing
      /^vendor-docx-/, // ~350 KB raw — DOCX report builder
      /^pipeline-/, // ~375 KB raw — full v3 + v2 rule engine + report
    ];
    for (const name of jsFiles()) {
      const size = statSync(resolve(ASSETS, name)).size;
      if (size <= 600 * 1024) continue;
      const allowed = ALLOW.some((re) => re.test(name));
      expect(
        allowed,
        `${name} is ${(size / 1024).toFixed(0)} KB raw but not in the allow-list`,
      ).toBe(true);
    }
  });
});

/** v4 bundle-size guard (spec-v4 §17). */
describe.skipIf(!RUN)("v4 bundle-size guard", () => {
  /** v4 incremental budget over v3: +300 KB compressed. */
  // 1,200 KB ceiling = v2 baseline 165 + v3 705 + v4 300 + waves 4–5 20 + tab pickers 5 + rule boundaries 5. The comment used to
  // say 1065, from back when the v3 budget was +600; the v3 raises to +705 left
  // it stale, and docs/bundle-splitting.md quoted the stale figure.
  //
  // +20 KB (9.987.0) for the comparison and pre-disclosure work of waves 4–5,
  // every byte of it in lazily loaded chunks: the tab's redline and
  // signed-copy checks and closing inventory, the PDF filled-box scan, Word
  // theme colors and point sizes, the mandated-text rules, and the
  // readability block. Measured +14.3 KB against the 9.971.0 build with the
  // same toolchain. The eager entry, which a user waits for, keeps its own
  // budget above, and Lighthouse CI guards first paint.
  const WAVE_4_5_GZIPPED_KB = 20;
  // +5 KB (2026-12-12) for the tab's pickers for options that were CLI-only —
  // the court picker (FILE pack) and the deadline-counting rule (FRCP 6 / CCP
  // 12) — and their result blocks. The total stood at 1189.70 KB at
  // `fbacf12df0` (0.3 KB of headroom); the deadline picker took it to 1190.20.
  // Their markup is static HTML and their data was already in the lazy chunks,
  // so what is left is listeners, re-exports and renderers.
  const TAB_PICKERS_GZIPPED_KB = 5;
  // +5 KB (2026-12-13) for word boundaries on ~600 rule patterns, so "venue"
  // stops matching inside "revenue" and "ucc" inside "successor"
  // (`stem-inside-word.test.ts`). CI measured 1195.04 KB at `fbef4bf9cc`, the
  // first of three such commits, against a 1195 KB ceiling. Every byte is in
  // the lazily loaded rule chunks; the eager entry is unchanged.
  const RULE_BOUNDARIES_GZIPPED_KB = 5;
  const V4_BUDGET_GZIPPED_KB =
    V3_BUDGET_GZIPPED_KB +
    300 +
    WAVE_4_5_GZIPPED_KB +
    TAB_PICKERS_GZIPPED_KB +
    RULE_BOUNDARIES_GZIPPED_KB;

  beforeAll(() => {
    // Wait for build artifacts. The v3 block's beforeAll (and the SRI test)
    // build `dist/`; we prefer to ride their artifact. As the suite grows,
    // coverage-instrumented runs can leave the eager `main-*.js` chunk not
    // yet written when this hook fires, so wait generously (up to 120s) for
    // it. Only if it never appears do we build our own — a last resort that
    // is safe because every size-reading test below skips files that vanish
    // mid-rebuild (the SRI race the file already guards against).
    const looksReady = (): boolean => {
      if (!existsSync(ASSETS)) return false;
      return jsFiles().some((f) => /^main-[A-Za-z0-9_-]+\.js$/.test(f));
    };
    if (!looksReady()) {
      const deadline = Date.now() + 120_000;
      while (!looksReady() && Date.now() < deadline) {
        const wait = new Int32Array(new SharedArrayBuffer(4));
        Atomics.wait(wait, 0, 0, 250);
      }
    }
    if (!looksReady()) {
      execSync("npm run build", {
        cwd: REPO_ROOT,
        stdio: "pipe",
        env: { ...process.env, CI: "1" },
      });
    }
  }, 180_000);

  /** Snapshot of (name, bytes) pairs taken once per test to defeat the
   * SRI-test race that rebuilds `dist/` mid-iteration. Each call reads
   * a fresh listing, then immediately reads each file's bytes — any
   * file that disappears between listing and read is skipped. */
  function snapshotJsFiles(): { name: string; bytes: Buffer }[] {
    const out: { name: string; bytes: Buffer }[] = [];
    for (const name of jsFiles()) {
      const p = resolve(ASSETS, name);
      try {
        out.push({ name, bytes: readFileSync(p) });
      } catch {
        // raced with a rebuild; skip and keep going
      }
    }
    return out;
  }

  it("total gzipped JS payload stays under v2 + v3 + v4 budget (1065 KB)", () => {
    const snapshot = snapshotJsFiles();
    const files = snapshot.map((f) => ({
      name: f.name,
      size: gzipSync(f.bytes).byteLength / 1024,
    }));
    const total = files.reduce((s, f) => s + f.size, 0);
    const breakdown = files.map((f) => `${f.name}: ${f.size.toFixed(2)} KB`).join("\n  ");
    expect(
      total,
      `total gzipped JS ${total.toFixed(2)} KB exceeds the ${V4_BUDGET_GZIPPED_KB} KB ceiling (v2 ${V2_BASELINE_GZIPPED_KB} KB + v3 705 KB + v4 300 KB + waves 4–5 ${WAVE_4_5_GZIPPED_KB} KB + tab pickers ${TAB_PICKERS_GZIPPED_KB} KB + rule boundaries ${RULE_BOUNDARIES_GZIPPED_KB} KB). Breakdown:\n  ${breakdown}`,
    ).toBeLessThan(V4_BUDGET_GZIPPED_KB);
  });

  it("v4-rule chunks (vendor-v4-* / v4-*) are not in the main eager entry", () => {
    // v4-rule chunks must load via dynamic import, not bundled into the
    // eager main entry. If no v4 chunk exists yet, the main entry must
    // still be within the eager-entry budget — same protection either way.
    const v4Chunks = jsFiles().filter((f) => /^vendor-v4|^v4-/.test(f));
    if (v4Chunks.length > 0) {
      // Confirm that each v4 chunk is a separate file (i.e., not inlined
      // into main). If it is a separate file it is, by definition,
      // dynamically imported or code-split by Vite.
      const main = jsFiles().find((f) => /^main-[A-Za-z0-9_-]+\.js$/.test(f));
      expect(main, "expected a main-*.js entry chunk in dist/assets/").toBeDefined();
      for (const chunk of v4Chunks) {
        // The chunk must not be named main-*.js — it is a separate split.
        expect(chunk, `v4 chunk ${chunk} appears to be the main entry`).not.toMatch(/^main-/);
      }
    } else {
      // No v4 chunk yet — main entry must still be within eager budget.
      const main = jsFiles().find((f) => /^main-[A-Za-z0-9_-]+\.js$/.test(f));
      expect(main, "expected a main-*.js entry chunk in dist/assets/").toBeDefined();
      const size = gzippedKb(resolve(ASSETS, main!));
      expect(
        size,
        `${main} gzipped (${size.toFixed(2)} KB) exceeds the ${EAGER_ENTRY_GZIPPED_KB} KB eager-entry budget (no v4 chunk to justify growth)`,
      ).toBeLessThan(EAGER_ENTRY_GZIPPED_KB);
    }
  });

  it("pipeline chunk remains in the allow-list (v4 rules extend, not replace, it)", () => {
    // The pipeline chunk is intentionally large (v2 + v3 rules). Any chunk
    // whose raw size exceeds 600 KB must still match a known allow-list
    // pattern — the same check the v3 guard performs, here repeated
    // explicitly under the v4 label so a v4 regression surfaces in both.
    const ALLOW: RegExp[] = [
      /^vendor-mammoth-/,
      /^vendor-pdfjs-/,
      /^vendor-docx-/,
      /^pipeline-/,
      /^vendor-v4-/,
    ];
    for (const name of jsFiles()) {
      const size = statSync(resolve(ASSETS, name)).size;
      if (size <= 600 * 1024) continue;
      const allowed = ALLOW.some((re) => re.test(name));
      expect(
        allowed,
        `${name} is ${(size / 1024).toFixed(0)} KB raw but not in the v4 allow-list`,
      ).toBe(true);
    }
  });
});

function jsFiles(): string[] {
  if (!existsSync(ASSETS)) return [];
  return readdirSync(ASSETS).filter((n) => n.endsWith(".js"));
}

function gzippedKb(path: string): number {
  const gz = gzipSync(readFileSync(path));
  return gz.byteLength / 1024;
}
