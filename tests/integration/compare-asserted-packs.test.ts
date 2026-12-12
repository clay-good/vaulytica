/**
 * `vaulytica compare` under the asserted packs.
 *
 * 🚨 THE GAP THIS GUARDS. The tab runs every comparison under the base's
 * assertions (its court, privacy regimes, estate checks and readability
 * statute), and `compare` took none of the flags. So a revision the tab
 * reported as fixing a readability failure was, headless, a comparison in
 * which no readability rule ran at all: the tab's result could not be
 * reproduced in CI. The first case is the regression: without the wiring,
 * the dense-to-plain revision resolves nothing that starts with `READ-`.
 */
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { parseCompareArgs, runCompare } from "../../tools/cli/compare.js";

const dir = mkdtempSync(join(tmpdir(), "vaulytica-compare-packs-"));
const write = (name: string, text: string): string => {
  const path = join(dir, name);
  writeFileSync(path, text);
  return path;
};

/** The dense body of `readability-assertion.test.ts`: one 70-word sentence. */
const DENSE =
  "HOMEOWNERS INSURANCE POLICY\n\nThe insurer's obligation to indemnify the insured for consequential, incidental, or derivative losses occasioned by the occurrence of any peril enumerated in the declarations, notwithstanding any contrary provision of any endorsement, rider, or supplementary documentation incorporated by reference, shall be determined exclusively in accordance with the provisions of the applicable valuation methodology and the limitations, conditions, and exclusions specified in this policy.\n";
/** Short words, short sentences: above every seeded minimum. */
const PLAIN =
  "HOMEOWNERS INSURANCE POLICY\n\nWe pay for loss to your home. We do not pay for wear and tear. You must tell us of a loss soon. We will pay you within thirty days. We may ask you for proof of the loss.\n";

type Json = {
  config?: { applied: string[]; overridden: string[]; ignored?: string[] };
  resolved: { rule_id: string }[];
  introduced: { rule_id: string }[];
  unchanged: { rule_id: string }[];
};

async function compareJson(extra: string[], files?: [string, string]): Promise<Json> {
  const chunks: string[] = [];
  const spy = vi.spyOn(process.stdout, "write").mockImplementation((c) => {
    chunks.push(String(c));
    return true;
  });
  try {
    await runCompare([
      ...(files ?? [write("dense.txt", DENSE), write("plain.txt", PLAIN)]),
      "--format",
      "json",
      ...extra,
    ]);
  } finally {
    spy.mockRestore();
  }
  return JSON.parse(chunks.join("")) as Json;
}

const readIds = (j: Json): string[] =>
  [...j.resolved, ...j.introduced, ...j.unchanged]
    .map((f) => f.rule_id)
    .filter((id) => id.startsWith("READ-"));

afterEach(() => {
  process.exitCode = undefined;
});

describe("compare under asserted packs", () => {
  it("holds both drafts to an asserted readability statute", async () => {
    const asserted = await compareJson(["--readability", "fl"]);
    // The dense draft fails the statute and the plain one does not: the
    // revision resolved the failure.
    expect(asserted.resolved.map((f) => f.rule_id).some((id) => id.startsWith("READ-"))).toBe(true);
    // Unasserted, no readability rule runs on either draft.
    expect(readIds(await compareJson([]))).toEqual([]);
  }, 60_000);

  it("parses every pack flag with analyze's validation", () => {
    const a = parseCompareArgs([
      "a.txt",
      "b.txt",
      "--court",
      "frap-default",
      "--reply",
      "--regime",
      "gdpr,ccpa",
      "--estate-checks",
      "--state",
      "PA",
      "--readability",
      "FL",
    ]);
    expect(a).toMatchObject({
      court: "frap-default",
      reply: true,
      regimes: ["gdpr-13", "gdpr-14", "ccpa"],
      estateChecks: true,
      estateState: "us-pa",
      readability: "fl",
    });
    expect(() => parseCompareArgs(["a", "b", "--readability", "zz"])).toThrow(
      /unknown --readability/,
    );
    expect(() => parseCompareArgs(["a", "b", "--court", "nowhere"])).toThrow(
      /unknown --court profile/,
    );
  });

  it("applies the project configuration's packs, and names the keys it does not", async () => {
    // A repository (its `.git` bounds discovery) asserting a statute and an
    // exit gate. `fail_on` gates every finding in `analyze` and what a revision
    // INTRODUCED in `compare`, so it is named as not applied here.
    const repo = join(dir, "repo");
    mkdirSync(join(repo, ".git"), { recursive: true });
    writeFileSync(
      join(repo, "vaulytica.config.json"),
      JSON.stringify({ readability: "fl", fail_on: "critical" }),
    );
    const pair: [string, string] = [join(repo, "dense.txt"), join(repo, "plain.txt")];
    writeFileSync(pair[0], DENSE);
    writeFileSync(pair[1], PLAIN);

    const fromFile = await compareJson([], pair);
    expect(fromFile.config).toMatchObject({ applied: ["readability"], ignored: ["fail_on"] });
    expect(fromFile.resolved.some((f) => f.rule_id.startsWith("READ-"))).toBe(true);
    // Equal to the typed flag, but for the config block.
    const typed = await compareJson(["--readability", "fl"]);
    expect(fromFile.resolved.map((f) => f.rule_id)).toEqual(typed.resolved.map((f) => f.rule_id));

    // A typed flag wins, and the file says it was overridden.
    const over = await compareJson(["--readability", "me"], pair);
    expect(over.config).toMatchObject({ applied: [], overridden: ["readability"] });
  }, 60_000);

  it("refuses --reply without a court, after the configuration had its say", async () => {
    // `--reply` only shortens a court profile's limits; alone it parsed and
    // then changed nothing, and both commands exited 0 without a word.
    const { resolveAnalyzeArgs } = await import("../../tools/cli/run.js");
    const a = write("a.txt", PLAIN);
    await expect(resolveAnalyzeArgs([a, "--reply"])).rejects.toThrow(/--reply requires --court/);
    await expect(runCompare([a, a, "--reply"])).rejects.toThrow(/--reply requires --court/);

    // The file names the court and the flag the brief kind: a valid pair.
    const repo = join(dir, "court-repo");
    mkdirSync(join(repo, ".git"), { recursive: true });
    writeFileSync(join(repo, "vaulytica.config.json"), JSON.stringify({ court: "frap-default" }));
    const brief = join(repo, "brief.txt");
    writeFileSync(brief, PLAIN);
    const args = await resolveAnalyzeArgs([brief, "--reply"]);
    expect(args).toMatchObject({ court: "frap-default", reply: true });

    // The same shape: a service method adds days only under a deadline rule.
    await expect(resolveAnalyzeArgs([a, "--service-method", "mail"])).rejects.toThrow(
      /--service-method requires --deadline-profile/,
    );
    writeFileSync(
      join(repo, "vaulytica.config.json"),
      JSON.stringify({ deadline_profile: "frcp-6" }),
    );
    expect(await resolveAnalyzeArgs([brief, "--service-method", "mail"])).toMatchObject({
      deadlineProfile: "frcp-6",
      serviceMethod: "mail",
    });
  }, 60_000);
});
