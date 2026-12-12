/**
 * End-to-end proof that the filing packs reach the REAL browser bundle
 * pipeline (add-filing-format-lint), as `bundle-readability.test.ts` is for
 * `--readability`.
 *
 * 🚨 THE GAP THIS GUARDS. `prepareBundle` never called `activateFiling`. The
 * citation-lint pack (CITE-###) needs no court profile — the CLI runs it on
 * every brief, alone or in a directory — yet a brief inside a folder dropped on
 * the tab ran without it, so the same brief drew citation findings from the CLI
 * and none from the browser. And with the tab's court picker, a chosen court
 * would have been dropped the same way readability once was. Before the wiring
 * the first case below failed: the brief member's execution log held no CITE
 * rule at all.
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";

import { prepareBundle, runBundleReport } from "../../src/ui/pipeline.js";
import type { EngineRun } from "../../src/engine/finding.js";
import { getCourtProfile } from "../../src/filing/court-profile.js";
import { resolveDkbDir } from "../../tools/dkb/resolve.js";

const DKB_DIR = resolveDkbDir();
const PLAYBOOK_DIR = join(process.cwd(), "playbooks");
const SPECIMENS = join(process.cwd(), "tests", "fixtures", "specimens");

const realFetch = globalThis.fetch;
globalThis.fetch = ((input: RequestInfo | URL, init?: RequestInit) => {
  const url = String(input);
  const serve = (dir: string, name: string): Response => {
    try {
      return new Response(readFileSync(join(dir, name)), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    } catch {
      return new Response("not found", { status: 404 });
    }
  };
  if (url.startsWith("/x-dkb/"))
    return Promise.resolve(serve(DKB_DIR, url.slice("/x-dkb/".length)));
  if (url.startsWith("/x-playbooks/")) {
    return Promise.resolve(serve(PLAYBOOK_DIR, url.slice("/x-playbooks/".length)));
  }
  return realFetch(input, init);
}) as typeof fetch;
afterAll(() => {
  globalThis.fetch = realFetch;
});

const CONFIG = { dkb_base: "/x-dkb", playbook_base: "/x-playbooks" };

const specimen = (name: string): File =>
  new File([readFileSync(join(SPECIMENS, name), "utf8")], name, { type: "text/plain" });

const files = (): File[] => [specimen("appellate-brief.txt"), specimen("mutual-nda-complete.txt")];

async function bundleRuns(
  options: Parameters<typeof prepareBundle>[3] = {},
): Promise<{ runs: EngineRun[]; bundle_fingerprint: string }> {
  const prepared = await prepareBundle(files(), {}, CONFIG, options);
  const result = await runBundleReport(prepared);
  return JSON.parse(await result.bundle_json_blob.text()) as {
    runs: EngineRun[];
    bundle_fingerprint: string;
  };
}

const runFor = (json: { runs: EngineRun[] }, name: string): EngineRun => {
  const run = json.runs.find((r) => r.source_file.name === name);
  expect(run, `no member run for ${name}`).toBeDefined();
  return run!;
};

const ran = (run: EngineRun, prefix: string): boolean =>
  run.execution_log.some((e) => e.rule_id.startsWith(prefix));

describe("browser bundle + the filing packs (add-filing-format-lint)", () => {
  it("runs the citation pack on a brief member with no court chosen, as the CLI does", async () => {
    const json = await bundleRuns();
    const brief = runFor(json, "appellate-brief.txt");
    expect(brief.playbook_id).toBe("appellate-brief");
    expect(ran(brief, "CITE-"), "brief member ran no CITE rule").toBe(true);
    // No court asserted: the format pack stays dormant.
    expect(ran(brief, "FILE-")).toBe(false);
    expect(brief.filing_profile).toBeUndefined();
    // A non-brief member is untouched.
    const nda = runFor(json, "mutual-nda-complete.txt");
    expect(ran(nda, "CITE-")).toBe(false);
    expect(ran(nda, "FILE-")).toBe(false);
  }, 60000);

  it("holds a brief member to a chosen court, and leaves the NDA alone", async () => {
    const profile = getCourtProfile("frap-default")!;
    const json = await bundleRuns({ filing: { profile, brief_kind: "principal" } });
    const brief = runFor(json, "appellate-brief.txt");
    expect(ran(brief, "FILE-"), "brief member ran no FILE rule").toBe(true);
    expect(brief.filing_profile?.id).toBe("frap-default");
    expect(brief.filing_profile?.brief_kind).toBe("principal");

    const nda = runFor(json, "mutual-nda-complete.txt");
    expect(ran(nda, "FILE-")).toBe(false);
    expect(nda.filing_profile).toBeUndefined();
  }, 60000);

  it("moves bundle_fingerprint when a court is chosen, and is stable without one", async () => {
    const without = await bundleRuns();
    const again = await bundleRuns();
    expect(again.bundle_fingerprint).toBe(without.bundle_fingerprint);
    const profile = getCourtProfile("frap-default")!;
    const asserted = await bundleRuns({ filing: { profile, brief_kind: "principal" } });
    expect(asserted.bundle_fingerprint).not.toBe(without.bundle_fingerprint);
  }, 90000);
});
