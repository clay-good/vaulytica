/**
 * add-deadline-computation — an asserted deadline profile reaches the REAL
 * browser pipeline, as `--deadline-profile` / `--service-method` reach the CLI.
 *
 * 🚨 THE GAP THIS GUARDS. The tab built its critical-dates register with
 * `buildCriticalDates(extracted, tree)` and no third argument, and nothing in
 * `PipelineOptions` could carry a profile — so every court-day / business-day
 * deadline the CLI resolves under FRCP 6 or CCP 12 stayed "verify manually" in
 * the tab, with no way to ask otherwise. The first case failed before the wiring.
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";

import { runPipeline } from "../../src/ui/pipeline.js";
import { getDeadlineProfile } from "../../src/deadlines/profile.js";
import { resolveDkbDir } from "../../tools/dkb/resolve.js";

const DKB_DIR = resolveDkbDir();
const PLAYBOOK_DIR = join(process.cwd(), "playbooks");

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

/** A business-day cure window: unresolvable without a court calendar. */
const CURE = [
  "SUPPLY AGREEMENT",
  "",
  'This Supply Agreement is entered into as of March 2, 2026 (the "Effective Date") between Acme Corp. and Beta LLC.',
  "",
  "1. Cure. The breaching party shall cure within 10 business days after the Effective Date.",
  "",
].join("\n");

let file: File | undefined;
const cure = (): File => (file ??= new File([CURE], "cure.txt", { type: "text/plain" }));

const cureRow = async (options: Parameters<typeof runPipeline>[4] = {}) => {
  const result = await runPipeline(cure(), "text", {}, CONFIG, options);
  const row = result.critical_dates?.register.find((r) => r.anchor === "Effective Date");
  expect(row, "no Effective Date row in the register").toBeDefined();
  return { row: row!, result };
};

describe("browser pipeline + an asserted deadline profile (add-deadline-computation)", () => {
  it("resolves a business-day deadline under FRCP 6, with its derivation", async () => {
    const { row } = await cureRow({ deadline: { profile: getDeadlineProfile("frcp-6")! } });
    expect(row.resolved).toBe(true);
    // The same date the CLI computes for this text with --deadline-profile frcp-6.
    expect(row.computed_date).toBe("2026-03-16");
    expect(row.deadline_profile_id).toBe("frcp-6");
    expect(row.deadline_steps?.map((s) => s.detail)).toEqual([
      "excluded the trigger day 2026-03-02; counting 10 court day(s)",
      "landed on the 10th court day: 2026-03-16",
    ]);
  }, 60000);

  it("leaves it to verify manually without a profile, and the run untouched", async () => {
    const { row, result } = await cureRow();
    expect(row.resolved).toBe(false);
    expect(row.deadline_profile_id).toBeUndefined();
    // The register sits outside result_hash: a profile moves the dates, never the run.
    const profiled = await cureRow({ deadline: { profile: getDeadlineProfile("frcp-6")! } });
    expect(profiled.result.run.result_hash).toBe(result.run.result_hash);
    expect(profiled.result.critical_dates?.critical_dates_hash).not.toBe(
      result.critical_dates?.critical_dates_hash,
    );
  }, 60000);
});
