/**
 * The critical-dates register reaches each member of a dropped folder
 * (spec-v9 Thrust C; add-deadline-computation), as `analyze <dir>
 * --critical-dates [--deadline-profile …]` writes one per file.
 *
 * 🚨 THE GAP THIS GUARDS. `prepareBundle` never built a register, so a folder's
 * "everything" ZIP carried each member's plain deadlines `.ics` but not the
 * computed deadlines a single document gets as `critical-dates .md / .ics` —
 * and a deadline rule chosen in the tab could not reach a folder at all, which
 * `bundle-option-reach.test.ts` had to record as an exemption. The first case
 * failed before the wiring: the archive held no `critical-dates` entry.
 */

import { join } from "node:path";
import { readFileSync } from "node:fs";
import { afterAll, describe, expect, it } from "vitest";
import { strFromU8, unzipSync } from "fflate";

import { prepareBundle, runBundleReport } from "../../src/ui/pipeline.js";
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

/** No date arithmetic at all: no register, so no register files. */
const PLAIN = "SERVICES AGREEMENT\n\nProvider shall perform the services with reasonable care.\n";

async function archive(options: Parameters<typeof prepareBundle>[3] = {}) {
  const prepared = await prepareBundle(
    [new File([CURE], "cure.txt"), new File([PLAIN], "plain.txt")],
    {},
    CONFIG,
    options,
  );
  const result = await runBundleReport(prepared);
  const zip = unzipSync(new Uint8Array(await result.bundle_zip_blob.arrayBuffer()));
  const entry = (suffix: string): string | undefined => {
    const name = Object.keys(zip).find((k) => k.includes("cure.txt") && k.endsWith(suffix));
    return name ? strFromU8(zip[name]!) : undefined;
  };
  return { zip, entry };
}

describe("browser bundle + the critical-dates register", () => {
  it("writes each member's register into the archive, under a chosen rule", async () => {
    const { zip, entry } = await archive({ deadline: { profile: getDeadlineProfile("frcp-6")! } });
    const md = entry(".critical-dates.md");
    expect(md, `entries: ${Object.keys(zip).join(", ")}`).toBeDefined();
    // The same date the CLI computes for this text under FRCP 6.
    expect(md).toContain("2026-03-16");
    expect(entry(".critical-dates.ics")).toContain("BEGIN:VCALENDAR");
    // A member with nothing to compute gets no empty register files.
    expect(
      Object.keys(zip).some((k) => k.includes("plain.txt") && k.includes("critical-dates")),
    ).toBe(false);
  }, 60000);

  it("leaves the business-day deadline to verify manually without a rule", async () => {
    const { entry } = await archive();
    const md = entry(".critical-dates.md");
    expect(md).toBeDefined();
    expect(md).not.toContain("2026-03-16");
    expect(md!.toLowerCase()).toContain("verify manually");
  }, 60000);
});
