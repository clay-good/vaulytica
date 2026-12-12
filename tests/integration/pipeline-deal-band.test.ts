/**
 * add-negotiation-ladder-playbooks — deal-size bands reach the REAL browser
 * pipeline the way they reach the CLI.
 *
 * 🚨 THE GAP THIS GUARDS. With no explicit `--deal-value`, the CLI resolves a
 * position's `size_bands` from the document's *labeled* total ("total contract
 * value is $5,000,000") and names the source; an unlabeled document gets the
 * base ladder and says so. The tab handed the playbook's positions to
 * `evaluateNegotiationPosture` untouched, so the bands were ignored: the same
 * draft and the same playbook graded "ideal" in the tab and "acceptable" from
 * the CLI, with no band named on either side of the screen. The first case
 * failed before the fix (tier "ideal", no `size_band`).
 */

import { join } from "node:path";
import { readFileSync } from "node:fs";
import { afterAll, describe, expect, it } from "vitest";

import { prepareBundle, runBundleReport, runPipeline } from "../../src/ui/pipeline.js";
import { validateCustomPlaybook } from "../../src/playbooks/custom-playbook.js";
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

const num = (value: number) => ({
  kind: "numeric_threshold" as const,
  metric: "liability_cap_multiple" as const,
  comparator: "gte" as const,
  value,
});

/** The playbook `tools/cli/api.test.ts` uses for the CLI half of this contract. */
const validated = validateCustomPlaybook({
  schema_version: "1.0",
  catalog_version: "0.1.0",
  id: "banded",
  name: "Banded",
  description: "cap floor scales with the deal",
  mode: "replace",
  negotiation_positions: [
    {
      dimension: "Liability cap",
      ideal: num(3),
      acceptable: num(2),
      size_bands: [{ min_value: 1_000_000, label: "1M-plus", ideal: num(12), acceptable: num(6) }],
    },
  ],
});
if (!validated.ok) throw new Error(JSON.stringify(validated));
const PLAYBOOK = validated.playbook;

const LABELED = "MSA\nThe total contract value is $5,000,000.\nThe liability cap is 8x fees.\n";
const UNLABELED = "MSA\nThe liability cap is 8x fees.\n";

const posture = async (text: string, name: string) => {
  const result = await runPipeline(new File([text], name), "text", {}, CONFIG, {
    custom_playbook: PLAYBOOK,
  });
  return result.negotiation_posture!.positions[0]!;
};

describe("browser pipeline + deal-size bands (add-negotiation-ladder-playbooks)", () => {
  it("applies the band the document's labeled total selects, and names it", async () => {
    const p = await posture(LABELED, "labeled.txt");
    // Floor 6 under the ≥$1M band: an 8x cap is acceptable, not ideal.
    expect(p.tier).toBe("acceptable");
    expect(p.size_band).toContain("1M-plus");
    expect(p.size_band).toContain("auto-detected");
  }, 60000);

  it("keeps the base ladder on an unlabeled document, and says so", async () => {
    const p = await posture(UNLABELED, "unlabeled.txt");
    expect(p.tier).toBe("ideal");
    expect(p.size_band).toBe("default (no --deal-value)");
  }, 60000);

  it("resolves each folder member from its own labeled total", async () => {
    const prepared = await prepareBundle(
      [new File([LABELED], "labeled.txt"), new File([UNLABELED], "unlabeled.txt")],
      {},
      CONFIG,
      { custom_playbook: PLAYBOOK },
    );
    const result = await runBundleReport(prepared);
    const json = JSON.parse(await result.bundle_json_blob.text()) as {
      negotiation_postures?: unknown;
    };
    const byName = new Map(
      prepared.documents.map((d) => [d.filename, d.negotiation_posture?.positions[0]]),
    );
    expect(byName.get("labeled.txt")?.tier, JSON.stringify(json).slice(0, 200)).toBe("acceptable");
    expect(byName.get("labeled.txt")?.size_band).toContain("1M-plus");
    expect(byName.get("unlabeled.txt")?.tier).toBe("ideal");
  }, 90000);
});
