/**
 * A pack check must not be SATISFIED by a document that says nothing.
 *
 * The sibling guards ask whether a check can FIRE at all — title vacuity,
 * self-reachability. This one asks the other direction, which is where the
 * quieter failure lives: a check whose patterns are matched by the skeleton
 * every contract carries is silent on every document, and a silent check reads
 * to an attorney exactly like a clause that is present and correct.
 *
 * Eight were found this way, and they failed for two reasons that recur:
 *
 *   - A pillar with no word boundary. MNA-105 and SET-139 both listed the bare
 *     word "cap", which matches inside "CAPitalized terms have the meanings
 *     given in Section 1" — so a purchase agreement with no cap, no basket and
 *     no survival period passed on the strength of its definitions
 *     cross-reference.
 *   - A LOCATOR pillar joined by an OR. "Arbitration clause quoted AND
 *     located", "Background IP identified AND licensed", "Amount or percentage
 *     AND valuation date" — each names two things, and each had its second
 *     pillar written as something every document carries: a section number, a
 *     date, the word "identified". `pat` defaults to an OR, so the locator
 *     alone scored every document clean.
 *
 * The patterns are probed DIRECTLY through `PACK_SPECS` rather than through
 * `check`, because a rule's applicability gate would otherwise short-circuit
 * the check before its patterns are ever consulted — and a conditional column
 * ("Crummey withdrawal rights where applicable") is right to stay silent here.
 */
import { describe, expect, it } from "vitest";
import { PACK_SPECS } from "./v5/_pack.js";
import { V4_PRESENCE_SPECS } from "./v4/_helpers.js";
import { V4_RULES } from "./v4/index.js";
import { V5_RULES } from "./v5/index.js";
import { V6_RULES } from "./v6/index.js";
import { V7_RULES } from "./v7/index.js";
import { V3_RULES } from "./v3/index.js";
import { LAUNCH_RULES } from "./index.js";
import { buildContext } from "../_test-fixtures.js";
import type { Rule } from "../finding.js";

/**
 * A contract with a preamble, a definitions cross-reference, an intent
 * recital, and an execution block — and no substantive term of any kind.
 * Deliberately free of governing law, assignment, severability and the rest:
 * those ARE substantive clauses, and a check about them is right to read one.
 */
const SKELETON = [
  "This Agreement is made as of January 5, 2026.",
  "Capitalized terms have the meanings given in Section 1.",
  "The parties intend to be bound by it.",
  // Modal verbs and nothing else. EST-015 listed a bare "will", so "the
  // Trustee will distribute" read as a reference to the settlor's will.
  "Each of them will sign it, and either may keep a copy, which it shall hold.",
].join("\n");

/** The columns a skeleton satisfies, by id, with the patterns that matched. */
function satisfiedBy(specs: Map<string, { pat: RegExp[]; all: boolean }>): string[] {
  const out: string[] = [];
  for (const [id, spec] of specs) {
    const hits = spec.pat.filter((p) => p.test(SKELETON));
    const ok = spec.all ? hits.length === spec.pat.length : hits.length > 0;
    if (ok) out.push(`${id} — matched ${hits.map((h) => String(h)).join(" ; ")}`);
  }
  return out;
}

describe("no check is satisfied by a contentless skeleton", () => {
  it("v5 compliance-matrix columns", () => {
    const satisfied = satisfiedBy(PACK_SPECS);
    expect(
      satisfied,
      `these columns are silent on a document that says nothing:\n${satisfied.join("\n")}`,
    ).toEqual([]);
  });

  it("v4 presence rules", () => {
    const satisfied = satisfiedBy(V4_PRESENCE_SPECS);
    expect(
      satisfied,
      `these rules are silent on a document that says nothing:\n${satisfied.join("\n")}`,
    ).toEqual([]);
  });

  it("the probe is load-bearing — both registries are populated", () => {
    // > 800: the v6 and v7 packs register here only when their index is
    // imported, and for a while it was not (620 columns, not 817).
    expect(PACK_SPECS.size).toBeGreaterThan(800);
    expect(V4_PRESENCE_SPECS.size).toBeGreaterThan(500);
    expect(V4_RULES.length).toBeGreaterThan(500);
  });
});

describe("a column named for two things needs both", () => {
  // SET-135, "which claims and which parties": read as either-or, the costs
  // clause every stipulation of dismissal carries satisfied it.
  const probe = (text: string, id = "SET-135") => {
    const spec = PACK_SPECS.get(id) ?? V4_PRESENCE_SPECS.get(id)!;
    const hits = spec.pat.filter((p) => p.test(text));
    return spec.all ? hits.length === spec.pat.length : hits.length > 0;
  };

  it("is not satisfied by the costs clause alone", () => {
    expect(probe("Each party shall bear its own costs and attorneys' fees.")).toBe(false);
  });

  it("is satisfied when the claims and the parties are both named", () => {
    expect(
      probe(
        "Plaintiff dismisses all claims against Defendant with prejudice. Each party shall bear its own costs.",
      ),
    ).toBe(true);
  });

  it.each([
    [
      "MNA-104",
      "The Company shall not, without Buyer's consent, incur Indebtedness.",
      "The Sellers consent to the admission of Buyer as a member under the Operating Agreement.",
    ],
    [
      "MNA-107",
      "Buyer shall deliver a statement of Closing Working Capital.",
      "The conditions to closing are set out in Article 7, and each party shall deliver its certificate.",
    ],
    [
      "EMP-125",
      "Employee shall notify the Company of any change of address.",
      "Employee shall work only from the approved location and shall notify the Company before moving.",
    ],
    [
      "MNA-054",
      "Notices of claim are listed on Schedule 2.",
      "All notices shall be in writing and delivered by hand or courier.",
    ],
    [
      "SET-109",
      "Covenantor shall not assign this Covenant.",
      "This Covenant binds Covenantor and any successor or assignee of the Patents.",
    ],
    [
      "SET-125",
      "Claimant seeks interest at the statutory rate.",
      "Claimant is entitled to damages of $2,037,400.",
    ],
    [
      "SET-022",
      "This Agreement is effective as of the Effective Date.",
      "The Tolling Period runs from March 2, 2026 and ends on September 2, 2026.",
    ],
    [
      "CON-019",
      "Notice is given to the claimant.",
      "NOTICE: This document waives rights. Signed by the claimant: /s/ Devon Achebe",
    ],
    [
      "CON-024",
      "Notice shall be given in writing.",
      "A claimant shall give notice within ninety (90) days and sue within one year.",
    ],
    [
      "CON-025",
      "Notice of default shall be given in writing.",
      "On notice of default, the surety may complete the work or tender a new contractor.",
    ],
    [
      "EST-045",
      "Signed on the date below.",
      "Signed thirty days prior to marriage and acknowledged before a notary.",
    ],
    [
      "INS-002",
      "This Agreement is effective as of the Effective Date.",
      "Policy Period: July 1, 2026 to July 1, 2027",
    ],
    [
      "PRV-107",
      "Write to us at the address below.",
      "Larkmoor Learning, Inc. — email us, or write to our address in Providence.",
    ],
    [
      "IPL-101",
      "The terms set forth in this Assignment are listed below.",
      "Assignor assigns the patents and applications identified on Schedule A.",
    ],
  ])("%s is not satisfied by one half alone", (id, half, both) => {
    expect(probe(half, id)).toBe(false);
    expect(probe(both, id)).toBe(true);
  });
});

describe("no two-pillar 'X and Y' check passes on a pillar boilerplate satisfies", () => {
  // Clauses nearly every agreement carries. A check named for two things,
  // read either-or, whose pillar one of these satisfies, is satisfied by the
  // boilerplate alone: SET-136 by "each party shall bear its own costs",
  // MNA-107 by "shall deliver". Each such check now requires both.
  const BOILERPLATE = [
    "Each party shall bear its own costs and attorneys' fees.",
    "All notices under this Agreement shall be in writing and delivered to the addresses set forth above.",
    "This Agreement may be executed in counterparts, each of which is an original.",
    "If any provision is held invalid, the remaining provisions remain in full force and effect.",
    "This Agreement is governed by the laws of the State of Delaware.",
    "This Agreement is the entire agreement between the parties and supersedes all prior agreements.",
    "Neither party may assign this Agreement without the other party's prior written consent.",
    "IN WITNESS WHEREOF, the parties have executed this Agreement as of the Effective Date.",
  ].join("\n");

  // Left either-or, each for a stated reason.
  // Left either-or, each for a stated reason. (None at present.)
  const EITHER_OR: Record<string, string> = {};

  it("every such check requires both pillars, or is listed with its reason", () => {
    const names = new Map(
      [...V4_RULES, ...V5_RULES, ...V6_RULES, ...V7_RULES].map((r) => [r.id, r.name]),
    );
    const loose: string[] = [];
    for (const specs of [PACK_SPECS, V4_PRESENCE_SPECS] as Map<
      string,
      { pat: RegExp[]; all: boolean }
    >[]) {
      for (const [id, spec] of specs) {
        const name = names.get(id) ?? "";
        if (spec.all || spec.pat.length !== 2) continue;
        if (!/\band\b|\s\+\s|&/.test(name)) continue;
        if (/\b(if|when|where|vs\.?|or|applicable)\b/i.test(name)) continue;
        if (!spec.pat.some((p) => p.test(BOILERPLATE))) continue;
        if (!(id in EITHER_OR)) loose.push(`${id} — ${name}`);
      }
    }
    expect(
      loose,
      `read either-or, and boilerplate satisfies one pillar:\n${loose.join("\n")}`,
    ).toEqual([]);
  });
});

describe("no v3 or launch rule is satisfied by a contentless skeleton", () => {
  // These rules keep their patterns inside closures, so there is no registry
  // to probe: they are run instead, under their own playbook, against a
  // title-only document and against the skeleton. A rule that fires on the
  // first and is silent on the second was satisfied by the skeleton.
  const fires = (r: Rule, lines: [string, ...string[]]) => {
    const ctx = buildContext(lines);
    const pb = r.applies_to_playbooks?.[0];
    const out = r.check(pb ? { ...ctx, playbook: { id: pb, version: "1.0.0" } } : ctx);
    return Array.isArray(out) ? out.length > 0 : out !== null;
  };
  // The skeleton states a date, and these check for one.
  const STATED_BY_THE_SKELETON = new Set(["BAA-037", "STRUCT-002"]);

  it("fires on the skeleton wherever it fires on a bare title", () => {
    const bare: [string, ...string[]] = [
      "Agreement",
      "This document was signed on March 14, 2026 by the parties.",
    ];
    const skeleton: [string, ...string[]] = ["Agreement", ...SKELETON.split("\n")];
    const satisfied = [...V3_RULES, ...LAUNCH_RULES]
      .filter((r) => !STATED_BY_THE_SKELETON.has(r.id))
      .filter((r) => fires(r, bare) && !fires(r, skeleton))
      .map((r) => `${r.id} — ${r.name}`);
    expect(satisfied, `silent on a document that says nothing:\n${satisfied.join("\n")}`).toEqual(
      [],
    );
  });
});
