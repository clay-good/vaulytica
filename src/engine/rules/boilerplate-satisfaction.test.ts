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
import "./v5/index.js";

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
    expect(PACK_SPECS.size).toBeGreaterThan(500);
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
  ])("%s is not satisfied by one half alone", (id, half, both) => {
    expect(probe(half, id)).toBe(false);
    expect(probe(both, id)).toBe(true);
  });
});
