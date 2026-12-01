import { describe, expect, it } from "vitest";
import { V4_RULES } from "../index.js";
import { buildContext } from "../../../_test-fixtures.js";
import type { Rule } from "../../../finding.js";

const MNA070 = V4_RULES.find((r) => r.id === "MNA-070") as Rule;

// Guard: MNA-070 warns when an earnout omits change-of-control acceleration.
// The patterns once read acceleration BEFORE the trigger, and the sale EVENT
// before the consequence, but not the commonest order with the label — "On a
// change of control …, the unpaid earnout accelerates" — so a clause stating
// the exact protection drew a warning that it was missing.
describe("MNA-070 change-of-control acceleration", () => {
  for (const clause of [
    // Label-first, event → consequence (the form that was missed).
    "On a change of control of the Buyer during the earnout period, the unpaid earnout accelerates and becomes immediately due at the maximum amount.",
    // Consequence-first (already recognized).
    "All unpaid earnout payments accelerate upon a change of control of the Buyer.",
    // The sale-event form, no "change of control" label.
    "If the Buyer sells the acquired business, all unpaid Earnout Payments become immediately due.",
  ]) {
    it(`recognizes: ${clause.slice(0, 46)}`, () => {
      expect(MNA070.check(buildContext(["Earnout", clause]))).toBeNull();
    });
  }

  it("still warns when the earnout states no acceleration", () => {
    expect(
      MNA070.check(
        buildContext([
          "Earnout",
          "The earnout is calculated within 60 days after each earnout year and paid within 30 days.",
        ]),
      ),
    ).not.toBeNull();
  });

  it("does not treat a change-of-control mention with no acceleration as the clause", () => {
    expect(
      MNA070.check(
        buildContext([
          "Earnout",
          "A change of control of the Buyer does not affect the Seller's right to a board seat.",
        ]),
      ),
    ).not.toBeNull();
  });
});
