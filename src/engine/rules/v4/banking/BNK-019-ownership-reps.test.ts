import { describe, expect, it } from "vitest";
import { V4_RULES } from "../index.js";
import { buildContext } from "../../../_test-fixtures.js";
import type { Rule } from "../../../finding.js";

const BNK019 = V4_RULES.find((r) => r.id === "BNK-019") as Rule;

// Guard: BNK-019 warns when a security agreement omits the debtor's ownership /
// no-liens representation. The no-liens pillar once required the noun
// immediately after "any"/"all", so "free and clear of any OTHER lien" — the
// standard phrase, where "other" distinguishes the lien being granted — and
// "liens and encumbrances" were read as missing.
describe("BNK-019 ownership / no-liens representation", () => {
  for (const clause of [
    "The Debtor represents that it owns the Collateral free and clear of any other lien.",
    "Debtor represents that it owns the Collateral free and clear of any and all liens and encumbrances.",
    "Debtor represents and warrants that it has title to the Collateral free and clear of all liens.",
    "Debtor represents that it owns the Collateral and that there are no competing liens.",
  ]) {
    it(`recognizes: ${clause.slice(0, 48)}`, () => {
      expect(BNK019.check(buildContext(["Security Agreement", clause]))).toBeNull();
    });
  }

  it("still warns when there is no ownership / no-liens representation", () => {
    expect(
      BNK019.check(
        buildContext([
          "Security Agreement",
          "The Collateral consists of all equipment, inventory, and accounts of the business.",
        ]),
      ),
    ).not.toBeNull();
  });

  it("still warns when ownership is stated but the no-liens half is absent", () => {
    // The pillars are conjunctive: ownership alone, with no lien representation,
    // must still report the gap.
    expect(
      BNK019.check(
        buildContext([
          "Security Agreement",
          "Debtor represents that it owns the Collateral and has authority to grant the security interest.",
        ]),
      ),
    ).not.toBeNull();
  });
});
