/**
 * OBLI-004 surfaces the ambiguous "best efforts" standard. v1.1.0 also
 * recognises the British direct equivalent "best endeavours" / "best
 * endeavors", while still suppressing an explicit disclaimer of the standard.
 */
import { describe, expect, it } from "vitest";
import { rule as OBLI_004 } from "./OBLI-004.js";
import { buildContext } from "../../_test-fixtures.js";

describe("OBLI-004 — best efforts / best endeavours ambiguity", () => {
  it("fires on 'best efforts'", () => {
    expect(
      OBLI_004.check(buildContext(["Agreement", "Vendor shall use best efforts to deliver."])),
    ).not.toBeNull();
  });

  it("fires on the British 'best endeavours'", () => {
    expect(
      OBLI_004.check(
        buildContext(["Agreement", "The Supplier shall use its best endeavours to complete."]),
      ),
    ).not.toBeNull();
  });

  it("fires on the American-spelled 'best endeavors'", () => {
    expect(
      OBLI_004.check(
        buildContext(["Agreement", "Each party shall use best endeavors to obtain consents."]),
      ),
    ).not.toBeNull();
  });

  it("stays silent when the standard is explicitly disclaimed", () => {
    expect(
      OBLI_004.check(
        buildContext([
          "Agreement",
          "The Vendor shall use commercially reasonable efforts, and not best efforts, to deliver.",
        ]),
      ),
    ).toBeNull();
  });

  it("stays silent on 'reasonable efforts' alone", () => {
    expect(
      OBLI_004.check(
        buildContext(["Agreement", "Vendor shall use reasonable efforts to deliver."]),
      ),
    ).toBeNull();
  });
});

describe("OBLI-004 — 'reasonable best efforts' is a different standard", () => {
  // "reasonable best efforts" is the MIDDLE standard, and OBLI-008 already
  // surfaces it as an undefined efforts standard. Matching the substring
  // reported an M&A agreement that deliberately chose the qualified standard
  // as using the unqualified one — the opposite of what its drafters did.
  it.each([
    "Each party shall use reasonable best efforts to obtain all required regulatory approvals.",
    "Buyer shall use commercially reasonable best efforts to close.",
    "Seller shall use good faith best efforts to obtain the consent.",
  ])("is silent on %s", (clause) => {
    expect(OBLI_004.check(buildContext(["Covenants", clause]))).toBeNull();
  });

  it.each([
    "Seller shall use best efforts to obtain the consent.",
    "Vendor shall use its best endeavours to deliver by the target date.",
  ])("still fires on %s", (clause) => {
    expect(OBLI_004.check(buildContext(["Covenants", clause]))).not.toBeNull();
  });
});

describe("OBLI-004 — quotes the phrase the document uses", () => {
  it("names 'best endeavours' as such, not as 'best efforts'", () => {
    const f = OBLI_004.check(
      buildContext([
        "Duties",
        "You shall use your best endeavours to promote the interests of the Company.",
      ]),
    );
    expect(f?.title).toBe("'Best endeavours' standard used");
    expect(f?.description).toContain("'best endeavours'");
    expect(f?.description).not.toContain("efforts");
    expect(f?.explanation).not.toMatch(/US jurisdictions/);
  });

  it("keeps the 'best efforts' wording for 'best efforts'", () => {
    const f = OBLI_004.check(
      buildContext(["Duties", "Supplier shall use its best efforts to deliver on time."]),
    );
    expect(f?.title).toBe("'Best efforts' standard used");
    expect(f?.description).toContain("'best efforts'");
  });
});
