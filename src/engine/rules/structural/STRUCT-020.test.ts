import { describe, expect, it } from "vitest";
import { rule as STRUCT_020 } from "./STRUCT-020.js";
import { buildContext } from "../../_test-fixtures.js";

const PREAMBLE = [
  "Agreement",
  'This Agreement is made as of June 3, 2026 between Acme Components, Inc. ("Supplier") and Beta Devices LLC ("Buyer").',
];
const notices = (sentence: string): [string, ...string[]] => ["Notices", sentence];
const SIGNED = [
  "Signatures",
  "IN WITNESS WHEREOF, the parties have executed this Agreement.",
  "ACME COMPONENTS, INC.\nBy: /s/ Dana Wu\nName: Dana Wu\nTitle: President",
] as [string, ...string[]];
const withAddress = (line: string): [string, ...string[]] => [...SIGNED, line];

describe("STRUCT-020 — notices sent to addresses the document does not state", () => {
  it("fires when notices go beneath the signatures and none is there", () => {
    const f = STRUCT_020.check(
      buildContext(
        PREAMBLE as [string, ...string[]],
        notices(
          "All notices shall be in writing and delivered by courier to the addresses stated beneath the signatures.",
        ),
        SIGNED,
      ),
    );
    expect(f?.severity).toBe("warning");
    expect(f?.description).toMatch(/beneath the signatures, but no address is stated there/);
    expect(f?.excerpt.text).toMatch(/addresses stated beneath the signatures/);
  });

  it.each([
    "Address: Unit 4, Harbour Yard, Leith",
    "1200 Guadalupe Street, Austin",
    "notices@acme.example",
    "P.O. Box 118",
    "Providence, RI 02903",
  ])("stays silent when the signature block states an address (%s)", (line) => {
    const ctx = buildContext(
      PREAMBLE as [string, ...string[]],
      notices("Notices are given in writing to the addresses on the signature page."),
      withAddress(line),
    );
    expect(STRUCT_020.check(ctx)).toBeNull();
  });

  it("does not read a blank address line as an address", () => {
    const ctx = buildContext(
      PREAMBLE as [string, ...string[]],
      notices("Notices are given in writing to the addresses on the signature page."),
      withAddress("Address: ______________________"),
    );
    expect(STRUCT_020.check(ctx)).not.toBeNull();
  });

  it("checks above the clause for 'first written above', and below it for 'set out below'", () => {
    const above = notices("Notices are effective on receipt at the addresses first written above.");
    expect(
      STRUCT_020.check(buildContext(PREAMBLE as [string, ...string[]], above, SIGNED)),
    ).not.toBeNull();
    expect(
      STRUCT_020.check(
        buildContext(
          ["Agreement", "Acme Components, Inc., 88 Kendall Court, Boston, and Beta Devices LLC."],
          above,
          SIGNED,
        ),
      ),
    ).toBeNull();
    const below = notices(
      "Notices must be in writing and delivered to the addresses set out below.",
    );
    expect(
      STRUCT_020.check(buildContext(PREAMBLE as [string, ...string[]], below, SIGNED)),
    ).not.toBeNull();
    expect(
      STRUCT_020.check(
        buildContext(PREAMBLE as [string, ...string[]], below, withAddress("legal@acme.example")),
      ),
    ).toBeNull();
  });

  it("does not check a clause that names its address or points where the document cannot", () => {
    for (const sentence of [
      "Notices to the Company shall be addressed to its General Counsel at 1 Main Street, Dayton.",
      "Notices must be in writing and delivered to the addresses on Schedule B.",
      "Notices to you will be sent to the email address on your account.",
    ]) {
      const ctx = buildContext(PREAMBLE as [string, ...string[]], notices(sentence), SIGNED);
      expect(STRUCT_020.check(ctx), sentence).toBeNull();
    }
  });

  it("reads an address set in capitals, and a clause that abbreviates a reference", () => {
    const shouted = buildContext(
      PREAMBLE as [string, ...string[]],
      notices("NOTICES ARE GIVEN IN WRITING TO THE ADDRESSES ON THE SIGNATURE PAGE."),
      withAddress("1400 BELLAMY AVENUE, PROVIDENCE"),
    );
    expect(STRUCT_020.check(shouted)).toBeNull();
    const abbreviated = buildContext(
      PREAMBLE as [string, ...string[]],
      notices(
        "Every notice shall be given in the manner Art. 24 of the Lease requires, to the addresses stated below each party's signature.",
      ),
      SIGNED,
    );
    expect(STRUCT_020.check(abbreviated)).not.toBeNull();
  });

  it("is silent on a document with no notices clause", () => {
    expect(STRUCT_020.check(buildContext(PREAMBLE as [string, ...string[]], SIGNED))).toBeNull();
  });
});
