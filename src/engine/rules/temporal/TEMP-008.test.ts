import { describe, expect, it } from "vitest";
import { rule as TEMP_008 } from "./TEMP-008.js";
import { buildContext } from "../../_test-fixtures.js";

const doc = (...paras: string[]) => buildContext(["Term and Termination", ...paras]);

// 🥇 THE COMMONEST CURE CLAUSE IN ENGLISH PUTS THE BREACH IN THE OTHER CLAUSE
// (9.643.0). "…materially breaches this Agreement and FAILS TO CURE WITHIN
// THIRTY (30) DAYS" — the breach noun is before the conjunction and the count
// is after the verb, so neither the forward nor the count-first branch saw it.
// 24 of 322 corpus specimens state their cure period this way.
describe("TEMP-008 — the fails-to-cure form", () => {
  it.each([
    [
      "Either party may terminate this Agreement if the other materially breaches it and fails to cure within thirty (30) days after written notice.",
      "30 days",
    ],
    [
      // The unit as the document states it (9.781.0): this row once expected
      // "10 days" for ten BUSINESS days, which pinned the defect.
      "Company may terminate if Vendor does not cure within ten (10) business days after notice.",
      "10 business days",
    ],
    ["If Supplier fails to cure within sixty (60) days, Buyer may terminate the order.", "60 days"],
  ])("reads %s", (text, period) => {
    const f = TEMP_008.check(doc(text));
    expect(f?.title).toBe(`Cure period: ${period}`);
  });

  // "CORRECT" IS AN ORDINARY WORD AND "CURE" IS A TERM OF ART. An
  // acceptance-testing correction window is not a material-breach cure period,
  // and a complete software licence reported 20 days on this sentence when its
  // cure period is the 30 days in its termination clause.
  it("does not read an acceptance-test correction window as a cure period", () => {
    expect(
      TEMP_008.check(
        doc(
          "Licensee shall notify Licensor in writing of any failure to meet the acceptance criteria. Licensor shall correct the failure within twenty (20) days and Licensee shall retest.",
        ),
      ),
    ).toBeNull();
  });

  // …but "cure the failure" still is one: the verb presupposes a breach.
  it("still reads 'cure the failure' as a cure period", () => {
    expect(
      TEMP_008.check(
        doc(
          "If Lessee fails to maintain the insurance required by this Lease, Lessor may declare a default unless Lessee shall cure the failure within thirty (30) days after written notice.",
        ),
      )?.title,
    ).toBe("Cure period: 30 days");
  });
});

describe("TEMP-008 — the cure period's unit", () => {
  it("says business days when the document does", () => {
    const f = TEMP_008.check(
      buildContext([
        "Termination",
        "Either party may terminate if the other commits a material breach and does not remedy it within twenty (20) business days after notice.",
      ]),
    );
    expect(f?.title).toBe("Cure period: 20 business days");
  });
});

// The shared `PERIOD_COUNT` had no left boundary on its bare numeral, so it read
// the tail of a longer figure: "3.25 days" was a 25-day cure period.
describe("TEMP-008 — a count it cannot read whole is not read in part", () => {
  it.each(["3.25", "10.5", "1,030", "1030"])("reads no cure period from %s days", (n) => {
    expect(
      TEMP_008.check(doc(`Licensee may cure any breach within ${n} days after notice.`)),
    ).toBeNull();
  });

  it("still reads a whole count", () => {
    const f = TEMP_008.check(doc("Licensee may cure any breach within 30 days after notice."));
    expect(f?.title).toBe("Cure period: 30 days");
  });
});

// The numeral can come first, with the words as the check. `PERIOD_COUNT` read
// "30" and stopped at "(thirty)", so the cure period was not found at all.
describe("TEMP-008 — the numeral before the words", () => {
  it.each([
    ["30 (thirty) days", "Cure period: 30 days"],
    ["45 (forty-five) days", "Cure period: 45 days"],
    ["10 (ten) business days", "Cure period: 10 business days"],
  ])("reads %s", (period, title) => {
    const f = TEMP_008.check(doc(`Licensee may cure any breach within ${period} after notice.`));
    expect(f?.title).toBe(title);
  });
});

describe("TEMP-008 — a remedy period", () => {
  it("reads 'the remedy period is thirty (30) days'", () => {
    const f = TEMP_008.check(
      buildContext([
        "Termination",
        "Either party may terminate this Agreement for material breach. For a failure to pay, the remedy period is thirty (30) days.",
      ]),
    );
    expect(f?.title).toBe("Cure period: 30 days");
  });
});
