import { describe, expect, it } from "vitest";

import { buildContext } from "../../_test-fixtures.js";
import { V7_RULES } from "./index.js";
import type { RuleContext } from "../../finding.js";

const tra006 = () => V7_RULES.find((r) => r.id === "TRA-006")!;

const ctx = (body: string): RuleContext => ({
  ...buildContext(["Training Repayment Agreement", body]),
  playbook: { id: "training-repayment-agreement", version: "1.0.0" },
});

describe("TRA-006 — the employer-ends-employment carve-out a real TRAP writes", () => {
  // The vocabulary read terminate / laid off / dismiss / eliminate / RIF but
  // not "ends the employment", the plain phrasing the rule's own `fix` leads
  // with. A carve-out stated that way drew a warning for lacking the clause it
  // states.

  it("reads 'the Company ends the employment without cause'", () => {
    expect(
      tra006().check(
        ctx(
          "No repayment is owed if the Company ends the employment without cause or for any reason other than the Employee's misconduct.",
        ),
      ),
    ).toBeNull();
  });

  it("still reads the vocabulary it already knew (terminate, layoff)", () => {
    expect(
      tra006().check(
        ctx("Nothing is owed if the employer terminates the employment, including a layoff."),
      ),
    ).toBeNull();
  });

  it("still fires when the agreement demands repayment on any separation", () => {
    expect(
      tra006().check(
        ctx("The Employee must repay the full amount upon separation for any reason."),
      ),
    ).not.toBeNull();
  });

  it("does not treat a bare 'when employment ends' repayment demand as the carve-out", () => {
    // "Repayment is due when employment ends" names the event but states the
    // opposite of the carve-out, so the column must still report the absence.
    expect(
      tra006().check(
        ctx("Repayment is due in full when employment ends, regardless of the cause."),
      ),
    ).not.toBeNull();
  });
});
