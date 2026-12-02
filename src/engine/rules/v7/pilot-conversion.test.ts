import { describe, expect, it } from "vitest";

import { buildContext } from "../../_test-fixtures.js";
import { V7_RULES } from "./index.js";
import type { RuleContext } from "../../finding.js";

const pilot003 = () => V7_RULES.find((r) => r.id === "PILOT-003")!;

const ctx = (body: string): RuleContext => ({
  ...buildContext(["Pilot Evaluation Agreement", body]),
  playbook: { id: "pilot-evaluation-agreement", version: "1.0.0" },
});

describe("PILOT-003 — the paid path a pilot names when it ends (v1.1.0)", () => {
  // The recognizer read "subscription" only as an adjective ("subscription
  // agreement"), but a pilot names the paid path as the standalone noun ("a
  // separate paid subscription") or the verb ("if Customer does not subscribe").
  it("reads 'enter a separate paid subscription' as the conversion", () => {
    expect(
      pilot003().check(
        ctx(
          "When the pilot ends, the parties may enter a separate paid subscription if Customer decides to proceed.",
        ),
      ),
    ).toBeNull();
  });

  it("reads 'does not subscribe, this agreement expires'", () => {
    expect(
      pilot003().check(
        ctx(
          "If Customer does not subscribe, this agreement simply expires at the end of the pilot.",
        ),
      ),
    ).toBeNull();
  });

  it("still reads the vocabulary it already knew (convert, commercial agreement)", () => {
    expect(
      pilot003().check(
        ctx("At the end of the pilot Customer may convert to a commercial subscription agreement."),
      ),
    ).toBeNull();
  });

  it("still fires on a pilot that stops at the last day and names no paid path", () => {
    expect(
      pilot003().check(
        ctx(
          "The pilot runs for 60 days, during which Customer may evaluate the Software internally.",
        ),
      ),
    ).not.toBeNull();
  });
});
