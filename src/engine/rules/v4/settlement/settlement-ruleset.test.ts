import { describe, expect, it } from "vitest";

import { SETTLEMENT_RULES } from "./rules.js";
import { SETTLE_PLAYBOOK_IDS } from "./_helpers.js";
import { buildContext } from "../../../_test-fixtures.js";
import { runEngine } from "../../../runner.js";
import type { Playbook, RuleContext } from "../../../finding.js";

const RELEASE_PB: Playbook = { id: "mutual-release", version: "1.0.0" };
const SETTLEMENT_PB: Playbook = { id: "confidential-settlement", version: "1.0.0" };
const DEMAND_PB: Playbook = { id: "demand-letter", version: "1.0.0" };
const CD_PB: Playbook = { id: "cease-and-desist", version: "1.0.0" };
const TOLLING_PB: Playbook = { id: "tolling-agreement", version: "1.0.0" };
const LITHOLD_PB: Playbook = { id: "litigation-hold", version: "1.0.0" };

const SRC = { name: "test.docx", sha256: "0".repeat(64), size_bytes: 100 };

function withPb(ctx: RuleContext, pb: Playbook): RuleContext {
  return { ...ctx, playbook: pb };
}

describe("v4 Settlement ruleset — registry contract", () => {
  it("exports exactly 30 rules with stable SET-NNN ids", () => {
    expect(SETTLEMENT_RULES.length).toBe(30);
    const ids = SETTLEMENT_RULES.map((r) => r.id);
    expect(new Set(ids).size).toBe(30);
    for (const r of SETTLEMENT_RULES) {
      expect(r.id, r.id).toMatch(/^SET-\d{3}$/);
      expect(r.version, r.id).toMatch(/^\d+\.\d+\.\d+$/);
      expect(r.category, r.id).toBe("settlement");
      expect(r.applies_to_playbooks, r.id).toBeDefined();
    }
  });

  it("scopes every rule to one or more settlement playbooks", () => {
    const allowed = new Set<string>(SETTLE_PLAYBOOK_IDS);
    for (const r of SETTLEMENT_RULES) {
      for (const pb of r.applies_to_playbooks ?? []) {
        expect(allowed.has(pb), `${r.id} → ${pb}`).toBe(true);
      }
    }
  });

  it("does not fire under a non-settlement playbook", async () => {
    const ctx = buildContext(["Some other doc", "No settlement content."]);
    const run = await runEngine({ rules: SETTLEMENT_RULES, ctx, source_file: SRC });
    expect(run.findings.length).toBe(0);
    expect(run.execution_log.every((e) => !e.fired)).toBe(true);
  });
});

const COMPLIANT_RELEASE: [string, ...string[]][] = [
  [
    "Mutual General Release",
    "Releasor and Releasee, including their respective parents, subsidiaries, affiliates, officers, directors, employees, and agents, hereby release any and all claims, known or unknown, arising out of the dispute. This is a compromise of disputed claims and is not an admission of liability or wrongdoing. California Civil Code § 1542 is expressly waived: Releasor acknowledges that a general release does not extend to unknown claims and waives that protection.",
  ],
];

describe("v4 Settlement — compliant release fixture", () => {
  it("emits no critical findings against the compliant release fixture", async () => {
    const ctx = withPb(buildContext(...COMPLIANT_RELEASE), RELEASE_PB);
    const run = await runEngine({ rules: SETTLEMENT_RULES, ctx, source_file: SRC });
    const criticals = run.findings.filter((f) => f.severity === "critical");
    expect(criticals.map((f) => f.rule_id)).toEqual([]);
  });

  it("is deterministic across runs", async () => {
    const ctx = withPb(buildContext(...COMPLIANT_RELEASE), RELEASE_PB);
    const a = await runEngine({ rules: SETTLEMENT_RULES, ctx, source_file: SRC });
    const b = await runEngine({ rules: SETTLEMENT_RULES, ctx, source_file: SRC });
    expect(a.result_hash).toEqual(b.result_hash);
  });
});

describe("SET-002 — a future-claims carve-out is not a withheld release (v1.1.2)", () => {
  const SET002 = SETTLEMENT_RULES.find((r) => r.id === "SET-002")!;
  const broad =
    "Each party releases any and all claims, known or unknown, arising out of the dispute.";

  for (const carveOut of [
    "This Release does not release any future claims arising from conduct occurring after the date of this Release.",
    "This Release does not release claims arising after the Effective Date.",
    "The Release does not release any unaccrued or subsequent claims.",
  ]) {
    it(`stays silent on a broad release that excludes: ${carveOut.slice(20, 55)}`, () => {
      const ctx = withPb(buildContext(["Release", broad], ["Scope", carveOut]), RELEASE_PB);
      expect(SET002.check(ctx)).toBeNull();
    });
  }

  it("still reports a genuine refusal to release any claims", () => {
    const ctx = withPb(
      buildContext(
        ["Release", broad],
        [
          "Carve-out",
          "Notwithstanding the above, this document does not release any claims against the Company.",
        ],
      ),
      RELEASE_PB,
    );
    const f = SET002.check(ctx);
    expect(f?.title).toBe("Release of claims expressly withheld");
  });

  it("still reports a release that states no scope at all", () => {
    const ctx = withPb(
      buildContext(["Release", "The parties agree to settle the dispute and walk away."]),
      RELEASE_PB,
    );
    const f = SET002.check(ctx);
    expect(f?.title).toBe("Scope-of-release clause missing");
  });
});

describe("v4 Settlement — failure cases", () => {
  it("SET-001 fires when release omits party identification", async () => {
    const ctx = withPb(
      buildContext([
        "Release",
        "All claims are released. Section 1542 is waived as to known or unknown claims.",
      ]),
      RELEASE_PB,
    );
    const run = await runEngine({ rules: SETTLEMENT_RULES, ctx, source_file: SRC });
    expect(run.findings.some((f) => f.rule_id === "SET-001")).toBe(true);
  });

  it("SET-007 fires on overbroad confidentiality / non-disparagement in settlement", async () => {
    const ctx = withPb(
      buildContext([
        "Confidential Settlement Agreement",
        "Settlement payment: $50,000. Employee shall not disclose any terms of this Agreement to any person. Employee shall not disparage any individual associated with the Company.",
      ]),
      SETTLEMENT_PB,
    );
    const run = await runEngine({ rules: SETTLEMENT_RULES, ctx, source_file: SRC });
    expect(run.findings.some((f) => f.rule_id === "SET-007")).toBe(true);
  });

  it("SET-013 fires on FDCPA-violative threats in a demand letter", async () => {
    const ctx = withPb(
      buildContext([
        "Demand Letter",
        "Please respond within 14 days. If you fail to pay, we will arrange your arrest and criminal prosecution.",
      ]),
      DEMAND_PB,
    );
    const run = await runEngine({ rules: SETTLEMENT_RULES, ctx, source_file: SRC });
    expect(run.findings.some((f) => f.rule_id === "SET-013")).toBe(true);
  });

  it("SET-016 fires when cease-and-desist lacks IP identification", async () => {
    const ctx = withPb(
      buildContext([
        "Cease and Desist",
        "You must stop your activities and respond within 7 days.",
      ]),
      CD_PB,
    );
    const run = await runEngine({ rules: SETTLEMENT_RULES, ctx, source_file: SRC });
    expect(run.findings.some((f) => f.rule_id === "SET-016")).toBe(true);
  });

  it("SET-021 fires when tolling agreement does not identify tolled claims", async () => {
    const ctx = withPb(
      buildContext([
        "Pause Agreement",
        "The parties agree to pause litigation while they discuss resolution. This agreement terminates on 30 days written notice.",
      ]),
      TOLLING_PB,
    );
    const run = await runEngine({ rules: SETTLEMENT_RULES, ctx, source_file: SRC });
    expect(run.findings.some((f) => f.rule_id === "SET-021")).toBe(true);
  });

  it("SET-027 fires when litigation hold does not suspend routine deletion", async () => {
    const ctx = withPb(
      buildContext([
        "Litigation Hold Notice",
        "Preserve email, text, and ESI relating to the anticipated litigation. Confidential — attorney work product. Questions: contact counsel by email. Custodians, please acknowledge.",
      ]),
      LITHOLD_PB,
    );
    const run = await runEngine({ rules: SETTLEMENT_RULES, ctx, source_file: SRC });
    expect(run.findings.some((f) => f.rule_id === "SET-027")).toBe(true);
  });
});

describe("SET-003 / SET-010 — '(if applicable)' absences require the nexus (v1.1.0)", () => {
  const NY_SETTLEMENT: [string, ...string[]][] = [
    [
      "Confidential Settlement Agreement",
      "The Parties settle all claims arising from a freight-services dispute. Defendant shall pay Plaintiff $425,000 as full consideration. The Parties shall keep the terms of this Agreement confidential.",
      "This Agreement is governed by the laws of the State of New York.",
    ],
  ];

  it("neither fires on a New York commercial settlement with no California or harassment nexus", async () => {
    const ctx = withPb(buildContext(...NY_SETTLEMENT), SETTLEMENT_PB);
    const run = await runEngine({ rules: SETTLEMENT_RULES, ctx, source_file: SRC });
    const ids = run.findings.map((f) => f.rule_id);
    expect(ids).not.toContain("SET-003");
    expect(ids).not.toContain("SET-010");
  });

  it("SET-003 still fires when California law applies and no § 1542 waiver appears", async () => {
    const ctx = withPb(
      buildContext([
        "Settlement Agreement",
        "The Parties settle all claims. This Agreement is governed by the laws of the State of California. The Parties shall keep this Agreement confidential.",
      ]),
      SETTLEMENT_PB,
    );
    const run = await runEngine({ rules: SETTLEMENT_RULES, ctx, source_file: SRC });
    expect(run.findings.map((f) => f.rule_id)).toContain("SET-003");
  });

  it("SET-010 still fires when the settlement covers harassment claims without the recital", async () => {
    const ctx = withPb(
      buildContext([
        "Settlement Agreement",
        "The Parties settle all claims of workplace harassment asserted in the charge. Employer shall pay Claimant $100,000. The Parties shall keep the terms of this Agreement confidential.",
      ]),
      SETTLEMENT_PB,
    );
    const run = await runEngine({ rules: SETTLEMENT_RULES, ctx, source_file: SRC });
    expect(run.findings.map((f) => f.rule_id)).toContain("SET-010");
  });
});

describe("SET-008 — an agency prohibition is not a whistleblower carve-out (v1.1.0)", () => {
  it("fires when the settlement prohibits agency communication", async () => {
    const ctx = withPb(
      buildContext([
        "Confidentiality",
        "Claimant shall not disclose the settlement to any government agency.",
      ]),
      SETTLEMENT_PB,
    );
    const run = await runEngine({ rules: SETTLEMENT_RULES, ctx, source_file: SRC });
    expect(run.findings.map((f) => f.rule_id)).toContain("SET-008");
  });

  it("is silent when the carve-out genuinely preserves the right", async () => {
    const ctx = withPb(
      buildContext([
        "Protected Rights",
        "Nothing in this Agreement prevents Claimant from filing a charge with or communicating with any government agency.",
      ]),
      SETTLEMENT_PB,
    );
    const run = await runEngine({ rules: SETTLEMENT_RULES, ctx, source_file: SRC });
    expect(run.findings.map((f) => f.rule_id)).not.toContain("SET-008");
  });
});

/**
 * v1.3.0 — the acronyms carried no word boundary, so "sec" matched inside
 * "Section", "prosecute" and "second", and a settlement passed the carve-out
 * on a sentence about a stipulated judgment. The carve-out the same document
 * actually carries puts the negative on the operative verb rather than on
 * "nothing", which the reader could not see: a true finding held up by an
 * accident, which is worse than a false one.
 */
describe("SET-008 — the carve-out has to be the carve-out (v1.3.0)", () => {
  const run = async (...paras: [string, ...string[]]) =>
    (
      await runEngine({
        rules: SETTLEMENT_RULES,
        ctx: withPb(buildContext(paras), SETTLEMENT_PB),
        source_file: SRC,
      })
    ).findings.map((f) => f.rule_id);

  it.each([
    ["a stipulated judgment described in a numbered Section", "Section 8"],
    ["the same reference written with the sign", "§ 8"],
  ])("still fires where the only match was %s", async (_label, ref) => {
    expect(
      await run("Default", `Ridgeline may file the stipulated judgment described in ${ref}.`),
    ).toContain("SET-008");
  });

  it("reads a carve-out whose negative sits on the operative verb", async () => {
    expect(
      await run(
        "Confidentiality",
        "This Section does not restrict either Party from communicating with any government agency.",
      ),
    ).not.toContain("SET-008");
  });

  it("does not read 'may prosecute' as a preserved right to reach the SEC", async () => {
    expect(await run("Remedies", "Either Party may prosecute a claim for breach.")).toContain(
      "SET-008",
    );
  });
});

describe("SET-007 — overbroad non-disparagement in its dominant wording (v1.1.0)", () => {
  it("fires on 'shall not make any disparaging statement'", async () => {
    const ctx = withPb(
      buildContext([
        "Non-Disparagement",
        "Claimant shall not make any disparaging statement about the Company in any forum.",
      ]),
      SETTLEMENT_PB,
    );
    const run = await runEngine({ rules: SETTLEMENT_RULES, ctx, source_file: SRC });
    expect(run.findings.map((f) => f.rule_id)).toContain("SET-007");
  });

  it("is silent when the clause carves out protected activity", async () => {
    const ctx = withPb(
      buildContext([
        "Non-Disparagement",
        "Nothing in this Agreement shall restrict any protected concerted activity or communication with a government agency.",
      ]),
      SETTLEMENT_PB,
    );
    const run = await runEngine({ rules: SETTLEMENT_RULES, ctx, source_file: SRC });
    expect(run.findings.map((f) => f.rule_id)).not.toContain("SET-007");
  });
});

describe("SET-008 — a denied whistleblower protection is absence too (v1.1.0)", () => {
  const run1 = async (body: string) => {
    const ctx = withPb(buildContext(["Confidentiality", body]), SETTLEMENT_PB);
    const run = await runEngine({ rules: SETTLEMENT_RULES, ctx, source_file: SRC });
    return new Set(run.findings.map((f) => f.rule_id));
  };
  it("fires when the settlement denies whistleblower rights", async () => {
    expect(
      (await run1("No whistleblower rights are retained under this Agreement.")).has("SET-008"),
    ).toBe(true);
  });
  it("is silent when whistleblower rights are genuinely retained", async () => {
    expect(
      (
        await run1(
          "Nothing in this Agreement prevents Claimant from reporting to a government agency, and Claimant retains all whistleblower rights.",
        )
      ).has("SET-008"),
    ).toBe(false);
  });
});

describe("SET-012 — a spelled demand deadline (v1.1.0)", () => {
  const DEMAND_PB_LOCAL: Playbook = { id: "demand-letter", version: "1.0.0" };
  const run1 = async (body: string) => {
    const ctx = withPb(buildContext(["Demand", body]), DEMAND_PB_LOCAL);
    const run = await runEngine({ rules: SETTLEMENT_RULES, ctx, source_file: SRC });
    return new Set(run.findings.map((f) => f.rule_id));
  };
  it("reads 'provide written assurance within ten days'", async () => {
    expect(
      (
        await run1(
          "Unless you provide written assurance within ten days that you have ceased, we will pursue all remedies.",
        )
      ).has("SET-012"),
    ).toBe(false);
  });
  it("still fires when no demand deadline or dollar figure is stated", async () => {
    expect(
      (await run1("We represent Acme. Your conduct is concerning. Please be advised.")).has(
        "SET-012",
      ),
    ).toBe(true);
  });
});

describe("SET-012 — demand deadline reads the parenthesized 'within thirty (30) days' (v1.2.0)", () => {
  const run1 = async (body: string) => {
    const ctx = withPb(buildContext(["Demand", body]), DEMAND_PB);
    const run = await runEngine({ rules: SETTLEMENT_RULES, ctx, source_file: SRC });
    return new Set(run.findings.map((f) => f.rule_id));
  };
  it("does not report the deadline missing when stated as 'respond within thirty (30) days'", async () => {
    expect(
      (await run1("You must respond within thirty (30) days of this letter.")).has("SET-012"),
    ).toBe(false);
  });
  it("still reports the deadline missing when none is stated", async () => {
    expect((await run1("This is a demand regarding the dispute.")).has("SET-012")).toBe(true);
  });
});

describe("SET-004 — no-admission reads 'without [any] admission' (v1.1.0)", () => {
  const PB: Playbook = { id: "mutual-release", version: "1.0.0" };
  const has = async (b: string) =>
    new Set(
      (
        await runEngine({
          rules: SETTLEMENT_RULES,
          ctx: withPb(buildContext(["Settlement", b]), PB),
          source_file: SRC,
        })
      ).findings.map((f) => f.rule_id),
    );
  it("does not fire on 'without any admission of liability'", async () => {
    expect(
      (
        await has("This Agreement is entered into without any admission of liability by any party.")
      ).has("SET-004"),
    ).toBe(false);
  });
});

describe("SET-005 — future-claims release recognizes claims-first order (v1.1.0)", () => {
  const RELEASE: Playbook = { id: "mutual-release", version: "1.0.0" };
  const fires = async (b: string) =>
    (
      await runEngine({
        rules: SETTLEMENT_RULES,
        ctx: withPb(buildContext(["Release", b]), RELEASE),
        source_file: SRC,
      })
    ).findings.some((f) => f.rule_id === "SET-005");

  it.each([
    "Releasor releases any and all future claims of any kind.",
    "Releasor releases all claims, known or unknown, now existing or hereafter arising.",
    "This release covers all claims whether now existing or which may arise in the future.",
  ])("fires on an overbroad future-claims release: %s", async (b) => {
    expect(await fires(b)).toBe(true);
  });

  it.each([
    "This release does not extend to claims that may arise in the future.",
    "The parties release all claims arising on or before the Effective Date.",
  ])("stays silent on a carve-out / accrued-only release: %s", async (b) => {
    expect(await fires(b)).toBe(false);
  });
});

describe("SET-013 — FDCPA threats recognize 'failure to pay … arrest' & article'd garnishment (v1.1.0)", () => {
  const DEMAND: Playbook = { id: "demand-letter", version: "1.0.0" };
  const fires = async (b: string) =>
    (
      await runEngine({
        rules: SETTLEMENT_RULES,
        ctx: withPb(buildContext(["Demand", b]), DEMAND),
        source_file: SRC,
      })
    ).findings.some((f) => f.rule_id === "SET-013");

  it.each([
    "If you fail to pay, we will have you arrested.",
    "Failure to pay this debt may result in your arrest and criminal prosecution.",
    "We will garnish your wages without a court judgment.",
  ])("fires on an abusive collection threat: %s", async (b) => {
    expect(await fires(b)).toBe(true);
  });

  it.each([
    "This letter does not threaten criminal prosecution.",
    "You may pay the balance due within 30 days to resolve this matter.",
  ])("stays silent on a disclaimed / benign demand: %s", async (b) => {
    expect(await fires(b)).toBe(false);
  });
});

describe("SET-020 — extortion detection recognizes 'we will report you to the criminal authorities' (v1.1.0)", () => {
  const CD: Playbook = { id: "cease-and-desist", version: "1.0.0" };
  const fires = async (b: string) =>
    (
      await runEngine({
        rules: SETTLEMENT_RULES,
        ctx: withPb(buildContext(["Cease and Desist", b]), CD),
        source_file: SRC,
      })
    ).findings.some((f) => f.rule_id === "SET-020");

  it.each([
    "If you do not pay, we will contact your employer and family.",
    "Unless you settle, we will report you to the criminal authorities.",
    "Pay us or we will refer this matter to the police.",
  ])("fires on a criminal-referral threat for settlement leverage: %s", async (b) => {
    expect(await fires(b)).toBe(true);
  });

  it.each([
    "We will report the infringement to the relevant regulatory authorities.",
    "Nothing in this letter constitutes a threat of criminal prosecution.",
  ])("stays silent on a regulatory report / disclaimed threat: %s", async (b) => {
    expect(await fires(b)).toBe(false);
  });
});

describe("SET-005 / SET-013 — passive and construal-limited disclaimers", () => {
  const fires = async (id: string, pbId: string, b: string) =>
    (
      await runEngine({
        rules: SETTLEMENT_RULES,
        ctx: {
          ...buildContext(["Agreement", b]),
          playbook: { id: pbId, version: "1.0.0" },
        },
        source_file: SRC,
      })
    ).findings.some((f) => f.rule_id === id);

  it("SET-005 (v1.2.0) stays silent on an express future-claims limit", async () => {
    // "cannot be construed to release" breaks both the modal set and the
    // verb-adjacency the guard required.
    expect(
      await fires(
        "SET-005",
        "mutual-release",
        "This release cannot be construed to release any future claims arising after the Effective Date.",
      ),
    ).toBe(false);
  });

  it("SET-013 (v1.2.0) stays silent on a disclaimed prosecution threat", async () => {
    // The bad pattern matches the passive order, so the guard must too.
    expect(
      await fires(
        "SET-013",
        "demand-letter",
        "Criminal prosecution will not be pursued if you fail to pay.",
      ),
    ).toBe(false);
  });

  it("SET-013 still fires on the actual threat", async () => {
    expect(
      await fires(
        "SET-013",
        "demand-letter",
        "Criminal prosecution will be pursued if you fail to pay.",
      ),
    ).toBe(true);
  });
});

/**
 * Express-denial guard. SET-002's scope phrases ("any and all claims", "known
 * or unknown claims") appear just as readily in a sentence that REFUSES the
 * release, and one present-pattern match short-circuits a presence rule — so a
 * settlement releasing nothing scored clean, while one merely silent on scope
 * fired. A withheld release does not buy the peace the payment is made for.
 */
describe("SET-002 — release of claims expressly withheld", () => {
  const run = async (text: string) => {
    const res = await runEngine({
      rules: SETTLEMENT_RULES,
      ctx: withPb(buildContext(["Release", text]), RELEASE_PB),
      source_file: SRC,
    });
    return res.findings.filter((f) => f.rule_id === "SET-002").map((f) => f.title);
  };

  it("an outright refusal to release is reported as a denial", async () => {
    expect(
      await run("This Agreement does not release any and all claims, whether known or unknown."),
    ).toEqual(["Release of claims expressly withheld"]);
  });

  it("a claims carve-out is NOT reported — it is standard drafting", async () => {
    // Deliberate limit. Reserving claims out of a release ("all claims arising
    // after the Effective Date") is ordinary and compliant; no pattern here can
    // separate that from a refusal to release at all, so the guard does not
    // try. An earlier blanket "reserves all claims" frame accused this very
    // sentence, which is why it was removed.
    expect(
      await run(
        "Releasor releases any and all claims, known or unknown claims, arising from the dispute. Releasor reserves all claims arising after the Effective Date.",
      ),
    ).toEqual([]);
  });

  it("mere silence still reports the scope clause as missing", async () => {
    expect(await run("The parties agree to settle the dispute for $50,000.")).toEqual([
      "Scope-of-release clause missing",
    ]);
  });

  it("the compliant broad release stays silent", async () => {
    expect(
      await run(
        "Releasor releases any and all claims, known or unknown claims, arising from the dispute.",
      ),
    ).toEqual([]);
  });
});

describe('SET-015 — "(if applicable)" is now in the logic (v1.1.0)', () => {
  async function ids(text: string): Promise<string[]> {
    const ctx = withPb(buildContext(["Demand Letter", text]), DEMAND_PB);
    const run = await runEngine({ rules: SETTLEMENT_RULES, ctx, source_file: SRC });
    return run.findings.map((f) => f.rule_id);
  }

  it("is silent on a debt-collection demand letter that has nothing to do with PAGA", async () => {
    // An Illinois UCC collection letter was told its PAGA notice elements were
    // missing: the gate was in the rule's NAME and nowhere in its logic.
    expect(
      await ids(
        "Larkspur demands payment of $527,052.41 on or before September 5, 2026. Larkspur is entitled to the unpaid price under section 2-709 of the Illinois Uniform Commercial Code. Nothing in this letter is a waiver of any right, all of which are expressly reserved.",
      ),
    ).not.toContain("SET-015");
  });

  it("still reports a California wage-and-hour letter that never says PAGA", async () => {
    expect(
      await ids(
        "Our clients are non-exempt warehouse associates in California. Ridgeway failed to provide meal and rest periods and failed to pay unpaid overtime as required by the California Labor Code. We demand payment within thirty days. All rights are expressly reserved.",
      ),
    ).toContain("SET-015");
  });
});

/**
 * SET-009's categories — § 104 physical injury, W-2 wages, emotional distress —
 * are an individual's. Two companies settling a contract claim have nothing to
 * allocate, and a clean commercial settlement was told at `warning` to add a
 * tax-allocation clause.
 */
describe("SET-009 — tax allocation applies to an individual's claim", () => {
  const set009 = SETTLEMENT_RULES.find((r) => r.id === "SET-009")!;
  const pb: Playbook = { id: "confidential-settlement", version: "1.0.0" };
  const doc = (release: string) =>
    withPb(
      buildContext([
        "Settlement Agreement and Mutual Release",
        "Tamarack shall pay Brookfield $125,000 within fifteen business days.",
        release,
      ]),
      pb,
    );

  it("is silent on a company-to-company contract settlement", () => {
    expect(
      set009.check(
        doc(
          "Each party releases the other and its officers, directors, employees and agents from all claims arising out of the Services Agreement.",
        ),
      ),
    ).toBeNull();
  });

  it("still fires on an employment settlement with no allocation", () => {
    expect(
      set009.check(
        doc(
          "Employee releases the Company from all claims arising out of Employee's employment, including claims for wages.",
        ),
      ),
    ).not.toBeNull();
  });
});

describe("SET-007 / SET-008 — a settlement between two companies", () => {
  // Rule 21F-17 protects "an individual"; McLaren Macomb protects employees.
  // Two parties described by their formation, settling an invoice dispute,
  // have neither.
  const ctx = buildContext([
    "Settlement",
    "This Agreement is between Granite Peak Fabrication, Inc., a Colorado corporation, and Westvale Construction Group LLC, a Colorado limited liability company, and resolves a dispute over steel invoices.",
    "Each Party shall keep the amount of the Settlement Payment and the terms of this Agreement confidential, except as required by law.",
  ]);
  const rule = (id: string) => SETTLEMENT_RULES.find((r) => r.id === id)!;

  it("asks neither for a whistleblower carve-out nor about NLRA scrutiny", () => {
    expect(rule("SET-008").check(ctx)).toBeNull();
    expect(rule("SET-007").check(ctx)).toBeNull();
  });

  it("still asks when one party is an individual", () => {
    const withPerson = buildContext([
      "Settlement",
      "This Agreement is between Granite Peak Fabrication, Inc., a Colorado corporation, and Dana Ruiz, an individual, and resolves her wage claim.",
      "Dana Ruiz shall keep the terms of this Agreement confidential.",
    ]);
    expect(rule("SET-008").check(withPerson)).not.toBeNull();
  });
});
