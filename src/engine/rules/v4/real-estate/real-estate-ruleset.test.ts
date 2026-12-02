import { describe, expect, it } from "vitest";

import { REAL_ESTATE_RULES } from "./rules.js";
import { RE_PLAYBOOK_IDS } from "./_helpers.js";
import { buildContext } from "../../../_test-fixtures.js";
import { runEngine } from "../../../runner.js";
import type { Playbook, RuleContext } from "../../../finding.js";

const NET_LEASE_PB: Playbook = { id: "net-lease", version: "1.0.0" };
const PSA_PB: Playbook = { id: "real-estate-psa", version: "1.0.0" };
const CCR_PB: Playbook = { id: "ccrs", version: "1.0.0" };
const SNDA_PB: Playbook = { id: "snda", version: "1.0.0" };
const ESTOPPEL_PB: Playbook = { id: "estoppel-certificate", version: "1.0.0" };
const EASEMENT_PB: Playbook = { id: "easement-agreement", version: "1.0.0" };

const SRC = { name: "test.docx", sha256: "0".repeat(64), size_bytes: 100 };

function withPb(ctx: RuleContext, pb: Playbook): RuleContext {
  return { ...ctx, playbook: pb };
}

describe("v4 Real-estate ruleset — registry contract", () => {
  it("exports exactly 60 rules with stable RE-NNN ids", () => {
    expect(REAL_ESTATE_RULES.length).toBe(60);
    const ids = REAL_ESTATE_RULES.map((r) => r.id);
    expect(new Set(ids).size).toBe(60);
    for (const r of REAL_ESTATE_RULES) {
      expect(r.id, r.id).toMatch(/^RE-\d{3}$/);
      expect(r.version, r.id).toMatch(/^\d+\.\d+\.\d+$/);
      expect(r.category, r.id).toBe("real-estate");
      expect(r.applies_to_playbooks, r.id).toBeDefined();
    }
  });

  it("scopes every rule to one or more real-estate playbooks", () => {
    const allowed = new Set<string>(RE_PLAYBOOK_IDS);
    for (const r of REAL_ESTATE_RULES) {
      for (const pb of r.applies_to_playbooks ?? []) {
        expect(allowed.has(pb), `${r.id} → ${pb}`).toBe(true);
      }
    }
  });

  it("does not fire under a non-real-estate playbook", async () => {
    const ctx = buildContext(["Some other doc", "No real-estate content here."]);
    const run = await runEngine({ rules: REAL_ESTATE_RULES, ctx, source_file: SRC });
    expect(run.findings.length).toBe(0);
    expect(run.execution_log.every((e) => !e.fired)).toBe(true);
  });
});

const COMPLIANT_NET_LEASE: [string, ...string[]][] = [
  [
    "Triple Net Lease",
    "This NNN lease provides: Tenant shall pay all real estate taxes, property insurance, and common area maintenance and operating expenses. Tenant Insurance: Tenant shall maintain commercial general liability insurance with limits of $2,000,000 and property insurance. Waiver of subrogation applies. Maintenance and Repair: Landlord is responsible for roof and structural; tenant for everything else. Tenant has an audit right for 12 months. Damage and Destruction: covered. Condemnation: covered. Default Remedies: relet and mitigation. Holdover: 150% of base rent. Surrender clause included.",
  ],
];

describe("v4 Real-estate — compliant NNN lease fixture", () => {
  it("emits no critical findings against the compliant NNN fixture", async () => {
    const ctx = withPb(buildContext(...COMPLIANT_NET_LEASE), NET_LEASE_PB);
    const run = await runEngine({ rules: REAL_ESTATE_RULES, ctx, source_file: SRC });
    const criticals = run.findings.filter((f) => f.severity === "critical");
    expect(criticals.map((f) => f.rule_id)).toEqual([]);
  });

  it("is deterministic across runs", async () => {
    const ctx = withPb(buildContext(...COMPLIANT_NET_LEASE), NET_LEASE_PB);
    const a = await runEngine({ rules: REAL_ESTATE_RULES, ctx, source_file: SRC });
    const b = await runEngine({ rules: REAL_ESTATE_RULES, ctx, source_file: SRC });
    expect(a.result_hash).toEqual(b.result_hash);
  });
});

describe("v4 Real-estate — failure cases", () => {
  it("RE-001 fires when NNN lease omits cost allocation", async () => {
    const ctx = withPb(
      buildContext(["Lease", "This is a long-term lease of the premises."]),
      NET_LEASE_PB,
    );
    const run = await runEngine({ rules: REAL_ESTATE_RULES, ctx, source_file: SRC });
    expect(run.findings.some((f) => f.rule_id === "RE-001")).toBe(true);
  });

  it("RE-001 / RE-002 read the hyphenated 'real-estate taxes' (v1.4.0 / v1.1.0)", async () => {
    // The compound modifier is as often hyphenated as spaced; the pillars read
    // only the spaced form and reported a fully-allocating NNN lease as silent.
    const ctx = withPb(
      buildContext([
        "Triple Net Lease",
        "This is a triple-net (NNN) lease. As additional rent, Tenant is responsible for all real-estate taxes, insurance premiums, and operating expenses attributable to the premises, and will pay the real-estate taxes before they become delinquent.",
      ]),
      NET_LEASE_PB,
    );
    const run = await runEngine({ rules: REAL_ESTATE_RULES, ctx, source_file: SRC });
    expect(run.findings.some((f) => f.rule_id === "RE-001")).toBe(false);
    expect(run.findings.some((f) => f.rule_id === "RE-002")).toBe(false);
  });

  it("RE-009 fires when PSA omits legal description", async () => {
    const ctx = withPb(
      buildContext([
        "Purchase and Sale Agreement",
        "Purchase price is $5,000,000. Earnest money deposit of $100,000. Due-diligence period of 30 days. Title commitment to be ordered. Conditions to closing apply. Risk of loss before closing covered. Seller represents authority. Brokers covered.",
      ]),
      PSA_PB,
    );
    const run = await runEngine({ rules: REAL_ESTATE_RULES, ctx, source_file: SRC });
    expect(run.findings.some((f) => f.rule_id === "RE-009")).toBe(true);
  });

  it("RE-038 fires on a discriminatory CC&Rs covenant", async () => {
    const ctx = withPb(
      buildContext([
        "Declaration of Covenants",
        "This property shall be restricted to persons of the Caucasian race only.",
      ]),
      CCR_PB,
    );
    const run = await runEngine({ rules: REAL_ESTATE_RULES, ctx, source_file: SRC });
    expect(run.findings.some((f) => f.rule_id === "RE-038")).toBe(true);
  });

  it("RE-029 fires when an easement DISCLAIMS indemnity and carries no insurance (v1.1.0)", async () => {
    // The bare /indemnif/ pattern used to match "shall not indemnify"; the
    // lookbehind now lets a disclaimed indemnity (with no insurance) still fire,
    // while an affirmative indemnity or an insurance covenant stays silent.
    const disc = withPb(
      buildContext([
        "Easement",
        "Grantee shall not indemnify Grantor for any claims arising from use of the easement.",
      ]),
      EASEMENT_PB,
    );
    expect(
      (await runEngine({ rules: REAL_ESTATE_RULES, ctx: disc, source_file: SRC })).findings.some(
        (f) => f.rule_id === "RE-029",
      ),
    ).toBe(true);
    const aff = withPb(
      buildContext([
        "Easement",
        "Grantee shall indemnify Grantor against all claims arising from the easement.",
      ]),
      EASEMENT_PB,
    );
    expect(
      (await runEngine({ rules: REAL_ESTATE_RULES, ctx: aff, source_file: SRC })).findings.some(
        (f) => f.rule_id === "RE-029",
      ),
    ).toBe(false);
  });

  it("RE-043 accepts estoppel force-and-effect variants beyond the exact phrase (v1.1.0)", async () => {
    // "valid and subsisting" and "unmodified … and in effect" are standard
    // estoppel attestations that the exact-phrase pattern missed.
    for (const attest of [
      "The Lease is in full force and effect.",
      "The Lease is valid and subsisting as of the date hereof.",
      "The Lease is unmodified and in effect.",
      "The Lease is in effect and has not been modified.",
    ]) {
      const ctx = withPb(buildContext(["Estoppel Certificate", attest]), ESTOPPEL_PB);
      expect(
        (await runEngine({ rules: REAL_ESTATE_RULES, ctx, source_file: SRC })).findings.some(
          (f) => f.rule_id === "RE-043",
        ),
        `RE-043 wrongly fired on: ${attest}`,
      ).toBe(false);
    }
    // A bare effective-date line is not a force-and-effect attestation.
    const bare = withPb(
      buildContext([
        "Estoppel Certificate",
        "This Estoppel Certificate is effective as of January 1.",
      ]),
      ESTOPPEL_PB,
    );
    expect(
      (await runEngine({ rules: REAL_ESTATE_RULES, ctx: bare, source_file: SRC })).findings.some(
        (f) => f.rule_id === "RE-043",
      ),
    ).toBe(true);
  });

  it("RE-047 fires when SNDA omits non-disturbance covenant", async () => {
    const ctx = withPb(
      buildContext([
        "Subordination Agreement",
        "Tenant subordinates this Lease to the lien of the Mortgage. Tenant agrees to attorn to any successor landlord. Tenant shall not prepay rent.",
      ]),
      SNDA_PB,
    );
    const run = await runEngine({ rules: REAL_ESTATE_RULES, ctx, source_file: SRC });
    expect(run.findings.some((f) => f.rule_id === "RE-047")).toBe(true);
  });

  it("RE-042 fires when estoppel omits no-default rep", async () => {
    const ctx = withPb(
      buildContext([
        "Estoppel Certificate",
        "The Lease dated January 1, 2020 between Acme and Tenant is in full force and effect. Current monthly rent is $10,000. Security deposit is $20,000.",
      ]),
      ESTOPPEL_PB,
    );
    const run = await runEngine({ rules: REAL_ESTATE_RULES, ctx, source_file: SRC });
    expect(run.findings.some((f) => f.rule_id === "RE-042")).toBe(true);
  });
});

describe("RE-044/045 — the estoppel formulas drafting actually uses (v1.1.0)", () => {
  const ESTOPPEL_PB_LOCAL: Playbook = { id: "estoppel-certificate", version: "1.0.0" };

  it("verb-form reliance and role-possessive knowledge both satisfy", async () => {
    const ctx = withPb(
      buildContext([
        "Certificate",
        "Tenant certifies that Lender and Purchaser will rely on the statements in this Certificate.",
        "The statements in this Certificate are made to Tenant's actual knowledge, without independent investigation.",
      ]),
      ESTOPPEL_PB_LOCAL,
    );
    const run = await runEngine({ rules: REAL_ESTATE_RULES, ctx, source_file: SRC });
    const ids = run.findings.map((f) => f.rule_id);
    expect(ids).not.toContain("RE-044");
    expect(ids).not.toContain("RE-045");
  });

  it("both still fire when neither clause exists", async () => {
    const ctx = withPb(
      buildContext(["Certificate", "Tenant certifies the lease is in full force and effect."]),
      ESTOPPEL_PB_LOCAL,
    );
    const run = await runEngine({ rules: REAL_ESTATE_RULES, ctx, source_file: SRC });
    const ids = run.findings.map((f) => f.rule_id);
    expect(ids).toContain("RE-044");
    expect(ids).toContain("RE-045");
  });
});

describe("RE-031 — the land-records covenant with a direct object (v1.1.0)", () => {
  const EASEMENT_PB_LOCAL: Playbook = { id: "easement-agreement", version: "1.0.0" };

  it("reads 'record this Agreement in the land records of the Town'", async () => {
    const ctx = withPb(
      buildContext([
        "Recording",
        "The parties shall record this Agreement in the land records of the Town of Tunbridge, Vermont, and the easement shall be effective upon recording.",
      ]),
      EASEMENT_PB_LOCAL,
    );
    const run = await runEngine({ rules: REAL_ESTATE_RULES, ctx, source_file: SRC });
    expect(run.findings.map((f) => f.rule_id)).not.toContain("RE-031");
  });

  it("still fires when no recording covenant exists", async () => {
    const ctx = withPb(
      buildContext(["Grant", "Grantor grants Grantee a perpetual easement for ingress."]),
      EASEMENT_PB_LOCAL,
    );
    const run = await runEngine({ rules: REAL_ESTATE_RULES, ctx, source_file: SRC });
    expect(run.findings.map((f) => f.rule_id)).toContain("RE-031");
  });
});

describe("RE-038 — discriminatory covenants in their real wording (v1.1.0)", () => {
  const CCR_PB_LOCAL: Playbook = { id: "ccrs", version: "1.0.0" };
  const run1 = async (body: string) => {
    const ctx = withPb(buildContext(["Covenant", body]), CCR_PB_LOCAL);
    const run = await runEngine({ rules: REAL_ESTATE_RULES, ctx, source_file: SRC });
    return new Set(run.findings.map((f) => f.rule_id));
  };

  it("fires on 'persons of African descent' and a religious restriction", async () => {
    expect(
      (
        await run1(
          "The premises shall not be conveyed to or occupied by persons of African descent.",
        )
      ).has("RE-038"),
    ).toBe(true);
    expect(
      (await run1("No lot shall be occupied by any person of the Jewish faith.")).has("RE-038"),
    ).toBe(true);
  });

  it("stays silent on a non-discrimination disclaimer and a clean use restriction", async () => {
    expect(
      (
        await run1(
          "This community does not discriminate on the basis of race, religion, or national origin.",
        )
      ).has("RE-038"),
    ).toBe(false);
    expect(
      (await run1("No lot shall be used for commercial purposes; residential use only.")).has(
        "RE-038",
      ),
    ).toBe(false);
  });

  // v1.2.0 — a nondiscrimination clause that ENUMERATES ethnicities trips the
  // same `no/not` + protected-class window as a covenant, but is compliance
  // language. Accusing it of being a discriminatory covenant is the worst false
  // positive this critical-severity rule can make.
  it("stays silent on nondiscrimination clauses that enumerate ethnicities", async () => {
    expect(
      (
        await run1(
          "The Landlord shall not refuse to rent to any applicant because they are African American, Hispanic, or Asian.",
        )
      ).has("RE-038"),
    ).toBe(false);
    expect(
      (
        await run1(
          "This community does not discriminate against African, Asian, or Latino residents.",
        )
      ).has("RE-038"),
    ).toBe(false);
    expect(
      (
        await run1(
          "Equal Housing Opportunity: we will not deny housing to Black or Hispanic families.",
        )
      ).has("RE-038"),
    ).toBe(false);
  });

  it("still fires on a real covenant even when the document also carries a compliance notice", async () => {
    const ctx = withPb(
      buildContext(
        [
          "Article XII — Nondiscrimination",
          "The Association does not discriminate against any African American, Hispanic, or Asian member.",
        ],
        [
          "Legacy Restriction",
          "Said premises shall not be sold to or occupied by any person of African descent.",
        ],
      ),
      CCR_PB_LOCAL,
    );
    const run = await runEngine({ rules: REAL_ESTATE_RULES, ctx, source_file: SRC });
    expect(run.findings.some((f) => f.rule_id === "RE-038")).toBe(true);
  });
});

describe("Ground lease term & reversion in real wording (v1.1.0)", () => {
  const GROUND_LEASE_PB: Playbook = { id: "ground-lease", version: "1.0.0" };
  const run1 = async (body: string) => {
    const ctx = withPb(buildContext(["Ground Lease", body]), GROUND_LEASE_PB);
    const run = await runEngine({ rules: REAL_ESTATE_RULES, ctx, source_file: SRC });
    return new Set(run.findings.map((f) => f.rule_id));
  };

  it("RE-018 reads a 'ninety-nine (99) years' term", async () => {
    expect((await run1("The term of this Lease is ninety-nine (99) years.")).has("RE-018")).toBe(
      false,
    );
    expect((await run1("The term of this Lease is ten (10) years.")).has("RE-018")).toBe(true);
  });

  it("RE-021 reads 'Title to the improvements passes to the Landlord upon expiration'", async () => {
    expect(
      (
        await run1(
          "Title to the improvements passes to the Landlord upon expiration or termination of this Lease.",
        )
      ).has("RE-021"),
    ).toBe(false);
    expect(
      (await run1("The Tenant shall maintain the Premises in good repair.")).has("RE-021"),
    ).toBe(true);
  });
});

describe("RE-028 reads an easement's 'maintenance and restoration' (v1.1.0)", () => {
  const EASEMENT_PB: Playbook = { id: "easement-agreement", version: "1.0.0" };
  const run1 = async (body: string) => {
    const ctx = withPb(buildContext(["Easement", body]), EASEMENT_PB);
    const run = await runEngine({ rules: REAL_ESTATE_RULES, ctx, source_file: SRC });
    return new Set(run.findings.map((f) => f.rule_id));
  };

  it("reads 'shall maintain the Easement Area and restore the surface'", async () => {
    expect(
      (
        await run1(
          "The Grantee shall maintain the Easement Area and restore the surface after any work.",
        )
      ).has("RE-028"),
    ).toBe(false);
  });

  it("still fires when no maintenance allocation is present", async () => {
    expect(
      (await run1("The Grantee may use the Easement Area for utility purposes.")).has("RE-028"),
    ).toBe(true);
  });
});

describe("RE-045 reads a sentence-initial 'To the Tenant's knowledge' (v1.1.0)", () => {
  const run1 = async (body: string) => {
    const ctx = withPb(buildContext(["Estoppel", body]), ESTOPPEL_PB);
    const run = await runEngine({ rules: REAL_ESTATE_RULES, ctx, source_file: SRC });
    return new Set(run.findings.map((f) => f.rule_id));
  };

  it("reads the capitalized sentence-initial knowledge qualifier", async () => {
    expect(
      (await run1("To the Tenant's knowledge, neither party is in default under the Lease.")).has(
        "RE-045",
      ),
    ).toBe(false);
  });

  it("still fires when the certificate carries no knowledge qualifier", async () => {
    expect(
      (await run1("The Tenant certifies that the Lease is in full force and effect.")).has(
        "RE-045",
      ),
    ).toBe(true);
  });
});

describe("RE-052 reads the SNDA 'no amendment without Lender's consent' (v1.1.0)", () => {
  const SNDA_PB2: Playbook = { id: "snda", version: "1.0.0" };
  const run1 = async (body: string) => {
    const ctx = withPb(buildContext(["SNDA", body]), SNDA_PB2);
    const run = await runEngine({ rules: REAL_ESTATE_RULES, ctx, source_file: SRC });
    return new Set(run.findings.map((f) => f.rule_id));
  };

  it("reads 'not bound by any amendment … made without the Lender's consent'", async () => {
    expect(
      (
        await run1(
          "A successor landlord is not bound by any amendment to the Lease made without the Lender's consent.",
        )
      ).has("RE-052"),
    ).toBe(false);
  });

  it("still fires when no modification-restriction clause is present", async () => {
    expect(
      (await run1("The Tenant shall attorn to the successor landlord under the Lease.")).has(
        "RE-052",
      ),
    ).toBe(true);
  });
});

describe("CC&R duration & enforcement in real wording (v1.1.0)", () => {
  const CCR_PB2: Playbook = { id: "ccrs", version: "1.0.0" };
  const run1 = async (body: string) => {
    const ctx = withPb(buildContext(["CCR", body]), CCR_PB2);
    const run = await runEngine({ rules: REAL_ESTATE_RULES, ctx, source_file: SRC });
    return new Set(run.findings.map((f) => f.rule_id));
  };

  it("RE-037 reads 'thirty (30) years … automatically renew for successive'", async () => {
    expect(
      (
        await run1(
          "These covenants run for an initial period of thirty (30) years and automatically renew for successive ten-year periods.",
        )
      ).has("RE-037"),
    ).toBe(false);
    expect((await run1("Each lot may be used only for residential purposes.")).has("RE-037")).toBe(
      true,
    );
  });

  it("RE-039 reads an enforcement clause ('enforce … by any proceeding at law or in equity')", async () => {
    expect(
      (
        await run1(
          "The Association or any owner may enforce these covenants by any proceeding at law or in equity.",
        )
      ).has("RE-039"),
    ).toBe(false);
    expect((await run1("Each owner shall maintain the lot in good condition.")).has("RE-039")).toBe(
      true,
    );
  });
});

describe("RE-007 — relet / mitigate reads re-let / re-lease and 'mitigate its losses' (v1.1.0)", () => {
  const run1 = async (body: string) => {
    const ctx = withPb(buildContext(["Default", body]), NET_LEASE_PB);
    const run = await runEngine({ rules: REAL_ESTATE_RULES, ctx, source_file: SRC });
    return new Set(run.findings.map((f) => f.rule_id));
  };
  it("does not report the clause missing for re-let / re-lease / 'mitigate its losses'", async () => {
    for (const clause of [
      "Landlord may re-let the Premises upon Tenant's default.",
      "Landlord shall use commercially reasonable efforts to re-lease the Premises.",
      "Landlord shall use reasonable efforts to mitigate its losses following any default.",
    ]) {
      expect((await run1(clause)).has("RE-007"), clause).toBe(false);
    }
  });
  it("still reports the clause missing when neither relet nor mitigation appears", async () => {
    expect(
      (await run1("Upon default, all rent for the remainder of the Term shall accelerate.")).has(
        "RE-007",
      ),
    ).toBe(true);
  });
});

/**
 * RE-003: a lease relieving the tenant of insurance names the same coverages
 * the requirement does, so it satisfied the presence check. In a net lease the
 * tenant's coverage is the premise of the structure — relieving it moves
 * casualty and liability risk back to the landlord.
 */
describe("RE-003 — tenant insurance requirement expressly waived", () => {
  const run = async (text: string) => {
    const res = await runEngine({
      rules: REAL_ESTATE_RULES,
      ctx: withPb(buildContext(["Terms", text]), NET_LEASE_PB),
      source_file: SRC,
    });
    return res.findings.filter((f) => f.rule_id === "RE-003").map((f) => f.title);
  };

  it("reports a waived insurance requirement as a denial", async () => {
    expect(
      await run(
        "Tenant shall not be required to carry any liability insurance or property insurance.",
      ),
    ).toEqual(["Tenant insurance requirement expressly waived"]);
  });

  it("still reports the clause missing on silence", async () => {
    expect(await run("Tenant shall pay base rent monthly in advance.")).toEqual([
      "Insurance requirements clause missing",
    ]);
  });

  it("stays silent on the compliant requirement", async () => {
    expect(
      await run(
        "Tenant shall maintain commercial general liability insurance and property insurance throughout the term.",
      ),
    ).toEqual([]);
  });
});

/**
 * The RE-003 denial frame must be bound to the TENANT. A compliant net lease
 * routinely says the landlord is not required to insure the tenant's own
 * property, and an unbound "not required to carry … insurance" pattern
 * accused it.
 */
describe("RE-003 — the denial frame is bound to the tenant", () => {
  it("does not accuse a compliant lease that relieves the LANDLORD", async () => {
    const res = await runEngine({
      rules: REAL_ESTATE_RULES,
      ctx: withPb(
        buildContext([
          "Insurance",
          "Tenant shall maintain commercial general liability insurance and property insurance. Landlord shall not be required to carry insurance on Tenant's personal property.",
        ]),
        NET_LEASE_PB,
      ),
      source_file: SRC,
    });
    expect(res.findings.filter((f) => f.rule_id === "RE-003").map((f) => f.title)).toEqual([]);
  });
});

describe("the SNDA covenants as an SNDA actually writes them (v1.1.0)", () => {
  /**
   * RE-047 is the N in SNDA, and it reported the non-disturbance covenant
   * missing — at `critical` — on the section headed "Non-Disturbance". The
   * covenant is written ACTIVELY and as an enumerated list, which is how every
   * SNDA writes it, and every branch wanted the passive "shall not be
   * disturbed". RE-051 missed the no-prepayment covenant the same way, and
   * again in the lender's mirror of it.
   */
  const SNDA_PB3: Playbook = { id: "snda", version: "1.0.0" };
  const fired = async (body: string) => {
    const ctx = withPb(buildContext(["SNDA", body]), SNDA_PB3);
    const run = await runEngine({ rules: REAL_ESTATE_RULES, ctx, source_file: SRC });
    return new Set(run.findings.map((f) => f.rule_id));
  };

  it("RE-047 reads the active, enumerated non-disturbance covenant", async () => {
    expect(
      (
        await fired(
          "So long as no Event of Default has occurred, Lender shall not (a) name Tenant as a defendant in any foreclosure except where joinder is required by law, or (b) terminate or disturb Tenant's leasehold estate or Tenant's possession, use, and quiet enjoyment of the premises.",
        )
      ).has("RE-047"),
    ).toBe(false);
  });

  it("RE-047 reads the survival sentence with foreclosure named last", async () => {
    expect(
      (
        await fired(
          "Tenant's rights under the Lease shall continue in full force in accordance with its terms notwithstanding any foreclosure, deed in lieu of foreclosure, or exercise of the power of sale.",
        )
      ).has("RE-047"),
    ).toBe(false);
  });

  it("RE-047 still fires on a subordination-only agreement", async () => {
    expect(
      (
        await fired(
          "The Lease is and shall remain subject and subordinate to the lien of the Security Instrument and to all renewals and extensions of it.",
        )
      ).has("RE-047"),
    ).toBe(true);
  });

  it("RE-051 reads the covenant inside an enumerated list", async () => {
    expect(
      (
        await fired(
          "Tenant shall not, without Lender's prior written consent, (a) amend the Lease in a manner that reduces rent, (b) terminate the Lease except as expressly permitted, or (c) prepay rent more than one month in advance.",
        )
      ).has("RE-051"),
    ).toBe(false);
  });

  it("RE-051 reads the successor-landlord mirror of the covenant", async () => {
    expect(
      (
        await fired(
          "A Successor Landlord shall not be bound by any rent or additional rent paid more than one month in advance.",
        )
      ).has("RE-051"),
    ).toBe(false);
  });

  it("RE-051 still fires when nothing restricts prepayment", async () => {
    expect(
      (
        await fired("Tenant shall attorn to and recognize the Successor Landlord as the landlord.")
      ).has("RE-051"),
    ).toBe(true);
  });
});

describe("RE-028 maintains whatever the easement exists for (v1.2.0)", () => {
  /**
   * The object of an easement's maintenance covenant is the thing the easement
   * is for. A utility easement maintains its FACILITIES, and the recognized
   * objects were "easement / premises / property / area / improvements /
   * surface", so a section headed "Maintenance and Standard of Work" reading
   * "Grantee shall maintain the facilities in good repair at its sole expense"
   * was reported missing — at `critical`.
   */
  const EASEMENT_PB2: Playbook = { id: "easement-agreement", version: "1.0.0" };
  const fired = async (body: string) => {
    const ctx = withPb(buildContext(["Easement", body]), EASEMENT_PB2);
    const run = await runEngine({ rules: REAL_ESTATE_RULES, ctx, source_file: SRC });
    return new Set(run.findings.map((f) => f.rule_id));
  };

  it("reads the covenant when its object is the facilities", async () => {
    expect(
      (
        await fired("Grantee shall maintain the facilities in good repair at its sole expense.")
      ).has("RE-028"),
    ).toBe(false);
  });

  it("reads it for a pipeline, a road, and a system", async () => {
    for (const clause of [
      "Grantee shall maintain the pipeline and appurtenances at its own cost.",
      "The Grantee agrees to maintain the access road in a passable condition.",
      "Grantee shall keep the system in good working order.",
    ]) {
      expect((await fired(clause)).has("RE-028"), clause).toBe(false);
    }
  });

  it("still fires on an easement that allocates no maintenance", async () => {
    expect(
      (
        await fired(
          "Grantor grants to Grantee a permanent non-exclusive easement over the strip described on Exhibit B for the purpose of ingress and egress.",
        )
      ).has("RE-028"),
    ).toBe(true);
  });
});

describe("RE-057 reads the continuing-liability clause both ways (v1.1.0)", () => {
  /**
   * The recognizers wanted "release of assignor" or "assignor continuing
   * liable". The clause is written the other two ways: as the NOUN in its own
   * heading, and as "Assignor is not released … Assignor REMAINS LIABLE to
   * Landlord". A section that states the point twice was reported as missing.
   */
  const ASSIGN_PB: Playbook = { id: "lease-assignment", version: "1.0.0" };
  const fired = async (body: string) => {
    const ctx = withPb(buildContext(["Assignment and Assumption of Lease", body]), ASSIGN_PB);
    const run = await runEngine({ rules: REAL_ESTATE_RULES, ctx, source_file: SRC });
    return new Set(run.findings.map((f) => f.rule_id));
  };

  it("reads 'Assignor is not released … remains liable'", async () => {
    expect(
      (
        await fired(
          "Assignor is not released from its obligations under the Lease. Assignor remains liable to Landlord for the full performance of the tenant's obligations for the balance of the Term.",
        )
      ).has("RE-057"),
    ).toBe(false);
  });

  it("reads the noun form in the heading", async () => {
    expect(
      (await fired("Assignor's Continuing Liability. Landlord may proceed against Assignor.")).has(
        "RE-057",
      ),
    ).toBe(false);
  });

  it("reads an express release too", async () => {
    expect(
      (
        await fired("Release of Assignor. Landlord releases Assignor from all further liability.")
      ).has("RE-057"),
    ).toBe(false);
  });

  it("still fires on an assignment that addresses neither", async () => {
    expect(
      (
        await fired(
          "Assignor assigns to Assignee all of Assignor's right, title, and interest in the Lease, and Assignee assumes the tenant's obligations.",
        )
      ).has("RE-057"),
    ).toBe(true);
  });
});
