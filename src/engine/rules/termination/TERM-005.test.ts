/**
 * TERM-005 reported "The contract does not state what happens upon
 * termination" about clauses that state it. The detector required the bare
 * phrase "upon termination" and a consequence AFTER it, which missed the two
 * forms the corpus writes: the compound trigger ("Upon expiration **or**
 * termination of this BAA, Business Associate shall … return … or destroy all
 * PHI") and the consequence stated before it ("Processing shall cease upon
 * termination of the MSA"). Regenerating the corpus removed 23 of these and
 * added nothing.
 */
import { describe, expect, it } from "vitest";
import { rule as TERM_005 } from "./TERM-005.js";
import { buildContext } from "../../_test-fixtures.js";

const doc = (...paras: string[]) => buildContext(["Term and Termination", ...paras]);

describe("TERM-005 — effect of termination", () => {
  it("reads a compound trigger", () => {
    expect(
      TERM_005.check(
        doc(
          "Upon expiration or termination of this BAA, Business Associate shall within thirty (30) days return to Covered Entity or destroy all PHI received from Covered Entity.",
        ),
      ),
    ).toBeNull();
  });

  it("reads a consequence stated before its trigger", () => {
    expect(TERM_005.check(doc("Processing shall cease upon termination of the MSA."))).toBeNull();
  });

  it("reads a modern data clause that returns data by export", () => {
    expect(
      TERM_005.check(
        doc(
          "Upon expiration or termination of the subscription for any reason, Customer shall have thirty (30) days to export all Customer Data from the Service in a machine-readable format.",
        ),
      ),
    ).toBeNull();
  });

  it("still fires when the contract says nothing about what follows termination", () => {
    expect(
      TERM_005.check(
        doc(
          "Either party may terminate this Agreement for convenience upon thirty (30) days written notice to the other party.",
        ),
      ),
    ).not.toBeNull();
  });

  it("does not borrow a consequence from a different sentence", () => {
    expect(
      TERM_005.check(
        doc(
          "Either party may terminate this Agreement upon notice. Vendor shall return any equipment loaned during onboarding within the first month of the Term.",
        ),
      ),
    ).not.toBeNull();
  });
});

describe("the 'upon such termination' construction/services consequence (v1.6.0)", () => {
  it("reads a completion-and-liability consequence introduced by 'Upon such termination'", () => {
    // The demonstrative "such" (pointing back at the termination-for-cause just
    // described) blocked the trigger, and "complete"/"be liable for" are not
    // CONSEQUENCE verbs, so a clear effect clause was reported as absent.
    expect(
      TERM_005.check(
        doc(
          "The Owner may terminate this Agreement for cause if the Contractor materially breaches and fails to cure within fourteen (14) days after written notice.",
          "Upon such termination, the Owner may complete the Work by whatever method it deems expedient, and the Contractor shall be liable for any costs exceeding the unpaid balance of the Contract Price.",
        ),
      ),
    ).toBeNull();
  });

  it("still fires on a bare 'upon such termination' cross-reference with no stated consequence", () => {
    expect(
      TERM_005.check(
        doc(
          "The Owner may terminate this Agreement for cause. The definitions in Section 1 apply upon such termination of this Agreement.",
        ),
      ),
    ).not.toBeNull();
  });
});

describe("the pay-through-termination-date wind-down (v1.1.0)", () => {
  it("reads pay-for-work-performed as an effect of termination", () => {
    const ctx = buildContext([
      "Term and Termination",
      "Customer may terminate this SOW for convenience on thirty (30) days written notice, in which case Customer shall pay for all Services performed and Deliverables completed or in progress through the termination date.",
    ]);
    expect(TERM_005.check(ctx)).toBeNull();
  });

  it("a failure-to-pay termination trigger is not an effect clause", () => {
    const ctx = buildContext([
      "Termination",
      "Either party may terminate this Agreement if the other party fails to pay any amount when due and does not cure within ten (10) days.",
    ]);
    expect(TERM_005.check(ctx)).not.toBeNull();
  });
});

describe("the conditional-termination consequence (v1.2.0)", () => {
  it("reads 'If Buyer terminates …, the deposit shall be returned' as an effect clause", () => {
    const ctx = buildContext([
      "Termination",
      "Either party may terminate this Agreement by written notice if the Closing has not occurred by November 30, 2026. If Buyer terminates for Seller's material breach, the earnest deposit shall be returned to Buyer.",
    ]);
    expect(TERM_005.check(ctx)).toBeNull();
  });
});

describe("the lease surrender consequence (v1.3.0)", () => {
  it("reads 'Upon expiration or termination, Tenant shall surrender the Premises'", () => {
    const ctx = buildContext([
      "Surrender",
      "Upon expiration or termination of this Lease, Tenant shall surrender the Premises in the condition required by this Lease, ordinary wear and tear excepted.",
    ]);
    expect(TERM_005.check(ctx)).toBeNull();
  });

  it("reads 'Tenant shall surrender possession upon termination'", () => {
    const ctx = buildContext([
      "Surrender",
      "Tenant shall surrender possession of the Premises to Landlord upon the termination of this Lease.",
    ]);
    expect(TERM_005.check(ctx)).toBeNull();
  });
});

describe("the survival clause is an effect of termination (v1.4.0)", () => {
  it("reads 'Sections 3-7 shall survive termination of this Agreement'", () => {
    const ctx = buildContext([
      "Survival",
      "Sections 3, 4, and 7 shall survive termination of this Agreement.",
    ]);
    expect(TERM_005.check(ctx)).toBeNull();
  });

  it("reads 'the confidentiality obligations survive the expiration or termination'", () => {
    const ctx = buildContext([
      "Term",
      "The confidentiality obligations survive the expiration or termination of this Agreement for three (3) years.",
    ]);
    expect(TERM_005.check(ctx)).toBeNull();
  });

  it("does not read a non-termination 'survive' as an effect clause", () => {
    const ctx = buildContext([
      "Term",
      "Either party may terminate this Agreement for convenience. The brand is expected to survive the market downturn for years to come.",
    ]);
    expect(TERM_005.check(ctx)).not.toBeNull();
  });

  it("reads the trigger-first order 'Upon termination, … Sections 4, 8 and 10 survive' (v1.4.1)", () => {
    const ctx = buildContext([
      "Termination",
      "Upon termination, your right to use the Service ends and Sections 4, 8, and 10 survive.",
    ]);
    expect(TERM_005.check(ctx)).toBeNull();
  });
});

describe("the purchase-agreement 'terminate this Agreement … refund' form (v1.4.2)", () => {
  it("reads 'may terminate this Agreement, in which case the Earnest Money is refunded'", () => {
    const ctx = buildContext([
      "Due Diligence",
      "The Buyer may terminate this Agreement before the end of the Due Diligence Period, in which case the Earnest Money is refunded.",
    ]);
    expect(TERM_005.check(ctx)).toBeNull();
  });

  it("reads 'may terminate this Agreement and receive a refund'", () => {
    const ctx = buildContext([
      "Casualty",
      "If the Property is materially damaged before Closing, the Buyer may terminate this Agreement and receive a refund of the Earnest Money.",
    ]);
    expect(TERM_005.check(ctx)).toBeNull();
  });

  it("does not read 'terminate any employee who fails to return property' as a wind-down", () => {
    const ctx = buildContext([
      "Conduct",
      "The Company may terminate any employee who fails to return company property after a warning.",
    ]);
    expect(TERM_005.check(ctx)).not.toBeNull();
  });

  it("reads an accrued-obligations / savings statement as effect-of-termination (v1.5.0)", () => {
    expect(
      TERM_005.check(
        buildContext([
          "Effect",
          "Termination shall not relieve either party of obligations accrued prior to the effective date of termination.",
        ]),
      ),
    ).toBeNull();
    expect(
      TERM_005.check(
        buildContext([
          "Effect",
          "Any termination of this Agreement shall be without prejudice to any other rights or remedies.",
        ]),
      ),
    ).toBeNull();
  });

  it("reads an 'upon the effective date of termination … destroy' wind-down (v1.5.0)", () => {
    expect(
      TERM_005.check(
        buildContext([
          "Effect",
          "Upon the effective date of termination, Licensee shall destroy all copies of the Software.",
        ]),
      ),
    ).toBeNull();
  });
});

describe("TERM-005 — the plainest consequence of all (v1.12.0)", () => {
  /**
   * "On termination, the Tolling Period ENDS and any applicable limitations
   * period RESUMES running." That is a textbook effect-of-termination clause,
   * and the recognized-consequence list held return / destroy / surrender /
   * survive but not "ends".
   */
  it("reads a consequence stated as ending or resuming", () => {
    for (const clause of [
      "On termination, the Tolling Period ends and any applicable limitations period resumes running, with the Tolling Period excluded from its computation.",
      "Upon termination of this Agreement, the license granted in Section 2 lapses and Licensee's rights expire.",
      "Upon expiration or termination, all obligations of the parties become void except those in Section 9.",
    ]) {
      expect(TERM_005.check(buildContext(["Term", clause])), clause).toBeNull();
    }
  });

  it("does not read a term definition as an effect-of-termination clause", () => {
    // The new branch is admitted only AFTER the trigger. "This Agreement ends
    // upon expiration of the Initial Term" defines a term; it does not state
    // what termination does.
    expect(
      TERM_005.check(
        buildContext([
          "Term",
          "This Agreement ends upon expiration of the Initial Term unless renewed.",
        ]),
      ),
    ).not.toBeNull();
  });
});

describe("TERM-005 — the active voice of release", () => {
  // "On termination, Factor shall release its security interest and file a
  // termination statement within ten days" is the wind-down clause of every
  // secured facility, and the consequence list held only the passive "is
  // released".
  it("reads 'shall release its security interest' as a consequence", () => {
    const ctx = buildContext([
      "8. Term and Termination",
      "On termination, Client shall pay all obligations then outstanding, and Factor shall release its security interest and file a termination statement within ten (10) days after Client's obligations are paid in full.",
    ]);
    expect(TERM_005.check(ctx)).toBeNull();
  });

  it("does not read a settlement's mutual release as a termination effect", () => {
    const ctx = buildContext([
      "5. Release",
      "The parties exchange mutual releases of all claims arising before the date of this Agreement.",
    ]);
    expect(TERM_005.check(ctx)).not.toBeNull();
  });
});

describe("TERM-005 — the consequence is that TITLE VESTS", () => {
  // A ground lease's effect-of-termination clause is the reversion: "On
  // expiration or earlier termination of this Lease, title to the
  // Improvements VESTS IN Landlord automatically … and Tenant shall DELIVER
  // the Improvements in good condition." Neither verb was in the consequence
  // list, so the clause that is the whole economic point of the lease read as
  // no effect-of-termination clause at all.
  it.each([
    "On expiration or earlier termination of this Lease, title to the Improvements vests in Landlord automatically, without payment.",
    "Upon termination, Tenant shall deliver the Improvements to Landlord in good condition and repair.",
    "On termination of this Lease, all rights granted revert to Licensor.",
  ])("is silent on %s", (clause) => {
    expect(TERM_005.check(buildContext(["Termination", clause]))).toBeNull();
  });

  it("does not read a delivery obligation with no termination trigger as one", () => {
    expect(
      TERM_005.check(
        buildContext([
          "Possession",
          "Landlord shall deliver possession of the Land free of occupants on the Commencement Date.",
        ]),
      ),
    ).not.toBeNull();
  });
});

describe("TERM-005 — transfer as a wind-down consequence", () => {
  // "On expiration or termination, Supplier shall, at Customer's request and
  // expense, continue to supply the Products for up to twelve (12) months,
  // TRANSFER the manufacturing process and all Customer-owned tooling and
  // materials, and cooperate in the qualification of an alternative supplier."
  it("reads a transition obligation stated as a transfer", () => {
    expect(
      TERM_005.check(
        buildContext([
          "Termination",
          "On expiration or termination, Supplier shall, at Customer's request and expense, continue to supply the Products for up to twelve (12) months, transfer the manufacturing process and all Customer-owned tooling and materials, and cooperate in the qualification of an alternative supplier.",
        ]),
      ),
    ).toBeNull();
  });
});

describe("TERM-005 — the preposition is AFTER as often as ON", () => {
  it("reads a data-return clause stated as 'within N days after termination'", () => {
    expect(
      TERM_005.check(
        buildContext([
          "Return and Destruction",
          "Within thirty (30) days after expiration or termination, Recipient shall destroy all copies of the Shared Data and shall certify the destruction in writing.",
        ]),
      ),
    ).toBeNull();
  });
});

/**
 * Two ways a plainly-stated effect went unread.
 */
describe("TERM-005 v1.17.0 — the inflected verb and the subsection number", () => {
  it("reads a consequence in the third person", () => {
    expect(
      TERM_005.check(doc("On the end of the internship, the Intern returns Company property.")),
    ).toBeNull();
  });

  it("reads across a subsection number in the survival list", () => {
    expect(
      TERM_005.check(
        doc(
          "On the end of the internship for any reason, Sections 4, 5, 7.3, and 8 continue in effect, the Intern returns Company property, and the Company completes any academic evaluation.",
        ),
      ),
    ).toBeNull();
  });

  /**
   * The widened window admits a period only when a DIGIT follows it, so a real
   * sentence end still bounds it: a trigger in one sentence cannot reach a
   * consequence in the next.
   */
  it("does not borrow a consequence from the next sentence", () => {
    expect(
      TERM_005.check(
        doc(
          "Upon termination the parties shall confer in good faith. The schedule is then agreed between them.",
        ),
      ),
    ).not.toBeNull();
  });
});

/**
 * The trigger is as often a WHEN-clause with a VERB as a prepositional phrase
 * with a noun (v1.19.0).
 *
 * "Unredeemed points are forfeited WHEN THE PROGRAM ENDS" states the effect of
 * termination exactly as plainly as "upon termination of the program,
 * unredeemed points are forfeited", and only the second was read — so a set of
 * loyalty terms whose sections 7 and 8 say what happens to the points was told
 * it says nothing.
 *
 * "if" is deliberately not a connector: widening to it let a severance clause
 * satisfy the check on the noun "release" in the consequence list, which is a
 * coincidence and not a statement of what happens on termination.
 */
describe("TERM-005 — the effect of termination stated as a when-clause", () => {
  it.each([
    [
      "when the program ends",
      "We may end the program on 90 days' notice. Unredeemed points are forfeited when the program ends.",
    ],
    ["the noun form", "Upon termination of the program, unredeemed points are forfeited."],
  ])("reads %s", (_label, clause) => {
    expect(TERM_005.check(buildContext(["Terms", clause]))).toBeNull();
  });

  it("still fires on a document that says nothing about what follows", () => {
    expect(
      TERM_005.check(
        buildContext([
          "Terms",
          "You earn 1 point per dollar spent on qualifying purchases before tax.",
        ]),
      ),
    ).not.toBeNull();
  });
});

/**
 * An explicit consequence connector (v1.20.0).
 *
 * "Either party may terminate the Tolling Period on thirty (30) days' written
 * notice to the other, after which the limitations period resumes running" is
 * the plainest effect-of-termination sentence a tolling agreement can write,
 * and every branch missed it. The object is a defined term rather than "this
 * Agreement", and "after which" is not a termination TRIGGER — a trigger has
 * to lead with "after TERMINATION". A correct tolling agreement was told it
 * does not state what happens on termination, in the paragraph where it does.
 */
describe("TERM-005 — 'after which' states the consequence", () => {
  const doc = (...paras: string[]) => buildContext(["Agreement", ...paras]);

  it.each([
    [
      "a suspended period that resumes",
      "Either party may terminate the Tolling Period on thirty (30) days' written notice to the other, after which the limitations period resumes running.",
    ],
    [
      "whereupon",
      "Customer may terminate the Order Form for convenience, whereupon Vendor shall delete all Customer Data within thirty days.",
    ],
    [
      "at which point",
      "The Company may terminate the Escrow at any time, at which point the Escrow Amount reverts to the Depositor.",
    ],
  ])("is silent on %s", (_label, text) => {
    expect(TERM_005.check(doc(text))).toBeNull();
  });

  // The branch is load-bearing, not incidental: the same sentences with the
  // connector and its consequence removed are exactly what the rule reports.
  it.each([
    [
      "a bare right to terminate",
      "Either party may terminate the Tolling Period on thirty (30) days' written notice to the other.",
    ],
    [
      "a termination right with no stated consequence",
      "Customer may terminate the Order Form for convenience at any time during the Term.",
    ],
  ])("still fires on %s", (_label, text) => {
    expect(TERM_005.check(doc(text))).not.toBeNull();
  });

  it("does not stitch a connector to an unrelated later clause", () => {
    // "after which" here introduces a renewal, not a wind-down, and the
    // consequence words that follow belong to a different sentence.
    expect(
      TERM_005.check(
        doc(
          "This Agreement may be terminated for cause. The initial term runs twelve months, after which it renews annually.",
          "Vendor returns equipment to its own warehouse each quarter.",
        ),
      ),
    ).not.toBeNull();
  });
});

// A complete construction subcontract states its wind-down twice — once in the
// for-cause clause, once in the for-convenience clause — and both were read as
// saying nothing (9.639.0). Two spellings were missing: the PASSIVE verb, and a
// cut-off written as "before termination" rather than "through the termination
// date".
describe("TERM-005 — payment for work performed BEFORE termination", () => {
  it.each([
    "Subcontractor shall be paid for Work properly performed before termination, less Contractor's reasonable cost of completion.",
    "Subcontractor shall be paid for Work performed prior to termination, materials properly ordered and not returnable, and demobilization costs.",
    "Supplier will pay for Services supplied up to the termination date.",
    "Buyer shall pay Seller for goods delivered and accepted before the effective date of termination.",
  ])("reads the wind-down: %s", (text) => {
    expect(TERM_005.check(doc(text))).toBeNull();
  });

  it("still fires when the only mention of payment is a failure-to-pay TRIGGER", () => {
    expect(
      TERM_005.check(
        doc(
          "Contractor may terminate this Subcontract if Subcontractor fails to pay its lower-tier subcontractors within thirty (30) days.",
        ),
      ),
    ).not.toBeNull();
  });
});

/**
 * A contingency clause states its condition at length before the effect: "If
 * Buyer notifies Seller in writing by April 24, 2026 that Buyer is not
 * satisfied with the inspection, this Agreement terminates and the earnest
 * money deposit is returned to Buyer." The conditional branch allowed 80
 * characters between "if" and "terminates", and a clean residential purchase
 * agreement was told it states no effect of termination.
 */
describe("TERM-005 — a contingency's long condition", () => {
  it("reads 'If Buyer notifies … inspection, this Agreement terminates and the deposit is returned'", () => {
    expect(
      TERM_005.check(
        buildContext([
          "Inspection",
          "If Buyer notifies Seller in writing by April 24, 2026 that Buyer is not satisfied with the inspection, this Agreement terminates and the earnest money deposit is returned to Buyer.",
        ]),
      ),
    ).toBeNull();
  });
});

describe("TERM-005 — removal of what was installed (1.24.0)", () => {
  it("reads 'on termination, Provider will remove the System'", () => {
    expect(
      TERM_005.check(
        doc(
          "On termination for Provider's default, Provider will remove the System and restore the roof at its own cost.",
        ),
      ),
    ).toBeNull();
  });

  it("still fires when removal is not tied to the agreement ending", () => {
    expect(
      TERM_005.check(doc("Provider will remove debris from the site at the end of each work day.")),
    ).not.toBeNull();
  });
});

describe("TERM-005 — sections that continue to apply (1.25.0)", () => {
  it("reads 'On termination, Sections 5, 7 and 10 continue to apply'", () => {
    expect(
      TERM_005.check(doc("On termination, Sections 5, 7 and 10 continue to apply.")),
    ).toBeNull();
  });

  it("does not take a bare 'continue' for a consequence", () => {
    expect(
      TERM_005.check(doc("On the end of each month, the parties continue their discussions.")),
    ).not.toBeNull();
  });
});

describe("TERM-005 — a final payment stated after the termination trigger", () => {
  const check = (...paras: string[]) =>
    TERM_005.check(buildContext(["Termination", ...paras] as [string, ...string[]]));
  it("reads the English employment contract's effect clause", () => {
    expect(
      check(
        "Either party may terminate on three months' notice.",
        "On termination you will be paid in lieu of accrued untaken holiday, and the Company may deduct the value of any holiday taken in excess of entitlement.",
      ),
    ).toBeNull();
  });

  it("does not read a holdover payment after expiration as an effect clause", () => {
    expect(
      check(
        "If Tenant remains in possession after expiration, Tenant shall pay holdover rent equal to two hundred percent of the Base Rent.",
      ),
    ).not.toBeNull();
  });

  it("still reports a failure-to-pay trigger with no consequence", () => {
    expect(
      check(
        "Either party may terminate this Agreement if the other fails to pay any amount when due.",
      ),
    ).not.toBeNull();
  });
});
