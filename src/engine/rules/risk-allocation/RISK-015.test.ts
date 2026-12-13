import { describe, expect, it } from "vitest";
import { rule as RISK_015 } from "./RISK-015.js";
import { rule as RISK_002 } from "./RISK-002.js";
import { rule as RISK_011 } from "./RISK-011.js";
import { buildContext } from "../../_test-fixtures.js";

describe("RISK-015 — indemnification without aggregate cap", () => {
  it("fires when indemnity present and no cap anywhere", () => {
    const ctx = buildContext([
      "Indemnification",
      "Vendor shall indemnify Customer against any third-party claim arising from the Service.",
    ]);
    const f = RISK_015.check(ctx);
    expect(f?.severity).toBe("warning");
    expect(f?.title).toMatch(/without aggregate cap/i);
  });

  it("fires when cap exists but explicitly carves out indemnification", () => {
    const ctx = buildContext([
      "Indemnification",
      "Vendor shall indemnify Customer against any third-party claim arising from the Service.",
      "Liability shall be limited to twelve months of fees paid, except for indemnification obligations.",
    ]);
    const f = RISK_015.check(ctx);
    expect(f).not.toBeNull();
    expect(f?.title).toMatch(/carved out of liability cap/i);
  });

  it("is silent when indemnity is subject to a general cap (no carve-out)", () => {
    const ctx = buildContext([
      "Indemnification",
      "Vendor shall indemnify Customer against any third-party claim arising from the Service.",
      "Aggregate liability shall not exceed twelve months of fees paid under this Agreement.",
    ]);
    expect(RISK_015.check(ctx)).toBeNull();
  });

  it("is silent when no indemnification language is present", () => {
    const ctx = buildContext([
      "Limitation of Liability",
      "Aggregate liability shall not exceed the fees paid in the preceding twelve months.",
    ]);
    expect(RISK_015.check(ctx)).toBeNull();
  });

  it("is silent when indemnification is expressly disclaimed", () => {
    // The bare `indemnification obligation` trigger must not fire on a document
    // that states the obligation is ABSENT — a confident false accusation.
    const ctx = buildContext([
      "Indemnification",
      "There is no indemnification obligation under this Agreement.",
    ]);
    expect(RISK_015.check(ctx)).toBeNull();
  });

  it("fires on `hold harmless` framing without a cap", () => {
    const ctx = buildContext([
      "Indemnity",
      "Customer agrees to defend and indemnify and hold Vendor harmless from any claim arising from Customer's use of the Service.",
    ]);
    expect(RISK_015.check(ctx)).not.toBeNull();
  });
});

describe("statutory D&O indemnification is uncapped by design (v1.2.0)", () => {
  const DANDO =
    "The Corporation shall indemnify and hold harmless, to the fullest extent permitted by the General Corporation Law of the State of Delaware, any person who was or is made a party to any proceeding by reason of the fact that such person is or was a director or officer of the Corporation.";

  it("stays silent on bylaws-style DGCL § 145 indemnification", () => {
    expect(RISK_015.check(buildContext(["Indemnification", DANDO]))).toBeNull();
  });

  it("still fires on a commercial indemnity with no cap", () => {
    const ctx = buildContext([
      "Indemnity",
      "Vendor shall indemnify and hold Customer harmless from all third-party claims arising out of Vendor's breach of this Agreement.",
    ]);
    expect(RISK_015.check(ctx)).not.toBeNull();
  });

  it("'fullest extent permitted by law' alone is not the statutory form", () => {
    const ctx = buildContext([
      "Indemnity",
      "Supplier shall indemnify Buyer to the fullest extent permitted by law from all claims arising from the Services.",
    ]);
    expect(RISK_015.check(ctx)).not.toBeNull();
  });
});

describe("RISK-002 — joint indemnities and cross-instrument references (v1.1.0)", () => {
  it("does not call a joint escrow-agent indemnity asymmetric", () => {
    const ctx = buildContext(
      [
        "Parties",
        'This Escrow Agreement is between Bluewater Acquisitions LLC ("Buyer") and Kestrel Manufacturing, Inc. ("Seller").',
      ],
      [
        "Recitals",
        "The escrow secures Seller's indemnification obligations under the Purchase Agreement.",
      ],
      [
        "Escrow Agent Indemnification",
        "Buyer and Seller shall jointly and severally indemnify and hold harmless the Escrow Agent from any losses arising out of its performance under this Agreement.",
      ],
    );
    expect(RISK_002.check(ctx)).toBeNull();
  });

  it("still flags a genuinely one-sided indemnity", () => {
    const ctx = buildContext(
      ["Parties", 'This MSA is between Acme Corp ("Customer") and Globex Systems LLC ("Vendor").'],
      [
        "Indemnity",
        "Vendor shall indemnify Customer against all third-party claims. Vendor shall indemnify Customer against IP infringement claims. Vendor shall indemnify Customer against data-breach claims.",
      ],
    );
    expect(RISK_002.check(ctx)).not.toBeNull();
  });
});

describe("RISK-011 — the escrow agent's fiduciary indemnity (v1.3.0)", () => {
  it("does not demand claims-procedure mechanics of an escrow-agent indemnity", () => {
    const ctx = buildContext([
      "Escrow Agent Indemnification",
      "Buyer and Seller shall jointly and severally indemnify and hold harmless the Escrow Agent from and against any losses, claims, and expenses arising out of its performance under this Agreement, except to the extent resulting from its gross negligence.",
    ]);
    expect(RISK_011.check(ctx)).toBeNull();
  });
});

describe("RISK-015 — the statutory indemnity without the 'fullest extent' formula", () => {
  // An LP or LLC agreement usually writes it plainly: "The Partnership shall
  // indemnify the GENERAL PARTNER and its officers, directors, members, and
  // employees against any loss arising out of the Partnership's business,
  // EXCEPT a loss resulting from FRAUD, WILLFUL MISCONDUCT, GROSS NEGLIGENCE,
  // or a knowing violation of law." That indemnity is uncapped by design, and
  // demanding an aggregate cap on it tells the drafter to break the entity
  // form. The governance-role indemnitee plus the statutory carve-out is the
  // discriminator.
  it("is silent on a partnership indemnifying its general partner", () => {
    expect(
      RISK_015.check(
        buildContext([
          "Indemnification",
          "The Partnership shall indemnify the General Partner and its officers, directors, members, and employees against any loss arising out of the Partnership's business, except a loss resulting from fraud, willful misconduct, gross negligence, or a knowing violation of law.",
        ]),
      ),
    ).toBeNull();
  });

  it("still reports a COMMERCIAL indemnity between two businesses", () => {
    // "Owner shall indemnify ... Manager ... other than a claim arising from
    // Manager's gross negligence" reads like the statutory carve-out, but the
    // indemnitor is a counterparty, not the entity. The ENTITY as indemnitor
    // is what makes an indemnity a governance one.
    expect(
      RISK_015.check(
        buildContext([
          "Indemnity",
          "Owner shall indemnify, defend, and hold harmless Manager against any claim arising out of the ownership or operation of the Property, other than a claim arising from Manager's gross negligence, willful misconduct, or breach of this Agreement.",
        ]),
      ),
    ).not.toBeNull();
  });

  it("still reports a COMMERCIAL indemnity with no cap", () => {
    expect(
      RISK_015.check(
        buildContext([
          "Indemnity",
          "Vendor shall indemnify Customer against any third-party claim arising out of the Services, including claims of infringement.",
        ]),
      ),
    ).not.toBeNull();
  });
});

/**
 * The THIRD-PARTY RELIANCE indemnity of a personal instrument (v1.8.0).
 *
 * "Any person who in good faith accepts this instrument without actual
 * knowledge that it is void may rely on it. I agree to indemnify any such
 * person for claims arising from that good-faith reliance" is UPOAA § 119, and
 * every durable power of attorney in the country carries it. A well-drafted POA
 * was told at `warning` that its indemnity had no aggregate cap — in a document
 * that has no liability cap because a power of attorney is not a bargain, which
 * is why the family already declines RISK-001 and RISK-005.
 */
describe("RISK-015 — a statutory reliance indemnity needs no cap", () => {
  const POA: [string, ...string[]] = [
    "Durable Power of Attorney",
    "I, Rosalind Achebe Kwan, of Columbus, Ohio, appoint my brother as my attorney-in-fact.",
    "Any person who in good faith accepts this instrument without actual knowledge that it is void, invalid, or terminated may rely on it. I agree to indemnify any such person for claims arising from that good-faith reliance.",
  ];

  it("is silent on the reliance indemnity", () => {
    expect(RISK_015.check(buildContext(POA))).toBeNull();
  });

  // Load-bearing: an ordinary commercial indemnity in the same document still
  // reports, so the carve-out reads the reliance pair and not the word.
  it("still reports a commercial indemnity with no cap", () => {
    expect(
      RISK_015.check(
        buildContext([
          "Services Agreement",
          "Vendor shall indemnify Customer against any third-party claim that the Services infringe a patent or copyright.",
        ]),
      ),
    ).not.toBeNull();
  });
});

describe('RISK-015 — a party\'s "limited liability company" is not a cap', () => {
  it("fires on an uncapped indemnity between two LLCs", () => {
    const f = RISK_015.check(
      buildContext([
        "Franchise Agreement",
        'This Agreement is made by and between Copperleaf Kitchens Franchising, LLC, a Delaware limited liability company ("Franchisor"), and Meridian Hospitality Group LLC, an Arizona limited liability company ("Franchisee").',
        "Franchisor shall indemnify Franchisee against a claim that Franchisee's authorized use of the Marks infringes another party's trademark rights.",
      ]),
    );
    expect(f).not.toBeNull();
  });
});
