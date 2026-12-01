/**
 * IPDATA-005 flags a data-heavy document that names personal data / PHI but
 * cites no governing regime. A HIPAA authorization uses HIPAA's own statutory
 * terms of art ("Covered Entity", "45 CFR 164") rather than the literal
 * "HIPAA", and reading only the acronym reported it as regime-less (v1.1.0).
 */
import { describe, expect, it } from "vitest";
import { rule as IPDATA005 } from "./IPDATA-005.js";
import { buildContext } from "../../_test-fixtures.js";

describe("IPDATA-005 — HIPAA terms of art count as a regime reference", () => {
  it("stays silent when PHI appears with 'Covered Entity' but no literal 'HIPAA'", () => {
    expect(
      IPDATA005.check(
        buildContext([
          "Authorization",
          'I authorize Cedar Point Medical Center (the "Covered Entity") to disclose my protected health information to the recipient named above.',
        ]),
      ),
    ).toBeNull();
  });

  it("still fires when personal data appears with no regime reference at all", () => {
    expect(
      IPDATA005.check(
        buildContext([
          "Data",
          "The vendor processes the personal data of end users for analytics and reporting.",
        ]),
      ),
    ).not.toBeNull();
  });

  it("recognizes CPRA / LGPD / DPA / SCCs as regime references (v1.2.0)", () => {
    const base = "The Processor handles personal data on behalf of the Controller.";
    for (const regime of [
      "The parties comply with the CPRA.",
      "The parties comply with the LGPD.",
      "This Data Processing Agreement governs the processing.",
      "Cross-border transfers rely on the Standard Contractual Clauses.",
    ]) {
      expect(IPDATA005.check(buildContext(["Data", `${base} ${regime}`])), regime).toBeNull();
    }
  });

  it("does not treat a bare 'SCC' arbitration reference as a data regime", () => {
    // "SCC" also abbreviates the Stockholm Chamber of Commerce; only "SCCs" /
    // the spelled form counts, so an arbitration clause is not a false regime.
    expect(
      IPDATA005.check(
        buildContext([
          "Data",
          "The Processor handles personal data. Disputes are resolved by the SCC in Stockholm.",
        ]),
      ),
    ).not.toBeNull();
  });

  it("recognizes US sector / state regimes and transfer instruments (v1.3.0)", () => {
    // Absence detector: naming any of these regimes must SUPPRESS the finding
    // — flagging "regime missing" over a contract that cites GLBA / FERPA /
    // VCDPA / the Data Privacy Framework was a false positive.
    for (const regime of [
      "The parties shall comply with the Gramm-Leach-Bliley Act (GLBA).",
      "Student records are governed by FERPA.",
      "Services directed to children comply with COPPA.",
      "The parties shall comply with the Virginia Consumer Data Protection Act (VCDPA).",
      "The parties shall comply with the Colorado Privacy Act.",
      "Cross-border transfers rely on the EU-U.S. Data Privacy Framework.",
    ]) {
      expect(
        IPDATA005.check(
          buildContext([
            "Data",
            "The Company processes personal data of users.",
            "Compliance",
            regime,
          ]),
        ),
        regime,
      ).toBeNull();
    }
  });

  it("recognizes HIPAA spelled out and cited by C.F.R. Part (v1.5.0)", () => {
    // An estate instrument authorizing a successor trustee to receive medical
    // records names the statute in full and cites the regulation as a Part
    // range. Neither the spelled-out act nor "45 C.F.R. Parts 160 and 164"
    // was recognized, so the paragraph that cites HIPAA twice was reported as
    // citing no regime at all.
    for (const cite of [
      "This paragraph is intended to be a valid authorization under the Health Insurance Portability and Accountability Act of 1996 and 45 C.F.R. Parts 160 and 164.",
      "The parties comply with 45 C.F.R. Part 164.",
      "Disclosure is governed by 45 CFR 160 and 164.",
    ]) {
      expect(
        IPDATA005.check(
          buildContext([
            "Health Information",
            "The Trustees may receive protected health information about a Trustee.",
            "Compliance",
            cite,
          ]),
        ),
        cite,
      ).toBeNull();
    }
  });

  // A NOTICE OF PRIVACY PRACTICES is the instrument 45 C.F.R. § 164.520
  // requires, written for patients, and it speaks HIPAA's regulatory
  // vocabulary throughout without ever using the acronym.
  it("reads HIPAA's own vocabulary as naming the regime", () => {
    for (const clause of [
      "You have the right to inspect and obtain a copy of your health information in the designated record set.",
      "Most uses and disclosures of psychotherapy notes require your written authorization.",
      "You have the right to be notified if we discover a breach of your unsecured protected health information.",
    ]) {
      expect(
        IPDATA005.check(
          buildContext([
            "Notice of Privacy Practices",
            "We may use and disclose your protected health information to provide and coordinate your care.",
            clause,
          ]),
        ),
        clause,
      ).toBeNull();
    }
  });

  it("still reports a contract that touches personal data and names no regime", () => {
    expect(
      IPDATA005.check(
        buildContext([
          "Services Agreement",
          "The Supplier shall process personal information supplied by the Customer solely to provide the Services.",
        ]),
      ),
    ).not.toBeNull();
  });
});

describe("IPDATA-005 — national privacy laws outside the US and EU", () => {
  it("accepts the Privacy Act 1988 (Cth) and the Australian Privacy Principles", () => {
    expect(
      IPDATA005.check(
        buildContext([
          "Privacy",
          "The Supplier shall handle all personal information it receives in accordance with the Privacy Act 1988 (Cth) and the Australian Privacy Principles.",
        ]),
      ),
    ).toBeNull();
  });

  it("still flags personal information with no regime named", () => {
    expect(
      IPDATA005.check(
        buildContext([
          "Privacy",
          "The Supplier shall protect all personal information it receives.",
        ]),
      ),
    ).not.toBeNull();
  });
});

describe("IPDATA-005 — personal data the document denies", () => {
  it("does not ask for a privacy regime when the data contains no personal information", () => {
    const ctx = buildContext([
      "Data Security",
      "Licensee shall protect the Licensed Data using reasonable measures. The Licensed Data contains no personal information.",
    ]);
    expect(IPDATA005.check(ctx)).toBeNull();
  });

  it("still fires when the contract does process personal data", () => {
    const ctx = buildContext([
      "Data",
      "Vendor shall process personal data only on Customer's instructions.",
    ]);
    expect(IPDATA005.check(ctx)).not.toBeNull();
  });
});

describe("IPDATA-005 — a prohibition on handling personal data is not a denial", () => {
  it("still fires on 'is not permitted to sell personal data'", () => {
    const ctx = buildContext([
      "Data",
      "Vendor is not permitted to sell personal data received under this Agreement.",
    ]);
    expect(IPDATA005.check(ctx)).not.toBeNull();
  });
});

describe("IPDATA-005 — GDPR document types count as a regime reference (v1.10.0)", () => {
  // As a Notice of Privacy Practices names HIPAA by its terms of art, a DPIA /
  // ROPA names the GDPR by its — "Data Protection Impact Assessment" (Art. 35),
  // "Record of Processing Activities" (Art. 30), "Data Protection Officer"
  // (Arts. 37–39) — without necessarily writing "GDPR".
  const base = "The controller processes the personal data of data subjects.";
  for (const regime of [
    "This Data Protection Impact Assessment covers the new processing.",
    "This Record of Processing Activities is maintained under Article 30.",
    "The Data Protection Officer has reviewed the processing.",
  ]) {
    it(`stays silent on: ${regime.slice(0, 44)}`, () => {
      expect(IPDATA005.check(buildContext(["Assessment", `${base} ${regime}`])), regime).toBeNull();
    });
  }

  it("still fires on personal data with no GDPR term and no named regime", () => {
    expect(
      IPDATA005.check(
        buildContext(["Data", "We process the personal data of our users for internal analytics."]),
      ),
    ).not.toBeNull();
  });
});
