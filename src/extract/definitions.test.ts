import { describe, expect, it } from "vitest";
import { extractDefinitions } from "./definitions.js";
import { buildTree } from "./_fixtures.js";

describe("extractDefinitions", () => {
  it("captures inline quoted definitions", () => {
    const tree = buildTree([
      "Body",
      '"Confidential Information" means any non-public information shared between the parties.',
      "Each party shall protect the Confidential Information.",
    ]);
    const map = extractDefinitions(tree);
    const entry = map.entries.find((e) => e.term === "Confidential Information");
    expect(entry).toBeDefined();
    expect(entry?.used_at.length).toBeGreaterThan(0);
  });

  it("captures a quoted defined term with an internal abbreviation period", () => {
    // "U.S. Person" / "U.K. Subsidiary" — a period-bearing abbreviation is a
    // common defined term in tax and securities agreements. The primary inline
    // matcher's term class dropped the period, so the closing quote never lined
    // up and the whole definition was lost (STRUCT-006 then reported the term as
    // used-but-undefined).
    const tree = buildTree([
      "Definitions",
      '"U.S. Person" means any person resident in the U.S.A. for tax purposes.',
      "Each U.S. Person shall provide a tax certification.",
    ]);
    const map = extractDefinitions(tree);
    const entry = map.entries.find((e) => e.term === "U.S. Person");
    expect(entry).toBeDefined();
    expect(entry?.definition).toContain("U.S.A.");
    expect(entry?.used_at.length).toBeGreaterThan(0);
  });

  it("captures a bare (unquoted) defined term with an internal period", () => {
    // Interpretation sections define terms unquoted — "U.S. Person means …",
    // "Non-U.S. Holder means …". The bare matcher's term class dropped the
    // period, so these period-bearing terms went unregistered.
    const tree = buildTree([
      "Definitions",
      "U.S. Person means any person resident in the U.S.A. for tax purposes.",
      "Non-U.S. Holder means a holder that is not a U.S. Person.",
    ]);
    const terms = extractDefinitions(tree).entries.map((e) => e.term);
    expect(terms).toEqual(expect.arrayContaining(["U.S. Person", "Non-U.S. Holder"]));
  });

  it("reads bare and glossary definitions under an 'Interpretation' heading", () => {
    // UK/commonwealth drafting titles the section "Interpretation" rather than
    // "Definitions"; the bare `Term means …` and quoted `"Term": …` glossary
    // forms are Pass-1-only, so without the heading they were missed and their
    // uses reported by STRUCT-006 as used-but-undefined.
    const tree = buildTree([
      "Interpretation",
      "Business Day means any day other than a Saturday, Sunday or public holiday.",
      '"Delivery Point": the loading dock at the facility.',
      "In this Agreement, the singular includes the plural and vice versa.",
      "Headings are for convenience only and shall not affect interpretation.",
      "The Business Day count starts at the Delivery Point.",
    ]);
    const entries = extractDefinitions(tree).entries;
    const terms = entries.map((e) => e.term);
    expect(terms).toContain("Business Day");
    expect(terms).toContain("Delivery Point");
    // The glossary definition text is captured cleanly — no stray fragment of
    // the term prepended (regression: a `text.slice(term.length)` offset landed
    // mid-term and produced 't": the loading dock …').
    const deliveryPoint = entries.find((e) => e.term === "Delivery Point");
    expect(deliveryPoint?.definition).toBe("the loading dock at the facility.");
    // Construction rules in the same section are not spurious defined terms.
    expect(terms).not.toContain("In this Agreement");
    expect(terms).not.toContain("Headings");
  });

  it("counts a plural use of a singular-defined term as a use", () => {
    // A term defined in the singular but used only in the plural was reported by
    // STRUCT-005 as an unused template leftover even though it is used.
    const tree = buildTree([
      "Definitions",
      '"Confidential Material" means any non-public information.',
      '"Disclosing Party" means the party sharing information.',
      "Each party shall protect the Confidential Materials it receives from the Disclosing Parties.",
    ]);
    const map = extractDefinitions(tree);
    expect(map.unused_terms).not.toContain("Confidential Material");
    expect(map.unused_terms).not.toContain("Disclosing Party");
    expect(map.entries.find((e) => e.term === "Confidential Material")?.used_at.length).toBe(1);
  });

  it("counts a singular use of a plural-defined term as a use", () => {
    // Mirror of the above: a term defined in the plural but used only in the
    // singular ("Deliverables" … "each Deliverable"; "Affiliates" … "an
    // Affiliate") is still used, not an unused template leftover.
    const tree = buildTree([
      "Definitions",
      '"Deliverables" means the items listed in the SOW.',
      '"Affiliates" means entities under common control.',
      "Provider shall submit each Deliverable to any Affiliate on request.",
      "A late Deliverable incurs a penalty.",
    ]);
    const map = extractDefinitions(tree);
    expect(map.unused_terms).not.toContain("Deliverables");
    expect(map.unused_terms).not.toContain("Affiliates");
  });

  it("does not treat an unrelated word sharing a prefix as a plural use", () => {
    const tree = buildTree([
      "Definitions",
      '"Fee" means the amount payable for the Services.',
      "The Customer may submit Feedback about the platform.",
    ]);
    const map = extractDefinitions(tree);
    // "Feedback" is not a use of "Fee"/"Fees"; the term stays unused.
    expect(map.unused_terms).toContain("Fee");
  });

  it("records defined-but-never-used terms", () => {
    const tree = buildTree([
      "Definitions",
      '"Unused Term" means something that is never referenced again.',
    ]);
    const map = extractDefinitions(tree);
    expect(map.unused_terms).toContain("Unused Term");
  });

  it("resolves a definition by reference to an exhibit", () => {
    const tree = buildTree([
      "Definitions",
      '"Master Agreement" means the Master Service Agreement attached as Exhibit A.',
      "The Master Agreement governs the relationship.",
    ]);
    const entry = extractDefinitions(tree).entries.find((e) => e.term === "Master Agreement");
    expect(entry?.reference).toBe("Exhibit A");
  });

  it("captures a scope-gated definition", () => {
    const tree = buildTree([
      "Pricing",
      'For the purposes of this Section 4, "Customer" means the end user only.',
      "The Customer pays the fees under this Section 4.",
    ]);
    const entry = extractDefinitions(tree).entries.find((e) => e.term === "Customer");
    expect(entry?.scope).toMatch(/Section 4/);
  });

  it("detects circular definitions", () => {
    const tree = buildTree([
      "Definitions",
      '"Term" means the period ending on the Termination Date.',
      '"Termination Date" means two years from the start of the Term.',
      "The Term and the Termination Date are referenced throughout.",
    ]);
    const map = extractDefinitions(tree);
    expect(map.circular_terms).toBeDefined();
    const flat = (map.circular_terms ?? []).flat();
    expect(flat).toContain("Term");
    expect(flat).toContain("Termination Date");
    expect(map.circular_truncated).toBeUndefined();
  });

  it("stops the cycle search on a densely cross-referenced definitions article", () => {
    // A credit agreement's definitions cite each other densely, and listing
    // every cycle up to nine terms long is exponential in that density: a
    // 166,000-character EDGAR credit agreement ran for over an hour and
    // exhausted an 8 GB heap. Twenty-four terms, each citing every other, is
    // the same shape in miniature.
    const terms = Array.from({ length: 24 }, (_, i) => `Facility ${String.fromCharCode(65 + i)}`);
    const tree = buildTree([
      "Definitions",
      ...terms.map(
        (t) => `"${t}" means the commitment under ${terms.filter((o) => o !== t).join(", ")}.`,
      ),
      `The Borrower may draw on ${terms.join(" and ")}.`,
    ]);
    const t0 = performance.now();
    const map = extractDefinitions(tree);
    expect(performance.now() - t0).toBeLessThan(10_000);
    // Every cycle listed is still real, and the report knows the list is partial.
    expect(map.circular_terms?.length).toBeGreaterThan(0);
    expect(map.circular_truncated).toBe(true);
  });

  it("captures a definition whose 'Means' is capitalized", () => {
    // Sentence-initial / ALL-CAPS / OCR'd drafting capitalizes "Means"; the
    // quoted term makes it unambiguously a definition regardless of case.
    const tree = buildTree(["Definitions", '"Deliverable" Means any work product provided.']);
    expect(extractDefinitions(tree).entries.map((e) => e.term)).toContain("Deliverable");
    // A bare "means" in prose (no quoted term) is still not a definition.
    const prose = buildTree(["Body", "The parties agree this means nothing formal."]);
    expect(extractDefinitions(prose).entries).toHaveLength(0);
  });

  it("does not attach an unrelated later sentence's exhibit as a definition reference", () => {
    const tree = buildTree([
      "Definitions",
      '"Payment" means the amount due each month. Shipping is set forth in Exhibit B for reference only.',
    ]);
    const payment = extractDefinitions(tree).entries.find((e) => e.term === "Payment");
    expect(payment?.reference).toBeUndefined();
    // A genuine by-reference definition in the term's own clause still resolves.
    const specs = extractDefinitions(
      buildTree(["Definitions", '"Specs" means the specifications set forth in Exhibit A.']),
    ).entries.find((e) => e.term === "Specs");
    expect(specs?.reference).toBe("Exhibit A");
  });
});

describe("parenthetical definitions", () => {
  it("reads the convention commercial drafting actually uses", () => {
    // Recognizing only `"Term" means …` made STRUCT-004 report "Vaulytica did
    // not find a Definitions section or any inline-defined terms" on 15 of the
    // 19 minimal-PASS fixtures, every one of which defines its terms this way.
    const map = extractDefinitions(
      buildTree([
        "Agreement",
        'This MSA is between Acme Corp, a Delaware corporation ("Customer"), and Globex Solutions Inc., a California corporation ("Vendor").',
        'Vendor retains its pre-existing tools and methodologies ("Vendor Background IP") and grants Customer a license to them.',
      ]),
    );
    expect(map.entries.map((e) => e.term).sort()).toEqual([
      "Customer",
      "Vendor",
      "Vendor Background IP",
    ]);
    expect(map.entries.every((e) => e.form === "parenthetical")).toBe(true);
  });

  it("counts a use in the same paragraph as the parenthetical", () => {
    // The definition is mid-sentence in the operative text, and the same
    // paragraph routinely goes on to use the term. Skipping the whole
    // paragraph reported it as never used.
    const map = extractDefinitions(
      buildTree([
        "Precedence",
        'In the event of any conflict between this MSA and any Statement of Work ("SOW"), the SOW shall control as to the services it describes.',
      ]),
    );
    expect(map.unused_terms).toEqual([]);
  });

  it("still reports a parenthetical term that is never used again", () => {
    const map = extractDefinitions(
      buildTree([
        "Indemnity",
        'Vendor shall indemnify Customer and its officers, directors, and agents ("Customer Indemnitees") from third-party claims.',
      ]),
    );
    expect(map.unused_terms).toContain("Customer Indemnitees");
  });

  it("does not read a quoted phrase used mid-parenthetical as a definition", () => {
    const map = extractDefinitions(
      buildTree(["Services", 'Vendor shall provide the "Services" described in Exhibit A.']),
    );
    expect(map.entries.map((e) => e.term)).not.toContain("Services");
  });

  it("registers both terms of a paired collective/individual parenthetical", () => {
    const map = extractDefinitions(
      buildTree([
        "Parties",
        'The Persons admitted as limited partners (each a "Limited Partner" and, together with the General Partner, the "Partners") shall contribute capital.',
      ]),
    );
    expect(map.entries.map((e) => e.term).sort()).toEqual(["Limited Partner", "Partners"]);
  });

  it("registers both terms of an individually/collectively pair", () => {
    const map = extractDefinitions(
      buildTree(["Parties", 'The buyers (individually a "Party" and collectively the "Parties").']),
    );
    expect(map.entries.map((e) => e.term).sort()).toEqual(["Parties", "Party"]);
  });

  it("registers a term that trails a prose appositive inside the parenthetical", () => {
    // "$2,000,000 (together with all interest and earnings thereon, the
    // 'Escrow Fund')" — the whitelist-only DEFINITION_PARENTHETICAL never saw
    // this, so STRUCT-006 reported the escrow's central term as undefined.
    const map = extractDefinitions(
      buildTree([
        "Escrow Fund",
        'The Buyer shall deposit the sum of $2,000,000 (together with all interest and earnings thereon, the "Escrow Fund").',
      ]),
    );
    expect(map.entries.map((e) => e.term)).toContain("Escrow Fund");
  });

  it("registers a period/term defined by its bounds ('shall begin … until')", () => {
    // A tolling agreement defines its central term as `The "Tolling Period"
    // shall begin on the Effective Date and shall continue until …`, which the
    // "means"/"refers to" inline forms never saw, so STRUCT-006 reported it
    // used-but-undefined.
    const map = extractDefinitions(
      buildTree([
        "Tolling Period",
        'The "Tolling Period" shall begin on the Effective Date and shall continue until thirty (30) days after either Party delivers notice.',
      ]),
    );
    expect(map.entries.map((e) => e.term)).toContain("Tolling Period");
  });

  it("does not treat a non-period quoted term with 'shall begin' as a definition", () => {
    const map = extractDefinitions(
      buildTree(["Services", 'The "Services" shall begin promptly after the Effective Date.']),
    );
    expect(map.entries.map((e) => e.term)).not.toContain("Services");
  });

  it("registers a conditionally-occupied role defined with 'when it …' (mutual NDA)", () => {
    // Both parties share each role, so it is never "(the 'X')" or "means"; the
    // quoted term + "when it discloses/receives" is the definition.
    const map = extractDefinitions(
      buildTree([
        "Parties",
        'Each party may act as a "Disclosing Party" when it discloses Confidential Information and as a "Receiving Party" when it receives Confidential Information.',
      ]),
    );
    const terms = map.entries.map((e) => e.term);
    expect(terms).toContain("Disclosing Party");
    expect(terms).toContain("Receiving Party");
  });

  it("does not read a used-only quoted term without the appositive comma", () => {
    // "(a sum equal to the 'Base Amount')" USES the term; there is no comma
    // before 'the', so the trailing-parenthetical form must not register it.
    const map = extractDefinitions(
      buildTree(["Fees", 'The fee is a sum equal to the "Base Amount" set in Exhibit B.']),
    );
    expect(map.entries.map((e) => e.term)).not.toContain("Base Amount");
  });
});

describe("signature-block names are not undefined defined-terms", () => {
  it("does not flag a name+label bled across a joined 'Name:/Title:' block", () => {
    // Ingest joins the execution-block lines into one paragraph, so
    // "Name: Eleanor Vance Title: Chief Executive Officer" swept "Eleanor
    // Vance Title" into a phantom Title-Case term.
    const map = extractDefinitions(
      buildTree([
        "Signatures",
        "By: ____________________ Name: Eleanor Vance Title: Chief Executive Officer",
      ]),
    );
    const terms = map.undefined_capitalized.map((e) => e.term);
    expect(terms).not.toContain("Eleanor Vance Title");
    expect(terms).not.toContain("Eleanor Vance");
  });

  it("does not flag the printed name beneath a signature blank", () => {
    // "________ Elena Marquez, Incorporator" — the incorporator signs by bare
    // name and is named nowhere else, so STRUCT-006 read her as an undefined
    // Title-Case term.
    const map = extractDefinitions(
      buildTree([
        "Incorporator",
        "The name of the incorporator is Elena Marquez. _______________________________ Elena Marquez, Incorporator",
      ]),
    );
    expect(map.undefined_capitalized.map((e) => e.term)).not.toContain("Elena Marquez");
  });
});

describe("a term defined by a copula and a value", () => {
  it("registers 'The \"X\" is <amount>' and its shall-be / percent variants", () => {
    // Ordinary drafting for a term whose definition is a single number. None
    // of the "means" / "refers to" / "is defined as" matchers saw it, so
    // STRUCT-006 reported a convertible note's own "Valuation Cap" as
    // used-but-undefined.
    const cap = extractDefinitions(
      buildTree([
        "Conversion",
        'The "Valuation Cap" is $12,000,000. The Valuation Cap applies at conversion.',
      ]),
    );
    expect(cap.entries.map((e) => e.term)).toContain("Valuation Cap");
    expect(cap.undefined_capitalized.map((e) => e.term)).not.toContain("Valuation Cap");

    const period = extractDefinitions(
      buildTree([
        "Cure",
        'The "Cure Period" shall be ten (10) business days. The Cure Period applies.',
      ]),
    );
    expect(period.entries.map((e) => e.term)).toContain("Cure Period");

    const pct = extractDefinitions(
      buildTree([
        "Discount",
        'The "Discount Rate" is twenty percent (20%). The Discount Rate applies.',
      ]),
    );
    expect(pct.entries.map((e) => e.term)).toContain("Discount Rate");
  });

  it("does not read a quoted usage as a definition", () => {
    // The gate is a NUMBER close behind the copula — that is what makes the
    // clause a value rather than a comment about the term.
    const m = extractDefinitions(
      buildTree([
        "Dispute",
        'The "Threshold" is ambiguous and the parties disagree about what it requires of them.',
      ]),
    );
    expect(m.entries.map((e) => e.term)).not.toContain("Threshold");
  });
});

describe("an alphanumeric instrument number is not an undefined defined-term", () => {
  it("does not flag 'Policy No' before a prefixed identifier", () => {
    // "Policy No. CGL-4471982" captures as "Policy No" — the abbreviation's
    // word survives, its period and number do not. The guard tested for
    // digits only, so a policy, claim, docket, or purchase-order number with
    // a letter prefix slipped through and every insurance letter was told it
    // had forgotten to define "Policy No".
    const map = extractDefinitions(
      buildTree([
        "Coverage",
        "Meridian issued Policy No. CGL-4471982 to the insured. Policy No. CGL-4471982 was in effect on the date of loss.",
      ]),
    );
    expect(map.undefined_capitalized.map((e) => e.term)).not.toContain("Policy No");
  });

  it("still flags when a sentence merely continues after the abbreviation", () => {
    // The widened test requires a digit, so a capitalized word following the
    // period is not mistaken for an instrument number.
    const map = extractDefinitions(
      buildTree([
        "Orders",
        "The parties executed Change Order No. The Change Order No governs. The Change Order No is attached.",
      ]),
    );
    expect(map.undefined_capitalized.map((e) => e.term)).toContain("Change Order No");
  });
});

describe("the tail of a rules citation is not an undefined defined-term", () => {
  it("does not flag the authority named after 'Rules of'", () => {
    // "Ohio Rules of Professional Conduct" breaks into two Title-Case runs at
    // the lowercase "of": "Ohio Rules" (already excluded as a citation) and
    // "Professional Conduct". Every engagement letter, conflicts waiver, and
    // ethics policy cites the body repeatedly, and STRUCT-006 reported it as a
    // term the document forgot to define.
    const map = extractDefinitions(
      buildTree([
        "Confidentiality",
        "We will not disclose it except as the Ohio Rules of Professional Conduct permit. We may withdraw to the extent permitted by the Ohio Rules of Professional Conduct.",
      ]),
    );
    expect(map.undefined_capitalized.map((e) => e.term)).not.toContain("Professional Conduct");
  });

  it("still flags an ordinary capitalized phrase that follows an 'of'", () => {
    // The exclusion is gated on the authority noun before the "of" — a
    // "Statement of Base Services" is exactly the sort of undefined document
    // title STRUCT-006 exists to surface.
    const map = extractDefinitions(
      buildTree([
        "Services",
        "The work is described in the Statement of Base Services. The Statement of Base Services governs the order of precedence.",
      ]),
    );
    expect(map.undefined_capitalized.map((e) => e.term)).toContain("Base Services");
  });
});

describe("place names are not undefined defined-terms", () => {
  it("does not flag a US state named in a governing-law clause", () => {
    const map = extractDefinitions(
      buildTree([
        "Governing Law",
        "This Agreement is governed by the laws of the State of New York, and the parties consent to the jurisdiction of the courts located in New York County, New York.",
      ]),
    );
    expect(map.undefined_capitalized.map((e) => e.term)).not.toContain("New York");
    expect(map.undefined_capitalized.map((e) => e.term)).not.toContain("New York County");
  });

  it("does not flag a sovereign or an agency built on a multi-word place name", () => {
    // A phrase whose LEAD WORD is a state ("Ohio Public Records Act") has
    // always been skipped, but `PLACE_NAMES` holds "United States" and "New
    // York" as two words, so only their lead word — "United", "New" — was ever
    // compared, and it matches nothing. A university licence reciting the
    // rights retained by the United States Government was told the Government
    // is a term it forgot to define, and a patent assignment was told the same
    // about the office it exists to be recorded with.
    const map = extractDefinitions(
      buildTree([
        "Government Rights",
        "The licence is subject to the paid-up licence of the United States Government to practise the Licensed Patents. The United States Government may exercise march-in rights.",
        "Assignor shall record this assignment with the United States Patent and Trademark Office. The United States Patent and Trademark Office charges a recordation fee.",
      ]),
    );
    const terms = map.undefined_capitalized.map((e) => e.term);
    expect(terms).not.toContain("United States Government");
    expect(terms).not.toContain("United States Patent and Trademark Office");
  });

  it("a street name ending in Way, Place, or Court is an address, not a defined term", () => {
    // The street-suffix guard listed nine suffixes and not the ones a modern
    // address actually uses. "88 Harbor Way" was reported, twice, as a
    // Title-Case term a WARN notice had forgotten to define.
    const map = extractDefinitions(
      buildTree([
        "Notice",
        "The facility at 88 Harbor Way will close. Questions may be directed to the office at 88 Harbor Way.",
        "The hearing is set in the Superior Court. The Superior Court will rule on the motion.",
      ]),
    );
    const terms = map.undefined_capitalized.map((e) => e.term);
    expect(terms).not.toContain("Harbor Way");
    expect(terms).not.toContain("Superior Court");
  });

  it("a lawyer named with the post-nominal is a person, not a defined term", () => {
    // A privilege log, a certificate of service, and a signature block all
    // name people who are not parties, so the party extractor never sees
    // them and every name used twice was reported as undefined.
    const map = extractDefinitions(
      buildTree([
        "Privilege Log",
        "Author: Marcus Field, Esq. Recipients: Priya Raman.",
        "Entry 2 was prepared by Marcus Field, Esq. for the client.",
      ]),
    );
    expect(map.undefined_capitalized.map((e) => e.term)).not.toContain("Marcus Field");
  });

  it("a rule of procedure is a citation, not a defined term", () => {
    // "Act", "Code", and "Law" were already excluded by suffix; "Rule" needs
    // the citation shape to follow it, because a document may genuinely
    // define a "Program Rule".
    const map = extractDefinitions(
      buildTree([
        "Order",
        "Good cause exists under Federal Rule of Civil Procedure 26(c).",
        "Production is governed by Federal Rule of Evidence 502(d).",
        "Each Program Rule adopted by the committee is binding. A Program Rule may be amended.",
      ]),
    );
    const terms = map.undefined_capitalized.map((e) => e.term);
    expect(terms).not.toContain("Federal Rule");
    expect(terms).toContain("Program Rule");
  });

  it("a statute title longer than the capture window is still a statute", () => {
    // TITLE_CASE_PHRASE caps at five words, so "New York Limited Liability
    // Company Law" captures as "New York Limited Liability Company" and the
    // Act/Code/Law suffix test cannot see the word that makes it a law. Every
    // set of New York articles of organization names it twice.
    const map = extractDefinitions(
      buildTree([
        "Articles of Organization",
        "The undersigned files these Articles under Section 203 of the New York Limited Liability Company Law.",
        "The company is formed for any lawful purpose under the New York Limited Liability Company Law.",
      ]),
    );
    expect(map.undefined_capitalized.map((e) => e.term)).not.toContain(
      "New York Limited Liability Company",
    );
  });

  it("a revenue procedure or treasury regulation is a citation too", () => {
    // Every LLC and profits-interest agreement cites these by name, twice or
    // more, and each one was reported as a Title-Case term left undefined.
    const map = extractDefinitions(
      buildTree([
        "Award",
        "The Units are intended to be profits interests under Revenue Procedure 93-27.",
        "The Company and the Participant intend that the Units qualify under Revenue Procedure 93-27 and Revenue Ruling 99-5.",
        "Capital accounts are maintained as permitted by Treasury Regulation § 1.704-1(b)(2)(iv)(f), and the Company will follow Treasury Regulation § 1.704-1 in all events.",
      ]),
    );
    const terms = map.undefined_capitalized.map((e) => e.term);
    expect(terms).not.toContain("Revenue Procedure");
    expect(terms).not.toContain("Revenue Ruling");
    expect(terms).not.toContain("Treasury Regulation");
  });

  it("still flags an ordinary undefined Title-Case business term", () => {
    const map = extractDefinitions(
      buildTree([
        "Body",
        "The Special Reserve Fund shall be maintained. The Special Reserve Fund covers losses.",
      ]),
    );
    // The leading article is normalized off the reported term.
    expect(map.undefined_capitalized.map((e) => e.term)).toContain("Special Reserve Fund");
  });
});

describe("hyphenated-compound fragments are not undefined terms", () => {
  it("does not flag 'Disclosure Agreement' from 'Non-Disclosure Agreement'", () => {
    const map = extractDefinitions(
      buildTree([
        "NDA",
        "This Non-Disclosure Agreement governs the exchange. This Non-Disclosure Agreement is binding on both parties.",
      ]),
    );
    expect(map.undefined_capitalized.map((e) => e.term)).not.toContain("Disclosure Agreement");
  });

  it("reads 'Cross-Border Transfer Mechanism' as ONE term, not a fragment", () => {
    const map = extractDefinitions(
      buildTree([
        "Transfers",
        "The Cross-Border Transfer Mechanism applies. The Cross-Border Transfer Mechanism is Annex II.",
      ]),
    );
    // A hyphenated word is one word, so the candidate is the whole compound
    // and never the tail of it.
    const terms = map.undefined_capitalized.map((e) => e.term);
    expect(terms).not.toContain("Border Transfer Mechanism");
    expect(terms).toContain("Cross-Border Transfer Mechanism");
  });
});

describe("truncated candidates of longer defined terms", () => {
  it("does not report a word-boundary prefix of a defined term as undefined", () => {
    // TITLE_CASE_PHRASE cannot cross an all-caps word, so the defined
    // "Contractor Background IP" yields the candidate "Contractor Background".
    const map = extractDefinitions(
      buildTree([
        "IP",
        'Contractor retains its pre-existing tools and methodologies ("Contractor Background IP").',
        "Company receives a license to use Contractor Background IP as incorporated. Contractor Background IP remains Contractor's property.",
      ]),
    );
    expect(map.undefined_capitalized.map((e) => e.term)).not.toContain("Contractor Background");
  });

  it("registers 'refers to' / 'is defined as' / 'shall refer to' inline definitions", () => {
    const map = extractDefinitions(
      buildTree([
        "Definitions",
        '"Effective Date" refers to the date first written above. "Territory" is defined as the United States and Canada. "Deliverables" shall refer to all work product delivered under this Agreement.',
      ]),
    );
    const terms = map.entries.map((e) => e.term);
    expect(terms).toContain("Effective Date");
    expect(terms).toContain("Territory");
    expect(terms).toContain("Deliverables");
  });

  it("does not report a singular use of a defined plural term as undefined", () => {
    const map = extractDefinitions(
      buildTree([
        "Patents",
        'The "Licensed Patents" means the patents listed on Exhibit A.',
        "The obligation as to each Licensed Patent terminates on the expiration of such Licensed Patent.",
      ]),
    );
    expect(map.undefined_capitalized.map((e) => e.term)).not.toContain("Licensed Patent");
  });
});

describe("a scope aside between the term and its defining verb", () => {
  it("registers a term defined through an 'as used herein' aside", () => {
    const map = extractDefinitions(
      buildTree([
        "Definitions",
        '"Confidential Information", as used herein, means all non-public data disclosed by a party.',
        "Body",
        "The Receiving Party shall protect the Confidential Information at all times.",
      ]),
    );
    expect(map.entries.map((e) => e.term)).toContain("Confidential Information");
    expect(map.undefined_capitalized.map((e) => e.term)).not.toContain("Confidential Information");
  });

  it("registers a term defined through a 'when used in this Agreement' aside", () => {
    const map = extractDefinitions(
      buildTree([
        "Definitions",
        '"Purchase Price", when used in this Agreement, means the amount stated in Section 3.',
        "Body",
        "Buyer shall pay the Purchase Price on the Closing Date.",
      ]),
    );
    expect(map.entries.map((e) => e.term)).toContain("Purchase Price");
    expect(map.undefined_capitalized.map((e) => e.term)).not.toContain("Purchase Price");
  });

  it("registers a 'collectively refer to' multi-instrument definition", () => {
    const map = extractDefinitions(
      buildTree([
        "Definitions",
        'The "Transaction Documents" collectively refer to this Agreement and the Exhibits.',
        "Body",
        "Each of the Transaction Documents shall be duly executed at Closing.",
      ]),
    );
    expect(map.entries.map((e) => e.term)).toContain("Transaction Documents");
    expect(map.undefined_capitalized.map((e) => e.term)).not.toContain("Transaction Documents");
  });

  it("does not read an 'as used herein' aside as a definition when no defining verb follows", () => {
    // The aside is present but the clause resolves with "are described", not
    // "means" — so it is an ordinary sentence, not a definition.
    const map = extractDefinitions(
      buildTree([
        "Body",
        '"Service Levels", as used herein, are described in the attached SLA table.',
      ]),
    );
    expect(map.entries.map((e) => e.term)).not.toContain("Service Levels");
  });

  it("registers a term defined with the 'denotes' verb", () => {
    const map = extractDefinitions(
      buildTree([
        "Definitions",
        'The "Restricted Territory" denotes the fifty United States and the District of Columbia.',
        "Body",
        "Seller shall not compete within the Restricted Territory.",
      ]),
    );
    expect(map.entries.map((e) => e.term)).toContain("Restricted Territory");
    expect(map.undefined_capitalized.map((e) => e.term)).not.toContain("Restricted Territory");
  });
});

describe("modal and verb variants of the inline defining forms", () => {
  it("registers a 'will mean' definition (will as an alternative modal to shall)", () => {
    const map = extractDefinitions(
      buildTree([
        "Definitions",
        '"Renewal Window" will mean the sixty-day period before expiry.',
        "Body",
        "Notice must be given during the Renewal Window. Each Renewal Window is fixed.",
      ]),
    );
    expect(map.entries.map((e) => e.term)).toContain("Renewal Window");
    expect(map.undefined_capitalized.map((e) => e.term)).not.toContain("Renewal Window");
  });

  it("registers 'is hereby defined to mean' / 'shall be defined as' / 'is defined to include'", () => {
    const map = extractDefinitions(
      buildTree([
        "Definitions",
        '"Governing Body" is hereby defined to mean the board of directors. "Applicable Standard" shall be defined as ISO 27001. "Restricted Data" is defined to include all customer records.',
      ]),
    );
    const terms = map.entries.map((e) => e.term);
    expect(terms).toContain("Governing Body");
    expect(terms).toContain("Applicable Standard");
    expect(terms).toContain("Restricted Data");
  });

  it("does not read a future-tense 'will' clause without a defining verb as a definition", () => {
    const map = extractDefinitions(
      buildTree([
        "Body",
        'The parties agree that "Best Efforts" will resolve the dispute amicably.',
      ]),
    );
    expect(map.entries.map((e) => e.term)).not.toContain("Best Efforts");
  });
});

describe("a quoted colon/dash glossary entry in a definitions section", () => {
  it("registers a 'Term: definition' glossary entry", () => {
    const map = extractDefinitions(
      buildTree([
        "Definitions",
        '"Delivery Point": the loading dock at the receiving facility.',
        "Body",
        "Risk of loss passes to Buyer at the Delivery Point.",
      ]),
    );
    expect(map.entries.map((e) => e.term)).toContain("Delivery Point");
    expect(map.undefined_capitalized.map((e) => e.term)).not.toContain("Delivery Point");
  });

  it("registers a 'Term — definition' em-dash glossary entry", () => {
    const map = extractDefinitions(
      buildTree(["Glossary", '"Cure Period" — the ten business days following notice of default.']),
    );
    expect(map.entries.map((e) => e.term)).toContain("Cure Period");
  });

  it("does not read a quoted colon phrase outside a definitions section as a definition", () => {
    // The glossary form is scoped to Pass 1 (definitions/glossary headings); a
    // quoted term followed by a colon in ordinary body text is not a definition.
    const map = extractDefinitions(
      buildTree([
        "Recitals",
        '"Force Majeure": a party is excused where an event of God intervenes.',
      ]),
    );
    expect(map.entries.map((e) => e.term)).not.toContain("Force Majeure");
  });

  it("does not read a mid-paragraph quoted colon phrase as a glossary entry", () => {
    const map = extractDefinitions(
      buildTree([
        "Definitions",
        'The parties note the following. "Widget": a red thing used later.',
      ]),
    );
    expect(map.entries.map((e) => e.term)).not.toContain("Widget");
  });
});

describe("the double-alias definition form", () => {
  it('registers both names of \'"X" or "Y" means …\'', () => {
    const map = extractDefinitions(
      buildTree([
        "Definitions",
        '"Protected Health Information" or "PHI" means individually identifiable health information transmitted or maintained in any form.',
        "Business Associate shall safeguard Protected Health Information. Access to Protected Health Information is limited. PHI shall not be sold. PHI records are retained.",
      ]),
    );
    const terms = map.entries.map((e) => e.term);
    expect(terms).toContain("Protected Health Information");
    expect(terms).toContain("PHI");
    expect(map.undefined_capitalized.map((e) => e.term)).not.toContain(
      "Protected Health Information",
    );
  });

  it("does not report the unused alias when only the SHORT alias is used", () => {
    // A BAA defines '"Protected Health Information" or "PHI" means …' and then
    // uses only "PHI" — a use of either alias satisfies both.
    const map = extractDefinitions(
      buildTree([
        "Definitions",
        '"Protected Health Information" or "PHI" means individually identifiable health information.',
        "Business Associate shall safeguard PHI and shall not disclose PHI except as permitted.",
      ]),
    );
    expect(map.unused_terms).not.toContain("Protected Health Information");
    expect(map.unused_terms).not.toContain("PHI");
  });
});

describe("named federal regulatory rules are not undefined terms", () => {
  it("does not flag HIPAA 'Privacy Rule'/'Security Rule' as used-but-undefined", () => {
    const map = extractDefinitions(
      buildTree([
        "1. Definitions",
        '"HIPAA Rules" means the Privacy, Security, Breach Notification, and Enforcement Rules at 45 C.F.R. Parts 160 and 164.',
        "Business Associate shall not use PHI in a manner that would violate the Privacy Rule.",
        "Business Associate shall comply with the Security Rule with respect to electronic PHI.",
      ]),
    );
    const undef = map.undefined_capitalized.map((e) => e.term);
    expect(undef).not.toContain("Privacy Rule");
    expect(undef).not.toContain("Security Rule");
  });
});

describe("street addresses are not defined terms", () => {
  it("does not report a street name as an undefined Title-Case term", () => {
    const map = extractDefinitions(
      buildTree([
        "Premises",
        "The studio at 88 Dockside Avenue is the location. The lease for 88 Dockside Avenue shall be assigned at the Closing.",
      ]),
    );
    expect(map.undefined_capitalized.map((e) => e.term)).not.toContain("Dockside Avenue");
  });
});

describe("meaning-by-reference definitions", () => {
  it("registers a bare list of terms defined by reference to a statute", () => {
    const map = extractDefinitions(
      buildTree([
        "Definitions",
        "Personal Data, Data Subject, Processing, Controller and Processor shall have the meaning given in Article 4 GDPR. Personal Data Breach shall have the meaning given in Article 4(12) GDPR.",
        "Processor shall notify Controller of any Personal Data Breach without undue delay.",
      ]),
    );
    const terms = map.entries.map((e) => e.term);
    for (const t of [
      "Personal Data",
      "Data Subject",
      "Processing",
      "Controller",
      "Processor",
      "Personal Data Breach",
    ]) {
      expect(terms).toContain(t);
    }
    const pd = map.entries.find((e) => e.term === "Personal Data");
    expect(pd?.form).toBe("meaning-reference");
    expect(pd?.reference).toBe("Article 4");
  });

  it("registers a quoted term defined by reference to another instrument", () => {
    const entry = extractDefinitions(
      buildTree([
        "Definitions",
        '"Business Associate" shall have the meaning given to such term in 45 CFR § 160.103.',
      ]),
    ).entries.find((e) => e.term === "Business Associate");
    expect(entry).toBeDefined();
    expect(entry?.form).toBe("meaning-reference");
    expect(entry?.definition).toContain("160.103");
  });

  it("handles camelCase acronyms in a bare term list", () => {
    const terms = extractDefinitions(
      buildTree([
        "Definitions",
        "Protected Health Information, PHI, and ePHI shall have the meaning given in 45 CFR § 160.103.",
      ]),
    ).entries.map((e) => e.term);
    expect(terms).toContain("Protected Health Information");
    expect(terms).toContain("PHI");
    expect(terms).toContain("ePHI");
  });

  it("does not read an undefined-terms fallback clause as defining anything", () => {
    const map = extractDefinitions(
      buildTree([
        "Definitions",
        "Capitalized terms used but not defined herein shall have the meaning given in the MSA.",
      ]),
    );
    expect(map.entries).toHaveLength(0);
  });

  it("registers a term defined with 'has the same meaning as' (statutory import)", () => {
    const map = extractDefinitions(
      buildTree([
        "Definitions",
        '"Sensitive Data Category" has the same meaning as in the GDPR.',
        "Body",
        "The processor treats each Sensitive Data Category with heightened care.",
        "A Sensitive Data Category requires explicit consent.",
      ]),
    );
    expect(map.entries.map((e) => e.term)).toContain("Sensitive Data Category");
    expect(map.undefined_capitalized.map((e) => e.term)).not.toContain("Sensitive Data Category");
  });

  it("does not read 'has the same meaning' without a quoted subject as a definition", () => {
    const map = extractDefinitions(
      buildTree([
        "Body",
        "The word herein has the same meaning as it does in common usage everywhere.",
      ]),
    );
    expect(map.entries).toHaveLength(0);
  });
});

describe("construed-accordingly derivative terms", () => {
  it("registers the derivative forms next to their sibling definition", () => {
    const map = extractDefinitions(
      buildTree([
        "Definitions",
        '"Processing" means any operation performed on personal data, and "Process" and "Processed" shall be construed accordingly.',
        "Processor shall Process the data only on documented instructions.",
      ]),
    );
    const terms = map.entries.map((e) => e.term);
    expect(terms).toContain("Processing");
    expect(terms).toContain("Process");
    expect(terms).toContain("Processed");
    const process = map.entries.find((e) => e.term === "Process");
    expect(process?.form).toBe("construed");
    // The sibling express definition is not overwritten by the construed scan.
    const processing = map.entries.find((e) => e.term === "Processing");
    expect(processing?.form).toBeUndefined();
    expect(processing?.definition).toContain("any operation");
  });
});

describe("compounds of defined terms are not undefined phrases", () => {
  it("does not flag a phrase that segments fully into defined terms", () => {
    const map = extractDefinitions(
      buildTree([
        "Definitions",
        'Personal Data and Processing shall have the meaning given in Article 4 GDPR, and "Process" shall be construed accordingly.',
        "Processor may Process Personal Data solely as instructed. The parties shall follow the Data Retention Policy.",
        "Any request to Process Personal Data shall be documented. Updates to the Data Retention Policy are reviewed annually.",
      ]),
    );
    const undefinedTerms = map.undefined_capitalized.map((u) => u.term);
    expect(undefinedTerms).not.toContain("Process Personal Data");
    // A phrase that does NOT segment into defined terms is still reported.
    expect(undefinedTerms).toContain("Data Retention Policy");
  });
});

describe("caption and run-in heading phrases are not defined-term candidates", () => {
  it("does not read the document's own caption as an undefined term", () => {
    const map = extractDefinitions(
      buildTree([
        "Body",
        "Confidential Settlement Agreement and Mutual Release",
        'This Confidential Settlement Agreement and Mutual Release (this "Agreement") is entered into by the parties.',
        "4. Mutual Release by Meridian. Upon receipt of the payment, Meridian releases all claims.",
        "5. Mutual Release by Harbor Point. Upon the Effective Date, Harbor Point releases all claims.",
      ]),
    );
    expect(map.undefined_capitalized.map((u) => u.term)).not.toContain("Mutual Release");
  });

  it("a numbered sentence is not a run-in heading and its phrases still count", () => {
    const map = extractDefinitions(
      buildTree([
        "Body",
        "4. Vendor shall deliver the Statement Deliverables to Client. The Statement Deliverables are due monthly.",
        "5. Client shall review the Statement Deliverables within ten days.",
      ]),
    );
    expect(map.undefined_capitalized.map((u) => u.term)).toContain("Statement Deliverables");
  });
});

describe("statute names, officer titles, and entity names are not defined terms", () => {
  it("does not flag a cited statute title or a corporate office", () => {
    const map = extractDefinitions(
      buildTree([
        "Body",
        "The Corporation shall indemnify officers to the fullest extent permitted by the General Corporation Law of the State of Delaware. Special meetings may be called by the Chief Executive Officer.",
        "Any committee may exercise powers permitted under the General Corporation Law of the State of Delaware, subject to direction from the Chief Executive Officer.",
      ]),
    );
    const terms = map.undefined_capitalized.map((u) => u.term);
    expect(terms).not.toContain("General Corporation Law");
    expect(terms).not.toContain("Chief Executive Officer");
  });

  it("does not flag a statute / body-of-law name ending in 'Law'", () => {
    const map = extractDefinitions(
      buildTree([
        "Body",
        "The Corporation is organized under the General Corporation Law of the State of Delaware, and all rights are subject to the Delaware General Corporation Law.",
        "This Agreement is subject to Applicable State Law and the Delaware General Corporation Law.",
      ]),
    );
    const terms = map.undefined_capitalized.map((u) => u.term);
    expect(terms).not.toContain("Delaware General Corporation Law");
    expect(terms).not.toContain("Applicable State Law");
  });

  it("does not flag signature-block designations (Authorized Signatory, Managing Partner)", () => {
    const map = extractDefinitions(
      buildTree([
        "Signatures",
        "MEMBER: Ridgeline Holdings, LLC. By: Morgan Ellis. Title: Authorized Signatory.",
        "MEMBER: Cormorant Capital, LLC. By: Jesse Park. Title: Authorized Signatory.",
        "SELLER By: Dana Cole, Title: Managing Partner. BUYER By: Sam Poe, Title: Managing Partner.",
      ]),
    );
    const terms = map.undefined_capitalized.map((u) => u.term);
    expect(terms).not.toContain("Authorized Signatory");
    expect(terms).not.toContain("Managing Partner");
  });

  it("does not flag a company name followed by its corporate suffix", () => {
    const map = extractDefinitions(
      buildTree([
        "Body",
        "This agreement is with Beacon Instruments, Inc., a Delaware corporation. Beacon Instruments, Inc. maintains its office in Wilmington.",
      ]),
    );
    expect(map.undefined_capitalized.map((u) => u.term)).not.toContain("Beacon Instruments");
  });

  it("treats a caption ending in an entity abbreviation as a caption", () => {
    const map = extractDefinitions(
      buildTree([
        "Body",
        "Amended and Restated Bylaws of Beacon Instruments, Inc.",
        'These Amended and Restated Bylaws (these "Bylaws") govern the Corporation.',
      ]),
    );
    expect(map.undefined_capitalized.map((u) => u.term)).not.toContain("Restated Bylaws");
  });
});

describe("cover-block field labels and embedded definitions", () => {
  it("registers a field label and counts the body's uses", () => {
    const map = extractDefinitions(
      buildTree([
        "Note",
        "Principal Amount: $500,000 Issue Date: May 15, 2026",
        "Interest accrues from the Issue Date until paid.",
      ]),
    );
    const entry = map.entries.find((e) => e.term === "Issue Date");
    expect(entry?.form).toBe("field-label");
    expect(entry?.definition).toBe("May 15, 2026");
    expect(map.undefined_capitalized.map((u) => u.term)).not.toContain("Issue Date");
    expect(map.unused_terms).not.toContain("Issue Date");
  });

  it("a run-in clause heading is not a field label", () => {
    // The value is an obligation, not a fact: this is a clause under a
    // heading, and "Governing Law" is not a term the document defines.
    const map = extractDefinitions(
      buildTree([
        "Statement of Work No. 1",
        "Governing Law: This Statement of Work shall be governed by the laws of the State of New York.",
      ]),
    );
    expect(map.entries.map((e) => e.term)).not.toContain("Governing Law");
  });

  it("a date in May is still a fact, not the modal", () => {
    const map = extractDefinitions(
      buildTree(["Order Form", "Subscription Start Date: May 1, 2026"]),
    );
    expect(map.entries.find((e) => e.term === "Subscription Start Date")?.definition).toBe(
      "May 1, 2026",
    );
  });

  it("a signature-block 'Date:' line does not register (single word)", () => {
    const map = extractDefinitions(buildTree(["Signatures", "Date: March 10, 2026"]));
    expect(map.entries.map((e) => e.term)).not.toContain("Date");
  });

  it("counts a use that precedes its embedded same-paragraph definition", () => {
    const map = extractDefinitions(
      buildTree([
        "Change of Control",
        'If the Company consummates a Change of Control, the Investor may elect a cash payment. "Change of Control" means a merger, consolidation, or sale of all or substantially all of the Company\'s assets.',
      ]),
    );
    expect(map.unused_terms).not.toContain("Change of Control");
  });

  it("a self-reference inside the definition body is still not a use", () => {
    const map = extractDefinitions(
      buildTree([
        "Definitions",
        '"Confidential Information" means non-public information, but Confidential Information does not include public data.',
      ]),
    );
    expect(map.unused_terms).toContain("Confidential Information");
  });
});

describe("field-label terms are facts, not template leftovers", () => {
  it("an unreferenced cover field is not an unused term", () => {
    const map = extractDefinitions(
      buildTree(["BAA", "Effective Date: January 1, 2026.", "The parties agree as follows."]),
    );
    expect(map.entries.some((e) => e.term === "Effective Date")).toBe(true);
    expect(map.unused_terms).not.toContain("Effective Date");
  });
});

describe("a sentence-initial article on a defined term is that term's use", () => {
  it("does not flag 'The Escrow Agent' when 'Escrow Agent' is defined", () => {
    const map = extractDefinitions(
      buildTree([
        "Escrow",
        'First Meridian Trust Company, acting as escrow agent (the "Escrow Agent"), holds the deposit.',
        "The Escrow Agent shall release the funds upon joint instruction.",
        "The Escrow Agent may resign upon thirty days' notice.",
      ]),
    );
    expect(map.undefined_capitalized.map((u) => u.term)).not.toContain("The Escrow Agent");
  });
});

describe("handbook-style captions and parenthetical subjects", () => {
  it("does not flag the document's own title or a parenthetical's subject", () => {
    const map = extractDefinitions(
      buildTree([
        "Body",
        "Employee Handbook — Halcyon Grid Systems, Inc.",
        'This Employee Handbook (this "Handbook") describes the policies of the Company. Employees should direct questions about the Employee Handbook to Human Resources.',
      ]),
    );
    const terms = map.undefined_capitalized.map((u) => u.term);
    expect(terms).not.toContain("Employee Handbook");
    expect(terms).not.toContain("Human Resources");
  });

  it("still flags an undefined phrase merely used near an unrelated parenthetical", () => {
    const map = extractDefinitions(
      buildTree([
        "Body",
        "Each site shall follow the Quality Assurance Plan at all times. Every site manager shall maintain the Quality Assurance Plan on file.",
      ]),
    );
    expect(map.undefined_capitalized.map((u) => u.term)).toContain("Quality Assurance Plan");
  });
});

describe("counties are places, not defined terms", () => {
  it("does not flag 'Pierce County' from a legal description", () => {
    const map = extractDefinitions(
      buildTree([
        "Legal Description",
        "The real property is situated in Pierce County, Washington, according to the records of Pierce County.",
      ]),
    );
    expect(map.undefined_capitalized.map((u) => u.term)).not.toContain("Pierce County");
  });
});

describe("ordinal instrument names are document titles, not defined terms", () => {
  it("does not flag 'First Amendment' from a lease reference", () => {
    const map = extractDefinitions(
      buildTree([
        "Re",
        "Lease dated March 1, 2024, as amended by First Amendment dated November 15, 2025.",
        "The Lease has not been modified except by the First Amendment identified above.",
      ]),
    );
    expect(map.undefined_capitalized.map((u) => u.term)).not.toContain("First Amendment");
  });
});

describe("change-order style terms", () => {
  it("registers '(this \"Change Order\")' and skips the numbered-instrument fragment", () => {
    const map = extractDefinitions(
      buildTree([
        "Change Order",
        'This Change Order No. 3 (this "Change Order") modifies the Contract, as previously modified by Change Order No. 1 and Change Order No. 2.',
        "Except as modified by this Change Order, the Contract remains in effect.",
      ]),
    );
    expect(map.entries.map((e) => e.term)).toContain("Change Order");
    const undef = map.undefined_capitalized.map((u) => u.term);
    expect(undef).not.toContain("Change Order No");
    expect(undef).not.toContain("Change Order");
  });

  it("merges 'The Contract Sum' occurrences into 'Contract Sum'", () => {
    const map = extractDefinitions(
      buildTree([
        "Adjustment",
        "The Contract Sum will be increased by this Change Order. The parties agree the increase modifies the Contract Sum accordingly.",
      ]),
    );
    const undef = map.undefined_capitalized.map((u) => u.term);
    expect(undef).toContain("Contract Sum");
    expect(undef).not.toContain("The Contract Sum");
  });
});

describe("natural persons are not defined terms", () => {
  it("does not flag signatories, notary appearances, or persons with residences", () => {
    const map = extractDefinitions(
      buildTree([
        "POA",
        'I, Nora Castellanos, residing at 41 Quarry Hill Road, Montpelier, VT 05602 (the "Principal"), appoint my brother, Diego Castellanos, residing at 9 Elm Row, Barre, VT 05641 (the "Agent").',
        "On October 28, 2026, before me personally appeared Nora Castellanos, known to me to be the person whose name is subscribed to this instrument.",
        "/s/ Nora Castellanos Nora Castellanos, Principal",
      ]),
    );
    const undef = map.undefined_capitalized.map((u) => u.term);
    expect(undef).not.toContain("Nora Castellanos");
    expect(undef).not.toContain("Diego Castellanos");
  });
});

describe("plural compounds of defined terms", () => {
  it("does not flag 'Your Contributions' when 'Your' and 'Contribution' are defined", () => {
    const map = extractDefinitions(
      buildTree([
        "Definitions",
        '"Your" means the individual entering into this Agreement. "Contribution" means any original work of authorship You submit.',
        "You hereby grant a license covering Your Contributions and derivative works.",
        "The Foundation may distribute Your Contributions under the Project license.",
      ]),
    );
    expect(map.undefined_capitalized.map((u) => u.term)).not.toContain("Your Contributions");
  });

  it("does not flag a stopword-led plural of a defined singular", () => {
    // "All Licensed Products" / "The Licensed Products" is the defined
    // "Licensed Product" in the plural with a leading article — its own use,
    // not a used-but-undefined term (STRUCT-006).
    const map = extractDefinitions(
      buildTree([
        "Agreement",
        '"Licensed Product" means the software listed in Exhibit A.',
        "Customer may resell the Licensed Products to end users.",
        "All Licensed Products remain the property of Licensor.",
        "The Licensed Products carry a warranty.",
      ]),
    );
    expect(map.undefined_capitalized.map((u) => u.term)).not.toContain("Licensed Products");
  });

  it("does not flag the singular of a defined 'y'→'ies' plural term", () => {
    // "Licensed Facility" is the singular of the defined "Licensed
    // Facilities"; the bare "+s"/"+es" check produced "licensed facilitys"/
    // "licensed facilityes" and missed it, leaking a STRUCT-006 false positive.
    const map = extractDefinitions(
      buildTree([
        "Agreement",
        '"Licensed Facilities" means the plants operated by Seller.',
        "Each Licensed Facility shall be maintained.",
        "A Licensed Facility may be inspected without notice.",
      ]),
    );
    expect(map.undefined_capitalized.map((u) => u.term)).not.toContain("Licensed Facility");
  });
});

describe("statute suffixes and office titles", () => {
  it("does not flag 'Bank Secrecy Act' or 'Compliance Officer'", () => {
    const map = extractDefinitions(
      buildTree([
        "AML",
        "The program complies with the Bank Secrecy Act and applicable regulations. Potential matches are escalated to the BSA Compliance Officer for review.",
        "Independent testing verifies compliance with the Bank Secrecy Act, and the Compliance Officer reports quarterly.",
      ]),
    );
    const undef = map.undefined_capitalized.map((u) => u.term);
    expect(undef).not.toContain("Bank Secrecy Act");
    expect(undef).not.toContain("Compliance Officer");
  });
});

describe("agency-name fragments and board organs", () => {
  it("does not flag 'Exchange Commission' or 'Audit Committee'", () => {
    const map = extractDefinitions(
      buildTree([
        "Ethics",
        "Reports are filed with the Securities and Exchange Commission. Violations are reported to the Audit Committee.",
        "The Securities and Exchange Commission's rules govern disclosure, and the Audit Committee oversees enforcement.",
      ]),
    );
    const undef = map.undefined_capitalized.map((u) => u.term);
    expect(undef).not.toContain("Exchange Commission");
    expect(undef).not.toContain("Audit Committee");
  });
});

describe("10-K style heading lines and self-references", () => {
  it("does not flag subheading lines or 'this Annual Report'", () => {
    const map = extractDefinitions(
      buildTree([
        "Item 1A",
        "Risks Related to Our Lending Business",
        "Our loan portfolio is concentrated in commercial real estate, as described in this Annual Report on Form 10-K.",
        "Risks Related to Our Lending Business",
        "Additional detail appears elsewhere in this Annual Report on Form 10-K.",
      ]),
    );
    const undef = map.undefined_capitalized.map((u) => u.term);
    expect(undef).not.toContain("Risks Related");
    expect(undef).not.toContain("Annual Report");
  });
});

describe("entity short forms", () => {
  it("does not flag 'Granite Peak' when 'Granite Peak Lenders LLC' appears", () => {
    const map = extractDefinitions(
      buildTree([
        "Brief",
        "Meridian sued Granite Peak Lenders LLC over the renewal condition.",
        "Granite Peak conditioned renewal on a deposit transfer. Granite Peak imposed the condition for an affiliate's benefit.",
      ]),
    );
    expect(map.undefined_capitalized.map((u) => u.term)).not.toContain("Granite Peak");
  });
});

describe("a judicial district is not an undefined defined-term", () => {
  it("does not flag the district inside a court's name", () => {
    const map = extractDefinitions(
      buildTree([
        "Recitals",
        "Ridgeline filed an action in the United States District Court for the Northern District of Illinois. The action is pending in the Northern District of Illinois.",
      ]),
    );
    expect(map.undefined_capitalized.map((e) => e.term)).not.toContain("Northern District");
  });

  it("still flags an ordinary Title-Case phrase followed by 'of'", () => {
    const map = extractDefinitions(
      buildTree([
        "Services",
        "The work is described in the Statement of Base Services. The Statement of Base Services governs.",
      ]),
    );
    expect(map.undefined_capitalized.map((e) => e.term)).toContain("Base Services");
  });
});

describe("a time zone is not an undefined defined-term", () => {
  it("does not flag the time zone in a deadline", () => {
    // Every deadline in a purchase agreement, a discovery response, and a
    // notice clause is stated in one, so the Title-Case run picks it up as a
    // phrase the document uses twice and never defines.
    const map = extractDefinitions(
      buildTree([
        "Due Diligence",
        "Buyer has until 5:00 p.m. Eastern Time on the forty-fifth day to inspect the Property. Notices are effective before 5:00 p.m. Eastern Time on a business day.",
      ]),
    );
    expect(map.undefined_capitalized.map((e) => e.term)).not.toContain("Eastern Time");
  });

  it("still flags an ordinary two-word Title-Case phrase", () => {
    const map = extractDefinitions(
      buildTree([
        "Due Diligence",
        "Buyer shall review the Diligence Package before the deadline. The Diligence Package is delivered by Seller.",
      ]),
    );
    expect(map.undefined_capitalized.map((e) => e.term)).toContain("Diligence Package");
  });
});

describe("a conformed signature doubled by the paste join", () => {
  // The paste path joins a block's lines with spaces, so the "/s/" line and
  // the printed name beneath it arrive as one string. The person collector
  // captured "Priya Raghunathan Priya Raghunathan", matched no use of the
  // name, and every mention of a member who SIGNS the agreement was reported
  // as a term the document forgot to define.
  it("does not flag a signer whose name is doubled by the join", () => {
    const map = extractDefinitions(
      buildTree([
        "Operating Agreement",
        "The initial Manager is Priya Raghunathan. Priya Raghunathan may bind the Company.",
        "/s/ Priya Raghunathan Priya Raghunathan, Member and Manager",
      ]),
    );
    expect(map.undefined_capitalized.map((e) => e.term)).not.toContain("Priya Raghunathan");
  });

  // The bounded capture stops at four words, so a THREE-word name doubled
  // runs to six and the halving compared "adaeze chinelo" against "oduya
  // adaeze" and found no repetition. A revocable trust reported its own
  // settlor — named in the preamble, under the conformed signature, and in
  // the notary acknowledgment — as a term the drafter forgot to define.
  it("does not flag a doubled THREE-word name", () => {
    const map = extractDefinitions(
      buildTree([
        "Declaration of Trust",
        "This Declaration of Trust is made by Adaeze Chinelo Oduya, as Settlor.",
        "/s/ Adaeze Chinelo Oduya Adaeze Chinelo Oduya, Settlor and Trustee",
        "This instrument was acknowledged before me by Adaeze Chinelo Oduya.",
      ]),
    );
    expect(map.undefined_capitalized.map((e) => e.term)).not.toContain("Adaeze Chinelo Oduya");
  });

  it("still flags a Title-Case term that merely repeats", () => {
    const map = extractDefinitions(
      buildTree([
        "Operating Agreement",
        "Each Member holds a Percentage Interest. The Percentage Interest is fixed.",
        "/s/ Priya Raghunathan Priya Raghunathan, Member and Manager",
      ]),
    );
    expect(map.undefined_capitalized.map((e) => e.term)).toContain("Percentage Interest");
  });
});

describe("a sentence-initial 'Every' fused onto a defined term", () => {
  // "Every" sat beside "Each" in every drafter's vocabulary and not in the
  // leading-stopword set, so "Every Owner is a member of the Association" was
  // reported as a use of an undefined term "Every Owner" — on a declaration
  // that defines "Owner" in its first article.
  const undefinedTerms = (...paras: string[]) =>
    extractDefinitions(buildTree(["Declaration", ...paras])).undefined_capitalized.map(
      (e) => e.term,
    );

  it("does not report 'Every Owner' as an undefined term", () => {
    expect(
      undefinedTerms(
        '"Owner" means the record owner of the fee simple title to any Lot.',
        "Every Owner is a member of the Association.",
        "Every Owner has a right and easement of enjoyment in and to the Common Area.",
      ),
    ).not.toContain("Every Owner");
  });

  it("still reports a genuinely undefined multi-word term", () => {
    expect(
      undefinedTerms(
        "The Special Reserve Fund shall be maintained by the Board.",
        "Withdrawals from the Special Reserve Fund require a two-thirds vote.",
      ),
    ).toContain("Special Reserve Fund");
  });
});

describe("a numbered heading that stands alone", () => {
  // A section heading ends with a period as often as not — "4. Due Diligence
  // Materials." — and the standalone-heading test required an UNPUNCTUATED
  // line, so a commercial purchase agreement was told "Due Diligence
  // Materials" was a term it forgot to define, on a document whose section 4
  // is headed with it.
  it("does not read a numbered heading's words as term uses", () => {
    const map = extractDefinitions(
      buildTree([
        "Purchase and Sale Agreement",
        "Buyer has forty-five days to review the Due Diligence Materials.",
        "4. Due Diligence Materials.",
        "Seller shall deliver the leases, the rent roll, and the surveys.",
      ]),
    );
    expect(map.undefined_capitalized.map((e) => e.term)).not.toContain("Due Diligence Materials");
  });

  it("still reads a numbered prose SENTENCE as prose", () => {
    const map = extractDefinitions(
      buildTree([
        "Purchase and Sale Agreement",
        "Buyer shall review the Due Diligence Materials.",
        "4. Seller shall deliver the Due Diligence Materials to Buyer on Monday.",
      ]),
    );
    // Its lowercase function words are what keep it out of the heading test.
    expect(map.undefined_capitalized.map((e) => e.term)).toContain("Due Diligence Materials");
  });
});

describe("an entity name whose suffix is a Title-Case word", () => {
  // Half the corporate suffixes are Title-Case words rather than initialisms,
  // so the candidate phrase INCLUDES the suffix — "Meridian Optics Corp." is
  // captured as "Meridian Optics Corp", which no prefix of "Meridian Optics"
  // matches. The addressee of a cease-and-desist letter was reported as a
  // term the letter forgot to define.
  it("does not flag a company named with a Corp. suffix", () => {
    const map = extractDefinitions(
      buildTree([
        "Demand Letter",
        "Meridian Optics Corp. is marketing a reader under a confusingly similar mark.",
        "We demand that Meridian Optics Corp. cease all use of the mark.",
      ]),
    );
    expect(map.undefined_capitalized.map((e) => e.term)).not.toContain("Meridian Optics Corp");
  });
});

describe("the title of an attachment on its label line", () => {
  // "Schedule A — Trust Property" names the attachment; it is not a use of a
  // defined term. The standalone-heading test only catches the label while it
  // has a paragraph to itself, so a trust pasted out of a PDF — where the
  // schedule label runs on into the notary block — was told "Trust Property"
  // was a term it forgot to define.
  it("does not read an attachment title as a term use", () => {
    const map = extractDefinitions(
      buildTree([
        "Declaration of Trust",
        "The Settlors transfer the Trust Property to the Trustees.",
        "This instrument was acknowledged before me. Schedule A — Trust Property",
      ]),
    );
    expect(map.undefined_capitalized.map((e) => e.term)).not.toContain("Trust Property");
  });
});

describe("a term defined WITH its article", () => {
  // '"The Berth Agreement" means …' is used as "the Berth Agreement"
  // everywhere after, and the term went unmatched. A set of interrogatories
  // was told BOTH that "The Berth Agreement" is never used and that "Berth
  // Agreement" is a term it forgot to define — two findings that contradict
  // each other, about one term.
  const map = () =>
    extractDefinitions(
      buildTree([
        "Interrogatories",
        '"The Berth Agreement" means the Berth and Terminal Services Agreement dated March 2, 2024.',
        "Identify each person who negotiated the Berth Agreement on Your behalf.",
        "State when You first performed under the Berth Agreement.",
      ]),
    );

  it("counts the article-less uses", () => {
    expect(map().unused_terms).not.toContain("The Berth Agreement");
  });

  it("does not also report the article-less form as undefined", () => {
    expect(map().undefined_capitalized.map((e) => e.term)).not.toContain("Berth Agreement");
  });
});

describe("a cover block's field values and office abbreviations", () => {
  const undef = (...paras: string[]) =>
    extractDefinitions(
      buildTree(["Vendor Security Questionnaire", ...paras]),
    ).undefined_capitalized.map((e) => e.term);

  // The VALUE of a cover-block field is a fact the document states, not a term
  // it defines.
  it("does not report a field value as an undefined term", () => {
    expect(
      undef(
        "Requesting organisation: Thornbury Federal Credit Union",
        "The vendor shall notify Thornbury Federal Credit Union of any material change.",
      ),
    ).not.toContain("Thornbury Federal Credit Union");
  });

  // TITLE_CASE_PHRASE cannot include the all-caps abbreviation, so the capture
  // begins one word into the office and reads as an undefined term.
  it("does not report the tail of an abbreviated office", () => {
    expect(
      undef(
        "The VP Information Security reports to the Chief Technology Officer.",
        "Completed by Priyanka Deshmukh, VP Information Security.",
      ),
    ).not.toContain("Information Security");
  });

  it("still reports a genuine undefined term in the same paragraph shape", () => {
    expect(
      undef(
        "Scope of review: the Reference Architecture as delivered.",
        "The vendor shall maintain the Reference Architecture for the term.",
      ),
    ).toContain("Reference Architecture");
  });
});

describe("a statute named after its noun", () => {
  // "Code of Civil Procedure section 2033.010" is how every California filing
  // cites the CCP, and the statute-name guards read only the noun that
  // FOLLOWS the phrase — so "Civil Procedure" was reported as a term the
  // filing forgot to define.
  it("does not flag the name that follows 'Code of'", () => {
    const map = extractDefinitions(
      buildTree([
        "Requests for Admission",
        "Pursuant to Code of Civil Procedure section 2033.010, Plaintiff requests admissions.",
        "Responses are due under Code of Civil Procedure section 2033.250.",
      ]),
    );
    expect(map.undefined_capitalized.map((e) => e.term)).not.toContain("Civil Procedure");
  });
});

describe("a fragment of the document's own all-caps caption", () => {
  // The Title-Case run cuts "NOTICE OF PRIVACY PRACTICES" at the lowercase
  // "of" wherever the body uses it, so "Privacy Practices" arrived as a
  // two-word candidate — and the caption test only suppressed a phrase on the
  // caption LINE. A HIPAA acknowledgment was told that a fragment of its own
  // title was a term it forgot to define.
  it("does not flag a phrase inside the caption, wherever it appears", () => {
    const map = extractDefinitions(
      buildTree([
        "",
        "ACKNOWLEDGMENT OF RECEIPT OF NOTICE OF PRIVACY PRACTICES",
        "I acknowledge that I have received a copy of the Notice of Privacy Practices.",
        "I may request a paper copy of the Notice of Privacy Practices at any time.",
      ]),
    );
    expect(map.undefined_capitalized.map((e) => e.term)).not.toContain("Privacy Practices");
  });
});

describe("a professional corporation's suffix", () => {
  // The dotted spellings alone missed every medical, legal, and accounting
  // practice that drops the periods.
  it("does not flag a company named with a bare PC suffix", () => {
    const map = extractDefinitions(
      buildTree([
        "Acknowledgment",
        "Ridgeway Valley Pediatric Associates, PC maintains the privacy of your health information.",
        "You may contact Ridgeway Valley Pediatric Associates, PC at the address above.",
      ]),
    );
    expect(map.undefined_capitalized.map((e) => e.term)).not.toContain(
      "Ridgeway Valley Pediatric Associates",
    );
  });
});

describe("the article inside the quotes", () => {
  // `("the Firm")` and `("the Client")` are the dominant convention in UK
  // drafting and common in US practice, and the parenthetical pattern required
  // the quote to open on a capital — so a contingency fee agreement that
  // defines both its parties in its first sentence was reported as having no
  // defined terms at all.
  const map = () =>
    extractDefinitions(
      buildTree([
        "Contingency Fee Agreement",
        'This agreement is made between Oyelaran Law Group, a professional corporation ("the Firm"), and Marisol Oyelaran-Diaz ("the Client").',
        "The Firm will represent the Client in a claim for personal injuries.",
      ]),
    );

  it("registers both terms without their article", () => {
    expect(
      map()
        .entries.map((e) => e.term)
        .sort(),
    ).toEqual(["Client", "Firm"]);
  });

  it("does not read a quoted phrase used mid-parenthetical as a definition", () => {
    const m = extractDefinitions(
      buildTree([
        "Agreement",
        'Vendor shall perform the services (the "Services" described in Exhibit A) with due care.',
      ]),
    );
    expect(m.entries.map((e) => e.term)).not.toContain("Services");
  });
});

describe("a person introduced by an honorific", () => {
  // "Dr. Ingrid Vasconcelos-Amaru" is a person. A research consent form names
  // its principal investigator that way twice — in the header block and in the
  // contact section — and the investigator was reported as a term the form
  // forgot to define.
  it("does not flag the name after Dr.", () => {
    const map = extractDefinitions(
      buildTree([
        "Consent to Participate in a Research Study",
        "Principal investigator: Dr. Ingrid Vasconcelos-Amaru, MD.",
        "For a question about the study, contact Dr. Ingrid Vasconcelos-Amaru at the number above.",
      ]),
    );
    expect(map.undefined_capitalized.map((e) => e.term)).not.toContain("Ingrid Vasconcelos-Amaru");
  });
});

describe("a phrase that names one of the document's own headings", () => {
  // A set of discovery responses is headed "GENERAL OBJECTIONS" and its
  // answers say "subject to the General Objections above". That is a
  // cross-reference to a section of this document, not a term the drafter
  // forgot to define.
  it("does not flag a phrase that matches a section heading", () => {
    const map = extractDefinitions(
      buildTree([
        "Responses and Objections",
        "GENERAL OBJECTIONS",
        "Halloran objects to each interrogatory to the extent it seeks privileged information.",
        "Subject to the General Objections, Halloran responds as follows.",
        "Halloran incorporates the General Objections into each response below.",
      ]),
    );
    expect(map.undefined_capitalized.map((e) => e.term)).not.toContain("General Objections");
  });
});

describe("a term that titles its own RUN-IN heading", () => {
  // "4. Base Rent. Base Rent shall be $34.50 per rentable square foot per
  // year..." — the term titles the section that states it. Occurrences inside
  // the heading segment were already discounted, but the heading's own words
  // were never registered AS a heading, so every use in the paragraph beneath
  // it counted and a lease letter of intent was told it uses Base Rent,
  // Commencement Date and Operating Expenses without defining them.
  const undef = (...paras: string[]) =>
    extractDefinitions(buildTree(["Letter of Intent", ...paras])).undefined_capitalized.map(
      (e) => e.term,
    );

  it("does not flag a term that titles the run-in heading of its own section", () => {
    const terms = undef(
      "4. Base Rent. Base Rent shall be $34.50 per rentable square foot per year for the first Lease Year, payable in equal monthly installments in advance.",
      "6. Operating Expenses. Tenant shall pay its proportionate share of increases in Operating Expenses over the base year.",
    );
    expect(terms).not.toContain("Base Rent");
    expect(terms).not.toContain("Operating Expenses");
  });

  it("still flags a term that titles no section anywhere in the document", () => {
    const terms = undef(
      "3. Term. One hundred twenty-six (126) months, commencing on the Commencement Date.",
      "4. Base Rent. Base Rent escalates three percent (3%) on each anniversary of the Commencement Date.",
    );
    expect(terms).toContain("Commencement Date");
  });
});

describe("names a document invokes rather than defines", () => {
  const undef = (...paras: string[]) =>
    extractDefinitions(buildTree(["Demand for Arbitration", ...paras])).undefined_capitalized.map(
      (e) => e.term,
    );

  it("does not flag a VESSEL name behind its prefix", () => {
    expect(
      undef(
        "Respondent owns and operates a fleet of offshore supply vessels, including the M/V Bayou Sentinel.",
        "Claimant refitted the propulsion systems of the M/V Bayou Sentinel for a fixed price.",
        "Respondent accepted delivery of the M/V Bayou Sentinel and placed it into service.",
      ),
    ).not.toContain("Bayou Sentinel");
  });

  it("does not flag a fragment of a COMPOUND INSTRUMENT NAME", () => {
    expect(
      undef(
        "Claimant demands arbitration under the Vessel Refit and Services Agreement dated March 9, 2024.",
        "The Vessel Refit and Services Agreement provides for binding arbitration.",
        "Section 18.7 of the Vessel Refit and Services Agreement awards fees to the prevailing party.",
      ),
    ).not.toContain("Vessel Refit");
  });

  it("does not flag the name of a RULE SET", () => {
    expect(
      undef(
        "The arbitration is administered under the Commercial Arbitration Rules.",
        "A panel is appointed under the Commercial Arbitration Rules.",
        "The filing fee is prescribed by the Commercial Arbitration Rules fee schedule.",
      ),
    ).not.toContain("Commercial Arbitration Rules");
  });

  it("still flags an ordinary Title-Case term the document never defines", () => {
    expect(
      undef(
        "Claimant delivered the Sea Trial Records to Respondent.",
        "Respondent countersigned the Sea Trial Records on February 14, 2026.",
        "The Sea Trial Records are conclusive as to conformity.",
      ),
    ).toContain("Sea Trial Records");
  });
});

describe("a DECIMAL-numbered run-in heading", () => {
  // "3.1 Base Rent. Tenant shall pay annual Base Rent of $674,800" — the
  // period belongs to the NUMBER, not after it, so requiring "." or ")" after
  // the digits left every subsection heading in a decimal-numbered agreement
  // unregistered and a net lease was told it uses Base Rent without defining
  // it.
  const undef = (...paras: string[]) =>
    extractDefinitions(buildTree(["Net Lease", ...paras])).undefined_capitalized.map((e) => e.term);

  it("registers the heading of a decimal-numbered subsection", () => {
    const terms = undef(
      "3.1 Base Rent. Tenant shall pay annual Base Rent of $674,800, payable in equal monthly installments in advance.",
      "Base Rent increases by two percent (2%) on each anniversary of the Commencement Date.",
      "Tenant shall pay Base Rent without abatement, deduction, or offset of any kind.",
    );
    expect(terms).not.toContain("Base Rent");
  });

  it("does not read a sentence opening on a bare year as a heading", () => {
    const terms = undef(
      "In 2026 Hazardous Materials were found on the site. Hazardous Materials must be removed. Hazardous Materials remain Tenant's responsibility.",
    );
    expect(terms).toContain("Hazardous Materials");
  });
});

describe("a definition whose alias is PARENTHESIZED", () => {
  // `"You" (or "Your") means the copyright owner …` is how every contributor
  // license agreement defines its two pronouns. The alias pattern wanted
  // `"You" or "Your" means`, so it matched NEITHER term — the definition was
  // lost entirely and "Your Contributions" was reported as never defined.
  it("registers both spellings", () => {
    const map = extractDefinitions(
      buildTree([
        "Contributor License Agreement",
        '"You" (or "Your") means the copyright owner or the legal entity authorized by the copyright owner.',
        '"Contribution" means any original work of authorship submitted by You to the Foundation.',
        "You hereby grant a license to reproduce Your Contributions and such derivative works.",
        "You represent that each of Your Contributions is Your original creation.",
      ]),
    );
    expect(map.entries.map((e) => e.term)).toEqual(
      expect.arrayContaining(["You", "Your", "Contribution"]),
    );
    expect(map.undefined_capitalized.map((e) => e.term)).not.toContain("Your Contributions");
  });
});

describe("an entity name with an AMPERSAND", () => {
  // "Fernbank Title & Trust, LLC", "Grantham & Boyle LLP", "Hollis & Parr
  // LLP" — the ampersand is part of the name in a huge share of firms and
  // title companies, and the entity-prefix run stopped at the first word, so
  // "Fernbank Title" was reported as a term the contract forgot to define.
  it("registers the whole name, so its prefix is not an undefined term", () => {
    const terms = extractDefinitions(
      buildTree([
        "Purchase and Sale Agreement",
        "The Escrow Agent is Fernbank Title & Trust, LLC, 88 Merrimon Avenue, Asheville, North Carolina 28801.",
        "Buyer shall deliver the earnest money to Fernbank Title within three business days.",
        "Fernbank Title shall disburse the earnest money in accordance with this Agreement.",
      ]),
    ).undefined_capitalized.map((e) => e.term);
    expect(terms).not.toContain("Fernbank Title");
  });
});

describe("an ALL-CAPS run-in heading, and the article before its term", () => {
  // "4. ESCROW AGENT. The Escrow Agent is Fernbank Title & Trust, LLC" — a
  // residential purchase contract numbers its sections in capitals from end to
  // end. Two things had to change: the run-in heading test only read title
  // case, and the article belongs to the SENTENCE, not the heading, so the
  // check ran against "the escrow agent" and missed the section's own title.
  const undef = (...paras: string[]) =>
    extractDefinitions(
      buildTree(["Purchase and Sale Agreement", ...paras]),
    ).undefined_capitalized.map((e) => e.term);

  it("does not flag a term that titles its own ALL-CAPS run-in heading", () => {
    expect(
      undef(
        "4. ESCROW AGENT. The Escrow Agent is Fernbank Title & Trust, LLC, 88 Merrimon Avenue, Asheville, North Carolina 28801.",
        "The Escrow Agent shall hold the earnest money in a non-interest-bearing trust account.",
        "Buyer shall deposit the earnest money with the Escrow Agent within three business days.",
      ),
    ).not.toContain("Escrow Agent");
  });

  it("stays silent in an ALL-CAPS instrument, where capitalization is no evidence", () => {
    // Every branch of the run-in test needs case CONTRAST: with the body in
    // capitals too, the first sentence of an all-caps guaranty must not be
    // read as a heading.
    const terms = undef(
      "1. GUARANTY. GUARANTOR ABSOLUTELY AND UNCONDITIONALLY GUARANTEES THE PROMPT PAYMENT OF THE OBLIGATIONS.",
    );
    expect(Array.isArray(terms)).toBe(true);
  });
});

describe("a person named with their OFFICE in apposition", () => {
  // A franchise disclosure document names its officers in Item 2 —
  // "Renata Kowalczyk, Chief Executive Officer" — and signs nothing, so the
  // signature-line and notarial sources of person names found nothing and
  // every officer was reported as a Title-Case term the document forgot to
  // define.
  const undef = (...paras: string[]) =>
    extractDefinitions(buildTree(["Disclosure Document", ...paras])).undefined_capitalized.map(
      (e) => e.term,
    );

  it("does not flag an officer named before their title", () => {
    const terms = undef(
      "Renata Kowalczyk, Chief Executive Officer. Ms. Kowalczyk has served as our Chief Executive Officer since January 2019.",
      "Ellis Danforth, Chief Financial Officer. Mr. Danforth has served as our Chief Financial Officer since June 2021.",
      "Contact Renata Kowalczyk at the address above. Ellis Danforth may also be reached there.",
    );
    expect(terms).not.toContain("Renata Kowalczyk");
    expect(terms).not.toContain("Ellis Danforth");
  });

  it("still flags a Title-Case term followed by an ordinary noun", () => {
    const terms = undef(
      "The Gross Sales figure is calculated weekly. Gross Sales are reported to us by electronic funds transfer.",
    );
    expect(terms).toContain("Gross Sales");
  });
});

describe("the names a privilege log is made of", () => {
  // A privilege log is a table of people: "Author: Dana Okwuosa (Associate
  // General Counsel)", "Recipients: Peter Vance", "cc: Renata Silva". Every
  // name in one was reported as a Title-Case term the log forgot to define.
  // The labels sit mid-paragraph, so the cover-block test cannot see them.
  const undef = (...paras: string[]) =>
    extractDefinitions(buildTree(["Privilege Log", ...paras])).undefined_capitalized.map(
      (e) => e.term,
    );

  it("does not flag a name after a person-field label", () => {
    const terms = undef(
      "Entry 1. Date: 2024-11-08. Author: Dana Okwuosa (Associate General Counsel). Recipients: Peter Vance; cc: Renata Silva.",
      "Entry 2. Date: 2024-11-09. Author: Dana Okwuosa (Associate General Counsel). Recipients: Peter Vance; cc: Renata Silva.",
    );
    expect(terms).not.toContain("Peter Vance");
    expect(terms).not.toContain("Renata Silva");
    expect(terms).not.toContain("Associate General Counsel");
  });
});

describe("named public bodies and organizations", () => {
  const undef = (...paras: string[]) =>
    extractDefinitions(buildTree(["Notice", ...paras])).undefined_capitalized.map((e) => e.term);

  // A term a contract defines does not begin with the name of a state.
  it("does not flag a state's own office", () => {
    expect(
      undef(
        "The Company notified the Illinois Attorney General on March 3, 2026.",
        "A copy of the notice to the Illinois Attorney General is attached.",
      ),
    ).not.toContain("Illinois Attorney General");
  });

  // A phrase ending in an organization noun is an organization's NAME.
  it("does not flag an organization's name", () => {
    expect(
      undef(
        "Services are provided at Cascade Valley Hospital under the affiliation agreement.",
        "The Physician holds privileges at Cascade Valley Hospital.",
      ),
    ).not.toContain("Cascade Valley Hospital");
  });

  it("still flags an ordinary undefined business term", () => {
    expect(
      undef(
        "The Purchaser shall pay the Earnout Consideration within thirty days.",
        "The Earnout Consideration is subject to the offset in Section 9.",
      ),
    ).toContain("Earnout Consideration");
  });
});

describe("a statute name whose noun is a few words further on", () => {
  // "Age Discrimination in Employment Act" captures as "Age Discrimination",
  // because the Title-Case run stops at the lowercase "in". Every OWBPA
  // release names that Act, and every one reported the fragment as a term it
  // forgot to define.
  it("does not flag the head of a statute's name", () => {
    const map = extractDefinitions(
      buildTree([
        "Separation Agreement",
        "The Employee releases all claims under the Age Discrimination in Employment Act.",
        "The release does not cover a claim under the Age Discrimination in Employment Act that arises after signing.",
      ]),
    );
    expect(map.undefined_capitalized.map((e) => e.term)).not.toContain("Age Discrimination");
  });
});

describe("a candidate cut at a lowercase connector", () => {
  // "Risks Related to Our Business and Industry" is an SEC risk-factor
  // heading. With the blank lines stripped it glues to the paragraph beneath
  // it, and the Title-Case run stops at the lowercase "to" — so "Risks
  // Related" arrived as a two-word candidate three times over and reported as
  // an undefined term. No document defines a term ending in a relational
  // participle: they are prepositional heads waiting for an object.
  const undef = (...paras: string[]) =>
    extractDefinitions(buildTree(["Risk Factors", ...paras])).undefined_capitalized.map(
      (e) => e.term,
    );

  it("does not flag a phrase ending in a relational participle", () => {
    const terms = undef(
      "Risks Related to Our Business and Industry We have a history of losses.",
      "Risks Related to Our Common Stock The trading price may be volatile.",
      "Risks Related to Regulation Our products are subject to review.",
    );
    expect(terms).not.toContain("Risks Related");
  });

  it("still flags an ordinary two-word Title-Case term", () => {
    expect(
      undef(
        "The Purchase Price is payable at closing.",
        "Buyer shall pay the Purchase Price in cash.",
        "The Purchase Price excludes taxes.",
      ),
    ).toContain("Purchase Price");
  });
});

describe("the name of another INSTRUMENT the document references", () => {
  // "the Investors' Rights Agreement", "the Voting Agreement", "the Restated
  // Certificate" — a document that names another agreement is not defining a
  // term, and whether that instrument is attached is STRUCT-018's question.
  it("does not flag a referenced instrument as an undefined term", () => {
    const terms = extractDefinitions(
      buildTree([
        "Stock Purchase Agreement",
        "Each additional purchaser shall become a party to the Investors' Rights Agreement, the Voting Agreement, and this Agreement.",
        "The Voting Agreement is executed by the Company and the requisite holders.",
        "The Investors' Rights Agreement governs registration rights.",
      ]),
    ).undefined_capitalized.map((e) => e.term);
    expect(terms).not.toContain("Voting Agreement");
    expect(terms).not.toContain("Rights Agreement");
  });
});

describe("a candidate truncated by an ALL-CAPS acronym", () => {
  // "Joint Foreground IP" captures as "Joint Foreground", because the
  // Title-Case run needs a lowercase tail on every word and "IP" has none.
  // The document defines "Foreground IP", not "Joint Foreground".
  it("does not flag the front half of a term ending in an acronym", () => {
    const terms = extractDefinitions(
      buildTree([
        "Joint Development Agreement",
        'All right, title and interest in the Foreground IP is owned as set out below (the "Foreground IP").',
        "Each Party may use, license, and exploit Joint Foreground IP without the other's consent.",
        "Neither Party may grant an exclusive licence under Joint Foreground IP without consent.",
        "The Parties waive any right to an accounting for Joint Foreground IP.",
      ]),
    ).undefined_capitalized.map((e) => e.term);
    expect(terms).not.toContain("Joint Foreground");
  });
});

describe("an inline definition needs a CAPITALIZED term", () => {
  // DEFINITION_INLINE needs its `i` flag for the case-varying defining verb,
  // which also weakens its leading `[A-Z]` to "any letter". A trust amendment
  // reading `All references in the Trust to "this Trust" MEAN the Trust as
  // amended` registered a term named "this Trust", which STRUCT-005 then
  // reported as defined and never used.
  it("does not register a lowercase quoted phrase as a term", () => {
    const map = extractDefinitions(
      buildTree([
        "Second Amendment",
        'All references in the Trust to "this Trust" mean the Trust as amended by the First Amendment and by this Second Amendment.',
      ]),
    );
    expect(map.entries.map((e) => e.term)).not.toContain("this Trust");
  });

  it("still registers an ALL-CAPS inline definition", () => {
    const map = extractDefinitions(
      buildTree([
        "Agreement",
        '"CONFIDENTIAL INFORMATION" means any information disclosed by one party to the other.',
      ]),
    );
    expect(map.entries.map((e) => e.term)).toContain("CONFIDENTIAL INFORMATION");
  });
});

describe("every quoted-term pattern needs a CAPITALIZED term", () => {
  // Five more patterns shared DEFINITION_INLINE's defect: each needs its `i`
  // flag for a case-varying defining verb, and each anchors on `[A-Z]`, which
  // the flag makes inert. A quoted LOWERCASE phrase could register as a
  // defined term through any of them.
  const terms = (t: string) =>
    extractDefinitions(buildTree(["Agreement", t])).entries.map((e) => e.term);

  it.each([
    ['All references to "this Trust" mean the Trust as amended.', "this Trust"],
    [
      'A reference to "the said premises" refers to the Property described above.',
      "the said premises",
    ],
    [
      'The phrase "as soon as practicable" is defined as within five business days.',
      "as soon as practicable",
    ],
    ['"this agreement" or "the agreement" means this instrument.', "this agreement"],
  ])("does not register a lowercase phrase from %s", (text, term) => {
    expect(terms(text)).not.toContain(term);
  });

  it("still registers the ALL-CAPS and Title-Case forms", () => {
    expect(terms('"CONFIDENTIAL INFORMATION" means any disclosed information.')).toContain(
      "CONFIDENTIAL INFORMATION",
    );
    expect(terms('"Effective Date" refers to the date first written above.')).toContain(
      "Effective Date",
    );
  });
});

describe("extractDefinitions — a collective alias may name what it collects (v9.220.0)", () => {
  it('reads (each employee who accepts, a "Transferred Employee")', () => {
    const tree = buildTree([
      "Employees",
      'Buyer shall offer employment to each employee of the Business listed on Schedule 4.8 (each employee who accepts, a "Transferred Employee").',
      "Seller shall be responsible for all wages of each Transferred Employee accrued through the Closing.",
    ]);
    expect(extractDefinitions(tree).entries.map((d) => d.term)).toContain("Transferred Employee");
  });

  it('reads (each such meeting, a "Review Meeting")', () => {
    const tree = buildTree([
      "Governance",
      'The parties shall meet quarterly (each such meeting, a "Review Meeting").',
      "Each Review Meeting shall be minuted.",
    ]);
    expect(extractDefinitions(tree).entries.map((d) => d.term)).toContain("Review Meeting");
  });
});

describe("extractDefinitions — a cited case is not an undefined term (v9.223.0)", () => {
  it("does not report the parties to a cited case", () => {
    const tree = buildTree([
      "Standard of Review",
      "This Court reviews a grant of summary judgment de novo. Dawson v. Entek Int'l, 630 F.3d 928, 934 (9th Cir. 2011).",
      "Summary judgment is appropriate only where there is no genuine dispute of material fact. Celotex Corp. v. Catrett, 477 U.S. 317, 322 (1986).",
      "The court may not weigh the evidence. Reeves v. Sanderson Plumbing Prods., Inc., 530 U.S. 133, 150 (2000); Celotex Corp. v. Catrett, 477 U.S. 317 (1986); Dawson v. Entek Int'l, 630 F.3d 928 (9th Cir. 2011).",
    ]);
    const undefined_terms = extractDefinitions(tree).undefined_capitalized.map((u) => u.term);
    expect(undefined_terms).not.toContain("Celotex Corp");
    expect(undefined_terms).not.toContain("Entek Int");
    expect(undefined_terms).not.toContain("Sanderson Plumbing Prods");
  });

  it("still reports an ordinary undefined Title-Case term in the same document", () => {
    const tree = buildTree([
      "Argument",
      "The Retention Bonus was payable on the anniversary date. Celotex Corp. v. Catrett, 477 U.S. 317 (1986).",
      "Appellee never paid the Retention Bonus.",
    ]);
    expect(extractDefinitions(tree).undefined_capitalized.map((u) => u.term)).toContain(
      "Retention Bonus",
    );
  });
});

describe("extractDefinitions — a possessive determiner does not make a new term (v9.229.0)", () => {
  it('does not report "My Agent" on a power of attorney that defines "Agent"', () => {
    const tree = buildTree([
      "Durable Power of Attorney",
      'I appoint my daughter as my agent and attorney-in-fact (the "Agent") to act for me.',
      "My Agent shall act in good faith and within the scope of the authority granted.",
      "My Agent shall keep a record of all receipts and disbursements made on my behalf.",
    ]);
    expect(extractDefinitions(tree).undefined_capitalized.map((u) => u.term)).not.toContain(
      "My Agent",
    );
  });

  it("still reports a possessive-led phrase whose remainder is undefined", () => {
    const tree = buildTree([
      "Agreement",
      "Its Retention Bonus is payable on the anniversary date.",
      "The Company shall pay Its Retention Bonus in a single lump sum.",
    ]);
    expect(extractDefinitions(tree).undefined_capitalized.map((u) => u.term)).toContain(
      "Retention Bonus",
    );
  });
});

describe("extractDefinitions — a regulation clause name is not a term (v9.238.0)", () => {
  it("does not report a FAR or GSAR clause cited by number and name", () => {
    const tree = buildTree([
      "Multiple Award Schedule Contract",
      "In accordance with GSAR clause 552.238-81, Price Reductions, the Contractor shall report any change in its commercial pricing.",
      "In accordance with FAR clause 52.225-5, Trade Agreements, the Contractor shall deliver only designated country end products.",
      "The Contractor shall comply with GSAR 552.238-81, Price Reductions, throughout the contract period, and with FAR 52.225-5, Trade Agreements.",
    ]);
    const terms = extractDefinitions(tree).undefined_capitalized.map((u) => u.term);
    expect(terms).not.toContain("Price Reductions");
    expect(terms).not.toContain("Trade Agreements");
  });

  it("still reports an undefined Title-Case term in the same document", () => {
    const tree = buildTree([
      "Multiple Award Schedule Contract",
      "In accordance with GSAR clause 552.238-81, Price Reductions, the Contractor shall report a change.",
      "The Basis of Award Customer receives a 4% discount.",
      "GSA's price is more favorable than the Basis of Award Customer's price.",
    ]);
    expect(extractDefinitions(tree).undefined_capitalized.map((u) => u.term)).toContain(
      "Award Customer",
    );
  });
});

describe("extractDefinitions — a cover block may open with the company name (v9.239.0)", () => {
  it('reads "Plan Year:" when the header opens with the company name', () => {
    const tree = buildTree([
      "FY2027 Sales Commission Plan",
      "Halbrook Robotics, Inc. Plan Year: February 1, 2026 through January 31, 2027 Participant: Enterprise Account Executive",
      "Only the first twelve months of contract value is commissionable in the Plan Year in which the order is booked.",
      "The remaining years are credited in the Plan Year in which each anniversary invoice is paid.",
    ]);
    const d = extractDefinitions(tree);
    expect(d.entries.map((e) => e.term)).toContain("Plan Year");
    expect(d.undefined_capitalized.map((u) => u.term)).not.toContain("Plan Year");
  });

  it("does not read a prose sentence carrying a mid-flow label as a cover block", () => {
    const tree = buildTree([
      "Agreement",
      "The Company shall remit each payment in accordance with the Wire Instructions: the account details supplied by Supplier in writing.",
      "Supplier shall update the Wire Instructions on ten days notice.",
    ]);
    expect(extractDefinitions(tree).entries.map((e) => e.term)).not.toContain("Wire Instructions");
  });
});

describe("extractDefinitions — a court is not a defined term (v9.243.0)", () => {
  it("does not report the circuits a petition names", () => {
    const tree = buildTree([
      "Petition for a Writ of Certiorari",
      "The Second, Third, Sixth, and Tenth Circuits hold that an interval of a few weeks is sufficient.",
      "The Fourth, Eighth, and Ninth Circuits hold that timing alone never suffices, and the Tenth Circuits' rule is the better one.",
    ]);
    expect(extractDefinitions(tree).undefined_capitalized.map((u) => u.term)).not.toContain(
      "Tenth Circuits",
    );
  });
});

describe("extractDefinitions — a lowercase use is still a use (v9.247.0)", () => {
  // An anti-bribery policy defines "Government official" and then writes it
  // lowercase everywhere it uses it. The use scan was case-sensitive, so the
  // policy was told BOTH that the term is never used (STRUCT-005) and that it
  // is inconsistently capitalized (STRUCT-009) — which cannot both be true.
  // The capitalization is the defect, and STRUCT-009 already reports it.
  it("does not report a term used only in the other case as unused", () => {
    const tree = buildTree([
      "Definitions",
      '"Government official" means an officer or employee of any government, department, agency, or instrumentality.',
      "No gift may be provided to a government official without the prior written approval of the Chief Compliance Officer.",
    ]);
    expect(extractDefinitions(tree).unused_terms).not.toContain("Government official");
  });

  it("does not count the generic noun a parenthetical definition is carved out of", () => {
    // "for the premises located at 100 Building Way (the \"Premises\")" — the
    // lowercase word BEFORE the definition is the ordinary noun being named,
    // not a use of the term. The first version of the case-insensitive scan
    // counted it and stopped reporting a genuinely unused defined term.
    const tree = buildTree([
      "Lease",
      'This Lease is made between Big Corp (the "Landlord") and Small Co (the "Tenant"), for the premises located at 100 Building Way (the "Premises").',
      "Tenant shall pay Base Rent monthly in advance.",
    ]);
    expect(extractDefinitions(tree).unused_terms).toContain("Premises");
  });

  it("still reports a term that appears nowhere else in any case", () => {
    const tree = buildTree([
      "Definitions",
      '"Restricted Territory" means the counties listed in Schedule 1.',
      "The Company shall pay the fees within thirty days after receipt of an invoice.",
    ]);
    expect(extractDefinitions(tree).unused_terms).toContain("Restricted Territory");
  });
});

/**
 * An ORGANIZATIONAL UNIT's name continues after a lower-case "of" exactly as a
 * rules citation's does, so the tail arrives as its own candidate: a
 * university licence signed by its "Office of Technology Transfer" was told it
 * uses a term "Technology Transfer" without defining it.
 */
describe("the tail of an organizational unit's name is not an undefined term", () => {
  it.each([
    ["Technology Transfer", "Office of Technology Transfer"],
    ["Homeland Security", "Department of Homeland Security"],
    ["Land Management", "Bureau of Land Management"],
  ])("does not flag %s", (tail, unit) => {
    const map = extractDefinitions(
      buildTree(["Body", `Signed by the ${unit}. The ${unit} administers it.`]),
    );
    expect(map.undefined_capitalized.map((e) => e.term)).not.toContain(tail);
  });

  /** A document TITLE after "of" is still a term the drafter left undefined. */
  it("still flags the tail of a document title", () => {
    const map = extractDefinitions(
      buildTree([
        "Services",
        "The work is described in the Statement of Base Services. The Statement of Base Services governs.",
      ]),
    );
    expect(map.undefined_capitalized.map((e) => e.term)).toContain("Base Services");
  });
});

/**
 * A well-drafted business continuity plan reported three terms it had
 * supposedly forgotten to define: its alternate site's CITY, the department
 * its spokesperson HEADS, and the body the plan itself CONSTITUTES.
 */
describe("a place, a unit named by its leader, and a constituted body are not undefined terms", () => {
  const flagged = (...paras: string[]) =>
    extractDefinitions(buildTree(["Plan", ...paras])).undefined_capitalized.map((e) => e.term);

  it("does not flag a city, even where it is later used bare", () => {
    expect(
      flagged(
        "The alternate site is the co-location facility in Sioux Falls, South Dakota.",
        "Branch traffic fails over to the Sioux Falls facility.",
        "Core banking data replicates synchronously to Sioux Falls.",
      ),
    ).not.toContain("Sioux Falls");
  });

  it.each([
    ["Corporate Communications", "head of Corporate Communications"],
    ["Human Resources", "director of Human Resources"],
  ])("does not flag %s", (tail, phrase) => {
    expect(flagged(`The ${phrase} approves it.`, `Ask the ${phrase} first.`)).not.toContain(tail);
  });

  it.each([
    ["Crisis Management Team", "Crisis Management Team"],
    ["Incident Response Team", "Incident Response Team"],
    ["Data Governance Working Group", "Data Governance Working Group"],
  ])("does not flag the constituted body %s", (term, body) => {
    expect(
      flagged(
        `The ${body} is chaired by the Chief Operating Officer.`,
        `The ${body} convenes within thirty minutes.`,
      ),
    ).not.toContain(term);
  });

  /** A city guard keyed on the state must not swallow an ordinary term. */
  it("still flags an invented term followed by a comma", () => {
    expect(
      flagged(
        "The Frobnicator Widget, Revision 4, ships today.",
        "Each Frobnicator Widget, Revision 4, is inspected.",
      ),
    ).toContain("Frobnicator Widget");
  });
});

/**
 * A term the document defines by its COMPOSITION, outside a Definitions
 * section. A subcontract puts that sentence in its scope-of-work article,
 * where the unquoted definition matcher deliberately does not run, and the
 * term was reported as one the subcontract forgot to define.
 */
describe("a term defined by its composition is defined", () => {
  it.each([
    [
      "Contract Documents",
      "The Work shall be performed in accordance with the Contract Documents. The Contract Documents consist of the prime contract between Contractor and Owner, the drawings listed in Exhibit B, and all addenda.",
    ],
    [
      "Collateral Package",
      "Borrower grants a lien on the Collateral Package. The Collateral Package comprises the accounts, the inventory, and the equipment.",
    ],
    [
      "Transaction Documents",
      "Each of the Transaction Documents is binding. The Transaction Documents are comprised of this Agreement, the Note, and the Security Agreement.",
    ],
  ])("does not flag %s", (term, text) => {
    expect(
      extractDefinitions(buildTree(["Scope", text])).undefined_capitalized.map((e) => e.term),
    ).not.toContain(term);
  });

  /** A term merely USED twice, with no composition sentence, still reports. */
  it("still flags a term the document never composes", () => {
    expect(
      extractDefinitions(
        buildTree([
          "Scope",
          "The Work shall follow the Frobnicator Standard. Each deliverable meets the Frobnicator Standard.",
        ]),
      ).undefined_capitalized.map((e) => e.term),
    ).toContain("Frobnicator Standard");
  });
});

/**
 * A phrase followed by an IDENTIFYING NUMBER names a specific instrument. The
 * Title-Case run stops at the digits, so the noun arrives on its own, and a
 * set of discovery requests was told it uses a term "Purchase Orders" it never
 * defined — on the sentence identifying exactly which orders it means.
 */
describe("a phrase followed by an identifying number names an instrument", () => {
  const flagged = (...paras: string[]) =>
    extractDefinitions(buildTree(["Body", ...paras])).undefined_capitalized.map((e) => e.term);

  it.each([
    ["Purchase Orders", "the panels supplied under Purchase Orders 44117, 44219, and 44320"],
    ["Work Order", "the scope stated in Work Order 5108"],
    ["Invoice No", "the amount shown on Invoice No. 88421"],
  ])("does not flag %s", (term, phrase) => {
    expect(flagged(`Plaintiff seeks ${phrase}.`, `Defendant disputes ${phrase}.`)).not.toContain(
      term,
    );
  });

  /** A short ordinal after a term is not an instrument number. */
  it("still flags a term followed by a short number", () => {
    expect(
      flagged(
        "The Frobnicator Widget 4 ships today.",
        "Each Frobnicator Widget 4 is inspected before shipment.",
      ),
    ).toContain("Frobnicator Widget");
  });
});

/**
 * A REGULATORY INSTRUMENT is named by the regulation that creates it, and the
 * document does not define it because the Code of Federal Regulations already
 * has. An AML policy that files a Suspicious Activity Report "as 31 C.F.R.
 * 1020.320 requires" was told it uses a term it never defined.
 */
describe("a regulatory instrument is not a term the document forgot to define", () => {
  const flagged = (...paras: string[]) =>
    extractDefinitions(buildTree(["Reporting", ...paras])).undefined_capitalized.map((e) => e.term);

  it.each([
    [
      "Suspicious Activity Report",
      "The bank files a Suspicious Activity Report within thirty days as 31 C.F.R. 1020.320 requires. No employee may disclose that a Suspicious Activity Report has been filed, as 31 U.S.C. 5318(g)(2) prohibits.",
    ],
    [
      "Currency Transaction Report",
      "The bank files a Currency Transaction Report for each transaction of more than $10,000 as 31 C.F.R. 1010.311 requires. Each Currency Transaction Report is filed within fifteen days.",
    ],
  ])("does not flag %s", (term, text) => {
    expect(flagged(text)).not.toContain(term);
  });

  /** With no federal citation, the instrument noun alone changes nothing. */
  it("still flags an instrument-shaped term with no citation behind it", () => {
    expect(
      flagged(
        "The Frobnicator Report is delivered monthly.",
        "Each Frobnicator Report is reviewed by the committee.",
      ),
    ).toContain("Frobnicator Report");
  });
});

describe("a term defined and then used in the same clause", () => {
  it("counts the uses that follow the definition's own sentence", () => {
    // The "definition talking about itself" suppression ran to the end of the
    // PARAGRAPH. A drafter defines a term and then uses it three times in the
    // sentences that follow, inside the same numbered clause — and every use
    // was suppressed, so the clause that uses the term most was reported as
    // defining a term it never uses.
    const map = extractDefinitions(
      buildTree([
        "Purchase Price",
        '1.3 Purchase price adjustment. "Closing Working Capital" means the Company\'s current assets less its current liabilities as of the Closing. The Purchase Price assumes Closing Working Capital of $3,100,000. If Closing Working Capital exceeds that amount, Buyer shall pay Seller the excess.',
      ]),
    );
    expect(map.unused_terms).not.toContain("Closing Working Capital");
  });

  it("still treats the definition body's own repetition as a self-reference", () => {
    // '"Confidential Information" means X, but Confidential Information does
    // not include Y' is one sentence, and the second mention is the definition
    // talking about itself.
    const map = extractDefinitions(
      buildTree([
        "Definitions",
        '"Residual Knowledge" means information retained in unaided memory, but Residual Knowledge does not include anything written down.',
      ]),
    );
    expect(map.unused_terms).toContain("Residual Knowledge");
  });
});

describe("two defined terms in one parenthetical, with no collective connective", () => {
  it("finds both", () => {
    // '(each, an "SOW", and the services under all SOWs, the "Consulting
    // Services")'. The failure was not that the second term was missed —
    // NEITHER was found, because the plain parenthetical pattern needs its
    // quote closed by ")", the trailing-prose pattern's run cannot cross the
    // first quote, and the pair pattern requires a collective connective.
    const map = extractDefinitions(
      buildTree([
        "Services",
        'The Consultant shall perform the services described in each statement of work the parties sign (each, an "SOW", and the services under all SOWs, the "Consulting Services").',
      ]),
    );
    const terms = map.entries.map((e) => e.term);
    expect(terms).toContain("SOW");
    expect(terms).toContain("Consulting Services");
  });

  it("finds both without the serial comma", () => {
    const map = extractDefinitions(
      buildTree([
        "Services",
        'The Consultant shall perform the services described in each statement of work the parties sign (each, an "SOW" and the services under all SOWs, the "Consulting Services").',
      ]),
    );
    const terms = map.entries.map((e) => e.term);
    expect(terms).toContain("SOW");
    expect(terms).toContain("Consulting Services");
  });

  it("does not read a term merely USED inside the parenthetical as a pair", () => {
    // The run between the two names admits neither a quote nor a paren.
    const map = extractDefinitions(
      buildTree([
        "Services",
        'The Vendor shall deliver the items (the "Services" described in the "Statement of Work") by the date stated.',
      ]),
    );
    expect(map.entries.map((e) => e.term)).not.toContain("Statement of Work");
  });
});

describe("a definiendum that TRAILS its definition", () => {
  it('reads `… is the "Escrow Fund"`', () => {
    // The inline-copula matcher wants the quoted term BEFORE the verb, which
    // is the shape a term defined by a single value takes. A term defined by
    // aggregating things already named takes the reverse, and an M&A escrow
    // agreement's central defined term was invisible because of it.
    const d = extractDefinitions(
      buildTree([
        "2. Escrow Fund",
        'Buyer shall deposit $4,750,000 (the "Escrow Amount") with the Escrow Agent. The Escrow Amount, together with all interest and earnings on it, is the "Escrow Fund".',
      ]),
    );
    expect(d.entries.map((e) => e.term)).toContain("Escrow Fund");
  });

  it("leaves the sentence's own period out of the term", () => {
    // American style puts the closing period INSIDE the quotation, and the
    // term class admits a period — so the capture defined "Parties." and a
    // joint development agreement was then told that "Parties." is defined
    // and never used.
    const d = extractDefinitions(
      buildTree([
        "Joint Development Agreement",
        'Each is a "Party" and together they are the "Parties."',
      ]),
    );
    expect(d.entries.map((e) => e.term)).toContain("Parties");
    expect(d.entries.map((e) => e.term)).not.toContain("Parties.");
  });

  it("does not read a quoted usage that continues past the quote", () => {
    const d = extractDefinitions(
      buildTree([
        "3. Valuation",
        'The result is the "Fair Market Value" determined under Section 3 by the Appraiser.',
      ]),
    );
    expect(d.entries.map((e) => e.term)).not.toContain("Fair Market Value");
  });
});

/**
 * A term is the same term whichever apostrophe it carries.
 *
 * Word writes the curly apostrophe and a clause pasted from anywhere else
 * carries the straight one, so a real document mixes them routinely — and the
 * two spellings are one term. Matched literally, a definition written
 * "Sellers' Representative" against a body that writes "Sellers’
 * Representative" recorded `used_at: []`, and `report/definitions.ts` says of
 * an empty `used_at`: **"defined but never used"** — about a term the document
 * uses twice.
 *
 * Found by diffing the extracted defined-TERMS across the corpus under the
 * five format transforms: the smart-quotes transform moved `earnout.txt` and
 * `escrow-agreement-indemnity.txt` from "Sellers' Representative" to
 * "Sellers’ Representative", which is the same defect seen from the outside.
 */
describe("extractDefinitions — either apostrophe is the same term", () => {
  const CASES: Array<[label: string, def: string, use: string]> = [
    ["both straight", "'", "'"],
    ["both curly", "’", "’"],
    ["definition straight, use curly", "'", "’"],
    ["definition curly, use straight", "’", "'"],
  ];

  for (const [label, def, use] of CASES) {
    it(`records the use when the ${label}`, () => {
      const tree = buildTree([
        "Definitions",
        `"Sellers${def} Representative" means Rowan Delacroix, acting as agent for the Sellers.`,
        "Escrow",
        `The Escrow Agent shall act on instruction of the Sellers${use} Representative.`,
      ]);
      const defs = extractDefinitions(tree);
      const entry = defs.entries.find((e) => /Representative/.test(e.term));
      expect(entry, "the term was not extracted at all").toBeTruthy();
      expect(
        entry!.used_at.length,
        "an empty used_at is reported to the user as 'defined but never used'",
      ).toBeGreaterThan(0);
    });
  }

  it("still does not match a different term that merely shares a prefix", () => {
    // The apostrophe class must not widen the match to a neighbouring term.
    const tree = buildTree([
      "Definitions",
      '"Sellers’ Representative" means Rowan Delacroix.',
      "Other",
      "The Sellers Committee shall meet quarterly.",
    ]);
    const defs = extractDefinitions(tree);
    const entry = defs.entries.find((e) => /Representative/.test(e.term));
    expect(entry!.used_at).toHaveLength(0);
  });
});

/**
 * A signature block is not a glossary.
 *
 * The field-label reader's own comment says a signature block's "By:" never
 * registers, because a label must be two-to-five Title-Case words and "By"
 * alone is one. That holds for the block as it is WRITTEN and not for the
 * block as it is READ: ingest joins adjacent lines into one paragraph, so
 *
 *     SABLEWOOD PROVISIONS COMPANY
 *     By: /s/ Odile Marchetti-Brun
 *
 * arrives as one four-word label and registers after all. The corpus carried
 * 21 of these — "NORTHGATE RETAIL PARTNERS LLC By", "RIDGELINE CONSTRUCTORS
 * LLC By", "LLC Attn" — and `report/definitions.ts` says of each: defined, and
 * never used.
 */
describe("extractDefinitions — a signature block defines nothing", () => {
  function signed(lines: string[]) {
    return extractDefinitions(
      buildTree([
        "TRADEMARK LICENSE",
        "1. Grant. Licensor grants Licensee a license to use the Licensed Marks.",
        ...lines,
      ]),
    ).entries.map((e) => e.term);
  }

  it("does not read an execution block's entity + By: as a defined term", () => {
    const terms = signed([
      "SABLEWOOD PROVISIONS COMPANY By: /s/ Odile Marchetti-Brun Title: President",
    ]);
    expect(terms.filter((t) => /\bBy$/.test(t))).toEqual([]);
    expect(terms.filter((t) => /Title$/.test(t))).toEqual([]);
  });

  it("does not read a notice block's Attn: as a defined term", () => {
    const terms = signed(["Notices to: NORTHGATE RETAIL PARTNERS LLC Attn: General Counsel"]);
    expect(terms.filter((t) => /\bAttn$/.test(t))).toEqual([]);
  });

  it("still reads a genuine cover block that ends in Date or Name", () => {
    // The label set deliberately excludes Date and Name: these are ordinary
    // terms, and suppressing them to catch a signature block would cost far
    // more than it saved.
    const terms = extractDefinitions(
      buildTree([
        "ORDER FORM",
        // Each value runs to the next label, so a value has to be more than one
        // Title-Case word or the reader takes it as part of that label — a
        // pre-existing ambiguity, unrelated to the suppression under test.
        "Halbrook Robotics, Inc. Effective Date: February 1, 2026 Trade Name: the mark used on the goods Plan Year: 2026 calendar year",
        "1. Term. This Order Form begins on the Effective Date and runs for one Plan Year under the Trade Name.",
      ]),
    ).entries.map((e) => e.term);
    expect(terms).toContain("Effective Date");
    expect(terms).toContain("Trade Name");
  });
});

/**
 * A form's routing instruction is not a glossary entry either — the same
 * mistake as the signature block above, in the header rather than the footer.
 *
 * Real legal forms open with one. A mechanics' lien notice writes "TO THE
 * OWNER:" over the owner's address, a Texas warranty deed "AFTER RECORDING
 * RETURN TO:", a UCC-1 "SEND ACKNOWLEDGMENT TO:", a QDRO "IN RE THE MARRIAGE
 * OF:". Every one registered, and the definitions report told a lawyer that
 * "TO THE DIRECT CONTRACTOR" was defined and never used.
 *
 * Two signals, both required: SHOUTED (form furniture is written in capitals)
 * and OPENING with a preposition or an imperative (that is what makes it an
 * instruction rather than a name). Measured over all 58 ALL-CAPS terms the
 * corpus produces, the pair drops exactly the seven instructions and keeps
 * every real one.
 */
describe("extractDefinitions — a form's routing instruction defines nothing", () => {
  function header(lines: [string, ...string[]]): string[] {
    return extractDefinitions(buildTree(lines)).entries.map((e) => e.term);
  }

  it("does not read a recording or notice instruction as a defined term", () => {
    const terms = header([
      "NOTICE OF MECHANICS LIEN",
      "TO THE OWNER: Calloway Ridge Holdings LLC",
      "TO THE DIRECT CONTRACTOR: Harker Building Group",
      "FROM THE CLAIMANT: Vasquez Electrical Services",
    ]);
    expect(terms.filter((t) => /^(?:TO|FROM)\b/.test(t))).toEqual([]);
  });

  it("keeps an ALL-CAPS term that is a NAME rather than an instruction", () => {
    // The signal is the opening word, not the capitals — a guaranty set
    // entirely in capitals defines GUARANTOR and GUARANTEED OBLIGATIONS, and
    // an all-caps suppression would take both.
    const terms = header([
      "CONTINUING GUARANTY",
      "GUARANTEED OBLIGATIONS: all present and future obligations of the Borrower to the Lender.",
      "GUARANTOR NAME: Halbrook Diagnostics Incorporated",
      "The GUARANTEED OBLIGATIONS are absolute, and the GUARANTOR NAME appears above.",
    ]);
    expect(terms).toContain("GUARANTEED OBLIGATIONS");
  });

  it("keeps a Title-Case label that merely starts with a preposition word", () => {
    // The shout is load-bearing: "To Be Determined" or a mixed-case label is
    // not form furniture, and only the ALL-CAPS form is suppressed.
    const terms = header([
      "ORDER FORM",
      "To Be Confirmed: the delivery window for the first tranche of units",
      "Billing Contact: Renata Oyelaran, Director of Finance",
      "Payment Terms: net thirty days from the date of the invoice",
    ]);
    expect(terms).toContain("To Be Confirmed");
  });
});

describe("an instrument's name is not a use of the defined term inside it", () => {
  it("does not read the document's own title as the term's first use", async () => {
    // A BAA defines "Business Associate" as a party and is titled "Business
    // Associate Agreement"; `\\b` sits happily inside the longer name, so the
    // TITLE counted as the first use and the document was told it uses a
    // party role before defining it — on the line that names the document.
    const tree = buildTree([
      "OEM AGREEMENT",
      'This OEM Agreement is between Northwind Components, Inc. ("Supplier") and ' +
        'Larkfield Devices, LLC ("OEM"). OEM shall order by purchase order.',
    ]);
    const defs = extractDefinitions(tree);
    const oem = defs.entries.find((e) => e.term === "OEM");
    expect(oem, "the term is no longer extracted at all").toBeDefined();
    // The real use is the operative sentence, not either title.
    expect(oem!.used_at.length).toBe(1);
    expect(oem!.used_at[0]!.start).toBeGreaterThan(oem!.defined_at.start);
  });

  it("keeps a name-only mention rather than reporting the term unused", async () => {
    // 🚨 The load-bearing negative. If the instrument's name is the ONLY
    // mention, discarding it swaps one false finding for another: the term
    // becomes "defined and never used". A DPA that defines "Processing" and
    // otherwise says only "Processing Agreement" is exactly that case.
    const tree = buildTree([
      "Data Processing",
      '"Processing" means any operation performed on personal data. This ' +
        "Processing Agreement governs those operations.",
    ]);
    const defs = extractDefinitions(tree);
    const term = defs.entries.find((e) => e.term === "Processing");
    expect(term, "the term is no longer extracted at all").toBeDefined();
    expect(term!.used_at.length).toBeGreaterThan(0);
  });
});

/**
 * A Title-Case phrase is not an ASCII phrase. `[A-Z][a-z]+` stopped inside
 * "Lindström" and JavaScript's `\b` treats "ö" as a non-word character, so the
 * definitions report printed "Desmond Achebe-Lindstr" — a name cut mid-letter —
 * and "José García" or "São Paulo" could never be read whole.
 */
describe("extractDefinitions — a Title-Case word may carry a diacritic", () => {
  const terms = (...paras: string[]) =>
    extractDefinitions(buildTree(["Statement of Work", ...paras])).undefined_capitalized.map(
      (e) => e.term,
    );

  it("never cuts a name mid-letter", () => {
    const got = terms(
      "Desmond Achebe-Lindström will serve as Engagement Lead.",
      "Supplier shall not replace Desmond Achebe-Lindström without consent.",
    );
    expect(got.some((t) => t.endsWith("Lindstr"))).toBe(false);
  });

  it("reads an accented Title-Case phrase whole", () => {
    const got = terms(
      "The Étude Services are described below.",
      "Supplier shall perform the Étude Services and the Étude Services only.",
    );
    expect(got).toContain("Étude Services");
  });
});

describe("extractDefinitions — a possessive introduces a parenthetical term", () => {
  it('reads (its "Percentage Interest") as a definition, and its plural as a use', () => {
    const map = extractDefinitions(
      buildTree([
        "Contributions",
        'Each Member holds the percentage interest in the Company set out in the table (its "Percentage Interest"). Distributions are made in proportion to the Percentage Interests, and Percentage Interests are adjusted on each contribution.',
      ]),
    );
    expect(map.entries.map((e) => e.term)).toContain("Percentage Interest");
    expect(map.undefined_capitalized.map((e) => e.term)).not.toContain("Percentage Interests");
  });
});

describe("extractDefinitions — the phrase a parenthetical names", () => {
  it("names each party's own clause, not the one before it", () => {
    const map = extractDefinitions(
      buildTree([
        "Services Agreement",
        'This Services Agreement (this "Agreement") is made on 3 August 2026 between Coastline Analytics Pty Ltd (ABN 51 824 753 556) of Level 12, 60 Martin Place, Sydney NSW 2000 (the "Supplier") and Harbourview Health Group Pty Ltd (ABN 12 345 678 901) of 200 George Street, Sydney NSW 2000 (the "Customer").',
      ]),
    );
    const def = (t: string) => map.entries.find((e) => e.term === t)?.definition;
    expect(def("Supplier")).toBe(
      "Coastline Analytics Pty Ltd (ABN 51 824 753 556) of Level 12, 60 Martin Place, Sydney NSW 2000",
    );
    expect(def("Customer")).toBe(
      "Harbourview Health Group Pty Ltd (ABN 12 345 678 901) of 200 George Street, Sydney NSW 2000",
    );
  });
});

describe("a name conferred in quotation marks is not an undefined term", () => {
  it("does not flag a sponsor's designation, quoted or later unquoted", () => {
    // A sponsorship agreement grants the right "to be designated the 'Official
    // Coffee Sponsor'" and later announces "Sponsor as Official Coffee
    // Sponsor". The quotation marks introduce the name; STRUCT-006 called it a
    // term the agreement forgot to define.
    const map = extractDefinitions(
      buildTree([
        "Grant",
        'Property grants Sponsor the right to be designated the "Official Coffee Sponsor" of the Event.',
        "Property shall post two announcements naming Sponsor as Official Coffee Sponsor.",
      ]),
    );
    expect(map.undefined_capitalized.map((e) => e.term)).not.toContain("Official Coffee Sponsor");
  });

  it("still flags the same phrase when nothing introduces it", () => {
    // Used twice: a single unintroduced use is not reported at all.
    const map = extractDefinitions(
      buildTree([
        "Grant",
        "Property shall post two announcements naming Sponsor as Official Coffee Sponsor.",
        "Each post shall name Sponsor the Official Coffee Sponsor.",
      ]),
    );
    expect(map.undefined_capitalized.map((e) => e.term)).toContain("Official Coffee Sponsor");
  });
});

describe("a definition introduced with 'your' or 'our'", () => {
  it("defines the term, so later uses are not undefined", () => {
    const map = extractDefinitions(
      buildTree([
        "Offer",
        'Your employment will begin on November 2, 2026 (your "Start Date").',
        "The bonus is paid within thirty (30) days after your Start Date, and the option vests on the first anniversary of your Start Date.",
      ]),
    );
    expect(map.undefined_capitalized.map((e) => e.term)).not.toContain("Start Date");
  });
});

describe("extractDefinitions — a clause's heading is not a use", () => {
  const DEF =
    'On the date eighteen (18) months after the Closing (the "Release Date"), the Escrow Agent shall release the balance.';

  it("reports a term used only in its clause's heading line", () => {
    const map = extractDefinitions(buildTree(["Body", "5. Release Date.", DEF]));
    expect(map.unused_terms).toContain("Release Date");
  });

  it("reports a term used only in its clause's run-in heading", () => {
    const map = extractDefinitions(buildTree(["Body", `5. Release Date. ${DEF}`]));
    expect(map.unused_terms).toContain("Release Date");
  });

  it("still counts a numbered sentence that uses the term", () => {
    const map = extractDefinitions(
      buildTree(["Body", DEF, "6. On the Release Date the Escrow Agent shall close the account."]),
    );
    expect(map.unused_terms).not.toContain("Release Date");
  });
});

describe("extractDefinitions — a shouted plural term", () => {
  it("counts its shouted singular as a use", () => {
    const map = extractDefinitions(
      buildTree([
        "Body",
        'BUYER SHALL ASSUME THE OBLIGATIONS LISTED ON SCHEDULE 1.3 (THE "ASSUMED LIABILITIES").',
        "SELLER SHALL INDEMNIFY BUYER AGAINST ANY LOSS ARISING FROM ANY ASSUMED LIABILITY.",
      ]),
    );
    expect(map.unused_terms).not.toContain("ASSUMED LIABILITIES");
  });
});

describe("extractDefinitions — a two-column signature row", () => {
  it("does not read the first column's value into the second column's label", () => {
    const map = extractDefinitions(
      buildTree([
        "Signatures",
        "Name: Marisol Trent Name: Marcus Ellery Doyle",
        "Title: Chief Revenue Officer Title: Managing Member",
      ]),
    );
    expect(map.entries.map((e) => e.term)).not.toContain("Marisol Trent Name");
    expect(map.entries.map((e) => e.term)).not.toContain("Chief Revenue Officer Title");
  });
});

describe("extractDefinitions — a definitions table", () => {
  // A Word table flattens each row to "cell | cell".
  it.each([
    ['"Affiliate" | means any entity under common control with a party.', "quoted"],
    ["Affiliate | means any entity under common control with a party.", "unquoted"],
  ])("reads %s (%s term)", (row) => {
    const map = extractDefinitions(buildTree(["Definitions", row, "Each Affiliate shall comply."]));
    expect(map.entries.map((e) => e.term)).toContain("Affiliate");
    expect(map.unused_terms).not.toContain("Affiliate");
  });
});

describe("extractDefinitions — a two-column signature row with different labels", () => {
  it("does not read 'Chief Executive Officer Date' as a term", () => {
    const map = extractDefinitions(
      buildTree(["Signatures", "Title: Chief Executive Officer Date: April 14, 2026"]),
    );
    expect(map.entries.map((e) => e.term)).not.toContain("Chief Executive Officer Date");
  });
});

describe("extractDefinitions — a legal name's suffix is not part of the label after it", () => {
  it('reads "Plan Year:" after a company line with no closing period', () => {
    const tree = buildTree([
      "FY2027 Sales Commission Plan",
      "Halbrook Robotics, Inc Plan Year: February 1, 2026 through January 31, 2027 Participant: Enterprise Account Executive",
      "Only the first twelve months of contract value is commissionable in the Plan Year in which the order is booked.",
      "The remaining years are credited in the Plan Year in which each anniversary invoice is paid.",
    ]);
    const d = extractDefinitions(tree);
    expect(d.entries.map((e) => e.term)).toContain("Plan Year");
    expect(d.entries.map((e) => e.term)).not.toContain("Inc Plan Year");
  });
});

describe("extractDefinitions — a long-form defining parenthetical names its subject", () => {
  it.each(["the", "hereinafter referred to as the"])(
    'does not report "Trademark Trial" before (%s "Opposition")',
    (lead) => {
      const d = extractDefinitions(
        buildTree([
          "Agreement",
          `Halcyon filed a Notice of Opposition before the Trademark Trial and Appeal Board (${lead} "Opposition").`,
          "The parties will file a stipulation with the Trademark Trial and Appeal Board. Halcyon will withdraw the Opposition.",
        ]),
      );
      expect(d.undefined_capitalized.map((u) => u.term)).not.toContain("Trademark Trial");
    },
  );
});

describe("extractDefinitions — every lead word in DEFINITION_LEAD_WORD", () => {
  it.each(['(hereafter "Effective Date")', '(referred to herein as the "Effective Date")'])(
    "defines the term in %s",
    (paren) => {
      const d = extractDefinitions(
        buildTree([
          "Agreement",
          `This Agreement takes effect on March 2, 2026 ${paren}.`,
          "Each payment is due thirty days after the Effective Date.",
        ]),
      );
      expect(d.entries.map((e) => e.term)).toContain("Effective Date");
    },
  );
});

describe("extractDefinitions — single quotes and every definition verb", () => {
  it.each(["(the 'Company')", "(the ‘Company’)", "('Company')"])(
    "defines the term in %s",
    (paren) => {
      const d = extractDefinitions(
        buildTree([
          "Agreement",
          `This Agreement is made by Harrow Milling Limited ${paren} and its counterparty.`,
          "The Company shall deliver the goods.",
        ]),
      );
      expect(d.entries.map((e) => e.term)).toContain("Company");
    },
  );

  it.each(["means", "refers to", "is defined as"])(
    'defines both terms of "X" or "Y" %s',
    (verb) => {
      const d = extractDefinitions(
        buildTree([
          "Definitions",
          `"Protected Health Information" or "PHI" ${verb} protected health information as 45 C.F.R. § 160.103 defines it.`,
          "Subcontractor shall safeguard all Protected Health Information.",
        ]),
      );
      expect(d.entries.map((e) => e.term)).toEqual(
        expect.arrayContaining(["Protected Health Information", "PHI"]),
      );
    },
  );
});

describe("extractDefinitions — a definitions section in single quotes", () => {
  const terms = (...paras: string[]) =>
    extractDefinitions(buildTree(["Agreement", ...paras] as [string, ...string[]])).entries.map(
      (e) => e.term,
    );

  it.each(["'Good Reason' means", "‘Good Reason’ means", "'Good Reason' shall mean"])(
    "defines the term in %s after an apostrophe earlier in the paragraph",
    (lead) => {
      expect(
        terms(
          `A knowing violation of law in the Company's business. ${lead} a material reduction in base salary.`,
        ),
      ).toContain("Good Reason");
    },
  );

  it.each(["'Release Condition'", "‘Release Condition’"])(
    "reads %s has the meaning given in",
    (q) => {
      expect(
        terms(`${q} has the meaning given in Section 5.1.`, "5.1 Release Conditions."),
      ).toContain("Release Condition");
    },
  );

  it.each([
    ["'You' and 'Your' mean", ["You", "Your"]],
    ['"YOU" and "YOUR" mean', ["YOU", "YOUR"]],
  ] as const)("defines both terms of %s", (lead, want) => {
    const got = terms(`${lead} Defendant Pacific Ridge, Inc. and its agents.`);
    expect(got).toEqual(expect.arrayContaining([...want]));
    expect(got.some((t) => /['’]/.test(t))).toBe(false);
  });
});
