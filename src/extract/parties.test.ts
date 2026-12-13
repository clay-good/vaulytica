import { describe, expect, it } from "vitest";
import { extractParties } from "./parties.js";
import { ingestPaste } from "../ingest/paste.js";
import { buildTree } from "./_fixtures.js";

describe("extractParties", () => {
  it("pulls parties from the preamble entity-declaration pattern", () => {
    const tree = buildTree([
      "Agreement",
      'This Agreement is made between Acme Corp., a Delaware corporation ("Provider"), and Globex Industries, Inc., a New York corporation ("Customer").',
    ]);
    const parties = extractParties(tree);
    const provider = parties.find((p) => p.role === "Provider");
    const customer = parties.find((p) => p.role === "Customer");
    expect(provider?.name).toMatch(/Acme/);
    expect(provider?.jurisdiction_of_formation).toBe("Delaware");
    expect(customer?.name).toMatch(/Globex/);
    expect(customer?.jurisdiction_of_formation).toBe("New York");
  });

  it("returns an empty list when no preamble pattern matches", () => {
    const tree = buildTree(["Untitled", "Some words. Some more words."]);
    expect(extractParties(tree)).toEqual([]);
  });

  it("resolves alias/role chains for a multi-word legal name", () => {
    const tree = buildTree([
      "Agreement",
      'This Agreement is made between Acme Corp., a Delaware corporation ("Provider"), and Globex Industries, Inc., a New York corporation ("Customer").',
    ]);
    const provider = extractParties(tree).find((p) => p.role === "Provider");
    expect(provider?.aliases).toContain("Provider");
    expect(provider?.aliases).toContain("Acme");
  });

  it("captures a d/b/a operating name", () => {
    const tree = buildTree([
      "Agreement",
      'This Agreement is made between Acme Corp., a Delaware corporation doing business as Acme Cloud ("Provider"), and Globex Industries, Inc., a New York corporation ("Customer").',
    ]);
    const acme = extractParties(tree).find((p) => /Acme/.test(p.name));
    expect(acme?.dba).toBe("Acme Cloud");
  });

  it("captures both parties from a two-column signature block", () => {
    const tree = buildTree([
      "Agreement",
      'This Agreement is made between Acme Corp., a Delaware corporation ("Provider"), and Globex Industries, Inc., a New York corporation ("Customer").',
      "Signatures",
      "By: Jane Roe          By: John Doe",
    ]);
    const names = extractParties(tree).map((p) => p.name);
    expect(names).toContain("Jane Roe");
    expect(names).toContain("John Doe");
  });

  it("captures the parties of a one-sided instrument named '<Name> (the \"<Role>\")'", () => {
    // A guaranty names an individual guarantor and a lender with no entity-type
    // suffix, so PARTY_DECL misses them; the one-sided role-label path catches
    // them and STRUCT-001 no longer reports "no parties".
    const tree = buildTree([
      "Continuing Guaranty",
      'This Continuing Guaranty is made by Harold Vance (the "Guarantor") in favor of Summit Commercial Bank (the "Lender").',
    ]);
    const roles = extractParties(tree).map((p) => `${p.name}:${p.role ?? ""}`);
    expect(roles).toContain("Harold Vance:Guarantor");
    expect(roles).toContain("Summit Commercial Bank:Lender");
  });

  it("captures a power of attorney's Principal and Agent/Attorney-in-Fact", () => {
    // A POA names two individuals with no entity suffix; PARTY_DECL misses them
    // and STRUCT-001 reported "no parties" on a plainly captioned instrument.
    const roles = (t: string) =>
      extractParties(buildTree(["Power of Attorney", t]))
        .map((p) => `${p.name}:${p.role ?? ""}`)
        .sort();
    expect(
      roles(
        'This Power of Attorney is granted by Margaret Okafor (the "Principal") to David Lin (the "Agent").',
      ),
    ).toEqual(["David Lin:Agent", "Margaret Okafor:Principal"]);
    expect(
      roles(
        'Executed by Ruth Cole (the "Principal") appointing James Ford (the "Attorney-in-Fact").',
      ),
    ).toEqual(["James Ford:Attorney-in-Fact", "Ruth Cole:Principal"]);
  });

  it('does not read a credit agreement\'s "Administrative Agent" as a POA Agent', () => {
    // "Agent" is quote-anchored on both sides, so a space-prefixed
    // "Administrative Agent" is not captured as a one-sided party role.
    const roles = extractParties(
      buildTree([
        "Credit Agreement",
        'Acme Bank, N.A. (the "Administrative Agent"), and the Lenders party hereto.',
      ]),
    ).map((p) => p.role);
    expect(roles).not.toContain("Agent");
  });

  it("captures an insurance policy's 'Named Insured:' / 'Insurer:' labeled parties", () => {
    const tree = buildTree([
      "Policy Summary",
      "Named Insured: Harborview Manufacturing, Inc.",
      "Insurer: Sentinel Casualty Insurance Company",
    ]);
    const roles = extractParties(tree).map((p) => p.role);
    // The labeled-party name truncates at the comma (existing behavior), so
    // assert on the roles, which are the point: two parties are now identified.
    expect(roles).toContain("Named Insured");
    expect(roles).toContain("Insurer");
  });

  it("captures a labeled party whose name begins with an initialed abbreviation", () => {
    // "J.P. Morgan…" starts with a period two chars in; the old name char-class
    // excluded '.', so the `{2,80}` minimum failed at the first period and the
    // whole party was dropped (STRUCT-001 "could not identify the parties").
    const tree = buildTree([
      "Parties",
      "Lender: J.P. Morgan Chase Bank, N.A.",
      "Borrower: Acme Manufacturing Company",
    ]);
    const names = extractParties(tree).map((p) => p.name);
    // Truncates at the comma before "N.A." (existing labeled-party behavior),
    // but the initialed name itself is now captured rather than dropped.
    expect(names).toContain("J.P. Morgan Chase Bank");
  });

  it('captures a trust settlor from a multi-role paren \'(the "Grantor" and "Trustee")\'', () => {
    const tree = buildTree([
      "Revocable Living Trust",
      'This Declaration of Trust is made by Margaret Okafor (the "Grantor" and initial "Trustee").',
    ]);
    const roles = extractParties(tree).map((p) => `${p.name}:${p.role ?? ""}`);
    expect(roles).toContain("Margaret Okafor:Grantor");
  });

  it("reads a three-party 'among' preamble (untyped individuals)", () => {
    // Only "between" was handled, so an all-individual multi-party preamble
    // reported no parties at all.
    const tree = buildTree([
      "Agreement",
      "This Agreement is made by and among Alice Walker, Bob Marley, and Carol King.",
    ]);
    const names = extractParties(tree).map((p) => p.name);
    expect(names).toEqual(expect.arrayContaining(["Alice Walker", "Bob Marley", "Carol King"]));
    expect(names).toHaveLength(3);
  });

  it("reads a typed 'among' list without manufacturing descriptor parties", () => {
    const tree = buildTree([
      "Agreement",
      "This Agreement is entered into by and among Acme Corp, a Delaware corporation, Beta LLC, a New York limited liability company, and Gamma Inc., a Texas corporation.",
    ]);
    const names = extractParties(tree).map((p) => p.name);
    expect(names).toEqual(expect.arrayContaining(["Acme Corp", "Beta LLC", "Gamma Inc"]));
    // No "a Delaware corporation" / "a New York limited liability company" junk.
    expect(names.some((n) => /^a\s/i.test(n))).toBe(false);
  });

  it("reads an 'among' list of abbreviated entity names without truncating at a period", () => {
    // The list body carries in-word periods ("Alpha Inc.", "Beta Corp.",
    // "Gamma Ltd."); a non-greedy `.+?` stopped at the FIRST period and dropped
    // every party but "Alpha Inc".
    const tree = buildTree([
      "Agreement",
      "This Agreement is entered into by and among Alpha Inc., Beta Corp., and Gamma Ltd.",
    ]);
    const names = extractParties(tree).map((p) => p.name);
    expect(names).toEqual(expect.arrayContaining(["Alpha Inc", "Beta Corp", "Gamma Ltd"]));
    expect(names).toHaveLength(3);
  });

  it("reads an abbreviated-entity 'among' list whose members carry role parentheticals", () => {
    const tree = buildTree([
      "Stock Purchase Agreement",
      'This Agreement is entered into by and among Acme Inc. ("Buyer"), Beta LLC ("Seller"), and Gamma Ltd. ("Escrow Agent").',
    ]);
    const parties = extractParties(tree);
    expect(parties.map((p) => p.name)).toEqual(
      expect.arrayContaining(["Acme Inc", "Beta LLC", "Gamma Ltd"]),
    );
    expect(parties.map((p) => p.role)).toEqual(
      expect.arrayContaining(["Buyer", "Seller", "Escrow Agent"]),
    );
  });

  it("drops a bare entity-suffix fragment split from a comma-separated 'among' member", () => {
    // "Alpha Holdings, L.P." splits on its internal comma; the "L.P." fragment
    // is not a party, but the distinctive name is kept.
    const tree = buildTree([
      "Agreement",
      "This Agreement is made by and among Alpha Holdings, L.P., Beta Capital, LLC, and Gamma Ventures, Inc.",
    ]);
    const names = extractParties(tree).map((p) => p.name);
    expect(names).toEqual(
      expect.arrayContaining(["Alpha Holdings", "Beta Capital", "Gamma Ventures"]),
    );
    expect(names).toHaveLength(3);
  });

  it("does not pull a following sentence into an abbreviated-entity 'among' list", () => {
    // The abbreviation period must not defeat the sentence boundary: the second
    // sentence's prose is not read as additional parties.
    const tree = buildTree([
      "Agreement",
      "This Agreement is by and among Acme Inc., Beta LLC, and Gamma Ltd. This Agreement is governed by New York law and the Delaware General Corporation Law.",
    ]);
    const names = extractParties(tree).map((p) => p.name);
    expect(names).toEqual(["Acme Inc", "Beta LLC", "Gamma Ltd"]);
  });

  it("reads an ALL-CAPS abbreviated-entity 'among' preamble", () => {
    const tree = buildTree([
      "AGREEMENT",
      "THIS AGREEMENT IS ENTERED INTO BY AND AMONG ACME INC., BETA CORP., AND GAMMA LTD.",
    ]);
    const names = extractParties(tree).map((p) => p.name);
    expect(names).toEqual(expect.arrayContaining(["ACME INC", "BETA CORP", "GAMMA LTD"]));
    expect(names).toHaveLength(3);
  });

  it("captures 'among' member roles from trailing parentheticals", () => {
    const tree = buildTree([
      "Stock Purchase Agreement",
      'This Agreement is by and among Acme Corp ("Buyer"), Jane Doe ("Seller"), and John Roe ("Founder").',
    ]);
    const roles = extractParties(tree).map((p) => p.role);
    expect(roles).toEqual(expect.arrayContaining(["Buyer", "Seller", "Founder"]));
  });

  it("does not read a prose or negated 'among' as a preamble", () => {
    for (const prose of [
      "Profits shall be allocated among Class A, Class B, and Class C members.",
      "Costs are shared among the parties in proportion to usage.",
      "Nothing in this Agreement creates a partnership among Acme Corp, Beta LLC, and Gamma Inc.",
    ]) {
      expect(extractParties(buildTree(["Doc", prose]))).toEqual([]);
    }
  });

  it("does NOT surface a reciprocal role as an extra party in a mutual agreement", () => {
    // "Receiving Party" / "Recipient" is a position BOTH parties occupy; adding
    // it as a party would make OBLI-002 read role-based mutuality as a one-
    // sided obligation. Only the two entity parties are returned.
    const tree = buildTree([
      "Mutual NDA",
      'This Agreement is between Alpha Systems, Inc. ("Alpha") and Beta Logic, LLC ("Beta"). The Receiving Party shall protect the Confidential Information of the Disclosing Party.',
    ]);
    const names = extractParties(tree).map((p) => p.name.toLowerCase());
    expect(names.some((n) => n.includes("receiving party") || n.includes("disclosing party"))).toBe(
      false,
    );
  });
  // The assertions above mostly use `.find(...)` or `.toContain(...)`, which
  // cannot see a PHANTOM party — an extra entry alongside the right ones. Two
  // such phantoms were shipping, both on fixtures this file already used. The
  // tests below assert the EXACT list, which is the only shape that catches
  // them.

  it("registers a comma-suffixed legal name once, not twice", () => {
    // "…and Globex Industries, Inc., a New York corporation" — the between-
    // preamble capture stopped at the comma before the suffix and registered
    // "Globex Industries" under a different key than the full name, so one
    // company became two parties and the phantom carried no role.
    const parties = extractParties(
      buildTree([
        "Preamble",
        'This Agreement is made between Acme Corp., a Delaware corporation ("Provider"), and Globex Industries, Inc., a New York corporation ("Customer").',
      ]),
    );
    expect(parties.map((p) => [p.name, p.role])).toEqual([
      ["Acme Corp", "Provider"],
      ["Globex Industries, Inc", "Customer"],
    ]);
  });

  it("reads a two-column signature block as exactly its two signers", () => {
    // The leading-label strip took the whole rest of the line, so the second
    // signer's own "By:" field came along as part of the first signer's name.
    const parties = extractParties(buildTree(["Signatures", "By: Jane Roe          By: John Doe"]));
    expect(parties.map((p) => p.name)).toEqual(["Jane Roe", "John Doe"]);
  });

  it("keeps a signer whose name is longer than the field cap", () => {
    // `SIGNATURE_FIELD` caps a captured name at five words, so this column was
    // skipped by that path entirely; with the leading-strip path swallowing
    // the rest of the line, the signer appeared nowhere as a clean party.
    const parties = extractParties(
      buildTree(["Signatures", "By: Maria De La Cruz Fernandez Ibanez          By: John Doe"]),
    );
    expect(parties.map((p) => p.name)).toEqual(["Maria De La Cruz Fernandez Ibanez", "John Doe"]);
  });
});

describe("an all-caps instrument's parties", () => {
  /**
   * Old-form guaranties, bonds, and powers of attorney are set in capitals
   * from the caption to the signature: `BY MARTIN R. ODEGAARD … (THE
   * "GUARANTOR"), IN FAVOR OF NORTHLAND MERCANTILE BANK, N.A. (THE "LENDER")`.
   * The role-labeled pattern is case-sensitive — its lead-in "the" and its
   * Title-Case role names — so an all-caps document registered no parties and
   * STRUCT-001 reported "could not identify the parties" about a preamble that
   * names both.
   */
  it("reads both roles out of an all-caps preamble", () => {
    const parties = extractParties(
      buildTree([
        "CONTINUING GUARANTY",
        'THIS CONTINUING GUARANTY IS MADE AS OF SEPTEMBER 30, 2026 BY MARTIN R. ODEGAARD (THE "GUARANTOR"), IN FAVOR OF NORTHLAND MERCANTILE BANK, N.A. (THE "LENDER").',
      ]),
    );
    expect(parties.map((p) => p.role).sort()).toEqual(["GUARANTOR", "LENDER"]);
  });

  it("still reads a mixed-case preamble the same way", () => {
    const parties = extractParties(
      buildTree([
        "Continuing Guaranty",
        'This Continuing Guaranty is made as of September 30, 2026 by Martin R. Odegaard (the "Guarantor"), in favor of Northland Mercantile Bank, N.A. (the "Lender").',
      ]),
    );
    expect(parties.map((p) => p.role).sort()).toEqual(["Guarantor", "Lender"]);
  });
});

describe("the preamble window is measured in characters too", () => {
  // A paragraph COUNT is a fact about the layout, not about the document. The
  // same option-grant notice arrives as twenty-one paragraphs with its blank
  // lines and as six without them — a PDF copy-paste, where each numbered
  // section runs into its heading — and a quarter of six is one paragraph past
  // the preamble. The grant reported "No parties identified" while naming the
  // company, its state, and its defined role in plain sight.
  it("reads a preamble that sits past a quarter of a six-paragraph document", () => {
    const body = "x ".repeat(400);
    const parties = extractParties(
      buildTree([
        "HALCYON INSTRUMENTS, INC.",
        "2026 EQUITY INCENTIVE PLAN",
        "NOTICE OF STOCK OPTION GRANT",
        'Halcyon Instruments, Inc., a Delaware corporation (the "Company"), hereby grants to the Optionee named below an option to purchase shares.',
        body,
        body,
      ]),
    );
    expect(parties.map((p) => p.name)).toContain("Halcyon Instruments, Inc");
  });
});

describe("a signature-block label whose value is not a name", () => {
  // `SIGNATURE_LINE` recognizes a signature-block line; only "By:" and "Name:"
  // carry a name after it. Stripping any of the four labels and registering
  // what followed turned the execution date of a signed form into a party: a
  // contributor license agreement ending in "Date: May 14, 2026" reported one
  // party, named "May 14, 2026" — which also masked the true finding that the
  // form names no parties the extractor can read.
  it("does not register the execution date as a party", () => {
    const names = extractParties(
      buildTree([
        "Individual Contributor License Agreement",
        "You grant the Foundation a perpetual, royalty-free copyright license to Your Contributions.",
        "Signature: /s/ Rosalind Achebe-Karlsson",
        "Date: May 14, 2026",
      ]),
    ).map((p) => p.name);
    expect(names).not.toContain("May 14, 2026");
  });

  it("still reads the signer from a By: line", () => {
    // The signature-block scan reads only the last 15% of paragraphs, so the
    // fixture needs a body for the block to be at the end of.
    const body = Array.from(
      { length: 10 },
      (_, i) => `${i + 1}. The parties shall perform their obligations in good faith.`,
    );
    const names = extractParties(
      buildTree([
        "Agreement",
        ...body,
        "ACME, INC.",
        "By: /s/ Dana Reyes",
        "Title: Chief Executive Officer",
        "Date: May 14, 2026",
      ]),
    ).map((p) => p.name);
    expect(names).toContain("Dana Reyes");
  });
});

describe("a role parenthetical behind a QUALIFIER", () => {
  // "Sonoran Crest Management, Inc., an Arizona corporation HOLDING ARIZONA
  // REAL ESTATE BROKER LICENSE NUMBER BR-558214 ("Manager")". The role must
  // follow the entity type immediately, and `BETWEEN_RE` cannot supply it
  // either — its capture terminates at the comma before "an Arizona
  // corporation". A party with no role is invisible to every rule that
  // compares an obligor against the party set, so OBLI-002 reported a MUTUAL
  // indemnity as one-sided.
  const roles = (t: string) =>
    extractParties(buildTree(["Agreement", t])).map((p) => `${p.name}|${p.role ?? ""}`);

  it("reads the role across the qualifier", () => {
    expect(
      roles(
        'This Agreement is made between Halverson Ridge Apartments LLC, an Arizona limited liability company ("Owner"), and Sonoran Crest Management, Inc., an Arizona corporation holding Arizona real estate broker license number BR-558214 ("Manager").',
      ),
    ).toEqual(["Halverson Ridge Apartments LLC|Owner", "Sonoran Crest Management, Inc|Manager"]);
  });

  it("does not reach past this party's clause into the next party's role", () => {
    // The gap refuses to cross "and", so the first party cannot borrow the
    // second party's parenthetical.
    const r = roles(
      'This Agreement is made between Acme LLC, a Delaware limited liability company, and Beta Corp., a Delaware corporation ("Manager").',
    );
    expect(r.some((x) => x.startsWith("Acme LLC|Manager"))).toBe(false);
  });

  it("does not run past the end of a sentence to find a parenthetical", () => {
    // The leading period is admitted only as an ABBREVIATION period — one not
    // followed by a capital across a space.
    const r = roles(
      'This Agreement is made between Acme LLC and Beta Corp. The Services are described in Exhibit A ("Services").',
    );
    expect(r.some((x) => x.endsWith("|Services"))).toBe(false);
  });
});

describe("a d/b/a name must be CAPITALIZED", () => {
  // DBA_RE needs its `i` flag for the case-varying "d/b/a" marker, which also
  // weakens the capture's leading `[A-Z]` to "any letter".
  it("does not register a lowercase phrase as an operating name", () => {
    const parties = extractParties(
      buildTree([
        "Agreement",
        'This Agreement is made between Halcyon Freight Systems, LLC, a Delaware limited liability company doing business as a regional carrier in the Midwest ("Carrier"), and Beta Corp., a New York corporation ("Shipper").',
      ]),
    );
    expect(parties.some((p) => p.dba)).toBe(false);
  });

  it("still registers a real operating name", () => {
    const parties = extractParties(
      buildTree([
        "Agreement",
        'This Agreement is made between Halcyon Freight Systems, LLC, a Delaware limited liability company doing business as Halcyon Logistics ("Carrier"), and Beta Corp., a New York corporation ("Shipper").',
      ]),
    );
    expect(parties.some((p) => p.dba === "Halcyon Logistics")).toBe(true);
  });
});

describe("extractParties — a preamble parenthetical is not part of the name (v9.220.0)", () => {
  it("does not register a name that swallowed an unmatched open parenthesis", () => {
    const tree = buildTree([
      "Asset Purchase Agreement",
      'This Agreement is entered into by and among Kestrel Coatings LLC, a Delaware limited liability company ("Buyer"), Harrowgate Finishing Systems, Inc., an Ohio corporation ("Seller"), and, solely for purposes of Article 7, Merrill Vance and Antonia Pike (each, a "Principal" and together, the "Principals").',
    ]);
    const names = extractParties(tree).map((p) => p.name);
    // The ", a …" descriptor strip used to cut inside the parenthetical and
    // leave a party named `Antonia Pike (each`.
    expect(names).toContain("Antonia Pike");
    expect(names.some((n) => n.includes("("))).toBe(false);
  });

  it("does not register the same entity twice, with and without its suffix", () => {
    const tree = buildTree([
      "Asset Purchase Agreement",
      'This Agreement is entered into by and among Kestrel Coatings LLC, a Delaware limited liability company ("Buyer"), Harrowgate Finishing Systems, Inc., an Ohio corporation ("Seller"), and Merrill Vance.',
    ]);
    const names = extractParties(tree).map((p) => p.name);
    expect(names).not.toContain("Harrowgate Finishing Systems");
    expect(names).toContain("Harrowgate Finishing Systems, Inc");
  });

  it("keeps two entities that share a stem but carry different suffixes", () => {
    const tree = buildTree([
      "Agreement",
      'This Agreement is made between Acme Holdings, Inc., a Delaware corporation ("Parent"), and Acme Holdings LLC, a Delaware limited liability company ("Opco").',
    ]);
    const names = extractParties(tree).map((p) => p.name);
    expect(names).toContain("Acme Holdings, Inc");
    expect(names).toContain("Acme Holdings LLC");
  });
});

describe("extractParties — a flat paste still names its parties (v9.235.0)", () => {
  const flatten = (t: string): string =>
    t
      .split("\n")
      .filter((l) => l.trim().length > 0)
      .join("\n");

  it("reads the preamble when the TITLE shares its paragraph", async () => {
    // A PDF copy-paste merges the title line into the paragraph below it, so
    // "This Lease is between …" no longer STARTS the paragraph and the
    // preamble lead-in's start anchor failed. Every party was lost with it.
    const text = [
      "Triple Net Lease Agreement (NNN)",
      "",
      'This Triple Net Lease ("Lease") is between Landlord, REIT Holdings LLC, and Tenant, Retailer Inc.',
      "",
      "Rent. Tenant shall pay base rent monthly in advance.",
    ].join("\n");
    const flat = (await ingestPaste(flatten(text))).tree;
    expect(extractParties(flat).map((p) => p.name)).toContain("REIT Holdings LLC");
  });

  it("reads a labelled party that no longer starts a line", async () => {
    // An SCC annex names its parties ONLY as "Data Exporter: …" labels. The
    // paste path joins a block's lines with SPACES, so the line anchor was
    // unreachable and the annex extracted no parties at all.
    const text = [
      "Standard Contractual Clauses",
      "",
      "Parties",
      "",
      "Data Exporter: Globex EU SARL, a French company, 15 rue Lafayette, Paris.",
      "",
      "Data Importer: Stark Cloud Ireland Ltd., a company registered in Ireland.",
    ].join("\n");
    const flat = (await ingestPaste(flatten(text))).tree;
    const names = extractParties(flat).map((p) => p.name);
    expect(names).toContain("Globex EU SARL");
    expect(names).toContain("Stark Cloud Ireland Ltd");
  });
});

/**
 * An owner-architect agreement on AIA B101 architecture broke four things at
 * once in this extractor.
 */
describe("a title is not a party clause, and a qualified entity type still carries a role", () => {
  const preamble =
    'This Agreement Between Owner and Architect (this "Agreement") is made as of April 6, 2026 between Harrowgate Community Health, a Pennsylvania nonprofit corporation ("Owner"), and Vessel & Roark Architects LLP, a Pennsylvania limited liability partnership ("Architect").';

  it("does not read the document title as the party clause", () => {
    const got = extractParties(
      buildTree(["Doc", "AGREEMENT BETWEEN OWNER AND ARCHITECT FOR DESIGN SERVICES", preamble]),
    ).map((p) => p.name);
    expect(got).not.toContain("OWNER");
    expect(got).not.toContain("ARCHITECT FOR DESIGN SERVICES");
  });

  it("prefers the real party clause over the title restated in the same sentence", () => {
    const got = extractParties(buildTree(["Doc", preamble])).map((p) => [p.name, p.role]);
    expect(got).toContainEqual(["Harrowgate Community Health", "Owner"]);
    expect(got).toContainEqual(["Vessel & Roark Architects LLP", "Architect"]);
  });

  it("reads a role through an adjective the state slot cannot hold", () => {
    const got = extractParties(
      buildTree([
        "Doc",
        'Northgate Trust, a Delaware public benefit corporation ("Trustee"), acts.',
      ]),
    ).map((p) => [p.name, p.role]);
    expect(got).toContainEqual(["Northgate Trust", "Trustee"]);
  });

  it("does not manufacture a party from a nationality adjective", () => {
    const got = extractParties(
      buildTree([
        "Doc",
        'Stark Cloud Ireland Ltd., an Irish private limited company ("Importer").',
      ]),
    ).map((p) => p.name);
    expect(got).not.toContain("Irish");
  });

  it("reads a role parenthetical introduced by an article", () => {
    const got = extractParties(
      buildTree([
        "Doc",
        'This Operating Agreement of Harbor Point Ventures, a Delaware limited liability company (the "Company"), is entered into today.',
      ]),
    ).map((p) => [p.name, p.role]);
    expect(got).toContainEqual(["Harbor Point Ventures", "Company"]);
  });
});

/**
 * A party identified only by a DESCRIPTOR — "the undersigned subscriber" —
 * reaches the party set through its quoted role alone. `ROLE_PAREN` required
 * the quote to open the parenthesis, so the ordinary `(the "Subscriber")` form
 * yielded no party at all: a securities subscription agreement had only one of
 * its two sides, and its mutual indemnity was reported as one-sided.
 */
describe("a role parenthetical introduced by an article still names the party", () => {
  it.each([
    ['and the undersigned subscriber (the "Subscriber")', "Subscriber"],
    ['and the individual or entity accepting this EULA (the "End User")', "End User"],
    ['and the party purchasing the Shares (each, a "Purchaser")', "Purchaser"],
  ])("reads %s", (tail, role) => {
    const got = extractParties(
      buildTree([
        "Doc",
        `This Agreement is entered into between Thornapple Grid Storage, Inc., a Delaware corporation (the "Company"), ${tail}.`,
      ]),
    ).map((p) => p.name);
    expect(got).toContain("Thornapple Grid Storage, Inc");
    expect(got).toContain(role);
  });

  /** A parenthetical about a DOCUMENT is still not a party. */
  it("does not invent a party from a document abbreviation", () => {
    const got = extractParties(
      buildTree([
        "Doc",
        'In the event of a conflict between this MSA and any Statement of Work (the "SOW"), this MSA controls.',
      ]),
    ).map((p) => p.name);
    expect(got).not.toContain("SOW");
  });
});

describe("the canonical capitalization of a legal-name suffix", () => {
  // `PARTY_DECL` is case-SENSITIVE by design — the `i` flag would let the
  // capitalized name run slurp lowercase connectives — so every entity type
  // has to be listed in the case it is actually written in. The LLC family
  // was; "Inc.", "Corp.", "Ltd." were not, and "Corp." in any case was never
  // in the list at all. A short-form agreement that names its parties the way
  // American agreements do — 'Vertex Systems, Inc. ("Vendor")', with no
  // "a Delaware corporation" appositive to fall back on — was read as having
  // no parties, and the roles it declares in the same breath went with them.
  const roles = (t: string) =>
    extractParties(buildTree(["AGREEMENT", t]))
      .map((p) => `${p.name}|${p.role ?? ""}`)
      .sort();

  it("reads Inc., Corp. and Ltd. with no descriptive appositive", () => {
    for (const suffix of ["Inc.", "Corp.", "Ltd."]) {
      expect(
        roles(
          `This Agreement is entered into by Vertex Systems, ${suffix} ("Vendor") and Northwind Labs, ${suffix} ("Customer").`,
        ),
      ).toEqual(["Northwind Labs|Customer", "Vertex Systems|Vendor"]);
    }
  });

  it("reads the partnership and foreign abbreviations", () => {
    expect(
      roles('This Agreement is entered into by Vertex Holdings, L.P. ("General Partner").'),
    ).toEqual(["Vertex Holdings|General Partner"]);
    expect(roles('This Agreement is entered into by Vertex Systeme GmbH ("Vendor").')).toEqual([
      "Vertex Systeme|Vendor",
    ]);
  });

  it("reads a cover block's capitalized entity descriptor", () => {
    // A policy or a plan states its subject as a two-line cover block, and
    // `ingestPaste` joins those lines with a space: "Pemberton Ridge Land
    // Conservancy A Colorado nonprofit corporation Adopted by the Board …".
    // The article is capitalized there, and it is neither part of the name nor
    // a reason to give up on the descriptor behind it.
    expect(
      extractParties(
        buildTree([
          "CONFLICT OF INTEREST POLICY",
          "Pemberton Ridge Land Conservancy A Colorado nonprofit corporation Adopted by the Board of Directors on February 5, 2026",
        ]),
      ).map((p) => `${p.name}|${p.jurisdiction_of_formation ?? ""}`),
    ).toEqual(["Pemberton Ridge Land Conservancy|Colorado"]);
  });

  it("does not read a DEFINED TERM as a legal-name suffix", () => {
    // "the Corporation" / "the Company" / "the Limited Partnership" are what
    // bylaws and operating agreements call the entity in every section. Set
    // sentence-initially that is an article followed by an entity type, and
    // the title-case long forms would manufacture a party named "The".
    expect(
      roles("The Company shall pay the Contractor. The Partnership shall not be liable."),
    ).toEqual([]);
    expect(roles("The Limited Partnership shall maintain books and records.")).toEqual([]);
    expect(roles("Each Parent Company shall cause its subsidiaries to comply.")).toEqual([]);
  });
});

describe("an ALL-CAPS preamble offers no case contrast", () => {
  const parties = (t: string) =>
    extractParties(buildTree(["AGREEMENT", t]))
      .map((p) => `${p.name}|${p.role ?? ""}`)
      .sort();

  it("does not read the lead-in as part of the first party's name", () => {
    // Every word of "THIS AGREEMENT IS ENTERED INTO BY AND BETWEEN VERTEX
    // SYSTEMS LLC" starts with a capital, so the name run walked back through
    // the lead-in and registered "ENTERED INTO BY AND BETWEEN VERTEX SYSTEMS"
    // — carrying the real party's role — beside the real party. Two parties
    // became four, and every rule that tallies by party counted the phantoms.
    expect(
      parties(
        'THIS AGREEMENT IS ENTERED INTO BY AND BETWEEN VERTEX SYSTEMS LLC ("VENDOR") AND NORTHWIND LABS LLC ("CUSTOMER").',
      ),
    ).toEqual(["NORTHWIND LABS LLC|CUSTOMER", "VERTEX SYSTEMS LLC|VENDOR"]);
  });

  it("gives the second party its role when the suffix is INC.", () => {
    // `BETWEEN_RE`'s second capture terminates at the first sentence period,
    // which is the one inside "INC.", so the role parenthetical fell outside
    // it. In mixed case `PARTY_DECL` supplies the role from the same sentence;
    // in capitals it could not see the suffix at all.
    expect(
      parties(
        'THIS AGREEMENT IS ENTERED INTO BY AND BETWEEN VERTEX SYSTEMS, INC. ("VENDOR") AND NORTHWIND LABS, INC. ("CUSTOMER").',
      ),
    ).toEqual(["NORTHWIND LABS, INC|CUSTOMER", "VERTEX SYSTEMS, INC|VENDOR"]);
  });

  it("keeps a connective that is INSIDE a name", () => {
    // The lead-in is stripped only from the front, as whole words, so a legal
    // name that contains one of them keeps it.
    expect(parties('THIS AGREEMENT IS MADE BY SMITH AND WESSON LLC ("SELLER").')).toContain(
      "SMITH AND WESSON|SELLER",
    );
  });

  it("still stops an ALL-CAPS 'among' list at each member's suffix", () => {
    // `ENTITY_SUFFIX_BEFORE_COMMA` listed "[Cc]orp" and "[Ll]td", which do not
    // match "CORP" and "LTD", so the run walked through the comma after the
    // second member and produced a fourth party, "BETA CORP., AND GAMMA".
    expect(
      extractParties(
        buildTree([
          "AGREEMENT",
          "THIS AGREEMENT IS ENTERED INTO BY AND AMONG ACME INC., BETA CORP., AND GAMMA LTD.",
        ]),
      ).map((p) => p.name),
    ).toEqual(["ACME INC", "BETA CORP", "GAMMA LTD"]);
  });
});

/**
 * The first-person self-declaration a PERSONAL INSTRUMENT opens with.
 *
 * "I, Eleanor Marguerite Harper, of 412 Sycamore Lane, being of sound mind,
 * make, publish, and declare this to be my Last Will and Testament." Every
 * will, codicil, affidavit, declaration under penalty of perjury, power of
 * attorney, and self-proving affidavit opens this way, and the extractor
 * recognized none of them: a document with one party and no "between"
 * reported NO PARTY AT ALL. STRUCT-006 subtracts the party names from its
 * undefined-Title-Case candidates, so a well-drafted will was told that its
 * executor and its residuary beneficiary are terms it forgot to define.
 */
describe("a first-person self-declaration names a party", () => {
  const names = (...paras: string[]) =>
    extractParties(buildTree(["Instrument", ...paras])).map((p) => p.name);

  it.each([
    [
      "a will",
      "I, Eleanor Marguerite Harper, of 412 Sycamore Lane, Columbus, Ohio, being of sound mind and memory, make, publish, and declare this to be my Last Will and Testament.",
      "Eleanor Marguerite Harper",
    ],
    [
      "an affidavit",
      "I, Marcus Ellery Doyle, being first duly sworn, depose and say that the foregoing is true.",
      "Marcus Ellery Doyle",
    ],
    [
      "a power of attorney",
      "I, Rosalind Achebe Kwan, of Franklin County, Ohio, appoint my sister as my attorney-in-fact.",
      "Rosalind Achebe Kwan",
    ],
  ])("reads %s", (_label, text, want) => {
    expect(names(text)).toContain(want);
  });

  // The declaration VERB is required: an "I" that merely narrates is not a
  // party declaration.
  it("does not read a narrating first person as a party", () => {
    expect(
      names("I, Priya Osei, have reviewed the materials furnished by counsel over the past week."),
    ).not.toContain("Priya Osei");
  });
});

/**
 * A numbered PARTIES section, with the roles the conveyance and tenancy pairs
 * use.
 *
 * `ONE_SIDED_ROLE` reads `<Name> (the "Role")` for a guarantor, a settlor, an
 * insured — the roles only one party holds — and Seller, Buyer, Landlord, and
 * Tenant were missing, though a seller is never also the buyer. A Texas One to
 * Four Family Residential Contract opens on a numbered PARTIES paragraph
 * rather than a "between" preamble, and reported STRUCT-001 "No parties
 * identified" about a contract whose first paragraph is headed PARTIES.
 */
describe("the conveyance and tenancy role pairs name a party", () => {
  const names = (...paras: string[]) =>
    extractParties(buildTree(["Contract", ...paras])).map((p) => p.name);

  it("reads a numbered PARTIES paragraph in a residential contract", () => {
    expect(
      names(
        '1. PARTIES. The seller, Eleanor Marguerite Harper (the "Seller"), agrees to sell and convey to the buyer, Nadia Harper Okonkwo (the "Buyer"), and Buyer agrees to buy the Property described below.',
      ),
    ).toEqual(expect.arrayContaining(["Eleanor Marguerite Harper", "Nadia Harper Okonkwo"]));
  });

  it.each([
    [
      "Landlord / Tenant",
      'Harborview Ridge Holdings LLC (the "Landlord") and Nadia Okonkwo (the "Tenant") agree as follows.',
      "Nadia Okonkwo",
    ],
    [
      "Lessor / Lessee",
      'Kestrel Leasing Inc (the "Lessor") leases to Tallow Ridge Components LLC (the "Lessee") the equipment described.',
      "Tallow Ridge Components LLC",
    ],
  ])("reads %s", (_label, text, want) => {
    expect(names(text)).toContain(want);
  });
});

/**
 * A NATURAL PERSON introduced by a personal descriptor before the role.
 *
 * `PARTY_DECL` reaches the entity form — "Acme Inc., a Delaware corporation
 * with its principal place of business at … (the 'Company')" — because it
 * requires an entity TYPE, and a human being has none. The role-parenthetical
 * readers reach it only when the paren follows the name directly. A Louisiana
 * Act of Cash Sale, the deed used in every property transfer in the state,
 * puts a clause of description between them and reported "No parties
 * identified" about a document whose two appearing parties are named in
 * capitals on its face.
 */
describe("a natural person named before the role parenthetical", () => {
  const names = (...paras: string[]) =>
    extractParties(buildTree(["Act of Cash Sale", ...paras])).map((p) => p.name);

  it("reads a Louisiana act of sale's appearing parties", () => {
    const got = names(
      'THOMAS AURELIO HARPER, a person of the full age of majority, domiciled in the Parish of Orleans, State of Louisiana, whose mailing address is 412 Sycamore Lane, New Orleans, Louisiana 70118 (the "Vendor"),',
      'NADIA HARPER OKONKWO, a person of the full age of majority, domiciled in the Parish of Orleans, State of Louisiana, whose mailing address is 88 Beech Row, New Orleans, Louisiana 70119 (the "Purchaser"),',
    );
    expect(got).toEqual(expect.arrayContaining(["THOMAS AURELIO HARPER", "NADIA HARPER OKONKWO"]));
  });

  it.each([
    [
      "an individual residing at",
      'Eleanor Marguerite Harper, an individual residing at 412 Sycamore Lane, Columbus, Ohio (the "Seller"), conveys the property.',
    ],
    [
      "an adult resident",
      'Devon Achebe, an adult resident of Travis County, Texas (the "Buyer"), accepts the conveyance.',
    ],
  ])("reads %s", (_label, text) => {
    expect(names(text).length).toBeGreaterThan(0);
  });

  // The whole chain is required, so ordinary prose cannot trip it.
  it("does not read a descriptive sentence with no role parenthetical", () => {
    expect(
      names(
        "Marcus Ellery Doyle, a person of the full age of majority, appeared and signed as a witness to the foregoing act.",
      ),
    ).not.toContain("Marcus Ellery Doyle");
  });
});

describe("a foreign entity suffix, declaring its role in the same breath", () => {
  it("reads a Norwegian AS, a Dutch B.V., and a Japanese K.K.", () => {
    // ENTITY_TYPES is a US list with three European strays, and a
    // cross-border agreement is the ordinary case. A mutual NDA between a
    // Delaware corporation and 'Vantablack Therapeutics AS ("Vantablack")'
    // reported ONE party, and a party that is invisible takes its role with
    // it.
    const p = extractParties(
      buildTree([
        "Mutual Confidentiality Agreement",
        'This letter sets out the terms on which Calloway Biosciences, Inc. ("Calloway"), Vantablack Therapeutics AS ("Vantablack"), Meerhoven Diagnostiek B.V. ("Meerhoven") and Sakuragi Kenkyu K.K. ("Sakuragi") will exchange information.',
      ]),
    );
    const names = p.map((x) => x.name);
    expect(names).toContain("Vantablack Therapeutics");
    expect(names).toContain("Meerhoven Diagnostiek");
    expect(names).toContain("Sakuragi Kenkyu");
  });

  it("manufactures no party out of an ALL-CAPS 'SUCH AS'", () => {
    // The two-letter suffixes are ordinary words. The role parenthetical must
    // follow the suffix IMMEDIATELY, which is what keeps them off prose — no
    // document reads '… SUCH AS ("Something")'.
    const p = extractParties(
      buildTree([
        "GUARANTY",
        "THE GUARANTOR SHALL PAY ALL OBLIGATIONS SUCH AS PRINCIPAL, INTEREST AND FEES.",
      ]),
    );
    expect(p.map((x) => x.name)).not.toContain("ALL OBLIGATIONS SUCH");
  });
});

describe("a document's own title is not one of its parties", () => {
  // `ingestPaste` joins a cover block's lines into one paragraph with spaces,
  // so a title sitting above the entity it is about arrives as a single run
  // and the name pattern walks straight through it. Twelve such names stood
  // across the corpus, and `report/docx.ts` prints the party table verbatim.
  it("drops the heading a cover page puts above the entity", () => {
    const p = extractParties(
      buildTree([
        "ARTICLES OF ORGANIZATION",
        "ARTICLES OF ORGANIZATION OF LAUREL RIDGE PROVISIONS, LLC",
      ]),
    );
    const names = p.map((x) => x.name);
    expect(names).not.toContain("ARTICLES OF ORGANIZATION OF LAUREL RIDGE PROVISIONS");
    expect(names).toContain("LAUREL RIDGE PROVISIONS");
  });

  it("takes the LAST connector, not the first", () => {
    // Greedy, so "ARTICLES OF ORGANIZATION OF X" yields "X" and never
    // "ORGANIZATION OF X".
    const p = extractParties(
      buildTree([
        "ACTION BY UNANIMOUS WRITTEN CONSENT",
        "OF THE BOARD OF DIRECTORS OF HALCYON INSTRUMENTS, INC.",
      ]),
    );
    expect(p.map((x) => x.name)).toContain("HALCYON INSTRUMENTS");
  });

  it("cuts a caption that hands off with a comma or a change of case", () => {
    const comma = extractParties(
      buildTree(["NOTICE", "REQUEST FOR PRODUCTION OF DOCUMENTS, FALLBROOK FREIGHT SYSTEMS, LLC"]),
    );
    expect(comma.map((x) => x.name)).toContain("FALLBROOK FREIGHT SYSTEMS");
    const cased = extractParties(
      buildTree([
        "NOTICE",
        "REQUEST FOR PRODUCTION OF DOCUMENTS Plaintiff Larkspur Timber Supply, LLC",
      ]),
    );
    expect(cased.map((x) => x.name)).toContain("Larkspur Timber Supply");
  });

  it("strips a litigation ROLE in either register", () => {
    // A caption shouts it, a privilege log writes it plainly, and
    // `LEADING_ROLE` reaches neither: it requires a comma after the role.
    const p = extractParties(
      buildTree([
        "PRIVILEGE LOG",
        "Defendant Halstead Laboratories, Inc. asserts the attorney-client privilege.",
        "DEFENDANT HALSTEAD LABORATORIES, INC. WITHHELD THE DOCUMENTS.",
      ]),
    );
    const names = p.map((x) => x.name);
    expect(names).not.toContain("Defendant Halstead Laboratories");
    expect(names).not.toContain("DEFENDANT HALSTEAD LABORATORIES");
  });

  it("leaves a legal name that merely CONTAINS the connector alone", () => {
    // The dividing line is case. Every junk name in the corpus is ALL-CAPS;
    // every legitimate one carrying the same "of" is written the way its
    // charter writes it. A document set entirely in capitals is why the
    // ALL-CAPS test is not enough on its own — "BANK OF AMERICA" has no
    // heading noun in front of it and must survive.
    const p = extractParties(
      buildTree([
        "License Agreement",
        "This Agreement is made between The Board of Trustees of Calloway State University, a body corporate, and Larkfield Institute of Technology, Inc.",
      ]),
    );
    expect(p.map((x) => x.name)).toContain("The Board of Trustees of Calloway State University");
  });

  it("leaves an ALL-CAPS document's own names alone", () => {
    // The corpus has a guaranty set entirely in capitals, where a real name
    // and a heading are written in the same register and case cannot separate
    // them. The HEADING_NOUN requirement is what does: "IN FAVOR OF NORTHLAND
    // MERCANTILE BANK" has no noun that names a paper or a corporate body in
    // front of it, so the run is untouched by that stripping — which is what
    // this case guards, and it still holds.
    //
    // The stray "FAVOR OF" it used to leave behind was called a DIFFERENT
    // shape here — a preposition in prose, not a title above a name — and
    // left on purpose for that reason. 9.909.0 is that different fix:
    // `RECITAL_LEAD` strips the fixed phrase a guaranty or a note opens with,
    // where which side carries the name IS decidable, so the expectation moves
    // from the residue to the name. The ALL-CAPS register is untouched.
    const p = extractParties(
      buildTree([
        "CONTINUING GUARANTY",
        'THIS CONTINUING GUARANTY (THIS "GUARANTY") IS MADE AS OF SEPTEMBER 30, 2026 BY MARTIN R. ODEGAARD, AN INDIVIDUAL RESIDING IN HENNEPIN COUNTY, MINNESOTA (THE "GUARANTOR"), IN FAVOR OF NORTHLAND MERCANTILE BANK, N.A. (THE "LENDER").',
      ]),
    );
    const names = p.map((x) => x.name);
    expect(names).toContain("NORTHLAND MERCANTILE BANK, N.A");
    // The point of the case: the ALL-CAPS name is not re-cased or truncated by
    // the heading stripping, and the individual guarantor survives beside it.
    expect(names.some((n) => /ODEGAARD/.test(n))).toBe(true);
  });
});

describe("where a signature block is looked for", () => {
  it("finds the signer however finely the document is chunked", () => {
    // The window used to be a fraction of the PARAGRAPH COUNT, which measures
    // how finely a document is chunked rather than how far into it you are.
    // The same block, as one paragraph and as three, must yield the same
    // signer — and the notary tail after it is what pushed it out of the old
    // window.
    const body: [string, ...string[]] = [
      "DEED OF TRUST",
      "This Deed of Trust is made as of October 9, 2026 by Halloran Instruments, LLC.",
      ...Array.from({ length: 12 }, (_, i) => `${i + 1}. A covenant of the borrower.`),
      "HALLORAN INSTRUMENTS, LLC",
    ];
    const tail = [
      "STATE OF DELAWARE, COUNTY OF NEW CASTLE",
      "I certify that Dermot Halloran personally appeared before me this day and acknowledged the due execution of the foregoing instrument.",
    ];
    const joined = extractParties(
      buildTree([...body, "By: /s/ Dermot Halloran Name: Dermot Halloran Title: Manager", ...tail]),
    );
    const split = extractParties(
      buildTree([
        ...body,
        "By: /s/ Dermot Halloran",
        "Name: Dermot Halloran",
        "Title: Manager",
        ...tail,
      ]),
    );
    expect(joined.map((x) => x.name)).toContain("Dermot Halloran");
    expect(split.map((x) => x.name)).toContain("Dermot Halloran");
  });
});

describe("a field label shouted above the name it labels", () => {
  it("reads the entity, not the label plus the entity", () => {
    // An ACORD certificate writes "PRODUCER" on its own line over the broker's
    // name; ingest joins the two. `LEADING_ROLE` cannot reach it — that one
    // requires the comma a preamble writes after a role and a field block
    // writes none.
    const p = extractParties(
      buildTree([
        "CERTIFICATE OF LIABILITY INSURANCE",
        "PRODUCER Ashgrove Insurance Brokers, LLC",
        "INSURED Copperline Mechanical Contractors, Inc.",
      ]),
    );
    const names = p.map((x) => x.name);
    expect(names).toContain("Ashgrove Insurance Brokers");
    expect(names).toContain("Copperline Mechanical Contractors");
    expect(names).not.toContain("PRODUCER Ashgrove Insurance Brokers");
  });

  it("needs BOTH the shout and the change of case", () => {
    // "Company", "Client" and "Provider" are ordinary first words of a
    // business name, so neither signal is safe alone. A document set entirely
    // in capitals must keep the subject of its own sentence.
    const shouted = extractParties(
      buildTree([
        "SERVICES AGREEMENT",
        "CONTRACTOR SHALL MAINTAIN COMMERCIAL GENERAL LIABILITY INSURANCE AT ALL TIMES.",
      ]),
    );
    expect(shouted.map((x) => x.name)).not.toContain("SHALL MAINTAIN COMMERCIAL GENERAL");
    const mixed = extractParties(
      buildTree([
        "Services Agreement",
        "This Agreement is made between Company Holdings LLC and Riverbend Analytics, Inc.",
      ]),
    );
    expect(mixed.map((x) => x.name)).toContain("Company Holdings LLC");
  });
});

describe("a person's name absorbed into the firm below it", () => {
  it("reads the firm, not the attorney and the firm as one entity", () => {
    const p = extractParties(
      buildTree([
        "BRIEF FOR APPELLANT",
        "Respectfully submitted,",
        "/s/ Devarshi Nandakumar Devarshi Nandakumar HOLLOWAY & NANDAKUMAR LLP",
        "Counsel for Plaintiff-Appellant",
      ]),
    );
    const names = p.map((x) => x.name);
    expect(names).toContain("HOLLOWAY & NANDAKUMAR");
    expect(names).not.toContain("Devarshi Nandakumar HOLLOWAY & NANDAKUMAR");
  });

  it("keeps a capitalized suffix or initialism inside a Title-Case name", () => {
    // The exception the corpus insists on: a suffix or initialism is routinely
    // capitalized inside an otherwise Title-Case name. Every such token in the
    // corpus is three letters or fewer, and every firm name this targets has
    // one of four or more.
    const p = extractParties(
      buildTree([
        "Assignment of Claim",
        'This Assignment is made between Wexley DO GP II, LLC ("Assignor") and Lumen Diagnostics JV, LLC ("Assignee").',
      ]),
    );
    const names = p.map((x) => x.name);
    expect(names).toContain("Wexley DO GP II, LLC");
    expect(names).toContain("Lumen Diagnostics JV, LLC");
    // The point is that neither is truncated at its capitalized initialism.
    expect(names.some((n) => n.startsWith("DO GP"))).toBe(false);
  });
});

describe("what is not part of a name", () => {
  it("drops the appositive a two-tier signature block writes", () => {
    // "TALLGRASS INDUSTRIAL HOLDINGS LP" over "By: Tallgrass Industrial GP
    // LLC, its general partner" — the relationship belongs to the block.
    const p = extractParties(
      buildTree([
        "ESCROW AGREEMENT",
        "This Escrow Agreement is made between Tallgrass Industrial Holdings LP and Ridgeline Bank, N.A.",
        "TALLGRASS INDUSTRIAL HOLDINGS LP",
        "By: Tallgrass Industrial GP LLC, its general partner",
      ]),
    );
    expect(p.map((x) => x.name)).not.toContain("Tallgrass Industrial GP LLC, its general partner");
  });

  it("registers a signer once, not once per credential spelling", () => {
    // The block writes the name twice, bare on the /s/ line and credentialed
    // on the printed-name line. Both are the same person.
    const p = extractParties(
      buildTree([
        "BUSINESS ASSOCIATE AGREEMENT",
        "NORTHFIELD FAMILY HEALTH, P.C.",
        "By: /s/ Ruth Okonjo",
        "Name: Ruth Okonjo, M.D.",
      ]),
    );
    const okonjo = p.map((x) => x.name).filter((n) => n.includes("Okonjo"));
    expect(okonjo).toEqual(["Ruth Okonjo"]);
  });

  it("keeps a professional-ENTITY form, which is part of the name", () => {
    // P.C. and P.A. are entity forms, not post-nominals.
    const p = extractParties(
      buildTree([
        "Services Agreement",
        "This Agreement is made between Cascade Valley Medical Group, P.C. and Alder Revenue Systems, Inc.",
      ]),
    );
    expect(p.map((x) => x.name)).toContain("Cascade Valley Medical Group, P.C");
  });
});

describe("a cover block's entity descriptor on its own line", () => {
  it("reads the state of formation the line above did not carry", () => {
    // Blank lines present, ingest joins the block and the name pattern reads
    // the descriptor; blank lines absent — a PDF copy-paste — each line is its
    // own paragraph and the descriptor was lost, so a Delaware corporation was
    // recorded with no state of formation at all.
    const p = extractParties(
      buildTree([
        "PLAN OF DISSOLUTION AND WINDING UP",
        "Alderbrook Instruments, Inc.",
        "A Delaware corporation",
        "Adopted by the Board of Directors on June 2, 2026",
      ]),
    );
    const alderbrook = p.find((x) => x.name.startsWith("Alderbrook"));
    expect(alderbrook?.jurisdiction_of_formation).toBe("Delaware");
  });

  it("reads a descriptor that OPENS a paragraph but does not end it", () => {
    // Stripping blank lines joins the descriptor to whatever follows, which is
    // why the pattern is anchored only at the start.
    const p = extractParties(
      buildTree([
        "ARTICLES OF ORGANIZATION",
        "LAUREL RIDGE PROVISIONS, LLC",
        "A Colorado Limited Liability Company Filed pursuant to Section 7-80-204 of the Colorado Limited Liability Company Act.",
      ]),
    );
    const laurel = p.find((x) => x.name.startsWith("LAUREL"));
    expect(laurel?.jurisdiction_of_formation).toBe("Colorado");
  });

  it("does not invent a jurisdiction from a descriptor inside prose", () => {
    // The anchor is what keeps this off a hypothetical entity. Guessing a
    // state of formation is the trap `state-overlays.ts` refuses for
    // `fallback_jurisdiction`.
    const p = extractParties(
      buildTree([
        "SUBCONTRACT",
        "This Subcontract is made between Bramble Construction Group, Inc. and Copperline Mechanical Contractors, Inc.",
        "The Subcontractor shall not subcontract any portion of the Work to a Delaware corporation without prior written consent.",
      ]),
    );
    for (const party of p) expect(party.jurisdiction_of_formation).toBeUndefined();
  });
});

/**
 * Three party SHAPES the extractor reads and nothing tested.
 *
 * Mutation testing reported all three loops as `NoCoverage`: the natural person
 * named with a descriptive clause, the foreign entity, and the "d/b/a" trading
 * name. Each could have been deleted whole and every test still passed.
 *
 * A party the extractor misses is not a degraded finding — it is a party absent
 * from the report, from the obligations ledger, and from every rule that reasons
 * about who owes what. The two-party rules read the party SET, so a document
 * whose counterparty is "Klaus Meyer, an individual" or "Zeta Handels GmbH"
 * looks one-sided to them.
 */
describe("the party shapes that had no test", () => {
  const partiesOf = (line: string) => extractParties(buildTree(["Agreement", line]));

  it("reads a natural person named with a descriptive clause", () => {
    const parties = partiesOf(
      'This Agreement is between Acme Corp., a Delaware corporation ("Company"), and Klaus Meyer, an individual residing in Berlin ("Consultant").',
    );
    const consultant = parties.find((p) => p.role === "Consultant");
    expect(consultant, "the natural person was not extracted at all").toBeDefined();
    expect(consultant!.name).toBe("Klaus Meyer");
    expect(consultant!.entity_type).toBe("individual");
    // And the entity beside them still reads normally. `cleanPartyName` drops
    // the trailing period, so the stored name is "Acme Corp".
    expect(parties.find((p) => p.role === "Company")?.name).toBe("Acme Corp");
  });

  it("reads a foreign entity by its own suffix, not just US ones", () => {
    const parties = partiesOf(
      'This Agreement is between Zeta Handels GmbH ("Supplier") and Nordic Freight AB ("Carrier").',
    );
    const supplier = parties.find((p) => p.role === "Supplier");
    const carrier = parties.find((p) => p.role === "Carrier");
    expect(supplier, "the GmbH was not extracted").toBeDefined();
    expect(carrier, "the AB was not extracted").toBeDefined();
    // The name is the document's own spelling, suffix included; `entity_type`
    // carries the suffix too, which is what tells a reader (and a jurisdiction
    // rule) this is not a Delaware corporation.
    expect(supplier!.name).toBe("Zeta Handels GmbH");
    expect(carrier!.name).toBe("Nordic Freight AB");
    expect(supplier!.entity_type).toBe("GmbH");
    expect(carrier!.entity_type).toBe("AB");

    // 🚨 And ONE party each, not two. Two readers see a foreign entity and
    // spell it differently — one strips the suffix into `entity_type`, the
    // other keeps it — so keyed on the exact name a two-party agreement
    // reported THREE parties, with a phantom standing beside the real one.
    expect(parties).toHaveLength(2);
  });

  it("does not read the words after 'doing business as' when they are not a name", () => {
    // The pattern needs its `i` flag for "d/b/a", which weakens the capture's
    // leading `[A-Z]` to any letter — the reason the code guards it. A lowercase
    // description is not a trading name.
    const parties = partiesOf(
      "Acme Corp. is doing business as a regional carrier throughout the territory.",
    );
    expect(parties.map((p) => p.name)).not.toContain("a regional carrier");
  });

  it("cuts a long signer's name at the next label, instead of splicing the line", () => {
    // 🚨 This is the ONLY case the `By:`/`Name:` line reader uniquely handles,
    // and finding it took disabling the code to see what broke. A short name is
    // already picked up by the tabular `SIGNATURE_FIELD` pass below it, so
    // two-column fixtures pass with this branch deleted — three tests written
    // for it first were all vacuous.
    //
    // What is left to it: a name too long for that pass's five-word cap. Without
    // the cut at the next label, the rest of the line came along and registered
    // one party named "<name> Title: Chief Executive Officer" — the regression
    // the code comment describes.
    const long = "Bartholomew Fitzgerald Montgomery Wellington Chesterfield III";
    const withLabel = extractParties(
      buildTree(["Agreement", `By: ${long}  Title: Chief Executive Officer`]),
    );
    expect(withLabel.map((p) => p.name)).toEqual([long]);

    // And the second signer's column is still its own party, not spliced on.
    const twoSigners = extractParties(buildTree(["Agreement", `By: ${long}  By: Jane Roe`]));
    expect(twoSigners.map((p) => p.name).sort()).toEqual([long, "Jane Roe"]);
  });

  it("keeps two similarly-named entities apart", () => {
    // The suffix reconciliation above must not become a general "same company"
    // matcher: a parent and its subsidiary routinely differ by one token.
    const parties = partiesOf(
      'This Agreement is between Acme Holdings LLC ("Parent") and Acme LLC ("Subsidiary").',
    );
    expect(parties.map((p) => p.name).sort()).toEqual(["Acme Holdings LLC", "Acme LLC"]);
  });
});

/**
 * An individual is described by ADDRESS the way a company is described by its
 * state and entity type. A clean vehicle bill of sale — "Samuel J. Ortega of
 * 418 Maple Avenue, Madison, Wisconsin 53703 ("Seller") sells and transfers to
 * Leah M. Brandt of 92 Lakeview Drive, … ("Buyer")" — reported "No parties
 * identified": the role readers need the parenthetical straight after the name,
 * or ", an individual".
 */
describe("extractParties — a person described by address", () => {
  const parties = (t: string) =>
    extractParties(buildTree(["Bill of Sale", t])).map((p) => [p.name, p.role]);

  it("reads both parties of an address-described preamble", () => {
    expect(
      parties(
        'For the sum of $18,500.00, Samuel J. Ortega of 418 Maple Avenue, Madison, Wisconsin 53703 ("Seller") sells and transfers to Leah M. Brandt of 92 Lakeview Drive, Middleton, Wisconsin 53562 ("Buyer") the following motor vehicle:',
      ),
    ).toEqual([
      ["Samuel J. Ortega", "Seller"],
      ["Leah M. Brandt", "Buyer"],
    ]);
  });

  it("reads 'residing at'", () => {
    expect(
      parties(
        'This Lease is made with Priya Raman, residing at 12 Elm Street, Boston, Massachusetts ("Tenant").',
      ),
    ).toContainEqual(["Priya Raman", "Tenant"]);
  });

  it("does not read a street address without a role as a party", () => {
    expect(parties("Deliveries go to the warehouse of 12 Elm Street, Boston.")).toEqual([]);
  });
});

/**
 * "individual" is a person DESCRIPTOR only with its article or comma — "Alex
 * Smith, an individual". A prenuptial agreement's "is that Party's individual
 * property" registered a party named "Party's": the entity-type list admits
 * "individual", and the article before a type is optional for companies.
 */
describe("extractParties — 'individual' as an adjective", () => {
  it("does not read 'that Party's individual property' as a party", () => {
    const got = extractParties(
      buildTree([
        "Separate Property",
        "The property listed on a Party's schedule is that Party's individual property and is not marital property.",
      ]),
    ).map((p) => p.name);
    expect(got).toEqual([]);
  });

  it("still reads 'Alex Smith, an individual'", () => {
    const got = extractParties(
      buildTree([
        "Agreement",
        'This Agreement is made by Acme Corp, a Delaware corporation ("Company"), and Alex Smith, an individual ("Consultant").',
      ]),
    ).map((p) => p.name);
    expect(got).toContain("Alex Smith");
  });
});

describe("extractParties — counsel named in prose is not a party", () => {
  it("does not register the firm a party is represented by", () => {
    const got = extractParties(
      buildTree([
        "Counsel",
        "Rosalie is represented by Halvorsen & Nkemelu S.C. Yusuf is represented by Castellano Family Law LLC. Each Party has consulted independently with counsel.",
      ]),
    ).map((p) => p.name);
    expect(got).not.toContain("Castellano Family Law");
  });
});

/**
 * A signer is read the same whichever way the block is laid out.
 * `extraction-format-invariance` recorded eight specimens whose signers were
 * found only when every line was its own paragraph: the joined block read
 * "By: /s/ Annika Sjöberg Name: Annika Sjöberg" and stopped at the "ö", or
 * read a conformed signature over its own printed name with no terminator.
 */
describe("extractParties — a signer in a joined signature block", () => {
  const names = (block: string) =>
    extractParties(buildTree(["Agreement", "Body text of the agreement.", block])).map(
      (p) => p.name,
    );

  it("reads a signer whose name carries a diacritic", () => {
    expect(
      names(
        "HALVORSEN PHOTONICS AB By: /s/ Annika Sjöberg Name: Annika Sjöberg Title: Chief Executive Officer",
      ),
    ).toContain("Annika Sjöberg");
  });

  it("reads a conformed signature over its own printed name", () => {
    expect(
      names(
        "CALLOWAY BIOSCIENCES, INC. By: /s/ Desmond Achterberg Desmond Achterberg Chief Executive Officer",
      ),
    ).toContain("Desmond Achterberg");
  });
});

/**
 * The English party clause: "Fernhollow Analytics Limited, incorporated and
 * registered in England and Wales with company number 11234567 whose
 * registered office is at 22 Bridge Street, Cambridge CB2 1UA ("Fernhollow")".
 * "Limited" is not a US entity type, and a clean English NDA registered one
 * party (via "Ltd") without its defined name, so STRUCT-006 reported the other
 * party's legal name as an undefined term.
 */
describe("extractParties — an English company described by its registration", () => {
  it("reads both numbered parties with their defined names", () => {
    const got = extractParties(
      buildTree([
        "Parties",
        '(1) Fernhollow Analytics Limited, incorporated and registered in England and Wales with company number 11234567 whose registered office is at 22 Bridge Street, Cambridge CB2 1UA ("Fernhollow"); and',
        '(2) Kittering Robotics Ltd, incorporated and registered in Scotland with company number SC654321 whose registered office is at 8 Quay Road, Glasgow G2 8JB ("Kittering"),',
      ]),
    ).map((p) => [p.name, p.role]);
    expect(got).toContainEqual(["Fernhollow Analytics Limited", "Fernhollow"]);
    expect(got.some(([n, r]) => /^Kittering Robotics/.test(n!) && r === "Kittering")).toBe(true);
  });
});

describe("extractParties — an LLC agreement among individuals", () => {
  it("reads a middle initial inside an 'among' list, and strips a statutory title", () => {
    const got = extractParties(
      buildTree([
        "LIMITED LIABILITY COMPANY AGREEMENT OF HARBORLIGHT DESIGN LLC",
        'This Limited Liability Company Agreement of Harborlight Design LLC (the "Company") is entered into as of March 1, 2026 by and among Maya R. Okafor, Daniel Reyes and Priya Natarajan (each a "Member").',
      ]),
    ).map((p) => p.name);
    expect(got).toEqual(
      expect.arrayContaining(["Maya R. Okafor", "Daniel Reyes", "Priya Natarajan"]),
    );
    expect(got.some((n) => /AGREEMENT/i.test(n))).toBe(false);
    expect(got).not.toContain("Maya R");
  });

  it("still ends an 'among' list at a schedule letter", () => {
    const got = extractParties(
      buildTree([
        "Agreement",
        "This Agreement is entered into by and among Acme Corp. and the Members listed on Schedule A. The Members agree to the terms below.",
      ]),
    ).map((p) => p.name);
    expect(got.some((n) => /agree/i.test(n))).toBe(false);
  });
});

describe("extractParties — an Australian party clause", () => {
  it("reads Pty Ltd, a registration number and a floor address, and keeps both roles", () => {
    const got = extractParties(
      buildTree([
        "Services Agreement",
        'This Services Agreement is made on 3 August 2026 between Coastline Analytics Pty Ltd (ABN 51 824 753 556) of Level 12, 60 Martin Place, Sydney NSW 2000 (the "Supplier") and Harbourview Health Group Pty Ltd (ABN 12 345 678 901) of 200 George Street, Sydney NSW 2000 (the "Customer").',
      ]),
    ).map((p) => [p.name, p.role, p.entity_type]);
    expect(got).toEqual([
      ["Coastline Analytics Pty Ltd", "Supplier", "Pty Ltd"],
      ["Harbourview Health Group Pty Ltd", "Customer", "Pty Ltd"],
    ]);
  });

  it("merges a P.C. with its bare name", () => {
    const got = extractParties(
      buildTree([
        "Agreement",
        'This Agreement is made between Larkspur Digital Studio LLC ("Developer") and Fenwick Family Dental, P.C., a Colorado professional corporation ("Client").',
        "CLIENT: FENWICK FAMILY DENTAL",
      ]),
    ).map((p) => p.name.toLowerCase());
    expect(got.filter((n) => n.startsWith("fenwick family dental"))).toHaveLength(1);
  });
});

describe("extractParties — the place a company was formed is not a party", () => {
  it("does not register 'Ontario' from 'incorporated under the laws of Ontario (the \"Employer\")'", () => {
    const got = extractParties(
      buildTree([
        "Employment Agreement",
        'This Employment Agreement is made between Northshore Analytics Inc., a corporation incorporated under the laws of Ontario (the "Employer"), and Aisha Rahman (the "Employee").',
      ]),
    ).map((p) => [p.name, p.role]);
    expect(got).toEqual([
      ["Northshore Analytics Inc", "Employer"],
      ["Aisha Rahman", "Employee"],
    ]);
  });
});

describe("extractParties — two people with one role", () => {
  it("gives a married couple the shared role and keeps the other party", () => {
    const got = extractParties(
      buildTree([
        "Purchase Agreement",
        'This Agreement is made on May 4, 2026 between Gregory T. Whitfield and Anne M. Whitfield (together, "Seller") and Rosa Delgado ("Buyer").',
      ]),
    ).map((p) => [p.name, p.role]);
    expect(got).toEqual([
      ["Gregory T. Whitfield", "Seller"],
      ["Anne M. Whitfield", "Seller"],
      ["Rosa Delgado", "Buyer"],
    ]);
  });

  it("reads an address between the couple and their role, and a shared surname", () => {
    const got = extractParties(
      buildTree([
        "Agreement",
        'This Agreement is made between Harold and Miriam Castellano, of 12 Elm Street, Lansing, Michigan (together, the "Donors"), and Marisol Vega (the "Nanny").',
      ]),
    ).map((p) => [p.name, p.role]);
    expect(got).toEqual([
      ["Harold Castellano", "Donors"],
      ["Miriam Castellano", "Donors"],
      ["Marisol Vega", "Nanny"],
    ]);
  });
});

describe("extractParties — a letter's address block", () => {
  it("does not register the addressee and her title as part of the company's name", () => {
    const got = extractParties(
      buildTree([
        "Letter of Intent",
        "Ms. Carla Benton Chief Executive Officer Benton Precision Machining, Inc. 88 Foundry Road, Akron, Ohio 44308",
        'This letter of intent sets out the terms on which Keystone Industrial Partners, LLC ("Buyer") proposes to acquire Benton Precision Machining, Inc. (the "Company").',
      ]),
    ).map((p) => p.name);
    expect(got.some((n) => /Officer/.test(n))).toBe(false);
  });
});

describe("extractParties — a letterhead set as the first heading", () => {
  it("finds the firm a PDF gives as its first heading", () => {
    const tree = buildTree([
      "BRIGHTWATER & OSEI LLP",
      "77 Commerce Street, Suite 1400 Nashville, Tennessee 37201",
      "Dear Mr. Doyle: Thank you for asking us to help with your lease.",
    ]);
    expect(
      extractParties(tree)
        .map((p) => p.name)
        .join(" | "),
    ).toMatch(/BRIGHTWATER & OSEI/);
  });
});

describe("extractParties — a labelled party line", () => {
  const parties = (lines: string[]) =>
    extractParties(buildTree(["Order", ...lines])).map((p) => [p.name, p.role ?? null]);

  it("takes the whole label for the role, not a known label's tail", () => {
    // "Company" is a known label; the line's label is "Media Company".
    expect(parties(["Media Company: Brightwater Media Group LLC"])).toContainEqual([
      "Brightwater Media Group LLC",
      "Media Company",
    ]);
  });

  it("reads a possessive before the label as the label", () => {
    expect(parties(["Our Client: Larkspur Timber Supply LLC"])).toContainEqual([
      "Larkspur Timber Supply LLC",
      "Client",
    ]);
  });

  it("reads a table's cell separator as the colon", () => {
    expect(parties(["Data Exporter | Meridiaan Zorgtechnologie B.V."]).map(([n]) => n)).toContain(
      "Meridiaan Zorgtechnologie B.V",
    );
  });
});

describe("a preamble dated with an abbreviated month", () => {
  it("reads the parties after 'made as of Apr. 14, 2026 between'", () => {
    // The abbreviation's period ended the preamble's lead-in, and the parties
    // after it were never read.
    const names = extractParties(
      buildTree([
        "Cohabitation Agreement",
        'This Cohabitation Agreement is made as of Apr. 14, 2026 between Devon Achebe, residing at 88 Beech Row, Columbus, Ohio, and Priya Venkataraman, residing at 412 Sycamore Lane, Columbus, Ohio (each a "Party").',
      ]),
    ).map((p) => p.name);
    expect(names).toEqual(expect.arrayContaining(["Devon Achebe", "Priya Venkataraman"]));
  });
});

describe('extractParties — the "hereinafter" role parenthetical', () => {
  const roles = (paras: [string, ...string[]]) =>
    extractParties(buildTree(paras))
      .map((p) => p.role)
      .filter(Boolean);
  it.each([
    ['(hereinafter "Seller")', '(hereinafter "Buyer")'],
    ['(hereinafter referred to as the "Seller")', '(hereinafter referred to as the "Buyer")'],
    ['(hereinafter called the "Seller")', '(hereinafter called the "Buyer")'],
  ])("reads %s and %s as roles", (a, b) => {
    expect(
      roles([
        "Asset Purchase Agreement",
        `This Agreement is made between Harrow Milling Corp., a Delaware corporation ${a}, and Tamsin Foods, Inc., an Ohio corporation ${b}.`,
      ]),
    ).toEqual(expect.arrayContaining(["Seller", "Buyer"]));
  });

  it("reads a natural-person seller introduced by role", () => {
    expect(
      roles([
        "Residential Contract",
        '1. PARTIES. The seller, Thomas Harper and Eleanor Harper (hereinafter referred to as the "Seller"), agrees to sell to the buyer, Nadia Okonkwo (hereinafter referred to as the "Buyer").',
      ]),
    ).toEqual(expect.arrayContaining(["Seller", "Buyer"]));
  });
});

describe("extractParties — every lead word in DEFINITION_LEAD_WORD", () => {
  it.each([
    '(hereafter "Seller")',
    '(referred to herein as the "Seller")',
    '(sometimes referred to as "Seller")',
    '(HEREINAFTER "Seller")',
  ])("reads the role in %s", (paren) => {
    const parties = extractParties(
      buildTree([
        "Asset Purchase Agreement",
        `This Agreement is made between Harrow Milling Corp., a Delaware corporation ${paren}, and Tamsin Foods, Inc., an Ohio corporation (the "Buyer").`,
      ]),
    );
    expect(parties.map((p) => p.role)).toEqual(expect.arrayContaining(["Seller", "Buyer"]));
  });
});

describe("extractParties — the English-law preamble as precedents write it", () => {
  const parties = (...paras: string[]) =>
    extractParties(buildTree(["Services Agreement", ...paras] as [string, ...string[]])).map(
      (p) => [p.name, p.role ?? null],
    );

  it("reads a numbered PARTIES list with no comma before 'incorporated'", () => {
    expect(
      parties(
        "PARTIES",
        '(1) HARROW MILLING LIMITED incorporated and registered in England and Wales with company number 01234567 whose registered office is at 1 King Street, London EC2V 8AU (the "Supplier"); and',
        "(2) TAMSIN FOODS PLC incorporated and registered in England and Wales with company number 07654321 whose registered office is at 9 Queen Street, Leeds LS1 2TW (the ‘Customer’).",
      ),
    ).toEqual(
      expect.arrayContaining([
        ["HARROW MILLING LIMITED", "Supplier"],
        ["TAMSIN FOODS PLC", "Customer"],
      ]),
    );
  });

  it("reads the company number set in its own parentheses", () => {
    expect(
      parties(
        'This Agreement is made BETWEEN: (1) HARROW MILLING LIMITED, a company incorporated in England and Wales (company number 01234567) whose registered office is at 1 King Street, London ("Supplier"); and (2) TAMSIN FOODS PLC, a company incorporated in England and Wales (company number 07654321) whose registered office is at 9 Queen Street, Leeds ("Customer").',
      ),
    ).toEqual(
      expect.arrayContaining([
        ["HARROW MILLING LIMITED", "Supplier"],
        ["TAMSIN FOODS PLC", "Customer"],
      ]),
    );
  });

  it("reads a party with no defined name, and does not hand it the next party's role", () => {
    expect(
      parties(
        '(1) NORTHBRIDGE CLOUD LIMITED incorporated and registered in England and Wales (company number 09123456) whose registered office is at 88 Bishopsgate, London; and (2) HALBROOK DIAGNOSTICS LIMITED incorporated and registered in England and Wales (company number 08765432) whose registered office is at 40 Rosenthaler Street, Manchester (the "Recipient").',
      ),
    ).toEqual(
      expect.arrayContaining([
        ["NORTHBRIDGE CLOUD LIMITED", null],
        ["HALBROOK DIAGNOSTICS LIMITED", "Recipient"],
      ]),
    );
  });
});

describe("extractParties — Commonwealth party clauses", () => {
  const second =
    'and (2) TAMSIN FOODS LIMITED incorporated and registered in England and Wales with company number 07654321 whose registered office is at 9 Queen Street, Leeds (the "Customer").';
  it.each([
    [
      "an LLP with an ampersand",
      '(1) HARROW & PARTNERS LLP, a limited liability partnership incorporated in England and Wales with registered number OC123456 whose registered office is at 1 King Street, London (the "Supplier"); ',
      "HARROW & PARTNERS LLP",
    ],
    [
      "a New Zealand company by address",
      '(1) HARROW MILLING LIMITED (company number 1234567) of 1 Queen Street, Auckland (the "Supplier"); ',
      "HARROW MILLING LIMITED",
    ],
    [
      "an Australian company with a bracketed ACN",
      '(1) HARROW MILLING PTY LTD (ACN 123 456 789) of 1 George Street, Sydney NSW 2000 (the "Supplier"); ',
      "HARROW MILLING PTY LTD",
    ],
    [
      "an Australian company with an unbracketed ABN",
      '(1) Harrow Milling Pty Ltd ABN 12 345 678 901 of 1 George Street, Sydney NSW 2000 ("Supplier"); ',
      "Harrow Milling Pty Ltd",
    ],
  ])("reads %s", (_label, first, name) => {
    const parties = extractParties(buildTree(["Supply Agreement", "PARTIES", first + second])).map(
      (p) => [p.name, p.role ?? null],
    );
    expect(parties).toEqual(
      expect.arrayContaining([
        [name, "Supplier"],
        ["TAMSIN FOODS LIMITED", "Customer"],
      ]),
    );
    expect(parties).toHaveLength(2);
  });
});
