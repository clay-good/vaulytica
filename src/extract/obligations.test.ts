import { describe, expect, it } from "vitest";
import { extractObligations } from "./obligations.js";
import { extractParties } from "./parties.js";
import { buildTree } from "./_fixtures.js";

describe("extractObligations", () => {
  it("captures modal sentences with party-named obligor", () => {
    const tree = buildTree([
      "Agreement",
      'This Agreement is between Acme Corp., a Delaware corporation ("Provider"), and Globex Industries, Inc., a New York corporation ("Customer").',
      "Provider shall deliver the Services within thirty (30) days after the Effective Date.",
      "Customer must pay the fees subject to the terms of Section 4.",
    ]);
    const parties = extractParties(tree);
    const oblis = extractObligations(tree, parties);
    expect(oblis.length).toBeGreaterThanOrEqual(2);
    const provider = oblis.find((o) => /Provider/i.test(o.obligor));
    const customer = oblis.find((o) => /Customer/i.test(o.obligor));
    expect(provider?.modal).toBe("shall");
    expect(customer?.modal).toBe("must");
    expect(provider?.trigger ?? "").toMatch(/within\s+thirty/);
    expect(customer?.qualifier ?? "").toMatch(/subject\s+to/);
  });

  it("attributes a two-party compound subject to 'the parties', not the last one", () => {
    // "The Provider and the Customer shall each …" is a mutual obligation. The
    // obligor's endsWith match keys on the tail of the subject, so it used to
    // return whichever party sat last ("Customer") — making OBLI-002 read the
    // shared duty as one-sided.
    const tree = buildTree([
      "Agreement",
      'This Agreement is between Acme Corp., a Delaware corporation ("Provider"), and Globex Industries, Inc., a New York corporation ("Customer").',
      "The Provider and the Customer shall each bear their own costs and expenses.",
    ]);
    const parties = extractParties(tree);
    const oblis = extractObligations(tree, parties);
    const shared = oblis.find((o) => /bear their own costs/.test(o.action));
    expect(shared?.obligor).toBe("the parties");
  });

  it("does not read a party-plus-non-party compound subject as mutual", () => {
    // Only ONE side of the "and" is a party, so this is not a mutual obligation
    // and must not collapse to "the parties".
    const tree = buildTree([
      "Agreement",
      'This Agreement is between Acme Corp., a Delaware corporation ("Provider"), and Globex Industries, Inc., a New York corporation ("Customer").',
      "The Provider and its subcontractors shall comply with the security policy.",
    ]);
    const parties = extractParties(tree);
    const oblis = extractObligations(tree, parties);
    const o = oblis.find((x) => /comply with the security policy/.test(x.action));
    expect(o?.obligor).not.toBe("the parties");
  });

  it("captures an hours-based deadline as an obligation trigger", () => {
    // Breach- and incident-notice duties are commonly stated in hours ("within
    // 24 hours", "within seventy-two (72) hours"); hours was missing from the
    // trigger's time-unit list, so those deadlines never surfaced.
    const tree = buildTree([
      "Notice",
      "Provider shall notify Customer within 24 hours of discovering a breach.",
      "Provider shall report the incident within seventy-two (72) hours.",
    ]);
    const oblis = extractObligations(tree, []);
    const triggers = oblis.map((o) => o.trigger ?? "");
    expect(triggers.some((t) => /within\s+24\s+hours/.test(t))).toBe(true);
    expect(triggers.some((t) => /seventy-two\s+\(72\)\s+hours/.test(t))).toBe(true);
  });

  it("decomposes a nested trigger into its sub-conditions", () => {
    const tree = buildTree([
      "Notice",
      "The Provider shall refund the fees within 60 days of the date that the Customer provides written notice that it has terminated for cause.",
    ]);
    const obli = extractObligations(tree, []).find((o) => o.nested_triggers);
    expect(obli?.nested_triggers?.length).toBeGreaterThanOrEqual(2);
    expect(obli?.nested_triggers?.join(" ")).toMatch(/written notice/);
  });

  it("does not read a modal inside the protasis as the duty", () => {
    // "If Supplier cannot meet accepted orders, it shall allocate available
    // Products …" has its duty in the apodosis; `cannot` states when the duty
    // arises. CONJ has no boundary at ", it ", so the whole sentence became
    // ONE obligation with modal `cannot` and action "meet accepted orders, it
    // shall allocate …" — the condition read as the duty, the duty swallowed.
    const tree = buildTree([
      "Allocation",
      "If Supplier cannot meet accepted orders, it shall allocate available Products " +
        "among its distributors and its own account.",
    ]);
    // Parties are supplied because only a PARTY is an improvement on a
    // pronoun: a protasis subject that resolves to nothing better is left
    // alone rather than traded for a fragment.
    const parties = extractParties(
      buildTree([
        "Parties",
        'This Agreement is between Acme Corp. ("Supplier") and Globex Inc. ("Distributor").',
      ]),
    );
    const oblis = extractObligations(tree, parties);
    expect(oblis.length).toBe(1);
    expect(oblis[0]?.modal).toBe("shall");
    expect(oblis[0]?.trigger).toBe("If Supplier cannot meet accepted orders");
    expect(oblis[0]?.action).toBe(
      "allocate available Products among its distributors and its own account",
    );
    // The apodosis refers back with a pronoun; a ledger column reading "it"
    // names nobody, so the protasis supplies the party.
    expect(oblis[0]?.obligor).toBe("Supplier");
  });

  it("does not take the protasis subject when the apodosis has its own", () => {
    // 🚨 The load-bearing negative. "If Wife cannot refinance …, THE HOMESTEAD
    // shall be listed for sale" is not a duty of the Wife's — the apodosis
    // names its own subject and only a BARE pronoun is resolved back.
    const tree = buildTree([
      "Homestead",
      "If Wife cannot refinance within that period, the homestead shall be listed for sale.",
    ]);
    const [obli] = extractObligations(tree, []);
    expect(obli?.obligor).toBe("the homestead");
    expect(obli?.trigger).toBe("If Wife cannot refinance within that period");
  });

  it("leaves no stranded space where the trigger was cut out", () => {
    // Excising the trigger left the space that preceded it in front of the
    // comma that followed: "…updates , and store Company information…".
    const tree = buildTree([
      "Security",
      "Each user shall install operating system and application updates within " +
        "thirty (30) days, and store Company information only in approved systems.",
    ]);
    for (const o of extractObligations(tree, [])) {
      expect(o.action, "a stranded separator seam").not.toMatch(/\s[,;]/);
      expect(o.action).not.toMatch(/\s{2,}/);
    }
  });

  it("reads a fronted condition as the trigger", () => {
    // `TRIGGER_RE` was run over the predicate only, and a fronted condition
    // lives in the SUBJECT — so the one column a lawyer scans to answer "when
    // does this bite?" was empty on 258 of the corpus's 3,688 obligations.
    const tree = buildTree([
      "Indemnity",
      "If Owner uses the Instruments of Service without retaining Architect, Owner " +
        "shall indemnify Architect from any claim arising out of that use.",
    ]);
    const [obli] = extractObligations(tree, []);
    expect(obli?.obligor).toBe("Owner");
    expect(obli?.trigger).toBe(
      "If Owner uses the Instruments of Service without retaining Architect",
    );
    // The trigger came from the subject, so the action keeps all of itself.
    expect(obli?.action).toBe("indemnify Architect from any claim arising out of that use");
  });

  it("keeps a grouped number whole in the trigger", () => {
    // A comma is not always a clause boundary. "at least $28,000,000" was cut
    // to "at least $28" — the threshold off by six orders of magnitude.
    const tree = buildTree([
      "Earnout",
      "If Net Revenue for the First Earnout Period is at least $28,000,000, Buyer " +
        "shall pay the Earnout Amount.",
    ]);
    const [obli] = extractObligations(tree, []);
    expect(obli?.trigger).toBe(
      "If Net Revenue for the First Earnout Period is at least $28,000,000",
    );
    expect(obli?.action).toBe("pay the Earnout Amount");
  });

  it("still stops at a comma that is punctuation", () => {
    // The load-bearing negative: only a comma followed by exactly three
    // digits is admitted, so an ordinary list still ends the clause.
    const tree = buildTree([
      "Notice",
      "If the Customer objects, the Provider shall respond within ten (10) days, " +
        "and the parties shall confer.",
    ]);
    const oblis = extractObligations(tree, []);
    expect(oblis.length).toBeGreaterThan(0);
    // The predicate's own trigger wins the column (see the test above); what
    // matters here is that NO trigger runs past the comma into the next clause.
    expect(oblis.some((o) => o.trigger === "within ten (10) days")).toBe(true);
    for (const o of oblis) {
      expect(o.trigger ?? "", "a trigger ran through a comma that is punctuation").not.toMatch(
        /,\s+and\b/,
      );
    }
  });

  it("prefers the predicate's own trigger over the fronted one", () => {
    // The fronted clause is a FALLBACK. A predicate that states its own
    // deadline still owns the column, and that trigger is still excised from
    // the action — which the fronted one never is.
    const tree = buildTree([
      "Notice",
      "Upon receipt of an invoice, the Customer shall pay it within thirty (30) days.",
    ]);
    const [obli] = extractObligations(tree, []);
    expect(obli?.trigger).toBe("within thirty (30) days");
    expect(obli?.action).toBe("pay it");
  });

  it("does not split a nested trigger on a DEMONSTRATIVE that", () => {
    // Splitting on the bare word decomposed "if that changes" into
    // ["if", "changes"]. A demonstrative `that` names WHICH ONE and opens no
    // sub-condition, so there is nothing to decompose here.
    const tree = buildTree([
      "Jurisdiction",
      "The Company shall file the action in the Court of Chancery, and if that court lacks " +
        "jurisdiction the Company shall file in the Superior Court.",
    ]);
    for (const o of extractObligations(tree, [])) {
      expect(o.nested_triggers, `decomposed ${JSON.stringify(o.trigger)}`).toBeUndefined();
    }
  });

  it("does not split on a purposive so-that", () => {
    // "so that X can meet the deadline" states a PURPOSE, not a condition the
    // duty waits on — and the clause after it is not a sub-trigger.
    const tree = buildTree([
      "Requests",
      "The Service Provider shall respond within ten (10) business days of the Business's " +
        "request so that the Business can meet the forty-five (45) day statutory deadline.",
    ]);
    const oblis = extractObligations(tree, []);
    expect(oblis.length).toBeGreaterThan(0);
    for (const o of oblis) expect(o.nested_triggers).toBeUndefined();
  });

  it("captures a scope-narrowing obligor exclusion", () => {
    const tree = buildTree([
      "Confidentiality",
      "Each party except the Provider shall maintain insurance at all times.",
    ]);
    const obli = extractObligations(tree, []).find((o) => o.obligor_exclusion);
    expect(obli?.obligor_exclusion).toMatch(/Provider/);
  });

  it("does not report the excluded party as the obligor", () => {
    // With real parties, the trailing excluded name used to win the obligor
    // `endsWith` match, so "Each party except the Provider" reported obligor
    // "Provider" — the very party the sentence carves out.
    const parties = extractParties(
      buildTree([
        "Parties",
        'This Agreement is between Acme Corp. ("Provider") and Globex Inc. ("Customer").',
      ]),
    );
    const tree = buildTree([
      "Insurance",
      "Each party except the Provider shall maintain insurance at all times.",
    ]);
    const obli = extractObligations(tree, parties).find((o) => o.obligor_exclusion);
    expect(obli?.obligor_exclusion).toMatch(/Provider/);
    // The obligor is the parties (minus the carve-out), never the excluded one.
    expect(obli?.obligor).not.toMatch(/^Provider$/);
    expect(obli?.obligor).toBe("the parties");
  });

  it("reads a proviso's own subject as the obligor, not the party before it", () => {
    // `except` has two grammars and they name opposite parties.
    //
    // As a PREPOSITION it narrows the subject ("Each party except the
    // Provider shall …"), and the carve-out must come off before the obligor
    // is resolved — the case above.
    //
    // As a SUBORDINATOR it opens a PROVISO that carries its OWN subject and
    // its own duty, and stripping there is the same inversion one step on: it
    // deletes the real obligor and leaves the `endsWith` match to land on
    // whoever the clause BEFORE happened to name. Here that is Supplier, so
    // the obligations ledger printed SUPPLIER as owing a duty not to remove
    // Supplier's own notice — the duty is OEM's, and it is owed TO Supplier.
    //
    // `splitModalClauses` already draws this distinction for `provided that`
    // (PROVISO_LEAD). This is the same repair for `except`.
    const tree = buildTree([
      "Branding",
      "OEM may label the OEM Products under OEM's own brand and need not " +
        "identify Supplier, except that OEM shall not remove or obscure any " +
        "Supplier notice embedded in the firmware.",
    ]);
    const obli = extractObligations(tree, []).find((o) => /remove or obscure/.test(o.action));
    expect(obli, "the proviso's duty is no longer extracted at all").toBeDefined();
    expect(obli?.obligor).toBe("OEM");
    // A proviso subject is not a carve-out: nobody is excluded here.
    expect(obli?.obligor_exclusion).toBeUndefined();
  });

  it("gives an affirmative proviso its own clause, so its duty is not lost", () => {
    // `, except that` was not a boundary in CONJ, so a proviso carrying its
    // own subject and its own modal was merged into the clause before it.
    // QUALIFIER_RE then swallowed the whole proviso as that clause's
    // `qualifier`, and the duty inside it never became a row at all: the
    // ledger said "the parties shall bear their own expenses" and nowhere
    // said that Parent pays the HSR filing fees.
    const tree = buildTree([
      "Expenses",
      "Each party shall bear its own expenses, except that Parent shall pay " +
        "all filing fees under the HSR Act.",
    ]);
    const oblis = extractObligations(tree, []);
    expect(oblis.length).toBe(2);
    expect(oblis[0]?.obligor).toBe("the parties");
    expect(oblis[0]?.action).toBe("bear its own expenses");
    expect(oblis[1]?.obligor).toBe("Parent");
    expect(oblis[1]?.action).toBe("pay all filing fees under the HSR Act");
  });

  it("does not read a cross-reference or a bare preposition as an excluded party", () => {
    // The other `except` subjects in the corpus. None carves out a
    // party, and each produced a confident non-answer in a field whose whole
    // job is to name the party that does NOT owe the duty.
    const cases: [string, string][] = [
      // "except as provided in …" — a cross-reference, carried by a real duty
      // (the corpus's own specimen of it turned out to state none; see below).
      [
        "Taxes",
        "Tenant shall pay all real estate taxes assessed against the Premises, " +
          "except as provided in a separate written agreement of the parties.",
      ],
      // A shouted warranty disclaimer. Excluded "AS THOSE".
      [
        "Warranty",
        "THIS WARRANTY IS IN LIEU OF ALL OTHER WARRANTIES, EXPRESS OR IMPLIED, " +
          "INCLUDING MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, " +
          "EXCEPT AS THOSE MAY NOT BE EXCLUDED UNDER MANDATORY LAW.",
      ],
    ];
    for (const [heading, text] of cases) {
      const oblis = extractObligations(buildTree([heading, text]), []);
      expect(
        oblis.length,
        `${heading}: nothing extracted, so this asserts nothing`,
      ).toBeGreaterThan(0);
      for (const o of oblis) {
        expect(o.obligor_exclusion, `${heading} excluded ${o.obligor_exclusion}`).toBeUndefined();
      }
    }
  });

  it("reads 'except by will' and 'the other's will' as the instrument, not a modal or an excluded party", () => {
    // This sentence used to sit in the case list above, excluding "by". Its
    // only "obligation" was the NOUN — obligor "The Option is not transferable
    // except by", action "or the laws of descent and distribution …" — so the
    // case was pinning a row that should never have existed. The sentence
    // states no duty at all.
    const tree = buildTree([
      "Transfer",
      "The Option is not transferable except by will or the laws of descent " +
        "and distribution, and during the Optionee's lifetime is exercisable " +
        "only by the Optionee.",
    ]);
    expect(extractObligations(tree, [])).toEqual([]);
    // Likewise the postnuptial waiver, which excluded "as provided in a": its
    // only row was "the other's | will | to a spousal or family allowance".
    const waiver = buildTree([
      "Waiver",
      "Each Spouse waives the right to elect against the other's will, to a " +
        "spousal or family allowance, to homestead, and to any statutory " +
        "share, except as provided in a will, revocable trust, or " +
        "beneficiary designation executed after the date of this Agreement.",
    ]);
    expect(extractObligations(waiver, [])).toEqual([]);
  });

  it("splits a coordinated sentence into one obligation per party", () => {
    const parties = extractParties(
      buildTree([
        "Parties",
        'This Agreement is between Acme Corp. ("Provider") and Globex Inc. ("Customer").',
      ]),
    );
    const tree = buildTree([
      "Delivery",
      "The Provider shall deliver the goods, and the Customer shall pay the invoice within thirty (30) days.",
    ]);
    const obs = extractObligations(tree, parties);
    // Both obligations are recovered — the Customer's payment is not dropped
    // nor folded into the Provider's action.
    expect(obs).toHaveLength(2);
    const provider = obs.find((o) => /Provider/.test(o.obligor));
    const customer = obs.find((o) => /Customer/.test(o.obligor));
    expect(provider?.action).toBe("deliver the goods");
    expect(customer?.action).toBe("pay the invoice");
    expect(customer?.trigger).toMatch(/thirty/);
  });

  it("does not over-split a subordinate or elided-subject coordination", () => {
    // "goods and services that the Customer shall inspect" is one obligation
    // (subordinate relative clause), and "shall deliver and shall install" is
    // one obligation (elided shared subject) — neither fabricates a second.
    const tree = buildTree([
      "Scope",
      "The Provider shall deliver goods and services that the Customer shall inspect.",
      "The Provider shall deliver and shall install the equipment.",
    ]);
    const obs = extractObligations(tree, []);
    expect(obs).toHaveLength(2);
    expect(obs.every((o) => o.obligor.trim().length > 0)).toBe(true);
  });

  it("captures prohibitive and permissive boundary modals", () => {
    const tree = buildTree([
      "Restrictions",
      "The Customer may not assign this Agreement without consent.",
      "The Provider is required to maintain the Services.",
      "The Customer cannot sublicense the software.",
    ]);
    const modals = extractObligations(tree, []).map((o) => o.modal);
    expect(modals).toContain("may not");
    expect(modals).toContain("is required to");
    expect(modals).toContain("cannot");
  });

  it("captures plural-subject and covenant modals the singular list missed", () => {
    const tree = buildTree([
      "Covenants",
      "The parties are required to maintain insurance.",
      "The parties are responsible for their own taxes.",
      "The Provider covenants to deliver the software.",
      "The Provider covenants and agrees to defend the Customer.",
    ]);
    const obs = extractObligations(tree, []);
    const modals = obs.map((o) => o.modal);
    expect(modals).toContain("are required to");
    expect(modals).toContain("are responsible for");
    expect(modals).toContain("covenants to");
    expect(modals).toContain("covenants and agrees to");
    // The multi-verb covenant keeps the obligor intact ("Provider", not
    // "Provider covenants and").
    const defend = obs.find((o) => o.modal === "covenants and agrees to");
    expect(defend?.obligor).toBe("The Provider");
  });

  it("does not read the contract-formation 'the parties agree to …' as an obligation", () => {
    // Plural "agree to" is boilerplate (formation), deliberately excluded — the
    // substantive singular "agrees to" still extracts.
    const boilerplate = extractObligations(
      buildTree(["Recitals", "The parties agree to the following terms and conditions."]),
      [],
    );
    expect(boilerplate).toHaveLength(0);
    const substantive = extractObligations(
      buildTree(["Body", "The Provider agrees to indemnify the Customer."]),
      [],
    );
    expect(substantive.map((o) => o.modal)).toContain("agrees to");
  });

  it("leaves no stranded punctuation when both a trigger and a qualifier are excised", () => {
    // Cutting the trigger clause out of the predicate leaves behind the comma
    // that separated it from the main clause, so the action for a sentence
    // carrying BOTH a trigger and a qualifier — a routine drafting shape —
    // came out as "deliver the Deliverables ,": the cleanup stripped only one
    // trailing character, taking the period and leaving the comma exposed.
    const obs = extractObligations(
      buildTree([
        "Delivery",
        "Provider shall deliver the Deliverables within thirty (30) days of the Effective Date, subject to Customer's timely provision of specifications.",
      ]),
      [],
    );
    expect(obs).toHaveLength(1);
    expect(obs[0]!.action).toBe("deliver the Deliverables");
  });

  it("leaves no doubled separator when the excised clause sat between two others", () => {
    // Same excision seam, mid-string rather than at the end: cutting the
    // qualifier out of the middle left "deliver the Deliverables, , no later
    // than 30 days after execution".
    const obs = extractObligations(
      buildTree([
        "Delivery",
        "The Contractor shall deliver the Deliverables, provided that the Client has paid the Deposit, no later than 30 days after execution.",
      ]),
      [],
    );
    expect(obs).toHaveLength(1);
    expect(obs[0]!.action).toBe("deliver the Deliverables, no later than 30 days after execution");
  });

  it("does not end a sentence at an abbreviation period", () => {
    // splitSentences treated EVERY "." as a terminator, so a clock time cut the
    // sentence in half: the action recorded was "deliver notice no later than
    // 5:00 p" and the rest of the clause was dropped as an unterminated
    // remainder — a silently truncated obligation.
    const obs = extractObligations(
      buildTree([
        "Notices",
        "Provider shall deliver notice no later than 5:00 p.m. Eastern Time on the Delivery Date.",
      ]),
      [],
    );
    expect(obs).toHaveLength(1);
    expect(obs[0]!.action).toBe(
      "deliver notice no later than 5:00 p.m. Eastern Time on the Delivery Date",
    );
  });

  it("does not resolve an obligor from an address fragment left by an abbreviation split", () => {
    // The truncation's worse half: splitting at "St." in a street address made
    // the NEXT "sentence" start mid-clause, so the following modal's subject
    // was the fragment "Suite 400, and" — a phantom obligor no reader would
    // recognize, attached to a real duty.
    const obs = extractObligations(
      buildTree([
        "Delivery",
        "Provider shall, no later than 5:00 p.m. Eastern Time on the Delivery Date, deliver the Deliverables to Customer at 123 Main St., Suite 400, and shall provide a written notice of delivery.",
      ]),
      [],
    );
    expect(obs.map((o) => o.obligor)).toEqual(["Provider"]);
    // And no stranded separator from the fronted clause: the predicate starts
    // at the comma after "shall", which used to lead the action text.
    expect(obs[0]!.action.startsWith("no later than")).toBe(true);
  });

  it("keeps a proviso as the qualifier rather than splitting it into an obligation", () => {
    // "; provided that … shall not …" carries its own modal, so the semicolon
    // boundary split it into a second obligation — with the literal words
    // "provided that any such inspection" as the obligor and, with the negation
    // stripped by the split, an action that read as an affirmative duty TO
    // interfere. The clause says the exact opposite.
    const obs = extractObligations(
      buildTree([
        "Audit",
        "Customer shall have the right to inspect Provider's records; provided that any such inspection shall not unreasonably interfere with Provider's business operations.",
      ]),
      [],
    );
    expect(obs).toHaveLength(1);
    expect(obs[0]!.obligor).toBe("Customer");
    expect(obs[0]!.action).toBe("have the right to inspect Provider's records");
    expect(obs[0]!.qualifier).toBe(
      "provided that any such inspection shall not unreasonably interfere with Provider's business operations",
    );
  });

  it("does not split a clause at a cross-reference abbreviation either", () => {
    // The clause splitter's "." boundary exists to recover a duty stranded
    // behind an ambiguous abbreviation, but it knew nothing about cross
    // references, so it undid the sentence fix one stage later and handed the
    // second duty the obligor "4 of this Agreement and Client".
    const obs = extractObligations(
      buildTree([
        "Reporting",
        "Provider shall submit the report described in Ex. 4 of this Agreement and Client shall pay the invoice within 30 days.",
      ]),
      [],
    );
    // Two duties, each with its own party — Client's used to be absorbed into
    // Provider's action, which this test pinned as correct (9.769.0).
    expect(obs.map((o) => o.obligor)).toEqual(["Provider", "Client"]);
    expect(obs[0]!.action).toBe("submit the report described in Ex. 4 of this Agreement");
  });

  it("does not end a sentence at a cross-reference or date abbreviation", () => {
    // The obligations splitter and SENTENCE_END in walk.ts had drifted: the
    // shared pattern already kept "Ex. 4" whole, but this hand-rolled scan
    // never got the list, so the action was truncated at "described in Ex" and
    // the rest dropped as an unterminated remainder. Both now read one list.
    const ex = extractObligations(
      buildTree([
        "Reporting",
        "Provider shall submit the quarterly compliance report described in Ex. 4 of this Agreement.",
      ]),
      [],
    );
    expect(ex[0]!.action).toBe(
      "submit the quarterly compliance report described in Ex. 4 of this Agreement",
    );
    const jan = extractObligations(
      buildTree(["Renewal", "Provider shall deliver the renewal notice by Jan. 5 of each year."]),
      [],
    );
    expect(jan[0]!.action).toBe("deliver the renewal notice by Jan. 5 of each year");
  });

  it("recovers a duty stranded behind a clock abbreviation that ends a sentence", () => {
    // "5:00 p.m. Eastern Time" is one sentence and "5:00 p.m. The Provider
    // shall …" is two, and nothing local tells them apart — so the splitter
    // keeps them together and the clause splitter separates them at the period
    // instead. Without that, the Provider's duty was swallowed into the
    // previous sentence's action and the only obligation reported had the
    // obligor "Notice".
    const obs = extractObligations(
      buildTree([
        "Notices",
        "Notice must be delivered no later than 5:00 p.m. The Provider shall then execute the definitive documents.",
      ]),
      [],
    );
    expect(obs.map((o) => o.obligor)).toEqual(["Notice", "The Provider"]);
    expect(obs[1]!.action).toBe("then execute the definitive documents");
  });

  it("still ends a sentence at an uppercase initialism before a new subject", () => {
    // The abbreviation guard has to tell "5:00 p.m. Eastern Time" (one
    // sentence) from "…in the U.S. Vendor shall comply…" (two). An
    // unrestricted guard swallowed both, and reported this obligor as
    // "business is in the U.S. Vendor" — an adversarial pass caught it.
    const obs = extractObligations(
      buildTree([
        "Compliance",
        "Vendor represents that its principal place of business is in the U.S. Vendor shall comply with all applicable export control laws.",
      ]),
      [],
    );
    expect(obs.map((o) => o.obligor)).toEqual(["Vendor"]);
    expect(obs[0]!.action).toBe("comply with all applicable export control laws");
  });

  it("keeps an uppercase initialism inside its own sentence", () => {
    // The other direction: "U.S." mid-sentence is followed by a lowercase word,
    // so the start-of-sentence test correctly declines to split there.
    const obs = extractObligations(
      buildTree([
        "Compliance",
        "The Provider shall comply with all U.S. federal export regulations.",
      ]),
      [],
    );
    expect(obs).toHaveLength(1);
    expect(obs[0]!.action).toBe("comply with all U.S. federal export regulations");
  });

  it("splits an affirmative proviso into its own obligation, without the lead-in", () => {
    // A negated proviso restricts the clause before it; an affirmative one is a
    // real second duty, and suppressing it would lose an obligation. Both keep
    // the lead-in off the obligor, which the pre-existing split corrupted into
    // "provided that Customer".
    const obs = extractObligations(
      buildTree([
        "Invoices",
        "Customer shall have the right to dispute any invoice in writing within ten days; provided that Customer shall pay all undisputed fees within thirty days of invoice.",
      ]),
      [],
    );
    expect(obs.map((o) => o.obligor)).toEqual(["Customer", "Customer"]);
    expect(obs[1]!.action).toBe("pay all undisputed fees");
    expect(obs[1]!.trigger).toBe("within thirty days of invoice");
  });

  it("still splits a genuine coordinated second clause", () => {
    // The proviso guard is anchored, so an ordinary semicolon-coordinated
    // second obligation must still yield two records.
    const obs = extractObligations(
      buildTree([
        "Duties",
        "Provider shall deliver the Services; Customer shall pay the fees within thirty (30) days.",
      ]),
      [],
    );
    expect(obs.map((o) => o.obligor)).toEqual(["Provider", "Customer"]);
  });
});

/**
 * In the passive voice the obligor is named after "by", not before the modal.
 *
 * Recording the subject inverts the duty, and the obligations ledger prints
 * `obligor` verbatim — so a lawyer's report read "Independent Counsel | shall
 * | be selected by Indemnitee" (the wrong party owes it), "It | shall | be
 * assigned by the Physician", and "terms of this Summary of Terms | shall | be
 * disclosed by the Company".
 */
describe('a passive clause names its obligor after "by"', () => {
  const obligorsOf = (clause: string, preamble: string) => {
    const tree = buildTree(["Agreement", preamble, clause]);
    return extractObligations(tree, extractParties(tree)).map((o) => o.obligor);
  };
  const PREAMBLE =
    'This Agreement is between Acme Corp., a Delaware corporation ("Licensee"), and Globex Industries, Inc., a New York corporation ("Licensor").';

  it("re-attributes to the agent the passive verb governs", () => {
    expect(
      obligorsOf("Licensor shall be indemnified and held harmless by Licensee.", PREAMBLE),
    ).toEqual(["Licensee"]);
  });

  it("will not take an agent that is not a party to this document", () => {
    // 🚨 "…governed by Ohio" would otherwise make OHIO the obligor: there "by"
    // introduces a governing law, not an actor. Measured over the corpus, this
    // was 1 wrong attribution in 5 before the party test.
    const got = obligorsOf("This Agreement shall be governed by Ohio law.", PREAMBLE);
    expect(got).not.toContain("Ohio");
  });

  it("will not take an agent that belongs to a different verb", () => {
    // 🚨 "be determined by Independent Counsel selected by LICENSEE" is not
    // determined by the Licensee. The agent must be governed by the PASSIVE
    // VERB; any "by <party>" in the clause was 3 wrong in 7, measured.
    const got = obligorsOf(
      "The entitlement shall be determined by Independent Counsel selected by Licensee.",
      PREAMBLE,
    );
    expect(got).not.toContain("Licensee");
  });

  it("leaves an AGENTLESS passive alone — there is no obligor to name", () => {
    // 390 of the corpus's 395 passives are this shape. The subject stays, and
    // the reason is recorded in `_known-debt.ts` under
    // `passive-voice-indemnity`.
    const got = obligorsOf("The Goods shall be delivered within thirty (30) days.", PREAMBLE);
    expect(got).toEqual(["The Goods"]);
  });
});

describe("a sentence that opens with a fronted adverbial", () => {
  const obligorsOf = (text: string) => {
    const tree = buildTree(["Body", text]);
    return extractObligations(tree, extractParties(tree)).map((o) => o.obligor);
  };

  it("takes the subject after the comma, not the whole adverbial", () => {
    // The subject capture reaches back to the start of the clause, so the
    // adverbial came with it and the last-resort branch published "days after
    // the Effective Date, Seller" as the party who owes the duty — in the
    // findings and in the critical-dates register.
    expect(
      obligorsOf(
        "Within five (5) business days after the Effective Date, Seller shall deliver the rent roll to Buyer.",
      ),
    ).toContain("Seller");
    expect(
      obligorsOf(
        "For three (3) years after the Closing, each Seller shall not solicit any employee of the Company.",
      ),
    ).toContain("each Seller");
    expect(
      obligorsOf(
        "Until the expiration of four (4) years after the furnishing of the Services, Medical Director shall make the records available.",
      ),
    ).toContain("Medical Director");
  });

  it("leaves a genuinely comma-bearing subject alone", () => {
    // Keyed on the opening subordinator: a compound subject does not start
    // with one, so its commas are not treated as the end of an adverbial.
    // The subject keeps all three names rather than being cut back to the
    // text after its last comma.
    expect(
      obligorsOf("Seller, Buyer, and the Company shall each bear their own expenses."),
    ).toContain("Seller, Buyer, and the Company");
  });
});

/**
 * "to the extent" was a recognized fronted adverbial and "to the FULLEST
 * extent permitted by law," — the opening of nearly every American indemnity
 * clause — was not, so the obligor read "fullest extent permitted by law,
 * Architect" and matched no party. OBLI-002 then called a mutual indemnity
 * one-sided.
 */
describe("a fronted adverbial does not become the obligor", () => {
  const parties = extractParties(
    buildTree([
      "Doc",
      'This Agreement is between Harrowgate Community Health, a Pennsylvania nonprofit corporation ("Owner"), and Vessel & Roark Architects LLP, a Pennsylvania limited liability partnership ("Architect").',
    ]),
  );

  it.each([
    "To the fullest extent permitted by law, Architect shall indemnify Owner.",
    "To the maximum extent permitted by law, Architect shall indemnify Owner.",
    "Following the Closing, Architect shall indemnify Owner.",
  ])("%s", (sentence) => {
    const got = extractObligations(buildTree(["Indemnity", sentence]), parties);
    expect(got.map((o) => o.obligor)).toContain("Architect");
  });
});

/**
 * "will" is also a noun, and legal documents are where it is one.
 *
 * "employment with the Company is at will", "any trust created under this
 * Will", "by beneficiary designation, or by will" — each matched the modal
 * list, produced an obligor that was a sentence fragment ("employment with the
 * Company is at"), and an ACTION THAT WAS EMPTY. The obligations ledger's whole
 * proposition is "who must do what"; a row with the what missing was printed
 * into the CSV a lawyer reads. Seven across the corpus.
 */
describe("extractObligations — a modal with no verb phrase after it", () => {
  const obl = (tree: ReturnType<typeof buildTree>) => extractObligations(tree, []);
  const actions = (text: string): string[] =>
    obl(buildTree(["Agreement", text])).map((o) => o.action);

  it("does not read at-will employment as an obligation", () => {
    expect(
      actions("Employment with the Company is at will and may be terminated at any time."),
    ).not.toContain("");
    expect(obl(buildTree(["Agreement", "Employment with the Company is at will."]))).toEqual([]);
  });

  it("does not read the testamentary instrument as an obligation", () => {
    expect(
      obl(buildTree(["Last Will", "The residue passes to any trust created under this Will."])),
    ).toEqual([]);
  });

  it("does not read the instrument's own name mid-sentence as a modal", () => {
    // A clean Texas will: 7 of its 14 ledger rows were the noun.
    for (const sentence of [
      "LAST WILL AND TESTAMENT OF MARGARET ELLEN DOYLE",
      "I, Margaret Ellen Doyle, being of sound mind, declare this to be my Last Will and Testament.",
      'I am married to Thomas James Doyle, and all references in this Will to "my spouse" are to him.',
      "IN WITNESS WHEREOF, I have signed this Will on March 3, 2026, at Austin, Texas.",
      "The testator declared that said instrument is her last will and testament.",
      "Property passing by will or by intestacy is excluded.",
      "Each Spouse waives the right to elect against the other's will, to a spousal or family allowance, and to homestead.",
      'This is the First Codicil to my Last Will and Testament dated March 6, 2021 (my "Will").',
    ]) {
      expect(obl(buildTree(["Will", sentence])), sentence).toEqual([]);
    }
  });

  it("still reads 'will' after 'that' and 'each' as the modal", () => {
    const modals = (text: string) => obl(buildTree(["Agreement", text])).map((o) => o.modal);
    expect(
      modals("The goods that will be delivered shall conform to the Specifications."),
    ).toContain("will");
    expect(modals("The parties agree that each will bear its own costs.")).toEqual(["will"]);
  });

  it("still reads 'will' as a modal when a verb phrase follows it", () => {
    // The whole point of keeping "will" in the modal list.
    const out = actions("Provider will deliver the Deliverables to Customer.");
    expect(out.some((a) => /deliver the Deliverables/.test(a))).toBe(true);
  });

  it("keeps a duty whose action was swallowed by its own trigger", () => {
    // The narrow test is `no action AND no trigger AND no qualifier`. Here the
    // trigger pattern's tail runs to the end of the sentence and takes the verb
    // phrase with it — a real duty, and it must survive.
    const out = obl(
      buildTree([
        "Notice",
        "If you record a notice of completion, you must within 10 days after recording send a copy of the notice to your contractor.",
      ]),
    );
    expect(out.length).toBeGreaterThan(0);
    expect(out[0]!.trigger).toMatch(/within 10 days/);
  });
});

/**
 * The sentence splitter's paths nothing had executed.
 *
 * `splitSentences` came back with twelve **NoCoverage** mutants — lines no test
 * runs at all — and three of them are the difference between finding a duty and
 * silently not:
 *
 *  - the **no-terminator fallback**. A paragraph with no `.`/`!`/`?` yields zero
 *    sentences, and without the fallback yields zero obligations. Numbered list
 *    items, table cells and heading-style clauses routinely have no final
 *    period, so this branch is what keeps their duties in the ledger — and it
 *    could have been deleted with nothing failing.
 *  - `!` and `?` as terminators. Rare in a contract and not absent from one:
 *    "NOTICE!", a question in an intake form.
 *  - a paragraph that **opens** with a terminator, which the leading-terminator
 *    skip exists for.
 */
describe("extractObligations — sentences the splitter had never been given", () => {
  const obl = (text: string) => extractObligations(buildTree(["Agreement", text]), []);

  it("reads a clause with NO sentence terminator at all", () => {
    // The fallback branch: no terminator, so the whole paragraph is one
    // sentence. Without it this duty does not exist.
    const out = obl("Provider shall deliver the Deliverables by Friday");
    expect(out).toHaveLength(1);
    expect(out[0]!.obligor).toBe("Provider");
    expect(out[0]!.action).toContain("deliver the Deliverables");
  });

  it("treats ? and ! as sentence terminators", () => {
    const q = obl("Who bears the cost? Provider shall pay all shipping charges.");
    expect(q).toHaveLength(1);
    // The duty is the second sentence — the question is not swallowed into it.
    expect(q[0]!.action).toBe("pay all shipping charges");

    const bang = obl("NOTICE! Recipient must return all materials within ten days.");
    expect(bang).toHaveLength(1);
    expect(bang[0]!.obligor).toBe("Recipient");
    expect(bang[0]!.action).toContain("return all materials");
  });

  it("skips a terminator that OPENS the paragraph", () => {
    const out = obl(". Provider shall indemnify the Client against third-party claims.");
    expect(out).toHaveLength(1);
    expect(out[0]!.action).toContain("indemnify the Client");
  });
});

/**
 * Who is on the hook — the four answers `resolveObligor` can give, three of
 * which no test reached.
 *
 * The obligor is printed in the obligations ledger and read by OBLI-002 to
 * decide whether a duty is one-sided, so getting it wrong is not a cosmetic
 * error: attributing a MUTUAL obligation to one party manufactures an
 * asymmetry that the document does not contain. Mutation testing reported the
 * role branch of the compound-subject resolver, the direct party-name match
 * and the last-resort fallback as executed by no test at all.
 */
describe("resolveObligor — who the duty lands on", () => {
  const parties = [
    { name: "Vanterra Systems, Inc.", role: "provider" },
    { name: "Halbrook Diagnostics LLC", role: "customer" },
  ] as unknown as Parameters<typeof extractObligations>[1];

  const obligor = (line: string): string | undefined =>
    extractObligations(buildTree(["Agreement", line]), parties)[0]?.obligor;

  it("reads a compound subject of two ROLES as both parties, not the last one", () => {
    // The `endsWith` matches below key on the TAIL of the subject, so without
    // this branch "The Provider and the Customer" resolves to the Customer
    // alone and OBLI-002 reports a shared duty as one-sided.
    expect(obligor("The Provider and the Customer shall each maintain insurance.")).toBe(
      "the parties",
    );
  });

  it("reads a compound subject of two NAMES the same way", () => {
    expect(
      obligor("Vanterra Systems, Inc. and Halbrook Diagnostics LLC shall jointly fund the escrow."),
    ).toBe("the parties");
  });

  it("picks the party name out of a long subject, rather than its last six words", () => {
    // The discriminating case for the direct-name branch: a subject of ELEVEN
    // words ending in the party's name. The last-resort fallback would answer
    // "under this Agreement, Halbrook Diagnostics LLC"; the name match answers
    // the party.
    expect(
      obligor(
        "The party receiving the Services under this Agreement, Halbrook Diagnostics LLC shall pay the fees.",
      ),
    ).toBe("Halbrook Diagnostics LLC");
  });

  it("reports the casing the DOCUMENT used, not the casing of the party list", () => {
    // Matching is lower-cased; what is published has to be what the document
    // wrote, or the obligations ledger quietly renames the party.
    expect(
      obligor(
        "The party receiving the Services under this Agreement, HALBROOK DIAGNOSTICS LLC shall pay the fees.",
      ),
    ).toBe("HALBROOK DIAGNOSTICS LLC");
  });

  it("falls back to the last few words when the subject names no known party", () => {
    // Deliberate, and the reason is recorded in this module: an unresolvable
    // subject yields a FRAGMENT rather than an empty string, because the
    // fragment is at least evidence a reader can check. The alternative —
    // emitting "" — is the state OBLI-001 exists to flag and the extractor
    // never produces.
    const fragment = obligor(
      "The party responsible for the retained subcontractor performing the work shall indemnify the other.",
    );
    expect(fragment).toBe("the retained subcontractor performing the work");
    expect(fragment!.split(/\s+/).length).toBeLessThanOrEqual(6);
  });
});

/**
 * A HYPHEN IS A WORD BOUNDARY, and employment documents are where that bites.
 *
 * `MODAL_RE` opens on `\b`, which sits between the "-" and the "will" of
 * "at-will", so the compound's second half read as the obligation modal. The
 * empty-action guard cannot reach these: the compound's FIRST half supplies a
 * plausible-looking obligor and its remainder a plausible-looking action, so
 * the row is nonsense rather than blank. 22 rows across 13 specimens.
 */
describe("extractObligations — a modal inside a hyphenated compound", () => {
  it("does not read a sentence-opening modal as a duty nobody owes", () => {
    // 🚨 "Covenants" is a NOUN here — the subject of a survival clause — and
    // `covenants to` is in MODALS one entry along from `will`, which the tests
    // below cover for "at-will" and "this Will". The obligation it produced
    // had an EMPTY obligor, and OBLI-001 duly reported the contract as
    // carrying "1 obligation with ambiguous obligor", quoting a sentence that
    // obliges no one. A modal that opens the sentence has no subject, and a
    // duty nobody owes is not a duty.
    const tree = buildTree([
      "Survival",
      "Covenants to be performed after the Closing survive until performed in accordance " +
        "with their terms.",
    ]);
    expect(extractObligations(tree, [])).toEqual([]);
  });

  it("still reads a modal that merely follows a short subject", () => {
    // The load-bearing negative: a one-word subject is still a subject.
    const tree = buildTree(["Duty", "Seller covenants to deliver the Assets at Closing."]);
    const [obli] = extractObligations(tree, []);
    expect(obli?.obligor).toBe("Seller");
    expect(obli?.action).toBe("deliver the Assets at Closing");
  });

  it("does not read the 'will' of 'at-will' as a modal", () => {
    const tree = buildTree([
      "Employment",
      "No provision of this Agreement alters the at-will nature of the employment.",
    ]);
    expect(extractObligations(tree, [])).toHaveLength(0);
  });

  it("does not turn an at-will section heading into a duty", () => {
    const tree = buildTree(["Employment", "Term; At-Will Employment."]);
    expect(extractObligations(tree, [])).toHaveLength(0);
  });

  it("keeps the real duty in a sentence that also says at-will", () => {
    const tree = buildTree([
      "Employment",
      "No manager has authority to alter the at-will relationship, and any such " +
        "alteration must be in a writing signed by the Chief Executive Officer.",
    ]);
    const oblis = extractObligations(tree, []);
    expect(oblis).toHaveLength(1);
    expect(oblis[0]!.modal).toBe("must");
    expect(oblis[0]!.action).toContain("be in a writing signed by the Chief Executive Officer");
  });

  it("still reads a modal that merely FOLLOWS a hyphenated word", () => {
    const tree = buildTree([
      "Services",
      "The sub-contractor shall deliver the Services on the agreed date.",
    ]);
    const oblis = extractObligations(tree, []);
    expect(oblis).toHaveLength(1);
    expect(oblis[0]!.modal).toBe("shall");
  });

  it("still reads a modal after a dash that opens a clause", () => {
    const tree = buildTree([
      "Services",
      "The Provider has one duty — Provider shall deliver the Services on time.",
    ]);
    const oblis = extractObligations(tree, []);
    expect(oblis.some((o) => o.modal === "shall")).toBe(true);
  });
});

/**
 * A subordinator is not part of the subject it introduces.
 *
 * "obtain written assurances from the recipient THAT the recipient will
 * notify …" makes the duty the recipient's; the "that" attaches the clause and
 * printed straight into the obligations ledger's obligor column. 11 rows
 * across the corpus.
 */
describe("resolveObligor — a leading subordinator", () => {
  it("strips a 'that' introducing the clause whose subject follows", () => {
    const tree = buildTree([
      "Confidentiality",
      "Business Associate shall obtain reasonable assurances from the recipient that " +
        "the PHI will be held confidentially, and that the recipient will notify " +
        "Business Associate of any breach of confidentiality.",
    ]);
    const oblis = extractObligations(tree, []);
    const row = oblis.find((o) => o.modal === "will");
    expect(row?.obligor).toBe("the recipient");
  });

  it("keeps a DEMONSTRATIVE 'that', which names which one", () => {
    // "that party" is a subject whose first word is doing real work: strip it
    // and the ledger no longer says which party owes the duty.
    const tree = buildTree([
      "Notices",
      "If a party receives a notice, that party shall acknowledge it within two days.",
    ]);
    const oblis = extractObligations(tree, []);
    expect(oblis[0]!.obligor.toLowerCase()).toContain("that party");
  });

  it("strips a leading 'which' the same way", () => {
    const tree = buildTree([
      "Approvals",
      "Tenant shall make the alterations with plans Landlord approves, which the " +
        "approval shall not be unreasonably withheld.",
    ]);
    const oblis = extractObligations(tree, []);
    expect(oblis.every((o) => !/^which\s/i.test(o.obligor))).toBe(true);
  });
});

/**
 * A cap is not a duty. "EACH PARTY'S TOTAL LIABILITY … SHALL NOT EXCEED THE
 * AMOUNTS PAID" limits a remedy; nobody promises to refrain from anything. The
 * ledger printed it as `the parties | shall | NOT EXCEED …` — the mutual-subject
 * resolution had already turned "EACH PARTY'S TOTAL LIABILITY" into "the
 * parties", so OBLI-005's own cap filter, which read the OBLIGOR, could not see
 * it either. The cap is judged on the raw subject, before resolution.
 */
describe("extractObligations — a liability cap is not an obligation", () => {
  const obl = (text: string) => extractObligations(buildTree(["Limitation", text]), []);

  it.each([
    "NEITHER PARTY SHALL BE LIABLE FOR CONSEQUENTIAL DAMAGES, AND EACH PARTY'S TOTAL LIABILITY UNDER THIS AGREEMENT SHALL NOT EXCEED THE AMOUNTS PAID OR PAYABLE UNDER THIS AGREEMENT.",
    "Seller's aggregate liability under Section 8.1(a) shall not exceed the Escrow Amount.",
    "The total damages recoverable by either party shall not exceed $50,000.",
  ])("drops the cap in %s", (text) => {
    expect(obl(text).filter((o) => /^not exceed/i.test(o.action))).toEqual([]);
  });

  it("keeps a party's real duty not to exceed a limit", () => {
    expect(obl("Customer shall not exceed the usage limits in the Order Form.")).toHaveLength(1);
  });
});

/**
 * A NEGATED SUBJECT CARRIES THE SENTENCE'S MEANING. "No delay or omission by
 * Lender in exercising any right under this Note shall operate as a waiver"
 * printed as `exercising any right under this Note | shall | operate as a
 * waiver of that right` — the ledger said the opposite of the note — and "No
 * failure by either party to enforce any provision shall operate as a waiver"
 * as `the parties | shall | operate as a waiver`. Obligor resolution shortened
 * the subject to a trailing noun phrase or a party mention and dropped the
 * "No" that negates it. Short negated subjects ("No person", "NEITHER PARTY")
 * always kept it.
 */
describe("extractObligations — a negated subject keeps its negation", () => {
  const rows = (t: string) =>
    extractObligations(buildTree(["Waivers", t]), []).map((o) => `${o.obligor} | ${o.action}`);

  it.each([
    [
      "No delay or omission by Lender in exercising any right under this Note shall operate as a waiver of that right.",
      /^No delay or omission by Lender/,
    ],
    [
      "No failure by either party to enforce any provision shall operate as a waiver.",
      /^No failure by either party/,
    ],
  ])("%s", (sentence, obligor) => {
    const got = rows(sentence);
    expect(got.length, "nothing extracted").toBeGreaterThan(0);
    for (const r of got) expect(r).toMatch(obligor);
  });

  it("still resolves an affirmative subject to the party", () => {
    expect(rows("Either party shall give prompt notice of any claim.")[0]).toMatch(
      /^the parties \|/,
    );
  });
});

/**
 * Two verb phrases under ONE subject — "THIS NOTE AND THE SECURITIES … HAVE
 * NOT BEEN REGISTERED UNDER … ANY STATE SECURITIES LAW AND MAY NOT BE SOLD" —
 * printed the obligor as the words just before the modal: `OR ANY STATE
 * SECURITIES LAW AND`. The subject of the second verb phrase is the subject of
 * the first.
 */
describe("extractObligations — a subject shared by two verb phrases", () => {
  const obligors = (t: string) =>
    extractObligations(buildTree(["Note", t]), []).map((o) => o.obligor);

  it("reads the securities legend's subject", () => {
    expect(
      obligors(
        "THIS NOTE AND THE SECURITIES ISSUABLE ON ITS CONVERSION HAVE NOT BEEN REGISTERED UNDER THE SECURITIES ACT OF 1933 OR ANY STATE SECURITIES LAW AND MAY NOT BE SOLD OR TRANSFERRED WITHOUT REGISTRATION.",
      ),
    ).toEqual([expect.stringMatching(/SECURITIES ISSUABLE ON ITS CONVERSION$/)]);
  });

  it("reads 'Customer has paid the setup fee and shall pay the monthly fees'", () => {
    expect(
      obligors("Customer has paid the setup fee and shall pay the monthly fees when due."),
    ).toEqual(["Customer"]);
  });
});

describe("extractObligations — a shared subject whose first verb is permissive", () => {
  it("reads 'The Trustee may distribute … and shall distribute …' as the Trustee's duty", () => {
    const got = extractObligations(
      buildTree([
        "Trust",
        "The Trustee may distribute to the beneficiary so much of the income as the Trustee considers advisable for the beneficiary's health, education, maintenance and support, and shall distribute the remaining property to the beneficiary at age twenty-five.",
      ]),
      [],
    ).map((o) => o.obligor);
    expect(got).toEqual(["The Trustee"]);
  });
});

describe("extractObligations — a negated shared subject does not carry across 'and'", () => {
  it("does not print 'Neither Party | shall | bind each approved subcontractor'", () => {
    const got = extractObligations(
      buildTree([
        "Subcontracting",
        "Neither Party may subcontract any Program task without the other's prior written approval, and shall bind each approved subcontractor in writing.",
      ]),
      [],
    ).map((o) => o.obligor);
    expect(got.some((o) => /^Neither/i.test(o))).toBe(false);
  });
});

describe("extractObligations — an LLC agreement's obligors and carve-outs", () => {
  const rows = (text: string, parties = extractParties(buildTree(["Agreement", text]))) =>
    extractObligations(buildTree(["Agreement", text]), parties);

  it("keeps the whole carve-out list in the qualifier, not in the action", () => {
    const [o] = rows(
      "No Manager shall be liable to the Company for any loss arising from an act or omission taken in good faith, except for fraud, gross negligence, willful misconduct, or a knowing violation of law.",
    );
    expect(o!.qualifier).toBe(
      "except for fraud, gross negligence, willful misconduct, or a knowing violation of law",
    );
    expect(o!.action).toBe(
      "be liable to the Company for any loss arising from an act or omission taken in good faith",
    );
  });

  it("does not stretch the qualifier over a second predicate", () => {
    const [o] = rows(
      "Each party shall promptly return or destroy the other's confidential information, except as retention is required by law, and Sections 3.3 and 7.4 survive.",
    );
    expect(o!.qualifier).toBe("except as retention is required by law");
  });

  it("does not end a sentence at a party's middle initial", () => {
    const text =
      "This Agreement is entered into by and among Maya R. Okafor, Daniel Reyes and Priya Natarajan. Maya R. Okafor is designated the partnership representative and shall keep the Members informed of any tax audit.";
    expect(rows(text).map((o) => o.obligor)).toEqual(["Maya R. Okafor"]);
  });

  it("reads the subject of a coordinated second clause", () => {
    const [o] = rows(
      "Additional contributions may be made only with the approval of Members holding a majority of the Percentage Interests, and Percentage Interests shall be adjusted in proportion to the total contributions made.",
    );
    expect(o!.obligor).toBe("Percentage Interests");
  });

  it("does not read the last item of a list subject as a new clause", () => {
    const [o] = rows("Every director, officer, and employee shall complete the annual training.");
    expect(o!.obligor).not.toBe("employee");
  });

  it("reads the subject before a lexical first verb", () => {
    const [o] = rows(
      "Each Manager owes the Company the duties of loyalty and care under the Act and applicable law, and shall discharge those duties in good faith.",
    );
    expect(o!.obligor).toBe("Each Manager");
  });

  it("names the head of a subject a relative clause modifies", () => {
    const [o] = rows(
      "A Member who receives a bona fide offer for its interest shall first offer that interest to the other Members on the same terms.",
    );
    expect(o!.obligor).toBe("A Member");
  });
});

describe("extractObligations — an equipment lease's triggers and obligors", () => {
  const rows = (text: string, parties = extractParties(buildTree(["Lease", text]))) =>
    extractObligations(buildTree(["Lease", text]), parties);

  it("records a fronted 'At the end of the Term' as the trigger", () => {
    const [o] = rows(
      "At the end of the Term, Lessee shall return the Equipment to Lessor's facility in the same condition as when delivered, ordinary wear and tear excepted.",
    );
    expect(o!.trigger).toBe("At the end of the Term");
    // "as when delivered" is a comparison, not a trigger, and stays in the action.
    expect(o!.action).toContain("in the same condition as when delivered");
  });

  it("does not read a fronted scope phrase as a trigger", () => {
    const [o] = rows(
      "Notwithstanding anything to the contrary, Lessee shall keep the Equipment free of all liens.",
    );
    expect(o!.trigger).toBeUndefined();
  });

  it("gives a warranty to the warrantor", () => {
    const [o] = rows(
      "Lessor warrants that the Equipment will be in good working order on delivery.",
    );
    expect(o!.obligor).toBe("Lessor");
  });

  it("does not give a disclaimer's subject clause to the disclaiming party", () => {
    const [o] = rows(
      "Licensor does not represent or warrant that the Licensed Patents will be held valid.",
    );
    expect(o!.obligor).not.toBe("Licensor");
  });

  it("does not read the role 'Contractor' inside 'Subcontractor'", () => {
    const text =
      'This Subcontract is made between Apex Builders, Inc. ("Contractor") and Delta Electric LLC ("Subcontractor"). Subcontractor shall perform the Work in accordance with the Contract Documents.';
    expect(rows(text).map((o) => o.obligor)).toEqual(["Subcontractor"]);
  });
});

describe("extractObligations — a residential purchase agreement's two-party sentences", () => {
  const rows = (text: string, parties = extractParties(buildTree(["Agreement", text]))) =>
    extractObligations(buildTree(["Agreement", text]), parties);

  it("splits a bare 'and' before a named subject into two duties", () => {
    const got = rows(
      "At Closing, Seller shall deliver the deed and Buyer shall pay the balance of the Purchase Price.",
    ).map((o) => [o.obligor, o.action]);
    expect(got).toEqual([
      ["Seller", "deliver the deed"],
      ["Buyer", "pay the balance of the Purchase Price"],
    ]);
  });

  it("keeps a subordinate modal after 'and' merged", () => {
    const got = rows("Customer shall pay the fees and expenses the Provider may incur.");
    expect(got).toHaveLength(1);
  });

  it("reads a condition interrupted by a prepositional aside, and the subject after ', and'", () => {
    const [o] = rows(
      "If Buyer, after diligent effort, does not obtain the commitment within that period, Buyer may terminate this Agreement by written notice to Seller before the period ends, and the Earnest Money shall be refunded to Buyer.",
    );
    expect(o!.trigger).toBe(
      "If Buyer, after diligent effort, does not obtain the commitment within that period",
    );
    expect(o!.obligor).toBe("the Earnest Money");
  });

  it("reads the subject after a permissive clause with no comma", () => {
    const [o] = rows(
      "If the Property is materially damaged before Closing, Buyer may terminate this Agreement and the Earnest Money shall be refunded to Buyer.",
    );
    expect(o!.obligor).toBe("the Earnest Money");
  });
});

describe("extractObligations — a fronted condition governs every coordinated duty", () => {
  it("gives the second duty the sentence's condition", () => {
    const got = extractObligations(
      buildTree([
        "Changes",
        "If the parties do not agree on an appraiser, each shall appoint one appraiser within ten (10) days, and the two appraisers shall appoint a third.",
      ]),
      [],
    ).map((o) => o.trigger);
    expect(got[1]).toBe("If the parties do not agree on an appraiser");
  });
});

describe("extractObligations — a website development agreement", () => {
  const rows = (text: string, parties = extractParties(buildTree(["Agreement", text]))) =>
    extractObligations(buildTree(["Agreement", text]), parties);

  it("ends a deadline where a second deliverable and its own deadline begin", () => {
    const [o] = rows(
      "Developer shall deliver a design mockup within fifteen (15) business days after the Effective Date and a fully functional staging site within forty-five (45) days after Client approves the mockup.",
    );
    expect(o!.trigger).toBe("within fifteen (15) business days after the Effective Date");
    expect(o!.action).toBe(
      "deliver a design mockup and a fully functional staging site within forty-five (45) days after Client approves the mockup",
    );
  });

  it("ends a deadline where a second duty of the same party begins", () => {
    // The subject of the second duty is left out because it is the same party,
    // and the deadline ran on to swallow it: the negative covenant sat in the
    // trigger column and never reached the ledger as a duty.
    const [o] = rows(
      "Licensee shall cure the failure within thirty (30) days and shall not ship non-conforming products after that period.",
    );
    expect(o!.trigger).toBe("within thirty (30) days");
    expect(o!.action).toBe(
      "cure the failure and shall not ship non-conforming products after that period",
    );
  });

  it("ends any trigger where a second duty begins, with or without a comma", () => {
    // A "when" condition, not a deadline: without the comma before "and" the
    // covenant was filed as part of the condition, and with it, as a duty.
    for (const comma of [",", ""]) {
      const [o] = rows(
        `Supplier shall notify Client in writing when cumulative fees reach eighty percent (80%) of the not-to-exceed amount${comma} and shall not exceed it without Client's prior written approval.`,
      );
      expect(o!.trigger).toBe(
        "when cumulative fees reach eighty percent (80%) of the not-to-exceed amount",
      );
      expect(o!.action).toContain("shall not exceed it without Client's prior written approval");
    }
  });

  it("splits at a bare 'and' before a pronoun subject, as it does after a comma", () => {
    for (const comma of [",", ""]) {
      const found = rows(
        `You may not give or accept cash or a cash equivalent${comma} and you may not give anything of value to a government official.`,
      );
      expect(found.map((o) => o.action)).toEqual([
        "give or accept cash or a cash equivalent",
        "give anything of value to a government official",
      ]);
    }
  });

  it("splits a repeated 'that' and an inverted 'in no event', with or without a comma", () => {
    for (const comma of [",", ""]) {
      const gifts = rows(
        `Gifts to any one recipient may not exceed the annual exclusion amount${comma} and that my Agent may not make a gift to the Agent.`,
      );
      expect(gifts.map((o) => o.action)).toContain("make a gift to the Agent");
      const funding = rows(
        `Funder shall not receive more than fifty percent (50%) of Proceeds${comma} and in no event shall the Claimant receive less than its counsel's fee would leave it.`,
      );
      expect(funding).toHaveLength(2);
    }
  });

  it("does not take a subject that contains a modal", () => {
    // After an elided duty, the relative clause "which shall not be
    // unreasonably withheld" found the ", and" before that duty and took
    // "shall not demolish … consent, which" as its subject.
    const found = rows(
      "Trustor shall keep the Property in good repair, shall not commit waste, and shall not demolish any improvement without Beneficiary's prior written consent, which shall not be unreasonably withheld.",
    );
    expect(found).toHaveLength(1);
    expect(found[0]!.obligor).toBe("Trustor");
    expect(found[0]!.action).toContain("shall not demolish any improvement");
  });

  it("keeps a modal inside a condition with the condition", () => {
    // Only a deadline is cut: "may" in a fronted condition states when the duty
    // arises, and stays there.
    const [o] = rows(
      "Before the Association may levy a fine, it shall give the Owner notice and a hearing.",
    );
    expect(o!.trigger).toBe("Before the Association may levy a fine");
  });

  it("reads 'further warrants' as the warrantor's", () => {
    const [o] = rows(
      "Developer further warrants that the Website will meet the Web Content Accessibility Guidelines 2.1 Level AA at launch.",
    );
    expect(o!.obligor).toBe("Developer");
  });
});

describe("extractObligations — a fronted duration is the trigger", () => {
  it("records 'For five (5) years after the Closing'", () => {
    const [o] = extractObligations(
      buildTree([
        "Non-Competition",
        "For five (5) years after the Closing, Seller shall not own or operate a competing business in the Territory.",
      ]),
      [],
    );
    expect(o!.trigger).toBe("For five (5) years after the Closing");
  });
});

describe("extractObligations — 'at will' is not the modal", () => {
  it("does not print 'Employment is at | will | : either party may end it'", () => {
    const got = extractObligations(
      buildTree([
        "At-Will Employment",
        "Employment is at will: either the Employer or the Nanny may end it at any time, with or without cause.",
      ]),
      [],
    );
    expect(got.some((o) => o.modal.toLowerCase() === "will")).toBe(false);
  });
});

describe("extractObligations — a whole noun phrase keeps its head", () => {
  it("names 'Any action arising out of this Agreement', not 'action arising out of …'", () => {
    const [o] = extractObligations(
      buildTree([
        "Venue",
        "Any action arising out of this Agreement shall be brought in the state courts located in Denver County, Colorado.",
      ]),
      [],
    );
    expect(o!.obligor).toBe("Any action arising out of this Agreement");
  });

  it("does not keep a fronted phrase that lost its comma", () => {
    const [o] = extractObligations(
      buildTree([
        "Files",
        "At the end of the engagement we will return your original documents to you.",
      ]),
      [],
    );
    expect(o!.obligor).not.toMatch(/^At the end/);
  });
});

describe("extractObligations — a subject that begins inside an earlier clause", () => {
  it("names the noun phrase after the last comma", () => {
    const got = extractObligations(
      buildTree([
        "Sanctions",
        "If a party fails to comply with discovery, the court may order a remedy, and on a finding of bad faith, the court shall require the offending party to pay the reasonable expenses.",
      ]),
      [],
    ).map((o) => o.obligor);
    expect(got).toContain("the court");
  });

  it("does not take a legal suffix split off by a comma", () => {
    const got = extractObligations(
      buildTree([
        "Notice",
        "Pursuant to Rule 30(b)(6), Plaintiff Ridgeline Aerospace Components, Inc. shall produce the documents described in Schedule A.",
      ]),
      [],
    ).map((o) => o.obligor);
    expect(got).not.toContain("Inc");
  });
});

describe("extractObligations — negative inversion", () => {
  it("reads 'In no event shall the Funder receive …' as the Funder's", () => {
    const [o] = extractObligations(
      buildTree([
        "Cap on Return",
        "In no event shall the Funder receive more than fifty percent (50%) of Proceeds.",
      ]),
      [],
    );
    expect([o!.obligor, o!.action]).toEqual([
      "the Funder",
      "not receive more than fifty percent (50%) of Proceeds",
    ]);
  });

  it("drops an inverted liability cap like any other cap", () => {
    const got = extractObligations(
      buildTree([
        "Limitation",
        "IN NO EVENT WILL PROVIDER'S AGGREGATE LIABILITY EXCEED THE FEES PAID BY CUSTOMER IN THE THREE (3) MONTHS PRECEDING THE CLAIM.",
      ]),
      [],
    );
    expect(got).toEqual([]);
  });
});

describe("extractObligations — what a row says it is", () => {
  const rows = (text: string) => extractObligations(buildTree(["Terms", text]), []);

  it("gives a warranty the declaring verb and the warranted clause", () => {
    const [o] = rows(
      "The Supplier warrants that the Services will be provided with due care and skill.",
    );
    expect([o!.obligor, o!.modal, o!.action]).toEqual([
      "The Supplier",
      "warrants",
      "that the Services will be provided with due care and skill",
    ]);
  });

  it("names the consenting party of 'consent, which shall not be unreasonably withheld'", () => {
    const [o] = rows(
      "Any sublease requires Landlord's prior written consent, which shall not be unreasonably withheld.",
    ).filter((r) => /withheld/.test(r.action));
    expect(o!.obligor).toBe("Landlord");
  });

  it("names the antecedent of a non-restrictive relative", () => {
    const [o] = rows(
      "The Company communicates revisions to all Users, who must acknowledge this policy on hire and annually thereafter.",
    );
    expect(o!.obligor).toBe("all Users");
  });

  it("does not record a statement of law as a duty", () => {
    expect(
      rows(
        "Nothing in this Agreement excludes any right or remedy that cannot be excluded under the Australian Consumer Law.",
      ),
    ).toEqual([]);
  });
});

describe("extractObligations — a consumer store's terms", () => {
  const rows = (text: string) => extractObligations(buildTree(["Terms", text]), []);

  it("names the subject pronoun after a comma-less condition", () => {
    const [o] = rows(
      "We may cancel any order, and if we cancel an order after charging you we will refund the full amount within five (5) business days.",
    ).filter((r) => /refund/.test(r.action));
    expect(o!.obligor).toBe("we");
  });

  it("does not name a participial aside", () => {
    const [o] = rows(
      "Final-sale items, marked as such on the Site, cannot be returned unless defective.",
    );
    expect(o!.obligor).toBe("Final-sale items");
  });

  it("does not read the acronym IT as a pronoun", () => {
    const [o] = rows(
      "Hiring managers and IT shall revoke a departing employee's access on the last day.",
    );
    expect(o!.obligor).not.toBe("IT");
  });
});

describe("extractObligations — the consumer caveat after a disclaimer", () => {
  it("does not record 'so this limitation may not apply to you' as a duty", () => {
    expect(
      extractObligations(
        buildTree([
          "Warranty",
          "Some states do not allow limitations on implied warranties, so this limitation may not apply to you.",
        ]),
        [],
      ),
    ).toEqual([]);
  });
});

describe("extractObligations — a shared subject across 'but'", () => {
  it("reads 'Sublandlord is not responsible …, but shall use reasonable efforts' as Sublandlord's", () => {
    const [o] = extractObligations(
      buildTree([
        "Master Lease",
        "Sublandlord is not responsible for Master Landlord's performance, but shall use reasonable efforts to enforce Master Landlord's obligations.",
      ]),
      [],
    );
    expect(o!.obligor).toBe("Sublandlord");
  });
});

describe("extractObligations — a shared subject across a comma-coordinated 'or'", () => {
  // 🚨 `SHARED_SUBJECT` accepted only "and" and "but" as the coordinator, so a
  // mechanic's-lien notice — which states the two tenses of the SAME duty as a
  // disjunction, "has furnished, or shall furnish" — printed its obligor as
  // "The Claimant has furnished, or": a verb fragment in the one column a
  // reader scans to answer "who owes this?".
  //
  // ⚠️ Only the COMMA-coordinated "or" is read this way, and "nor" not at all.
  // Measured over the 363 specimens, accepting a bare "or" moved 7 obligations
  // and only 1 of them for the better: "If any payment applied to the
  // Guaranteed Obligations is avoided or must be returned" is two verbs with
  // their own argument, not one elided subject, and on
  // tx-conditional-lien-waiver.txt it silently dropped a disjunct from the
  // ACTION ("has already paid or will use the funds" → "will use the funds").
  // "nor" is worse still: it introduces a clause with its OWN subject ("…nor
  // shall anything in this Safe be construed…") — there is no assertion for
  // "nor" below because none could FAIL: subject resolution reaches a
  // different obligor on that sentence whether "nor" is accepted or not, and a
  // guard that cannot fail is not a guard. The measurement above is the record.
  // With the comma required, exactly one obligation in 3,822 moves — this one.
  it("reads 'The Claimant has furnished, or shall furnish' as the Claimant's", () => {
    const [o] = extractObligations(
      buildTree([
        "Notice of Claim",
        "The Claimant has furnished, or shall furnish, labor and materials to the Project.",
      ]),
      [],
    );
    expect(o!.obligor).toBe("The Claimant");
  });

  it("does not read a bare 'or' as one subject's two verbs", () => {
    const [o] = extractObligations(
      buildTree([
        "Guaranty",
        "If any payment applied to the Guaranteed Obligations is avoided or must be returned, this Guaranty is reinstated.",
      ]),
      [],
    );
    expect(o!.obligor).not.toBe("payment applied to the Guaranteed Obligations");
  });
});

describe("extractObligations — a document that writes in the first person", () => {
  // 🚨 101 of the corpus's 3,822 obligations printed "we" as the obligor — the
  // one column a reader scans to answer "who owes this?". Privacy notices,
  // WARN notices, API terms and telehealth consents are all drafted in the
  // first person, and none of them is anonymous: each names the entity
  // speaking. Resolving "we" to the sole named party corrected 55 rows across
  // 15 documents and every one of the 55 is a duty of the notice issuer or
  // service provider ("we will send you a closing letter" → the firm).
  const notice = () =>
    buildTree([
      "Privacy Notice",
      'This Privacy Notice explains how Vanterra Analytics, Inc. ("Vanterra," "we," "us") collects personal information.',
      "We shall respond to your request within forty-five (45) days.",
    ]);

  it("names the party that is speaking, not the pronoun", () => {
    const tree = notice();
    const [o] = extractObligations(tree, extractParties(tree));
    expect(o!.obligor).not.toMatch(/^we$/i);
    expect(o!.obligor).toMatch(/Vanterra/i);
  });

  // ⚠️ With a SECOND party extracted there is nothing in the pronoun itself to
  // say which one speaks, and an engagement letter naming the firm, the client
  // and the adverse party would be a guess. 7 of the 27 "we" documents name no
  // party at all, and those keep the pronoun too.
  it("leaves the pronoun alone when more than one party is named", () => {
    const tree = buildTree([
      "Joint Representation",
      'This letter confirms that Vandermeer & Achebe LLP will represent both Halstead Brothers Aggregates, Inc. ("Halstead") and Corvid Materials Partners, LLC ("Corvid").',
      "We shall withdraw from representing both clients if a conflict becomes unwaivable.",
    ]);
    const parties = extractParties(tree);
    expect(parties.length).toBeGreaterThan(1);
    const o = extractObligations(tree, parties).find((x) => /withdraw/.test(x.action));
    expect(o, "the withdrawal duty must be extracted at all").toBeDefined();
    expect(o!.obligor).toMatch(/^we$/i);
  });

  // "you" is the party that is *not* named in a one-party document, so the
  // sole-party resolution must never reach it: it would attribute the duty to
  // the opposite side. Two locks hold that — `BARE_PRONOUN` does not list
  // "you", and `FIRST_PERSON_PLURAL` is "we" alone — and this case pins the
  // OUTCOME, so it fails only when both are broken. Verified by breaking
  // both.
  it("never resolves 'you' to the party that is named", () => {
    const tree = buildTree([
      "Website Terms",
      'These Terms govern your use of the site operated by Tidemark Atlas, Inc. ("Tidemark," "we," "us").',
      "You shall not scrape the site or circumvent any rate limit.",
    ]);
    const parties = extractParties(tree);
    const o = extractObligations(tree, parties).find((x) => /scrape/.test(x.action));
    expect(o?.obligor).not.toMatch(/Tidemark/i);
  });
});

describe("extractObligations — a subject that defines a term", () => {
  it("is named by the term, however its dates are written", () => {
    const spelled = extractObligations(
      buildTree([
        "Tolling",
        'The period from March 2, 2026 through September 2, 2026 (the "Tolling Period") shall not be counted in computing any statute of limitations.',
      ]),
      [],
    )[0]!.obligor;
    const slashed = extractObligations(
      buildTree([
        "Tolling",
        'The period from 03/02/2026 through 09/02/2026 (the "Tolling Period") shall not be counted in computing any statute of limitations.',
      ]),
      [],
    )[0]!.obligor;
    expect([spelled, slashed]).toEqual(["the Tolling Period", "the Tolling Period"]);
  });

  it("names both parties when the subject defines both", () => {
    const text =
      'Calloway Labs Inc. ("Calloway") and Vantablack Therapeutics AS ("Vantablack") will exchange confidential information for the Purpose.';
    const [o] = extractObligations(
      buildTree(["Letter", text]),
      extractParties(buildTree(["Letter", text])),
    );
    expect(o!.obligor).toBe("the parties");
  });
});

describe("extractObligations — a verb series under one named subject", () => {
  const rows = (text: string) =>
    extractObligations(buildTree(["Terms", text]), extractParties(buildTree(["Terms", text])));
  const preamble =
    'This Agreement is made between Kestrel Pump & Valve Co. (the "Company") and Northline Industrial Sales LLC (the "Representative"). ';

  it("names the party that opens the series", () => {
    const got = rows(
      `${preamble}The Representative controls its own methods of work, pays its own expenses, and is responsible for its own taxes.`,
    ).filter((o) => /taxes/.test(o.action));
    expect(got[0]!.obligor).toBe("Representative");
  });

  it("names the nearest party clause, not the first", () => {
    const text =
      'This Agreement is made between Cascade University ("University") and Lumen Bio Inc. ("Licensee"). University bears the cost of the audit unless it reveals an underpayment of more than five percent (5%), in which case Licensee bears the cost and shall pay the shortfall with interest.';
    const [o] = rows(text).filter((r) => /shortfall/.test(r.action));
    expect(o!.obligor).toBe("Licensee");
  });
});

describe("extractObligations — an aside that opens a condition", () => {
  it("keeps what the condition is, not only when", () => {
    const [o] = extractObligations(
      buildTree([
        "Protection Period",
        "If, within ninety (90) days after this Agreement ends, Client signs a lease for a property that Broker identified, Client shall pay Broker the commission.",
      ]),
      [],
    );
    expect(o!.trigger).toBe(
      "If, within ninety (90) days after this Agreement ends, Client signs a lease for a property that Broker identified",
    );
  });
});

describe("extractObligations — a section number is not the subject", () => {
  const rows = (text: string) => extractObligations(buildTree(["Terms", text]), []);

  it("reads '10.2 Any action arising out of this Agreement' whole", () => {
    const [o] = rows(
      "10.2 Any action arising out of this Agreement shall be brought exclusively in the Court of Chancery.",
    );
    expect(o!.obligor).toBe("Any action arising out of this Agreement");
  });

  it("reads a numbered condition's pronoun through to its party", () => {
    const [o] = rows(
      "5.2 If either Party learns of actual confusion between the marks, it will notify the other Party within fifteen business days.",
    );
    expect(o!.obligor).toBe("the parties");
  });

  it("does not stop a verb series at its last coordinator", () => {
    const text =
      'This Lease is made between Harbor Point LLC ("Landlord") and Wren Studio LLC ("Tenant"). 12.2 On a default, Landlord may terminate this Lease, recover possession, and recover damages, and shall use commercially reasonable efforts to relet the Premises.';
    const [o] = extractObligations(
      buildTree(["Default", text]),
      extractParties(buildTree(["Default", text])),
    ).filter((r) => /relet/.test(r.action));
    expect(o!.obligor).toBe("Landlord");
  });
});

describe("a deadline that belongs to one item of a listed schedule", () => {
  const rowsOf = (text: string) => {
    const tree = buildTree(["Body", text]);
    return extractObligations(tree, extractParties(tree));
  };

  it("stays in the action instead of becoming the trigger for every item", () => {
    // The first installment's deadline was lifted into the trigger column,
    // where it read as the deadline for both payments.
    const [row] = rowsOf(
      "Sponsor shall pay the Sponsorship Fee in two installments: $22,500 within thirty (30) days after the Effective Date, and $22,500 on or before July 15, 2026.",
    );
    expect(row?.trigger ?? "").toBe("");
    expect(row?.action).toContain("$22,500 within thirty (30) days after the Effective Date");
  });

  it("still lifts a deadline that governs the whole duty", () => {
    const [row] = rowsOf(
      "Sponsor shall deliver its logo files and its brand guidelines within thirty (30) days after the Effective Date.",
    );
    expect(row?.trigger).toBe("within thirty (30) days after the Effective Date");
  });
});

describe("a list marker inside the subject", () => {
  it("starts the subject after the last marker of a run-in list", () => {
    // "p.m." hides the sentence boundary, so items (b) and (c) arrive as one
    // sentence and the obligor read "10:30 p.m. (c) Loading dock access".
    const tree = buildTree([
      "Exhibit A",
      "(a) No open flames. (b) Amplified sound ends at 10:30 p.m. (c) Loading dock access must be scheduled 48 hours in advance.",
    ]);
    const obligors = extractObligations(tree, extractParties(tree)).map((o) => o.obligor);
    expect(obligors).toContain("Loading dock access");
  });
});

describe("an installment schedule written without a colon", () => {
  it("does not run two installments' deadlines into one trigger", () => {
    const tree = buildTree([
      "Fee",
      "Brand shall pay Influencer a fee of $12,000, payable $6,000 within ten (10) days after the Effective Date and $6,000 within fifteen (15) days after Influencer publishes the last item of Content.",
    ]);
    const [row] = extractObligations(tree, extractParties(tree));
    expect(row?.trigger ?? "").toBe("");
    expect(row?.action).toContain("$6,000 within fifteen (15) days");
  });
});

describe("an installment schedule in another currency or in words", () => {
  const triggerOf = (text: string) => {
    const tree = buildTree(["Fee", text]);
    return extractObligations(tree, extractParties(tree))[0]?.trigger ?? "";
  };
  it("reads a euro schedule", () => {
    expect(
      triggerOf(
        "Brand shall pay a fee of €12,000, payable €6,000 within ten (10) days after the Effective Date and €6,000 within fifteen (15) days after publication.",
      ),
    ).toBe("");
  });
  it("reads a schedule spelled in words", () => {
    expect(
      triggerOf(
        "Brand shall pay a fee, payable six thousand dollars within ten (10) days after the Effective Date and six thousand dollars within fifteen (15) days after publication.",
      ),
    ).toBe("");
  });
});

describe("a cap whose negation is in the subject", () => {
  it("is not a duty, and is not printed as 'liability shall exceed'", () => {
    const tree = buildTree([
      "Limitation of Liability",
      "Neither party's liability shall exceed the royalties paid in the twelve (12) months before the claim.",
    ]);
    expect(extractObligations(tree, extractParties(tree))).toHaveLength(0);
  });
});

describe("a guaranty's operative promise", () => {
  const rowsOf = (text: string) => {
    const tree = buildTree(["Guaranty", text]);
    return extractObligations(tree, extractParties(tree));
  };

  it("is a duty, though it has no modal", () => {
    const [row] = rowsOf(
      "Guarantor unconditionally guarantees to Landlord the full and prompt payment of all Base Rent and other amounts Tenant owes under the Lease.",
    );
    expect(row?.obligor).toBe("Guarantor");
    expect(row?.action).toContain("full and prompt payment of all Base Rent");
  });

  it("keeps 'when due of' in the action, not as a condition", () => {
    const [row] = rowsOf(
      "Guarantor hereby guarantees to Lender the full and prompt payment and performance when due of all obligations of Achterberg Fabrication Inc. under the Financing Agreement.",
    );
    expect(row?.trigger ?? "").toBe("");
    expect(row?.action).toContain("when due of all obligations");
  });
});

describe("extractObligations — a bare pro-verb", () => {
  const rowsOf = (text: string) => {
    const tree = buildTree(["Body", text]);
    return extractObligations(tree, extractParties(tree));
  };

  it("drops a heading whose whole action is 'do'", () => {
    expect(rowsOf("What you must not do.")).toEqual([]);
  });

  it("keeps 'do so', which carries its referent", () => {
    const [row] = rowsOf("Tenant shall do so within ten (10) days after notice.");
    expect(row?.action).toMatch(/^do so/);
  });
});

describe("extractObligations — a recital", () => {
  const rowsOf = (text: string) => {
    const tree = buildTree(["Body", text]);
    return extractObligations(tree, extractParties(tree));
  };

  it("extracts nothing from a WHEREAS clause", () => {
    expect(
      rowsOf(
        "WHEREAS, the Purchase Agreement contemplates that Provider will continue to supply those services for a transitional period;",
      ),
    ).toEqual([]);
  });
});

describe("extractObligations — headings that are not duties, and duties after headings", () => {
  const rowsOf = (text: string) => {
    const tree = buildTree(["Body", text]);
    return extractObligations(tree, extractParties(tree));
  };

  it("keeps a list lead-in that follows a run-in heading", () => {
    // The items follow in their own paragraphs, as a DOCX gives them.
    const [row] = rowsOf(
      "1. INDEMNITY. The Indemnitor will indemnify, defend, and hold harmless the Indemnitee from all Losses arising out of or resulting from:",
    );
    expect(row?.obligor).toMatch(/Indemnitor$/);
    expect(row?.action).toMatch(/^indemnify, defend, and hold harmless/);
  });

  it.each(["What you must preserve", "Who will do the work", "Whether you must provide the data"])(
    "reads the question heading %s as no one's duty",
    (heading) => {
      expect(rowsOf(heading)).toEqual([]);
    },
  );

  it("takes the obligor from after a heading run into its clause", () => {
    const [row] = rowsOf(
      "PENSION 6.1 You will be enrolled in the Company's qualifying workplace pension scheme.",
    );
    expect(row?.obligor).toBe("You");
  });
});
