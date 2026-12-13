import { describe, expect, it } from "vitest";

import { NDA_DEEP_RULES } from "./rules.js";
import { buildContext } from "../../../_test-fixtures.js";
import { runEngine } from "../../../runner.js";
import type { Playbook, RuleContext } from "../../../finding.js";

const MUTUAL: Playbook = { id: "mutual-nda-deep", version: "1.0.0" };
const UNILATERAL: Playbook = { id: "unilateral-nda-deep", version: "1.0.0" };

function withPb(ctx: RuleContext, pb: Playbook): RuleContext {
  return { ...ctx, playbook: pb };
}

/**
 * A near-fully-compliant mutual NDA fixture. Includes the DTSA notice
 * (three pillars: immunity, government, sealed filing), all four
 * Confidential-Information exclusions, definite term + perpetual trade
 * secret carve-out, attestation-of-destruction, injunctive relief with
 * bond waiver, viable governing law, and bilateral framing.
 */
const COMPLIANT_MUTUAL_SECTIONS: [string, ...string[]][] = [
  [
    "Mutual Non-Disclosure Agreement",
    "This Mutual Non-Disclosure Agreement is entered into by Acme Inc. and Globex LLC. Each party has full power and authority to enter into this Agreement and signing does not create any conflicting obligation with any other agreement.",
  ],
  [
    "1. Definitions",
    '"Confidential Information" means any non-public information disclosed by either party. "Purpose" means evaluating a potential business relationship between the parties. Confidential Information does not include information that (a) is or becomes generally available to the public other than as a result of a breach; (b) was already known to the receiving party prior to disclosure; (c) was received from a third party without breach of any obligation of confidentiality; or (d) was independently developed by the receiving party without reference to the Confidential Information.',
  ],
  [
    "2. Permitted Use",
    "Each party shall use the other party's Confidential Information solely for the Purpose. No license is granted to either party in or to the Confidential Information except as expressly set forth in this Agreement.",
  ],
  [
    "3. Term",
    "The obligations of confidentiality shall continue for a period of five (5) years from the date of disclosure. With respect to trade secrets, the obligations of confidentiality shall continue for as long as the information qualifies as a trade secret under applicable law.",
  ],
  [
    "4. Return or Destruction",
    "Upon termination or written request, each party shall return or destroy all Confidential Information of the other party and shall provide a written certification, signed by an officer, attesting to such destruction within thirty (30) days.",
  ],
  [
    "5. Equitable Relief",
    "The parties acknowledge that breach would cause irreparable harm and that the non-breaching party shall be entitled to seek injunctive and other equitable relief, without the need to post a bond or other security, in addition to any other available remedies.",
  ],
  [
    "6. Non-Solicitation",
    "Each party agrees that it shall not solicit employees of the other party for twelve (12) months; provided that nothing in this clause shall restrict general solicitations of employment not specifically directed at employees of the other party.",
  ],
  [
    "7. DTSA Notice",
    "Pursuant to 18 U.S.C. § 1833(b), each party is hereby notified that an individual shall not be held criminally or civilly liable under any federal or state trade secret law for the disclosure of a trade secret that is made (i) in confidence to a federal, state, or local government official, either directly or indirectly, or to an attorney; and (ii) solely for the purpose of reporting or investigating a suspected violation of law; or (iii) in a complaint or other document filed in a lawsuit or other proceeding, if such filing is made under seal.",
  ],
  [
    "8. Miscellaneous",
    "This Agreement shall be governed by the laws of the State of Delaware. Each party may not assign this Agreement without the prior written consent of the other party; this Agreement shall bind and inure to the benefit of the parties and their successors and assigns. This Agreement is not intended to create a precedent for any future agreement.",
  ],
];

describe("NDA-deep ruleset — registry contract", () => {
  it("exports exactly 25 rules with stable NDA-D-NNN ids", () => {
    expect(NDA_DEEP_RULES.length).toBe(25);
    const ids = NDA_DEEP_RULES.map((r) => r.id);
    expect(new Set(ids).size).toBe(25);
    for (const r of NDA_DEEP_RULES) {
      expect(r.id, r.id).toMatch(/^NDA-D-\d{3}$/);
      expect(r.version, r.id).toMatch(/^\d+\.\d+\.\d+$/);
      expect(r.category, r.id).toBe("nda");
      expect(r.applies_to_playbooks, r.id).toBeDefined();
    }
  });

  it("scopes to NDA-deep playbooks only", () => {
    const allowed = new Set(["mutual-nda-deep", "unilateral-nda-deep"]);
    for (const r of NDA_DEEP_RULES) {
      for (const pb of r.applies_to_playbooks ?? []) {
        expect(allowed.has(pb), `${r.id} → ${pb}`).toBe(true);
      }
    }
  });
});

describe("NDA-deep ruleset — compliant mutual NDA fixture", () => {
  it("emits no critical findings against the compliant fixture", async () => {
    const ctx = withPb(buildContext(...COMPLIANT_MUTUAL_SECTIONS), MUTUAL);
    const run = await runEngine({
      rules: NDA_DEEP_RULES,
      ctx,
      source_file: { name: "nda.docx", sha256: "0".repeat(64), size_bytes: 100 },
    });
    const criticals = run.findings.filter((f) => f.severity === "critical");
    expect(criticals.map((f) => f.rule_id)).toEqual([]);
  });

  it("is deterministic across runs", async () => {
    const ctx = withPb(buildContext(...COMPLIANT_MUTUAL_SECTIONS), MUTUAL);
    const sf = { name: "nda.docx", sha256: "0".repeat(64), size_bytes: 100 };
    const a = await runEngine({ rules: NDA_DEEP_RULES, ctx, source_file: sf });
    const b = await runEngine({ rules: NDA_DEEP_RULES, ctx, source_file: sf });
    expect(a.result_hash).toEqual(b.result_hash);
  });
});

describe("NDA-deep ruleset — failure cases", () => {
  // § 1833(b)(3) requires the notice in a contract with an "employee" — which
  // (b)(4) defines to include an individual contractor or consultant. Between
  // two companies there is no such duty (9.725.0); both directions pinned.
  const dtsaFires = async (body: string) =>
    (
      await runEngine({
        rules: NDA_DEEP_RULES,
        ctx: withPb(buildContext(["NDA", body]), MUTUAL),
        source_file: { name: "nda.docx", sha256: "0".repeat(64), size_bytes: 1 },
      })
    ).findings.some((f) => f.rule_id === "NDA-D-001");

  it("NDA-D-001 fires when an NDA with an individual consultant omits the DTSA notice", async () => {
    expect(
      await dtsaFires(
        'This Agreement is between Acme Corp, a Delaware corporation, and Jordan Rivera, an individual ("Consultant"). Each party shall protect the other\'s Confidential Information.',
      ),
    ).toBe(true);
  });

  it("NDA-D-001 stands down on an NDA between two companies", async () => {
    expect(
      await dtsaFires(
        "This Agreement is between Acme Corp, a Delaware corporation, and Stark Industries, Inc., a California corporation. Each party may share Confidential Information with its employees, contractors and advisors who need to know it.",
      ),
    ).toBe(false);
  });

  it("NDA-D-011 fires on 'any business purpose' permitted use", async () => {
    const ctx = withPb(
      buildContext([
        "NDA",
        "Receiving Party may use Confidential Information for any business purpose at its discretion.",
      ]),
      MUTUAL,
    );
    const run = await runEngine({
      rules: NDA_DEEP_RULES,
      ctx,
      source_file: { name: "nda.docx", sha256: "0".repeat(64), size_bytes: 1 },
    });
    expect(run.findings.some((f) => f.rule_id === "NDA-D-011")).toBe(true);
  });

  it("NDA-D-011 does not fire on the RESTRICTIVE 'shall not make any use … other than' form (v1.1.0)", async () => {
    // Inverse-FP regression: "any use of confidential" also matched the
    // compliant restrictive clause that limits use to the Purpose.
    const sf = { name: "nda.docx", sha256: "0".repeat(64), size_bytes: 1 };
    for (const clause of [
      "Receiving Party shall not make any use of the Confidential Information other than for the Purpose.",
      "Recipient shall not have any use of the Confidential Information except to evaluate the transaction.",
    ]) {
      const ctx = withPb(buildContext(["NDA", clause]), MUTUAL);
      const run = await runEngine({ rules: NDA_DEEP_RULES, ctx, source_file: sf });
      expect(
        run.findings.some((f) => f.rule_id === "NDA-D-011"),
        clause,
      ).toBe(false);
    }
  });

  it("NDA-D-011 still fires on a permissive 'does not restrict any use' double-negative (v1.1.0)", async () => {
    const ctx = withPb(
      buildContext([
        "NDA",
        "This Agreement does not restrict any use of the Confidential Information by Recipient.",
      ]),
      MUTUAL,
    );
    const run = await runEngine({
      rules: NDA_DEEP_RULES,
      ctx,
      source_file: { name: "nda.docx", sha256: "0".repeat(64), size_bytes: 1 },
    });
    expect(run.findings.some((f) => f.rule_id === "NDA-D-011")).toBe(true);
  });

  it("rules do not fire when no NDA playbook is active", async () => {
    const ctx = buildContext([
      "Some other doc",
      "This document has no DTSA notice and no Confidential Information definition.",
    ]);
    const run = await runEngine({
      rules: NDA_DEEP_RULES,
      ctx,
      source_file: { name: "x.docx", sha256: "0".repeat(64), size_bytes: 1 },
    });
    expect(run.findings.length).toBe(0);
    expect(run.execution_log.every((e) => !e.fired)).toBe(true);
  });

  it("NDA-D-025 fires on a unilateral NDA missing role framing", async () => {
    const ctx = withPb(
      buildContext(["NDA", "Acme Inc. agrees not to disclose information of Globex LLC."]),
      UNILATERAL,
    );
    const run = await runEngine({
      rules: NDA_DEEP_RULES,
      ctx,
      source_file: { name: "nda.docx", sha256: "0".repeat(64), size_bytes: 1 },
    });
    expect(run.findings.some((f) => f.rule_id === "NDA-D-025")).toBe(true);
  });
});

describe("NDA-D-011 — overbroad use recognizes 'without restriction' (v1.2.0)", () => {
  const fires = async (b: string) =>
    (
      await runEngine({
        rules: NDA_DEEP_RULES,
        ctx: withPb(buildContext(["NDA", b]), MUTUAL),
        source_file: { name: "nda.docx", sha256: "0".repeat(64), size_bytes: 1 },
      })
    ).findings.some((f) => f.rule_id === "NDA-D-011");

  it.each([
    "Recipient may use the Confidential Information for any business purpose.",
    "Recipient may use the Confidential Information for any purpose whatsoever.",
    "Recipient may use the Confidential Information without restriction.",
  ])("fires on an unbounded permitted-use grant: %s", async (b) => {
    expect(await fires(b)).toBe(true);
  });

  it.each([
    "Recipient may use the Confidential Information solely for the Purpose and for no other purpose.",
    "Recipient shall not make any use of the Confidential Information other than for the Purpose.",
  ])("stays silent on a Purpose-limited grant: %s", async (b) => {
    expect(await fires(b)).toBe(false);
  });
});

describe("NDA-D-020 — non-solicit detection recognizes recruit/hire/induce & 'neither party' (v1.1.0)", () => {
  const fires = async (b: string) =>
    (
      await runEngine({
        rules: NDA_DEEP_RULES,
        ctx: withPb(buildContext(["NDA", b]), MUTUAL),
        source_file: { name: "nda.docx", sha256: "0".repeat(64), size_bytes: 1 },
      })
    ).findings.some((f) => f.rule_id === "NDA-D-020");

  it.each([
    "Each party shall not solicit the employees of the other party.",
    "Each party shall not recruit or hire any employee of the other party.",
    "Neither party shall induce any employee of the other to leave.",
  ])("fires on a non-solicit lacking a carve-out: %s", async (b) => {
    expect(await fires(b)).toBe(true);
  });

  it("stays silent when a general-solicitation carve-out is present", async () => {
    expect(
      await fires(
        "Each party shall not solicit employees, provided that general solicitations not specifically directed at the other party's employees are permitted.",
      ),
    ).toBe(false);
  });
});

describe("NDA-D-002 — the three DTSA pillars must sit in the notice itself", () => {
  const rule = NDA_DEEP_RULES.find((r) => r.id === "NDA-D-002")!;
  const title = (...sections: [string, ...string[]][]): string | null =>
    rule.check(buildContext(...sections))?.title ?? null;

  const INCOMPLETE_NOTICE: [string, ...string[]] = [
    "Trade Secrets",
    "Under 18 U.S.C. § 1833(b), an individual shall not be held criminally or civilly liable for disclosing a trade secret in confidence to a government official.",
  ];

  // The pillars were counted across the WHOLE document, and each pattern is
  // deliberately loose ("immunity", "government official|attorney", "under
  // seal"). So an unrelated clause could supply a pillar the notice itself is
  // missing, and the rule went silent on a genuinely incomplete statutory
  // notice — which under § 1833(b) costs the employer its exemplary-damages
  // and fees remedy.
  it("flags an incomplete notice even when another clause says 'under seal'", () => {
    expect(
      title(INCOMPLETE_NOTICE, [
        "Exhibits",
        "Exhibit A is filed under seal with the escrow agent.",
      ]),
    ).toBe("DTSA notice is incomplete");
  });

  it("flags an incomplete notice on its own", () => {
    expect(title(INCOMPLETE_NOTICE)).toBe("DTSA notice is incomplete");
  });

  it("stays silent on a complete notice", () => {
    expect(
      title([
        "Trade Secrets",
        "Under 18 U.S.C. § 1833(b), an individual shall not be held criminally or civilly liable for disclosing a trade secret in confidence to a government official or attorney, or in a complaint filed under seal.",
      ]),
    ).toBeNull();
  });

  // The other direction: on a document with no notice at all it used to report
  // "DTSA notice is incomplete", describing a notice that does not exist.
  // Absence is NDA-D-001's finding, and it says so properly.
  it("stays silent when the document has no DTSA notice at all", () => {
    expect(
      title([
        "Confidentiality",
        "The Receiving Party shall keep the Confidential Information confidential.",
      ]),
    ).toBeNull();
  });

  // A notice split across two paragraphs is one notice. Judging the anchor
  // paragraph alone accused that perfectly ordinary drafting of being
  // incomplete, so the count spans the anchor paragraph and its immediate
  // neighbours within the same section.
  it("accepts a complete notice split across two paragraphs", () => {
    expect(
      title([
        "7. DTSA Notice",
        "Pursuant to 18 U.S.C. § 1833(b), an individual shall not be held criminally or civilly liable under federal or state trade secret law for the disclosure of a trade secret made in confidence to a government official, or to an attorney, solely for the purpose of reporting a suspected violation of law.",
        "Notwithstanding the foregoing, an individual may also disclose a trade secret in a complaint or other document filed in a lawsuit, provided that the filing is made under seal.",
      ]),
    ).toBeNull();
  });

  // A notice that paraphrases § 1833(b) without citing it, naming the Act, or
  // using the word "immunity" is ordinary drafting. The first, narrower anchor
  // missed it entirely and the rule went silent on an incomplete notice.
  it("flags a paraphrased notice that is missing a pillar", () => {
    expect(
      title([
        "Trade Secrets",
        "An individual shall not be held criminally or civilly liable under this Agreement for disclosing a trade secret in confidence to a government official or to an attorney, solely for the purpose of reporting a suspected violation of law.",
      ]),
    ).toBe("DTSA notice is incomplete");
  });

  // ...but an ordinary limitation-of-liability clause must not be anchored, or
  // it becomes the best candidate in a document with no notice and is reported
  // as an incomplete one. Hence the trade-secret context requirement.
  it("does not anchor on a plain limitation-of-liability clause", () => {
    expect(
      title([
        "Limitation of Liability",
        "Neither party shall not be held liable for indirect or consequential damages under this Agreement.",
      ]),
    ).toBeNull();
  });

  it("does not assemble a notice from three unrelated clauses", () => {
    expect(
      title(
        [
          "Limitation of Liability",
          "Neither party shall be held liable for indirect damages, and each party has immunity from such claims.",
        ],
        [
          "Notices",
          "Notices shall be delivered to the government official address listed, or to counsel of record, attorney for each party.",
        ],
        ["Exhibits", "Exhibit A is filed under seal with the escrow agent."],
      ),
    ).toBeNull();
  });
});

describe("the words an NDA is actually drafted in", () => {
  const nda = (pb: Playbook, ...body: string[]) =>
    withPb(buildContext(["Non-Disclosure Agreement", ...body] as [string, ...string[]]), pb);
  const ruleById = (id: string) => NDA_DEEP_RULES.find((r) => r.id === id)!;

  it("NDA-D-021 reads a no-licence clause negated on 'nothing'", () => {
    // "Nothing in this Agreement grants Recipient any licence or ownership
    // interest" is the textbook clause: the negation sits on "nothing", not on
    // the verb, and the noun is spelled with a c in every UK and Commonwealth
    // NDA.
    expect(
      ruleById("NDA-D-021").check(
        nda(
          MUTUAL,
          "Nothing in this Agreement grants Recipient any licence, ownership interest, or other right in the Confidential Information.",
        ),
      ),
    ).toBeNull();
  });

  it("NDA-D-004 reads the trade-secret carve-out written as a tail", () => {
    expect(
      ruleById("NDA-D-004").check(
        nda(
          MUTUAL,
          "Recipient's obligations continue for three (3) years from each disclosure, and indefinitely for any Confidential Information that is a trade secret.",
        ),
      ),
    ).toBeNull();
  });

  it("NDA-D-025 reads the Discloser / Recipient role pair", () => {
    // The other standard pair, and the one `mutual-nda` itself lists as
    // distinguishing phrases. An NDA that defines both in its preamble was
    // told it states no role framing at all.
    expect(
      ruleById("NDA-D-025").check(
        nda(
          UNILATERAL,
          'This Agreement is made between Wrenfield Audio Labs, Inc. ("Discloser") and Thistledown Robotics, Inc. ("Recipient").',
        ),
      ),
    ).toBeNull();
  });

  it("NDA-D-017 and NDA-D-018 read 'Delaware law governs'", () => {
    const ctx = nda(MUTUAL, "Delaware law governs this Agreement.");
    expect(ruleById("NDA-D-017").check(ctx)).toBeNull();
    expect(ruleById("NDA-D-018").check(ctx)).toBeNull();
  });

  it("NDA-D-007 reads the standard 'known … before disclosure' exclusion", () => {
    // 42 characters between "known" and "before" against a 40-character cap.
    expect(
      ruleById("NDA-D-007").check(
        nda(
          MUTUAL,
          "Confidential Information does not include information that was rightfully known to the Receiving Party without restriction before disclosure.",
        ),
      ),
    ).toBeNull();
  });
});

/**
 * An ENGLISH NDA says the same things in different words, and five checks
 * could not read them — three of them at `critical`.
 *
 * All five are one class, found on one document: a mutual NDA between two
 * English companies, drafted the way English NDAs are.
 */
describe("the words an ENGLISH NDA is drafted in", () => {
  const nda = (pb: Playbook, ...body: string[]) =>
    withPb(buildContext(["Mutual Non-Disclosure Agreement", ...body] as [string, ...string[]]), pb);
  const ruleById = (id: string) => NDA_DEEP_RULES.find((r) => r.id === id)!;

  const EXCLUSIONS =
    "Clause 2 does not apply to information that: is or becomes generally available to the public other than by breach of this Agreement; was available to the receiving party on a non-confidential basis before disclosure; was, is or becomes available to the receiving party on a non-confidential basis from a person who is not under a confidentiality obligation; or was independently developed by the receiving party without reference to the Confidential Information.";

  it("NDA-D-007 reads the already-known exclusion as availability BEFORE disclosure", () => {
    expect(ruleById("NDA-D-007").check(nda(MUTUAL, EXCLUSIONS))).toBeNull();
  });

  it("NDA-D-008 reads a third party described as 'a person who is not under' an obligation", () => {
    expect(ruleById("NDA-D-008").check(nda(MUTUAL, EXCLUSIONS))).toBeNull();
  });

  it.each(["NDA-D-017", "NDA-D-018"])(
    "%s reads the SINGULAR 'the law of England and Wales'",
    (id) => {
      expect(
        ruleById(id).check(
          nda(
            MUTUAL,
            "This Agreement is governed by the law of England and Wales, and each party irrevocably submits to the exclusive jurisdiction of the courts of England and Wales.",
          ),
        ),
      ).toBeNull();
    },
  );

  it("NDA-D-012 reads a Purpose defined by parenthetical and used as an exception", () => {
    expect(
      ruleById("NDA-D-012").check(
        nda(
          MUTUAL,
          'The parties wish to explore a possible commercial relationship concerning the hosting of laboratory data (the "Purpose").',
          "Each party shall keep the other's Confidential Information confidential and shall not use it except for the Purpose.",
        ),
      ),
    ).toBeNull();
  });

  // Load-bearing: an NDA that states none of them still reports all five.
  it.each(["NDA-D-007", "NDA-D-008", "NDA-D-012", "NDA-D-017"])(
    "%s still fires on an NDA that states nothing",
    (id) => {
      expect(
        ruleById(id).check(
          nda(MUTUAL, "Each party shall keep the other's Confidential Information confidential."),
        ),
      ).not.toBeNull();
    },
  );
});

// Two defects a COMPLETE mutual NDA found (9.636.0): the independent-
// development carve-out drafted in the present tense, and a clause that REJECTS
// residuals read as a residuals clause.
describe("the clean-document findings — NDA-D-009 / NDA-D-010", () => {
  const nda = (pb: Playbook, ...body: string[]) =>
    withPb(buildContext(["Mutual Nondisclosure Agreement", ...body] as [string, ...string[]]), pb);
  const ruleById = (id: string) => NDA_DEEP_RULES.find((r) => r.id === id)!;

  it.each([
    "Confidential Information does not include information that the Receiving Party independently develops without use of or reference to the Disclosing Party's Confidential Information.",
    "…information the Receiving Party is independently developing at the time of disclosure.",
    "…information that the Receiving Party independently derives from public sources.",
  ])("NDA-D-009 reads the carve-out in every tense: %s", (body) => {
    expect(ruleById("NDA-D-009").check(nda(MUTUAL, body))).toBeNull();
  });

  it("NDA-D-009 still fires on an exclusions list that omits the carve-out", () => {
    expect(
      ruleById("NDA-D-009").check(
        nda(
          MUTUAL,
          "Confidential Information does not include information that is or becomes generally available to the public other than through a breach of this Agreement.",
        ),
      ),
    ).not.toBeNull();
  });

  it("NDA-D-010 does not read a clause REJECTING residuals as a residuals clause", () => {
    expect(
      ruleById("NDA-D-010").check(
        nda(
          MUTUAL,
          "Nothing in this Agreement grants the Receiving Party any right to use the unaided memory of its personnel to use or disclose the Disclosing Party's Confidential Information; the parties expressly reject any residuals right.",
        ),
      ),
    ).toBeNull();
  });

  it("NDA-D-010 still fires on a genuine residuals grant", () => {
    expect(
      ruleById("NDA-D-010").check(
        nda(
          MUTUAL,
          "The Receiving Party may use any residuals of the Confidential Information retained in the unaided memory of its personnel for any purpose.",
        ),
      ),
    ).not.toBeNull();
  });
});

/**
 * An English NDA states its term by cross-reference: "the obligations in
 * clauses 2 to 4 continue for five years after it ends". Both term patterns
 * wanted "confidential" or "disclos" within 80 characters of the years, so a
 * clean mutual NDA was told at `critical` that it never says how long its
 * obligations last.
 */
describe("NDA-D-003 — a term stated by cross-reference", () => {
  it("reads 'the obligations in clauses 2 to 4 continue for five years'", () => {
    const r = NDA_DEEP_RULES.find((x) => x.id === "NDA-D-003")!;
    const doc = (term: string) =>
      withPb(
        buildContext([
          "Mutual Non-Disclosure Agreement",
          "The Recipient shall keep the Discloser's Confidential Information secret and use it only for the Purpose.",
          term,
        ]),
        MUTUAL,
      );
    expect(
      r.check(
        doc(
          "This agreement continues for two years from its date, and the obligations in clauses 2 to 4 continue for five years after it ends.",
        ),
      ),
    ).toBeNull();
    // The load-bearing negative: the same NDA with no duration still fires.
    expect(r.check(doc("This agreement may be varied only in writing."))).not.toBeNull();
  });
});

describe("NDA-D-005 — every verb in DEFINITION_VERB opens the definition", () => {
  const ruleById = (id: string) => NDA_DEEP_RULES.find((r) => r.id === id)!;
  it.each(["means", "refers to", "is defined as", "shall mean"])(
    'reads "Confidential Information" %s',
    (verb) => {
      const ctx = withPb(
        buildContext([
          "Definitions",
          `"Confidential Information" ${verb} all non-public information a party discloses to the other.`,
        ]),
        MUTUAL,
      );
      expect(ruleById("NDA-D-005").check(ctx)).toBeNull();
    },
  );
});
