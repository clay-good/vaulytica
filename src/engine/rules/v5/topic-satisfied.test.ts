/**
 * Naming a topic is not addressing it (fix-topic-satisfied-columns).
 *
 * A gated column opens on its topic, so a recognizer that also accepts the
 * topic is satisfied by the words that made it applicable. Each row runs both
 * ways: compliant clauses stay quiet, and a bare mention fires.
 *
 * Every deficient document also carries ordinary boilerplate. A clean one-line
 * sample hides a recognizer that a consent-to-assign clause or a vesting
 * schedule would satisfy, which is the same defect one step along.
 */

import { describe, expect, it } from "vitest";
import { buildContext } from "../../_test-fixtures.js";
import { V5_RULES } from "./index.js";
import { V6_RULES } from "../v6/index.js";

const BOILERPLATE = [
  "Neither party may assign this document without the prior written consent of the other party. This document is not assignable by operation of law.",
  "Neither party may use the name of the other party without the prior written consent of that party.",
  "Any notice must be in writing and delivered to 2620 Harbor Road. The Company shall provide annual financial statements.",
];

type Row = { id: string; heading: string; compliant: string[]; deficient: string[] };

const ROWS: Row[] = [
  {
    id: "MNA-126",
    heading: "Side Letter",
    compliant: [
      "Most Favored Nation. The Company shall provide copies of all side letters to the Investor within ten days.",
      "Most Favored Nation. If the Company grants to any other purchaser a right that is more favorable to that purchaser, the Company shall promptly notify the Investor and, at the Investor's election, extend the same right to the Investor.",
      "MFN. The Company may grant more favorable terms to another investor. In that case it shall disclose those terms to the Investor.",
      "Most-favored-nation. The Investor may elect to receive any such right.",
    ],
    deficient: [
      "Most Favored Nation. The Investor has most favored nation status for the Series B round.",
      "The Investor is entitled to most-favored-nation treatment.",
      "MFN. The Company shall provide the Investor with any more favorable right granted to another investor.",
    ],
  },
  {
    id: "GOV-115",
    heading: "Meeting Minutes",
    compliant: [
      "Ms. Rao disclosed a conflict of interest and recused herself from the vote.",
      "The related party lease was approved by a majority of the disinterested directors.",
      "Mr. Cole, an interested director, abstained.",
      "Ms. Rao disclosed a conflict of interest and abstained from the vote.",
    ],
    deficient: [
      "Ms. Rao noted a conflict of interest in the lease. The lease was approved unanimously.",
      "The Board approved the related party transaction. In favor: 5. Abstentions: none. No director abstained.",
    ],
  },
  {
    id: "IPL-108",
    heading: "Trademark Assignment",
    compliant: [
      "Any intent-to-use application is assigned to Assignee as successor to the ongoing and existing business to which the mark pertains.",
      "This assignment excludes each intent-to-use application.",
      "Each application under Section 1(b) shall not be assigned until a statement of use is filed.",
      "An intent-to-use application is not assignable before an amendment to allege use.",
    ],
    deficient: [
      "Assignor assigns all marks, including each intent-to-use application listed on Schedule A.",
      "Assignor assigns its Section 1(b) applications and registrations.",
    ],
  },
  {
    id: "IPL-118",
    heading: "Joint Development Agreement",
    compliant: [
      "Joint inventions are jointly owned. Each party may exploit them without the consent of the other.",
      "The parties jointly own the patents notwithstanding 35 U.S.C. § 262.",
      "Each co-owner may not license the patent unless the other agrees.",
      "The parties jointly own the patents, with no duty to account to the other for profits.",
    ],
    deficient: [
      "All joint inventions are jointly owned by the parties in equal undivided shares.",
      "The parties jointly own the Results.",
    ],
  },
  {
    id: "EQT-102",
    heading: "Equity Incentive Plan",
    compliant: [
      "Incentive Stock Options first exercisable in any calendar year may not exceed $100,000.",
      "To the extent incentive stock options first exercisable in any calendar year exceed $100,000, the options covering the excess shares are treated as Nonstatutory Stock Options.",
      "No ISO may be exercised more than ten (10) years after grant.",
      "An Incentive Stock Option expires no later than the tenth anniversary of its grant date.",
    ],
    deficient: [
      "Employees may receive an Incentive Stock Option. Awards vest over five years. The reserve is 100,000 shares.",
      "Options may be granted as ISOs under Section 422 of the Code. The reserve is 1,100,000 shares.",
      "Employees may receive an Incentive Stock Option. The Company is valued at $100,000,000.",
    ],
  },
  {
    id: "PLDG-011",
    heading: "Answer",
    compliant: [
      "Defendants lack knowledge or information sufficient to form a belief about the truth of the allegations.",
      "Defendant lacks knowledge or information sufficient to form a belief about the truth of the allegations.",
      "Defendant, lacking knowledge or information sufficient to form a belief, therefore denies the allegations.",
      "Defendant is without knowledge or information sufficient to form a belief about the truth of the allegations.",
    ],
    deficient: [
      "Defendants lack sufficient information regarding paragraph 4.",
      "Defendant lacks sufficient information regarding paragraph 4.",
      "Defendant, lacking knowledge regarding paragraph 4, does not respond.",
      "Defendant is without knowledge regarding paragraph 4.",
    ],
  },
  {
    id: "BNK-113",
    heading: "SBA Loan Agreement",
    compliant: [
      "Borrower shall assign to Lender a collateral assignment of a key-person life insurance policy.",
      "Life insurance on the sole owner must be collaterally assigned to Lender.",
      "Lender has determined that life insurance is not required.",
    ],
    deficient: [
      "The Borrower depends on its sole owner, Dana Reyes.",
      "Borrower shall maintain life insurance on its key person.",
    ],
  },
  {
    id: "COMM-204",
    heading: "Website Terms of Use",
    compliant: [
      "You may upload photos. You grant us a non-exclusive license to host and display them.",
      "By posting user-generated content, you hereby grant the Company a license to reproduce it.",
      "You agree not to upload malicious code. We grant you a license to use the Site.",
    ],
    deficient: [
      "You may upload photos and other submissions. We grant you a license to use the Site.",
      "We may remove user-generated content at any time.",
    ],
  },
  {
    id: "EMP-151",
    heading: "Background Check Disclosure",
    compliant: [
      "We may obtain an investigative consumer report. You may request disclosure of the nature and scope of the investigation.",
      "We may obtain an investigative consumer report. You have the right to request the additional disclosures provided under section 606(b).",
    ],
    deficient: [
      "We may obtain an investigative consumer report about you.",
      "An investigative consumer report may involve personal interviews. A copy of this form is available upon request.",
    ],
  },
  {
    id: "EST-423",
    heading: "Qualified Domestic Relations Order",
    compliant: [
      "This order applies to the Pension Plan. The Alternate Payee shall be treated as the surviving spouse of the Participant.",
      "This order applies to the Pension Plan. The Alternate Payee shall not be treated as the surviving spouse.",
      "This order applies to the Pension Plan. The Alternate Payee shall be treated as the Participant\u2019s surviving spouse.",
      "This order applies to the Pension Plan. Survivor benefits are payable to the Alternate Payee.",
    ],
    deficient: [
      "This order applies to the Pension Plan. The Alternate Payee is the former spouse of the Participant.",
      "The Plan is a defined benefit plan that offers a QPSA. The Alternate Payee is the former spouse of the Participant.",
    ],
  },
  {
    id: "RE-141",
    heading: "Residential Purchase Agreement",
    compliant: [
      "Because the dwelling was built before 1978, Seller has delivered the Lead-Based Paint Disclosure.",
      "The dwelling was built in 1962. Buyer received the pamphlet Protect Your Family From Lead In Your Home.",
      "Seller has no knowledge of lead-based paint in the dwelling, which was built in 1962.",
      "The dwelling was not built before 1978.",
    ],
    deficient: [
      "The dwelling was built before 1978.",
      "The dwelling was built in 1962. Seller has delivered the state property disclosure statement.",
      "The dwelling may contain lead-based paint.",
    ],
  },
];

const RULES = new Map([...V5_RULES, ...V6_RULES].map((r) => [r.id, r]));

const check = (id: string, heading: string, ...body: string[]) => {
  const rule = RULES.get(id);
  if (!rule) throw new Error(`no rule ${id}`);
  return rule.check(buildContext([heading, ...body]));
};

describe("naming a topic does not satisfy the column", () => {
  for (const { id, heading, compliant, deficient } of ROWS) {
    it.each(compliant)(`${id} is quiet on: %s`, (clause) => {
      expect(check(id, heading, clause)).toBeNull();
    });

    it.each(deficient)(`${id} fires on: %s`, (clause) => {
      expect(check(id, heading, clause, ...BOILERPLATE)?.rule_id).toBe(id);
    });

    it(`${id} stays quiet when its topic never comes up`, () => {
      expect(check(id, heading, ...BOILERPLATE)).toBeNull();
    });
  }
});
