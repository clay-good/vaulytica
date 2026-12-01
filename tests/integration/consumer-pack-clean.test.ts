/**
 * A professionally-drafted document satisfies every column of its consumer
 * compliance pack — the compliant direction of the FP-hunt clean-document
 * method, for the families whose columns are CRITICAL consumer-protection
 * duties (ROSCA negative-option disclosure, DMCA, assent).
 *
 * `rule-liveness` proves each column CAN fire — it has an absent-clause
 * specimen or fixture. This proves the complementary direction: a document that
 * carries every clause the pack expects draws NO "missing" finding. The two
 * together bracket each column — it fires on absence and stays silent on
 * presence — which is the "both-directions" discipline every vacuity repair in
 * this repo is paired with. On a CRITICAL pack, a false "missing" finding tells
 * a compliant business it is violating a statute, so the silent direction is
 * worth pinning, not just assumed.
 *
 * It is the standing guard for COMM-205's repair in particular: the
 * website-terms arbitration clause below carries an explicit "individual
 * capacity … not as a plaintiff or class member" waiver, written the way a
 * careful drafter writes it, and the column must stay silent on it. A future
 * tightening of the waiver recognizer that stopped reading that standard form
 * would fire COMM-205 here, not in production.
 *
 * Every finding one of these documents draws from its own playbook is a bug by
 * construction: the document is complete.
 */
import { describe, expect, it } from "vitest";

import { buildContext } from "../../src/engine/_test-fixtures.js";
import { V5_RULES } from "../../src/engine/rules/v5/index.js";
import type { RuleContext } from "../../src/engine/finding.js";

type CleanDoc = {
  /** The playbook whose columns the document must satisfy. */
  playbook: string;
  /** Every column the playbook owns, so a column added later cannot slip past. */
  columns: string[];
  /** A complete, professionally-drafted document, section by section. */
  sections: [string, ...string[]][];
};

const CLEAN_DOCS: CleanDoc[] = [
  {
    playbook: "website-terms-of-use",
    columns: ["COMM-201", "COMM-202", "COMM-203", "COMM-204", "COMM-205", "COMM-206"],
    sections: [
      [
        "1. Acceptance of These Terms",
        'By accessing or using this website, creating an account, or clicking "I agree," you agree to be bound by these Terms of Use. If you do not agree to these Terms, do not use the site.',
      ],
      [
        "2. Changes to These Terms",
        'We may modify or update these Terms from time to time. We will provide notice of material changes by posting the revised Terms on this page and updating the "Last updated" date, and the changes take effect prospectively on that effective date. Continued use after the effective date constitutes acceptance of the revised Terms.',
      ],
      [
        "3. User Content and License",
        "You may upload, post, or submit content to the site (“User Content”). You retain ownership of your User Content. You hereby grant us a non-exclusive, royalty-free license to host, store, reproduce, and display your User Content solely to operate and promote the service. This license ends when you delete your User Content.",
      ],
      [
        "4. Copyright and DMCA Takedown",
        "We comply with the Digital Millennium Copyright Act (DMCA), 17 U.S.C. § 512. If you believe material on the site infringes your copyright, send a notice of claimed infringement to our designated agent at copyright@example.com. We will respond to any counter-notice and terminate repeat infringers.",
      ],
      [
        "5. Disclaimers and Limitation of Liability",
        'THE SITE IS PROVIDED "AS IS" AND WE DISCLAIM ALL WARRANTIES OF ANY KIND, WHETHER EXPRESS OR IMPLIED. TO THE MAXIMUM EXTENT PERMITTED BY LAW, OUR AGGREGATE LIABILITY ARISING OUT OF OR RELATING TO THESE TERMS SHALL NOT EXCEED ONE HUNDRED DOLLARS ($100).',
      ],
      [
        "6. Dispute Resolution; Arbitration and Class-Action Waiver",
        "Any dispute arising out of or relating to these Terms shall be resolved by binding individual arbitration. You and we agree that each may bring claims against the other only in an individual capacity and not as a plaintiff or class member in any purported class or representative proceeding. You may opt out of arbitration by sending written notice to legal@example.com within 30 days of first accepting these Terms.",
      ],
      [
        "7. Governing Law",
        "These Terms are governed by the laws of the State of New York, without regard to its conflict-of-laws rules.",
      ],
    ],
  },
  {
    playbook: "auto-renewal-terms",
    columns: ["COMM-231", "COMM-232", "COMM-233", "COMM-234", "COMM-235", "COMM-236"],
    sections: [
      [
        "1. Automatic Renewal Disclosure",
        "Your subscription renews automatically. We disclose these terms clearly and conspicuously on the checkout page, before you are charged and before we collect your billing information: your plan renews automatically for a further term of one month, at the then-current price of $12.00 per month, billed monthly, until you cancel.",
      ],
      [
        "2. Your Consent to the Recurring Charge",
        'By checking the box labeled "I authorize the recurring charge" at enrollment, you expressly consent to and authorize the recurring charge to your payment method. We retain a record of that affirmative consent.',
      ],
      [
        "3. How to Cancel",
        "You may cancel at any time online, through your account settings, using the same means you used to subscribe. Cancellation is self-service and takes one click; no phone call is required.",
      ],
      [
        "4. Renewal Reminder and Price-Change Notice",
        "We will send a renewal notice before each renewal of an annual term, and we will give you advance notice of any price increase at least 30 days before the change takes effect.",
      ],
      [
        "5. Cancellation Confirmation",
        "After you cancel, we will send you a confirmation of your cancellation in a retainable form, and we provide a post-enrollment acknowledgment of these renewal terms.",
      ],
      [
        "6. State Residents",
        "If you are a California or New York resident, your state's automatic-renewal law may give you additional rights and disclosures, which we honor.",
      ],
    ],
  },
];

function context(doc: CleanDoc): RuleContext {
  return { ...buildContext(...doc.sections), playbook: { id: doc.playbook, version: "1.0.0" } };
}

describe.each(CLEAN_DOCS)("a complete $playbook document satisfies every column", (doc) => {
  const columns = V5_RULES.filter((r) => (r.applies_to_playbooks ?? []).includes(doc.playbook));

  it("the playbook still has exactly the columns this guard was written for", () => {
    // A column added or removed without a clause for it here would let the
    // sweep below pass vacuously or miss a new column.
    expect(columns.map((r) => r.id).sort()).toEqual([...doc.columns].sort());
  });

  it("draws no missing-clause finding from its own playbook", () => {
    const ctx = context(doc);
    const fired = columns
      .map((r) => ({ r, f: r.check(ctx) }))
      .filter((x) => x.f !== null)
      .map((x) => `${x.r.id} (${x.r.name}): ${x.f!.title}`);
    expect(
      fired,
      `these columns fired on a complete document, so each is a false positive:\n  ${fired.join("\n  ")}`,
    ).toEqual([]);
  });
});
