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
    playbook: "biometric-consent",
    columns: ["PRV-101", "PRV-102", "PRV-103", "PRV-104", "PRV-105", "PRV-106"],
    sections: [
      [
        "1. Written Release",
        "Before we collect, capture, or store any biometric identifier or biometric information, we obtain your written release and informed written consent as set out below.",
      ],
      [
        "2. Purpose",
        "We collect your fingerprint and facial geometry for the specific purpose of timekeeping and secure facility access, and for no other purpose.",
      ],
      [
        "3. Length of Term",
        "We will retain your biometric data for the length of the term of your employment and no longer than required to carry out the stated purpose.",
      ],
      [
        "4. Retention and Destruction",
        "We maintain a publicly available written retention schedule and guidelines for permanently destroying your biometric identifiers when the initial purpose has been satisfied or within three years of your last interaction, whichever occurs first.",
      ],
      [
        // Written in the first-person-plural voice a company actually uses:
        // "We do not sell …". PRV-105 read `does not` but not `do not`, so
        // this compliant § 15(c) recital drew a "not found" finding (fixed in
        // the same change that added this entry).
        "5. No Sale",
        "We do not sell, lease, trade, or otherwise profit from your biometric identifiers or biometric information.",
      ],
      [
        "6. Standard of Care",
        "We store, transmit, and protect your biometric data using a reasonable standard of care within our industry and in a manner at least as protective as the manner we store other confidential information.",
      ],
    ],
  },
  {
    playbook: "background-check-disclosure",
    columns: ["EMP-148", "EMP-149", "EMP-150", "EMP-151", "EMP-152", "EMP-153"],
    sections: [
      [
        "DISCLOSURE REGARDING BACKGROUND INVESTIGATION",
        "In connection with your application for employment, we will obtain a consumer report and may obtain an investigative consumer report about you for employment purposes. This is a clear and conspicuous written disclosure, made in a document that consists solely of this disclosure.",
      ],
      [
        "Your Rights",
        "You have the right to request disclosure of the nature and scope of any investigative consumer report, which concerns information on your character, general reputation, and mode of living, by sending a written request. A Summary of Your Rights Under the Fair Credit Reporting Act is provided to you with this disclosure.",
      ],
      [
        "Adverse Action",
        "If we intend to take adverse action based in whole or in part on the report, we will first provide you a pre-adverse action notice, a copy of the report, and the Summary of Rights, and after a reasonable period we will send an adverse action notice.",
      ],
      [
        "AUTHORIZATION",
        "I hereby authorize the Company to obtain a consumer report and investigative consumer report about me for employment purposes. I give my written authorization. Signature of Applicant and Date below.",
      ],
    ],
  },
  {
    playbook: "sms-consent-disclosure",
    columns: ["PRV-113", "PRV-114", "PRV-115", "PRV-116", "PRV-117"],
    sections: [
      [
        "SMS/Text Message Program Consent",
        "By entering your mobile number and checking the box, you provide your express written consent to receive recurring automated marketing text messages from us at the number provided, sent using an automatic telephone dialing system and prerecorded or autodialed technology.",
      ],
      [
        "Not a Condition of Purchase",
        "Consent is not a condition of any purchase. You do not have to agree to receive text messages to buy any goods or services from us.",
      ],
      [
        "Message Frequency and Rates",
        "Message frequency varies; we send up to 5 messages per month. Message and data rates may apply.",
      ],
      [
        "Opt Out",
        "You can opt out at any time: reply STOP to cancel and reply HELP for help. Carriers are not liable for delayed or undelivered messages.",
      ],
    ],
  },
  {
    playbook: "childrens-privacy-notice",
    columns: ["PRV-107", "PRV-108", "PRV-109", "PRV-110", "PRV-111", "PRV-112"],
    sections: [
      [
        "1. Operator Identity",
        "This service is operated by Example Kids, Inc. You may contact us at privacy@example.com or by mail at 1 Example Way, City, ST 00000, with any questions about this notice.",
      ],
      [
        "2. Information We Collect",
        "We collect a child's first name, username, and avatar selections, and we use that information solely to operate the service, personalize the experience, and respond to the child.",
      ],
      [
        "3. Verifiable Parental Consent",
        "Before collecting personal information from a child under 13, we obtain verifiable parental consent using a government-ID check or a credit-card transaction to verify the parent's identity.",
      ],
      [
        "4. Parental Rights",
        "A parent may review the personal information we have collected from their child, direct us to delete it, and revoke consent and refuse further collection at any time by contacting us.",
      ],
      [
        "5. No Conditioning",
        "We do not condition a child's participation in an activity on the child disclosing more personal information than is reasonably necessary to participate.",
      ],
      [
        "6. Third Parties and Retention",
        "We do not disclose a child's personal information to third parties except service providers bound to confidentiality, and we retain it only as long as reasonably necessary to fulfill the purpose for which it was collected, then delete it.",
      ],
    ],
  },
  {
    playbook: "sweepstakes-official-rules",
    columns: ["COMM-224", "COMM-225", "COMM-226", "COMM-227", "COMM-228", "COMM-229", "COMM-230"],
    sections: [
      [
        "Official Sweepstakes Rules",
        "NO PURCHASE NECESSARY TO ENTER OR WIN. A purchase will not improve your chances of winning. Void where prohibited. To enter without purchase (alternate method of entry), mail a 3x5 card with your name and address to the address below.",
      ],
      [
        "Eligibility",
        "Open to legal residents of the fifty United States who are 18 years of age or older at the time of entry. Employees of the Sponsor are not eligible.",
      ],
      [
        "Sweepstakes Period",
        "The sweepstakes begins on January 1, 2026 and ends on March 31, 2026. All entries must be received during the entry period.",
      ],
      [
        "Odds of Winning",
        "Odds of winning depend on the total number of eligible entries received.",
      ],
      [
        "Prize",
        "One grand prize winner will receive a laptop with an approximate retail value (ARV) of $1,200. The winner is solely responsible for all federal, state, and local taxes on the prize.",
      ],
      [
        "Sponsor",
        "The Sponsor is Example Corp, 1 Example Way, City, ST 00000. These Official Rules are available at example.com/rules.",
      ],
      [
        "Winner List and Publicity",
        "For the name of the winner, send a request to the Sponsor. Except where prohibited, acceptance of a prize constitutes consent to the use of the winner's name and likeness for publicity without further compensation.",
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
