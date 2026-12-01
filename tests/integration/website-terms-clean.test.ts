/**
 * A professionally-drafted Terms of Use satisfies every `website-terms-of-use`
 * column — the compliant direction of the FP-hunt clean-document method.
 *
 * `rule-liveness` proves each column CAN fire (it has an absent-clause specimen
 * or fixture). This proves the complementary direction: a document that carries
 * every clause the playbook expects draws NO "missing" finding. The two
 * together bracket each column — it fires on absence and stays silent on
 * presence — which is the "both-directions" discipline every vacuity repair in
 * this repo is paired with.
 *
 * It is the standing guard for COMM-205's repair in particular. That column was
 * self-satisfying (its gate word `arbitrat` was also its first recognizer), so
 * it could never report the missing class-action waiver. It now reads the
 * waiver with DARK-004's recognizer; the clause below is written the way a
 * careful drafter writes it — binding individual arbitration with an explicit
 * "individual capacity … not as a plaintiff or class member" waiver — and the
 * column must stay silent on it. If a future tightening of the recognizer stops
 * reading this standard form, COMM-205 fires here, not in production.
 *
 * Every finding this document draws from its own playbook is a bug by
 * construction: the document is complete.
 */
import { describe, expect, it } from "vitest";

import { buildContext } from "../../src/engine/_test-fixtures.js";
import { V5_RULES } from "../../src/engine/rules/v5/index.js";
import type { RuleContext } from "../../src/engine/finding.js";

const PLAYBOOK = "website-terms-of-use";

/** A complete, professionally-drafted consumer Terms of Use. */
const SECTIONS: [string, ...string[]][] = [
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
];

function context(): RuleContext {
  return { ...buildContext(...SECTIONS), playbook: { id: PLAYBOOK, version: "1.0.0" } };
}

describe("a complete Terms of Use satisfies every website-terms-of-use column", () => {
  const columns = V5_RULES.filter((r) => (r.applies_to_playbooks ?? []).includes(PLAYBOOK));

  it("the playbook still has the columns this guard was written for", () => {
    // A column added or removed without a clause for it here would let the
    // sweep below pass vacuously or miss a new column.
    expect(columns.map((r) => r.id).sort()).toEqual([
      "COMM-201",
      "COMM-202",
      "COMM-203",
      "COMM-204",
      "COMM-205",
      "COMM-206",
    ]);
  });

  it("draws no missing-clause finding from its own playbook", () => {
    const ctx = context();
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
