/** The tab's "Court filing rules" block, built in the lazy pipeline chunk. */
import { describe, expect, it } from "vitest";
import { filingChecksView } from "./checks-view.js";

const findings = [
  { rule_id: "FILE-003", title: "certificate of compliance — found" },
  { rule_id: "CITE-002", title: "orphaned id." },
  { rule_id: "FILE-001", title: "Word count within the 13,000-word limit" },
];

describe("filingChecksView", () => {
  it("lists only the FILE results, in rule order, when the pack ran", () => {
    const view = filingChecksView(
      {
        playbook_id: "appellate-brief",
        filing_profile: { court_name: "U.S. Courts of Appeals", brief_kind: "reply" },
        findings,
      },
      { profile: { court_name: "U.S. Courts of Appeals" } },
    );
    expect(view?.heading).toBe(
      "Court filing rules — U.S. Courts of Appeals (reply brief), chosen by you",
    );
    expect(view?.items).toEqual([
      "Word count within the 13,000-word limit (FILE-001)",
      "certificate of compliance — found (FILE-003)",
    ]);
  });

  it("says the checks did not run when a court was chosen for a non-brief", () => {
    const view = filingChecksView(
      { playbook_id: "nda-mutual", findings },
      { profile: { court_name: "Ninth Circuit" } },
    );
    expect(view?.heading).toBe("Court filing rules — not checked");
    expect(view?.note).toBe(
      'You chose Ninth Circuit, but this document was read as "nda-mutual", not a brief, so the court\'s format checks did not run.',
    );
    expect(view?.items).toEqual([]);
  });

  it("shows nothing when no court was chosen", () => {
    expect(
      filingChecksView({ playbook_id: "appellate-brief", findings }, undefined),
    ).toBeUndefined();
  });
});
