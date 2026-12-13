# Tasks

- [x] 1. (ALREADY SHIPPED — spec-v5 Step 75) Ledger entry schema (zod): `LegalBasisEntrySchema` in `tools/accuracy/legal-basis.ts` (rule id, reviewer credential, date, tier, verdict, notes, DKB-pinned legal_basis). CI validation in `tests/integration/legal-basis-ledger.test.ts` (real rule ids; no duplicates; DKB-node pins exist; inline `Rule.tier` backed by a signed entry).
- [x] 2. `tools/legal-basis/queue.ts` + `npm run queue:legal`: generates `docs/legal-basis/review-queue.md` — top-100 UNREVIEWED rules by severity × scoreboard firing frequency, each with its DKB-node citations to check. Deterministic (no wall clock); a golden guard (`queue.test.ts`) pins the committed artifact to the generator.
- [x] 3. Report rendering: report-level "N of M findings cite attorney-reviewed rules" count in JSON (`review_coverage`), HTML, and DOCX — a render-side projection of `run.findings.tier`, outside `result_hash`, always emitted and honest ("0 of N" until a rule is signed). Per-finding tier badge on HTML; per-finding `tier` already carried in JSON `run.findings[]`. Absence renders as no badge, never a fabricated tier (verified end-to-end through the real CLI + unit tests with a synthetic signed tier). (DOCX per-finding badge deferred — dormant until a rule is signed.)
- [x] 4. Universal scope-of-review block (`src/report/engagement-scope.ts`, versioned `ENGAGEMENT_SCOPE_VERSION`) rendered near the disclaimer on every HTML and DOCX report — limited-scope-engagement framing (reviewed for / not reviewed for), distinct from the per-pack "Scope of Review — <pack>" block. Fixed text, outside `run`/`result_hash` (verified: CLI hash unchanged).
- [x] 5. Site trust section ("Where the rules come from"): states the honest attorney-signed count in a `<span data-ledger-signed>` marker (0 today). A CI guard (`tests/integration/site-ledger-count.test.ts`) pins the site's stated count == the live ledger length, so it can never drift — the day the first rule is signed, the guard fails until the site is updated in the same change.
- [x] 6. `docs/legal-basis/README.md`: added "The signing workflow (for a reviewing attorney)" — the six-step loop from picking the next queued rule through verifying its authorities, assigning verdict + tier, writing the ledger entry (author ≠ reviewer), and surfacing the tier inline (machine-mirror-guarded). Links the queue (task 2) as the entry point.
- [x] 7. Full gate green (typecheck, lint, format:check, 3,979 tests, build; report result_hash verified byte-identical through the real CLI).

## Deviations

- **Task 1 was already shipped** as spec-v5 Step 75 (the ledger schema, machine
  mirror, `tierForRule`/`ledgerCoverage`, and `Rule.tier`/`Finding.tier`
  plumbing all predate this change), so this change need not re-do it — noted
  here for the audit trail. The remaining rails (queue → report badge → scope
  block → site count → workflow doc) build on that foundation.
- **Task 2 ranks the UNREVIEWED catalog** (signed rules are excluded, so the
  queue shrinks as attorneys sign) and scores `severity × (1 + firing)`. The
  `1 +` keeps severity the primary key while the ground-truth corpus is empty
  (firing is uniformly 0 today) — the queue is severity-then-id ordered and the
  header says so honestly; firing refines the order automatically once real
  annotated documents land, with no code change. Build-and-CI-only, never
  imported by `src/`.

## Added 2026-12-12

- [x] Draft helper (proposal: "a CLI helper to draft entries", which no task
      covered and nothing built): `npm run draft:legal -- <RULE-ID>`
      (`tools/legal-basis/draft.ts`) prints an entry with the claim and cited DKB
      nodes filled in and the sign-off blank, so it never validates unsigned.
- [x] **Decided 2026-12-13 (owner): accept the rule's own citation id.** An
      authority's `dkb_node` may be a DKB node or one of the signed rule's own
      `dkb_citations` — never another rule's, so one sign-off cannot borrow
      another rule's source (`danglingAuthorities` in
      `tools/accuracy/legal-basis.ts`; a test signs a v5 rule against its own
      id and against a v4 rule's). Measured: 32 rules cite DKB nodes, 1,817
      cite their own ids, 96 cite nothing (signable only against a DKB node);
      the 22 cross-document rules cite nothing. Building it found a second
      gate: the ledger test's "real rule" list was launch + v3 + v4 only, so a
      signed v5/v6/v7 rule (817) would have been refused; it now reads every
      wave. The draft helper's note says the own id is accepted and asks the
      reviewer to write the authority's text, which the rule does not carry.
