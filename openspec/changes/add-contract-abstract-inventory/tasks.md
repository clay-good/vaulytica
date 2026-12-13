# Tasks

- [x] 1. Field census: for each proposed column, measure over the 363 specimens how often the extractor fills it today and read a sample; drop or defer a column under 20% reach unless its blanks are honest silence (assignment, change of control).
- [x] 2. Assignment / change-of-control classifier: locate the clause with the existing clause locator; classify by bounded markers (consent, unreasonably withheld, freely, affiliate, merger / sale of substantially all assets); fixture reach test; no finding, projection only.
- [x] 3. `src/report/abstract.ts`: projection with provenance, coverage line, `inventory_hash`; CSV writer through the shared formula-guarded writer; first-line disclaimer from `disclaimers.ts`.
- [x] 4. Formats `abstract-json`, `abstract-csv`, `inventory-csv`, `inventory-json` in `artifacts.ts`; `--help` lists them; `export-reach.test.ts` extended.
- [x] 5. Browser: single-document export buttons; bundle view "Download inventory"; byte parity with the CLI.
- [x] 6. MCP: `export_report` formats; `abstract_document` tool with the same caps and `excerpts` semantics as `analyze_document`.
- [x] 7. Determinism: report-reproducibility test renders the inventory twice; two-"today" metamorphic test confirms nothing relative to the clock enters it.
- [x] 8. Docs: `reference.md` exports table, README exports sentence, `ci-integration.md` inventory example.
- [x] 9. Full gate green.

## Progress — 9.956.0 (slice A)

Built: `src/report/abstract.ts` (projection, coverage, `inventory_hash` over rows with folder-relative paths); `abstract-json`, `abstract-csv`, `inventory-csv`, `inventory-json` in the CLI and the Action; docs; an integration test for projection, provenance, the formula guard, input order and the clock.

Census over the 363 specimens (task 1): parties 342, governing law 222, effective date 202, forum 159, liability cap 103, renewal 23 (honest silence: only auto-renewing documents). Measured and dropped: `term_end`, 4 of 363 resolved by the critical-dates register.

Decided against the proposal, with reasons:

- The statement is in the CSV's SECOND line, the first cell of the coverage row. The CLI's stream contract requires a machine CSV's first line to be its header (`cli-stream-contract.test.ts`), and a spreadsheet reads it that way. The JSON carries it as `statement`.
- Provenance falls back to the paragraph's own clause number (`§ 12.1`) where the document has no section headings, which is every pasted document; the renewal cell has none on such a document, because a finding carries no paragraph id.

Not yet built: the `indemnity_cap`, `notice_addresses`, `signatories` and `page_count` columns, task 5 (browser). _(Task 5 shipped in 9.972.0, below; `page_count` on 2026-12-13, below.)_

## Progress — 9.957.0

Task 2, built differently from the proposal: the `assignment` cell QUOTES the sentence that restricts assigning the instrument (else the one that mentions it) instead of labelling it. A prototype classifier was measured first and misread exactly the cases a diligence table must get right: "Neither party may assign … without the other's prior written consent, except to a successor" as freely assignable, and a one-sided "Buyer may assign to an affiliate" as the rule. A wrong label is a confident wrong fact; the sentence is the fact. `change_of_control` is `mentioned` when that sentence names one. Reach over the 363 specimens: assignment 63 (57 the restricting rule), change of control 8.

## Progress — 9.958.0

Task 6: the MCP server's `abstract_document` tool (read-only; same input rules as `analyze_document`, which now share one helper; `excerpts: false` withholds the quoted assignment sentence), and `abstract-json` / `abstract-csv` in `export_report`.

## Progress — 9.972.0

Task 5. A document's page offers **Key terms (CSV)** and **(JSON)** under Download → Other formats; a folder's offers **Contract inventory (.csv)** as its third up-front download, the JSON under Other formats. The tab had built every abstract with `title: ""`, so the row's title was blank; `title` is now optional in `buildDocumentAbstract` and defaults to the routing title, so the CLI and the tab compute it in one place. `abstract-cross-surface-parity.test.ts` runs the tab's pipeline and `analyze --out` on the same bytes and compares the four files as strings.

One difference, kept: the tab drops a file of an unsupported type before planning, so its `not analyzed` rows hold only what it rejected after reading. The documents' rows are identical.

## Progress — 2026-12-13

`page_count`, after `word_count`: the ingest's own count, so a PDF has one and Word and pasted text are blank (they have no fixed pages; a number there would be a guess). All four surfaces pass it: the CLI's `abstractOf`, the tab's single-document and folder builds, and MCP's `abstract_document`. `signatories`, before `word_count`: "4 signed" or "1 signed, 2 blank". A count of signature LINES, not a list of people: each `/s/` signature (side-by-side columns and labelled forms included), each blank `By: ____` / `Signature: ____`, and each bare rule whose caption is a signer's printed name or says Signature, Witness or Notary Public. Not counted: "Approved by:", a "By: X GP, its general partner" line (the person below signs for it), and a rule over "Date" or "Printed name". Over the 363 specimens: 297 filled; the 29 the rule-line reading adds were read by hand (notary blocks, grantors over their names, witnesses, roommates under "Signed:"). `indemnity_cap` (+ `indemnity_cap_section`), after `change_of_control`: QUOTED, like `assignment`. The existing dollar reader (`firstIndemnityCap`, CROSS-AMOUNT) fills 1 of 363 specimens; the documents that address an indemnity cap write "limited to the net proceeds", "capped at the Purchase Price", or carve indemnities OUT of the liability cap ("These limits do not apply to … indemnity obligations"), which is the answer a diligence table needs. The sentence must name the indemnity itself (a liability cap under an indemnification heading is not one); "including, but not limited to" and a definition that lists indemnities among what a defined amount caps are not caps. 18 of 363 filled, each read by hand. MCP's `excerpts: false` withholds it as it withholds `assignment`.

`notice_addresses`: ~~measured and deferred~~ **built 2026-12-13 as a QUOTED cell** (below); the measurement that deferred a COUNT stands. No specimen writes an "If to X:" notice block; 36 send notices "to the addresses stated beneath the signatures", and none of those 36 states an address there. A count of street lines (39 specimens) would count a lease's premises and a deed's property as notice addresses — a wrong number in the one table a diligence trusts. Two follow-ups this measurement surfaced: (1) a notices clause that points at addresses the document never states is a drafting defect no rule flags (36 specimens; adding a finding to that many is a product decision); (2) the `assignment` reader recognizes "this/the … Agreement" instruments only, so "Seller shall not assign an Order" (po-terms) reads blank. _(Fixed: it reads an Order, a Subcontract, a letter and "its rights or obligations under this Agreement"; "an" introduces only an order, so "assign an Assigned Contract" stays blank. 63 → 67 specimens, each of the 4 read by hand.)_

## Progress — 2026-12-13 (notice_addresses)

`notice_addresses` (+ `_section`), QUOTED like `assignment` and `indemnity_cap`: the sentence that says where notices go. A count was deferred because the documents that say where notices go mostly POINT elsewhere ("to the addresses stated beneath the signatures", "on Schedule B", "in the preamble"), and whether an address is actually there is a reading a person makes; the quote puts that pointer in front of them. A notice must be SENT ("to/at the … address(es)", "addressed to"); not read: "without notice" (rent), a notice the document is named for ("this Preliminary Notice"), and notice of an event to strangers ("notice of the dissolution to all persons"). 75 of 363 filled, every one read by hand; the three exclusions each removed one wrong cell and nothing else. MCP's `excerpts: false` withholds it, through one list of the quoted cells.

Every column the proposal names is now built. ~~Still open, as a PRODUCT decision for the owner: whether a notices clause that points at addresses the document never states (36 specimens) draws a finding.~~ **Decided 2026-12-13 (owner): flag it.** Built as STRUCT-020 (a launch structural rule, internal consistency only). 29 specimens fire, not 36: the first count included clauses whose "above" region does state an address. Every finding was read by hand.
