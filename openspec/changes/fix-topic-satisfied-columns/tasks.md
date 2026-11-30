# Tasks

- [x] 1. Measure the class: which gated columns are satisfied by their own trigger wording.
- [x] 2. Find the specimens the product routes to each candidate. *(Filename matching gave five
      false zeros; filtering on execution-log membership matched every document, because the log
      names skipped rules too. `playbook_id` is the correct filter.)*
- [x] 3. Run the remaining silent rules, unchanged, on the defect each describes. *(14 fire,
      including RE-141. PLDG-011 does not read "lacks".)*
- [x] 4. Add two-direction tests for the six rules and confirm they fail on the shipped rules.
      *(13 red, all deficient documents. Each carries boilerplate, which caught an MNA-126 pattern
      that read a later notices clause as disclosure.)*
- [x] 5. Repair the six rules and bump their versions. *(The first EQT-102 repair rejected
      "$100,000," before any comma and put a false critical finding on `option-grant.txt`. Only the
      secondary scan showed it, and that scan is off by default in `runIngested`. Its wording is
      now a test.)*
- [x] 6. Add fixtures for the 13 rules that fire as shipped; cut `KNOWN_SILENT` to 7 and correct
      its explanation. *(CHOICE-007 reads top-level headings only, and ingest nests later headings
      under the first, so it has its own document. Reading nested headings was rejected: many
      services agreements have an "Independent Contractor" section, which PERS-003 would misread.)*
- [x] 7. Compare all 363 specimens with the previous commit, then regenerate the one golden file
      that moved.
- [x] 8. Update the docs.
