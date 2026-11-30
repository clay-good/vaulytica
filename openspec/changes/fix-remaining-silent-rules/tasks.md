# Tasks

- [x] 1. Test whether CHOICE-002 can be reached before retiring it. *(The length test cannot pass on
      a placeholder, but the gap it was meant to cover is real.)*
- [x] 2. Read the specimens' compliant wording for the other five rules.
- [x] 3. Add two-direction tests and confirm they fail. *(14 red: 13 missed defects and one false
      accusation. A curly-apostrophe case was added after the EST-423 repair and failed first.)*
- [x] 4. Repair the six rules, bump their versions, add the ordinary defects to
      `defects-topic-only.txt` and cut `KNOWN_SILENT` to COMM-205.
- [x] 5. Compare all 363 specimens with the previous commit.
- [x] 6. Regenerate the goldens and compare them as parsed JSON. *(Many are one line, so a line diff
      cannot show what changed.)*
- [x] 7. Update the docs.
