# fix-remaining-silent-rules

## Why

`fix-topic-satisfied-columns` left seven rules on the known-silent ledger. Six are repaired here.

| Rule | Asks for | What went wrong |
| --- | --- | --- |
| BNK-113 | Assignment of life insurance | "Sole owner" or "life insurance" passed it |
| COMM-204 | The user's content license | "Submissions" passed it, and so did a license the site grants the user |
| EMP-151 | Right to learn a report's nature and scope | Naming the report passed it |
| EST-423 | How survivor benefits are treated | "Former spouse" passed it |
| RE-141 | Lead-paint disclosure | "1978", "lead-based paint" or any "disclosure" passed it |
| CHOICE-002 | A governing law that names a place | It required a value under three characters |

CHOICE-002 looked ready to retire: its tests only asserted silence, and none of the 235
governing-law entries in the committed documents is that short. But the extractor records
"applicable jurisdiction", "State of X" and "TBD" as values. That keeps CHOICE-001 quiet, so
neither rule reported them.

EST-423 also made a false accusation. It reported the term missing when an order said the payee
"shall not be treated as the surviving spouse", although its advice is to state whether they are.

## What Changes

- The five columns ask for the substance. CHOICE-002 checks whether the value names a place.
- COMM-204 opens on permission to post, not on any "upload". "Do not upload malicious code" does
  not show that a site takes user content.
- RE-141 accepts a statement that the home was not built before 1978. That phrase opens the gate,
  and only the bare "1978" used to keep the rule quiet.
- BNK-113 accepts a statement that life insurance is not required or is waived. Its gate is
  unchanged.

## Impact

- `KNOWN_SILENT`: 7 → 1.
- Findings are identical on all 363 specimens, with the secondary scan on: 1,600 primary and 2,051
  secondary. Results differ only in run timings, the six rule versions and `result_hash`.
- **Every document's `result_hash` changes again**, because the hashed log records rule versions.
- 370 golden files move. In 369, only CHOICE-002's version and the hashes change. The other is the
  digest file, which stores only hashes.
- The deficient cases are hand-written. They do not measure accuracy on real contracts.

## Not in scope

- COMM-205 is the last entry. Word matching cannot judge conspicuousness, and the rule's own text
  says the FAA does not require it of the clause. Retiring it changes catalog counts and generated
  files, so it needs its own change.
