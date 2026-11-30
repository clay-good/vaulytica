# fix-topic-satisfied-columns

## Why

Six rules report "checked, clean" on documents they exist to flag.

| Rule | Asks for | What goes wrong today |
| --- | --- | --- |
| MNA-126 | MFN disclosure duty | "Most favored nation" opens the gate and passes the check, so it can never fire |
| GOV-115 | Recusals | "Conflict of interest" passes it |
| IPL-108 | Intent-to-use restriction | "Intent-to-use" passes it |
| IPL-118 | § 262 default addressed | "Jointly own" passes it |
| EQT-102 | ISO limits | "Incentive stock option" passes it |
| PLDG-011 | Rule 8(b)(5) wording | The gate reads "lack" but not "lacks" or "lacking" |

In the first five, `when` establishes the topic and `pat` accepts the topic again. Any one pattern
satisfies a column, so naming the subject counts as covering it.

A probe found 96 gated columns and could read 68. Two are fully satisfied by their triggers
(COMM-205, MNA-126) and 23 are partly satisfied. Those 23 are candidates, not 23 defects: in
COMM-010 the trigger is also the term sought. The other 28 were not measured.

## What Changes

- The five topic-satisfied columns ask only for the substance. Their gates do not change, except
  that MNA-126 also reads "most-favored-nation" and "favoured".
- Substance patterns must not match ordinary boilerplate: a consent-to-assign clause, a vesting
  schedule, a share reserve or an "Abstentions: none" line. The deficient test documents carry it.
- Requiring both existing patterns is rejected. `side-letter.txt` says the Company will "promptly
  notify Kestrel and, at Kestrel's election, extend the same right". That is compliant, but
  MNA-126's second pattern does not read it. The substance pattern is widened first.
- IPL-118 stops accepting a bare `262`, which matches inside unrelated numbers.
- PLDG-011 reads "lack", "lacks", "lacking" and "without" in its gate and first pattern.
- Each repair is tested in both directions: a compliant clause is quiet, a bare mention fires.
- Thirteen other silent rules already fire on the defect they describe. They get fixtures only.

## Impact

- `KNOWN_SILENT`: 26 → 7.
- Findings can change for documents in these six families. On the 363 specimens none did: 1,600
  primary and 2,051 secondary findings are identical before and after, with the secondary scan on.
- **Every document's `result_hash` changes.** The execution log is hashed and records the version
  of every rule, including skipped ones, so six version bumps reach all 363 specimens. A report
  saved by an earlier build will not match a new run. Apart from run timings, the six versions and
  `result_hash` are the only differences.
- One golden file moves: `tests/golden/artifact-digests.json`. The other 820 golden tests pass
  unchanged, so they do not cover this hash change.
- The specimens are mostly well drafted, so they test for false accusations. The deficient cases
  are hand-written. Neither measures accuracy on real contracts.

## Not in scope

- RE-141, EMP-151, EST-423, BNK-113 and COMM-204 stay on the ledger. Their substance patterns
  overlap their triggers. RE-141 fires on "built in 1962", but a fixture for that would hide that a
  bare mention of lead paint passes.
- COMM-205 stays on the ledger. Word matching cannot judge conspicuousness, and its own
  explanation says the FAA does not require it of the clause. Firing on a missing class waiver
  would report a defect the cited law does not support. Redesign or retire it separately.
- CHOICE-002 stays on the ledger. It needs a value its extractor is not known to produce.
