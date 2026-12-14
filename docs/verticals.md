# Vertical Packs

A **vertical** is one document family Vaulytica knows how to review — a
litigation filing, a data-processing agreement, a will. Every mechanism a new
vertical needs already exists; this document writes down the contract each pack
must honor so an expansion cannot fall through a gap. The machine-checkable half
lives in [`src/verticals/registry.ts`](../src/verticals/registry.ts) and is
enforced by [`src/verticals/registry.test.ts`](../src/verticals/registry.test.ts).

## What a vertical pack is

A pack is five things, each with a single home:

| Part                             | Where it lives                                                                |
| -------------------------------- | ----------------------------------------------------------------------------- |
| **Classifier family**            | a feature entry in `dkb/v4/sub-domain-features.json` (or a v2 playbook match) |
| **Playbook(s)/profile(s)**       | one or more JSON files under `src/playbooks/`                                 |
| **A gated rule pack**            | rules whose every member declares a gate (see below)                          |
| **A reserved rule-ID namespace** | one prefix, listed in the table below                                         |
| **A scope-of-review statement**  | an entry in `SCOPE_OF_REVIEW`, rendered on every report the pack ran on       |

## The gate: every non-launch rule is gated to its family

The v1/v2 launch rules (`LAUNCH_RULES`) are the general contract-lint set; they
always run. **Every rule outside that set must declare exactly one gate** so it
never fires on a document type it was not written for:

- **`applies_to_playbooks`** — a non-empty list of playbook ids. The rule runs
  only when one of them is the active playbook. This is how the DPA and BAA
  packs are gated today.
- **A registered assertion gate (`assertion_gate`)** — the rule runs only when
  the user asserts a named flag/toggle (e.g. a deadline-computation profile or
  `--estate-checks`). The gate name must appear in `REGISTERED_ASSERTION_GATES`.
  Used by packs that deepen an already-shipped playbook or attach to opt-in
  machinery, where a playbook gate does not fit.

A guard test fails the suite naming any non-launch rule that declares neither
gate, or an assertion gate that is not registered.

### Assertion-gate registry

| Assertion       | Pack                                       | Status                                                                                                                                                                                    |
| --------------- | ------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `estate-checks` | estate deepening (EST-1xx/2xx/3xx)         | Shipped — gated because the will/trust playbooks already ship, so playbook gating alone would change existing hashes. Runs only under `--estate-checks` (or `--state`, which implies it). |
| `sec-exhibit`   | SEC exhibit redaction legend (HANDOFF-008) | Shipped — a document no SEC-exhibit type matched is checked only under `--sec-exhibit`, which implies `--delivery`.                                                                       |
| `readability`   | readability statutes (READ-001/002/003)    | Shipped — nothing in a document says where it was filed, so the standard applies only under `--readability <id>`.                                                                         |

### Shipped packs

**filing-format lint (`FILE`)** — litigation-filing compliance for appellate
briefs, trial motions, and petitions. Gated by `applies_to_playbooks`, and
dormant unless a court profile is selected (`--court <id>`); the FILE rules join
the rule set only then, so a document analyzed without a profile has an
unchanged hash. Court profiles are versioned, cited data
(`src/filing/profiles/*.json`): FRAP default, a 9th Circuit override, and a
California example. The type-volume rule reports a violation only when the
post-exclusion word count exceeds the limit and always states the filer's
word-processor count governs; the page-limit rule runs only for PDFs; presence
checks report each required block as found or not detected and never certify the
filing compliant. Not reviewed: typeface, margins, and substance (see the pack's
scope-of-review statement).

**authority-citation lint (`CITE`)** — deterministic citation hygiene for the
same filing briefs, active whenever a filing playbook matches (no `--court`
needed): CITE-001 malformed citation (unknown reporter / missing page, checked
against The Indigo Book 2.0 reporter table — never "Bluebook"), CITE-002
orphaned `id.`, CITE-003 dangling `supra`/short form, CITE-004
table-of-authorities reconciliation (by authority, both directions, FRAP
28(a)(3)), CITE-005 inconsistent short forms. It checks format and internal
consistency only — never whether a cited authority exists, is quoted
accurately, or is still good law (a database check the no-server posture
excludes), which is the honest complement to the certification receipt.

**privacy-notice content (`PNOT`)** — presence checks for the content items a
privacy regime enumerates, over the `privacy-notice-us` / `privacy-notice-gdpr`
playbooks. Dormant unless a regime is asserted (`--regime ccpa,gdpr`): the PNOT
rules join the rule set only then, so a notice analyzed with no regime has an
unchanged hash. Built on the v3 `_regulated-rule.ts` presence-rule factory, one
rule per enumerated item (CCPA/CPRA per Cal. Civ. Code § 1798.130 + 11 CCR
§ 7011; GDPR Articles 13 and 14; the Colorado, Virginia, Texas and Oregon
statutory notice lists, with Texas's mandated notice text matched word for
word), each citing its statutory item. The report
carries a per-regime coverage table (found / not detected) and stamps the
asserted regimes into the run. Presence-only: it never states a notice is
adequate, accurate, or compliant, and which law applies is the attorney's
assertion.

## Namespace reservation

Every finding id is `PREFIX-NNN`. Each prefix has one owner, so ids stay
collision-free across packs. `NAMESPACE_OWNERS` is the source of truth; the
guard test asserts no prefix is claimed twice and that every shipped non-launch
rule uses a registered prefix.

| Prefix                                                                  | Owner                                                                                                                                                                                                                                                |
| ----------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| STRUCT, FIN, TEMP, OBLI, RISK, CHOICE, TERM, IPDATA, PERS, DARK         | launch contract-lint                                                                                                                                                                                                                                 |
| BAA                                                                     | HIPAA business associate                                                                                                                                                                                                                             |
| DPA                                                                     | GDPR data processing                                                                                                                                                                                                                                 |
| USDPA                                                                   | US state data processing                                                                                                                                                                                                                             |
| TRANSFER                                                                | cross-border transfer                                                                                                                                                                                                                                |
| ADDENDA                                                                 | addenda                                                                                                                                                                                                                                              |
| MSA, NDA                                                                | deep MSA / NDA packs                                                                                                                                                                                                                                 |
| BNK, CON, EMP, EQT, EST, GOV, HC, INS, IPL, MNA, POL, PRV, RE, REG, SET | v4 sub-domain families (EST also owns the assertion-gated EST-1xx/2xx/3xx estate-check rules). The same prefixes carry the v5 US-catalog wave in a disjoint range — `-101` and above, and `EST-401` and above (see [`spec-v45.md`](spec-v45.md) §4). |
| FILE                                                                    | filing-format lint (appellate-brief / trial-motion / petition)                                                                                                                                                                                       |
| CITE                                                                    | authority-citation lint (same filing playbooks)                                                                                                                                                                                                      |
| DDL                                                                     | deadline computation (register resolution; no rule pack yet)                                                                                                                                                                                         |
| PROD                                                                    | production QA (Bates + privilege-log reconciliation, CLI)                                                                                                                                                                                            |
| PNOT                                                                    | privacy notice (CCPA + GDPR Art. 13/14 + CO/VA/TX/OR, incl. the TX § 541.102(b)–(c) exact-wording checks)                                                                                                                                            |
| ENG                                                                     | law-practice engagement and fee agreements (ABA Model Rules) — [`spec-v46.md`](spec-v46.md)                                                                                                                                                          |
| DISC                                                                    | discovery instruments (FRCP 26/30/33/34/36 + FRE 502(d)) — [`spec-v46.md`](spec-v46.md)                                                                                                                                                              |
| PLDG                                                                    | pleadings (FRCP 8/9/10/11/12/38) — [`spec-v46.md`](spec-v46.md)                                                                                                                                                                                      |
| DUA                                                                     | HIPAA limited-data-set data use agreement (45 C.F.R. § 164.514(e)(4)(ii)) — [`spec-v49.md`](spec-v49.md)                                                                                                                                             |
| SDA                                                                     | software development agreement (17 U.S.C. § 101 for ownership; practice for the rest) — [`spec-v49.md`](spec-v49.md)                                                                                                                                 |
| MCA                                                                     | merchant cash advance (practice; Texas Finance Code ch. 398 through the governing-law overlay) — [`spec-v49.md`](spec-v49.md)                                                                                                                        |
| SOL                                                                     | residential solar lease or power purchase agreement (16 C.F.R. § 429.1 at `info`, conditioned on a door-to-door sale; practice for the rest) — [`spec-v49.md`](spec-v49.md)                                                                          |
| TRA                                                                     | training repayment agreement (practice; Cal. Bus. & Prof. Code § 16608 through the governing-law overlay) — [`spec-v49.md`](spec-v49.md)                                                                                                             |
| BUY                                                                     | buyer representation agreement (2024 NAR settlement practice, cited as an industry settlement and not as law; Tex. Occ. Code § 1101.563 through the governing-law overlay) — [`spec-v49.md`](spec-v49.md)                                            |
| ADV                                                                     | startup advisor agreement (practice; Treas. Reg. § 1.409A-1(b)(5)(i)(A) for an option's exercise price) — [`spec-v49.md`](spec-v49.md)                                                                                                               |
| GEN                                                                     | three presence notes for a document no type matched (confession of judgment, wage-deduction authorization, acceleration) — `info`, gated to `generic-fallback` — [`spec-v50.md`](spec-v50.md) §11                                                    |
| MOU                                                                     | memorandum of understanding — customary practice only, never above a warning — [`spec-v49.md`](spec-v49.md) §4                                                                                                                                       |
| SUP, BSA, OBS, PPA                                                      | software support and maintenance, buy-sell, board observer, commercial power purchase — customary practice only, never above a warning — [`spec-v49.md`](spec-v49.md) §4                                                                             |
| SDP                                                                     | student data privacy agreement (34 C.F.R. § 99.31(a)(1)(i)(B) conditions, cited as conditions and not as required clauses; Cal. Educ. Code § 49073.1 through the governing-law overlay) — [`spec-v49.md`](spec-v49.md) §4                            |
| VEH                                                                     | used vehicle purchase agreement (16 C.F.R. § 455.3(b) at `info`, conditioned on the seller being a dealer; practice for the rest) — [`spec-v49.md`](spec-v49.md) §4                                                                                  |
| MSO                                                                     | management services agreement for a medical or dental practice (practice; Cal. Health & Safety Code § 1191 and Oregon S.B. 951 through the governing-law overlay) — [`spec-v49.md`](spec-v49.md) §4                                                  |
| SLA, PILOT, ROOM                                                        | service level agreement, pilot agreement, roommate agreement — customary practice only, never above a warning — [`spec-v49.md`](spec-v49.md)                                                                                                         |

The estate pack deepens the already-owned **EST** prefix rather than reserving a
new one.

### The v6 law-practice packs carry two extra caveats

`ENG`, `DISC`, and `PLDG` are the first packs that read a document the **lawyer**
signs, and their governing text mostly does not bind. Both caveats are rendered
into the citation itself, so they travel with the finding onto every report
surface rather than living in a footnote:

- **The ABA Model Rules bind nobody.** Every state adopts its own version, and
  several differ materially on the points `ENG` checks. Every Model Rule citation
  reads "(model text; each state adopts its own version)". A finding says a term
  the Model Rules contemplate was not found — never that the lawyer's
  jurisdiction requires it.
- **Local rules and standing orders outrank the national rule.** Discovery
  response formats, privilege-log contents, deposition practice, caption format,
  and jury-demand placement are routinely modified by local rule or by the
  assigned judge. Every `DISC` and `PLDG` scope statement lists that under
  _not reviewed for_.

A guard test asserts no rule name in the wave contains a professional-duty
conclusion word.

## Honesty posture every pack inherits

- **Presence-only.** A pack reports what it _found_, never what it _did not
  find_ as a clean bill of health (`src/delivery/types.ts`). A pack that runs
  and finds nothing renders its scope statement and reports "no findings from
  the checks listed" — never "compliant" or "clean."
- **Scope of review, always rendered.** Each pack declares what it checked and
  what it did not (`reviewed_for` / `not_reviewed_for`). That statement appears
  on every report surface the pack ran on (DOCX, HTML, JSON, Markdown, and the
  tab).
- **Tiers stay attorney-gated.** A legal-confidence tier appears on a finding
  only after a credentialed attorney signs the rule's legal-basis ledger entry.
  A pack never mints its own tier.
- **Unmatched is reported as unmatched.** When classification falls to the
  generic fallback, the run carries a `classification_notice` stating that no
  known family matched and contract-lint rules were applied anyway. The notice
  is inside the hashed run, so a generic-fallback receipt is distinguishable
  forever.

## Adding a pack cannot change existing hashes

Activating a pack narrows the candidate rules through `selectActiveRules`: a
rule whose playbook gate excludes the active playbook, or whose assertion gate
is not asserted, is selected _out_ before the engine runs. A property test
proves that registering a synthetic pack leaves every launch golden's
`result_hash` byte-identical when the active playbook is outside the pack's gate
— and, for assertion-gated rules, whenever the assertion is not made. See
[`src/verticals/registry.test.ts`](../src/verticals/registry.test.ts).
