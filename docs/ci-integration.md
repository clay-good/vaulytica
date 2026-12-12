# CI integration — the linter in your pipeline

Vaulytica is "a linter for legal documents," and a linter belongs in the
pipeline. The same deterministic, no-AI, no-server engine the browser runs is
available headless — as a **GitHub Action**, as the **`vaulytica` CLI**, or as a
plain `node` invocation. The Deterministic Knowledge Base ships _with_ the tool,
so a CI run opens **no socket**: nothing leaves the runner, exactly as nothing
leaves the browser tab.

Three ways to wire it in, lightest first.

## 1. GitHub Action (`action.yml`)

Drop this into a workflow to analyze the contracts in a repository on every push
or pull request, and upload the findings to the **code-scanning** dashboard as
SARIF — so a problem in a contract annotates the diff the same way a problem in
code does.

```yaml
# .github/workflows/contract-review.yml
name: Contract review
on: [pull_request]

permissions:
  contents: read
  security-events: write # required to upload SARIF

jobs:
  vaulytica:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6

      - name: Lint contracts
        uses: clay-good/vaulytica@v9 # pin a tag/SHA in production
        with:
          command: analyze
          files: contracts/ # a path, dir, or *.docx glob
          format: sarif
          out: vaulytica-out # one .sarif.json per document
          fail-on: critical # exit non-zero on any critical finding

      - name: Upload SARIF
        if: always() # upload even when the lint step failed
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: vaulytica-out
```

### Gate a redline on a pull request

`command: compare` version-compares two documents and emits the clause-level
redline; with `fail-on` it fails the check when the revision **introduced** new
exposure — "this redline added a critical finding."

```yaml
- name: Compare the negotiated redline against the template
  uses: clay-good/vaulytica@v9
  with:
    command: compare
    base: templates/msa.docx
    revised: deal/acme-msa.docx
    format: markdown # a human-readable redline in the step log
    fail-on: critical # fail if the counterparty's edits added a critical
```

A counterparty that sends back **one** Word file with tracked changes has sent
both drafts. `redline` compares the draft with every change rejected (as it
stood) against the draft with every change accepted (what they want). The gate
then fails on what their markup introduced, and each finding names who made
the change it quotes:

```yaml
- name: Gate the counterparty's markup
  uses: clay-good/vaulytica@v9
  with:
    command: compare
    redline: deal/acme-msa-their-markup.docx
    format: markdown
    fail-on: warning # fail if their tracked changes added a warning or worse
```

When the signing is done, the question changes: is the copy that came back the
document you approved? `executed-set` pairs each final with its signed copy by
the document's own title and sets execution's own fills aside — signature
lines, dates written into blanks, execution legends — so what remains is a
changed figure or a clause nobody told you about:

```yaml
- name: Check the closing set against the finals
  uses: clay-good/vaulytica@v9
  with:
    command: compare
    executed-set: "true"
    base: closing/finals # the drafts you approved
    revised: closing/signed # what came back
    format: markdown
    fail-on-nonconformity: "true" # fail if a signed copy differs outside the allowance
```

And across rounds of one negotiation, `baseline` answers the question a pull
request asks — did this round give ground? It scores the new drafts against the
previous round's and fails on a position that moved against you:

```yaml
- name: Did round 3 concede anything?
  uses: clay-good/vaulytica@v9
  with:
    files: rounds/3
    playbook-file: .vaulytica/team-playbook.json
    baseline: rounds/2
    fail-on-coherence-regression: "true"
```

### Action inputs

| Input                          | For     | Meaning                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| ------------------------------ | ------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------- |
| `command`                      | both    | `analyze` (default) or `compare`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `files`                        | analyze | path / single-segment glob / directory of `.pdf` `.docx` `.txt` `.md`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `redline`                      | compare | one Word redline in place of `base` and `revised`: its all-rejected reading against its all-accepted one. A file with no tracked changes is refused                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `base`, `revised`              | compare | the two documents to diff                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `format`                       | both    | analyze: `json,sarif,html,md,csv,docx,docx-comments,bundle-json,bundle-docx,bundle-zip,checklist-md,checklist-csv,dates-md,dates-ics,obligations-csv,deadlines-ics,posture-md,posture-csv,posture-sheet,definitions-csv,brief-json,triage-md,triage-json,abstract-json,abstract-csv,inventory-csv,inventory-json` (default `sarif`) · compare: `json\                                                                                                                                                                                                                                                                                                                                               | markdown\|docx` |
| `fail-on`                      | both    | `critical\|warning\|info` — non-zero exit when a finding (analyze) / _introduced_ finding (compare) is at or above it. Empty = never fail; any **other** value is a usage error (exit 1), so a typo fails the job loudly instead of silently disabling the gate                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `playbook`                     | both    | force a specific playbook id instead of auto-matching                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `out`                          | analyze | directory for one output file per document per format                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `summary`                      | both    | `true` (default) writes a **GitHub job summary** with the run's per-document counts, its honesty caveats and the gate result. The tool's human output goes to stderr whenever a machine format is selected — the Action's default — which lands in the raw step log, collapsed by default. This puts it on the run page. It is written on a **failing** gate too, and the exit code is unchanged. Its headline tells a **`2`** (a gate you asked for tripped) from a **`1`** (the run could not be completed as asked — including a run that produced a report for the inputs it could read while naming the ones it could not), because a reader acts on those differently. `false` writes nothing |
| `delivery`                     | analyze | `true` to run the pre-disclosure scan (`HANDOFF-001..005`) over the uploaded container                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `fail-on-delivery`             | analyze | `critical\|warning\|info` — non-zero exit when a **pre-disclosure** finding is at or above it. Implies `delivery`. `fail-on` does not gate on these                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `playbook-file`                | analyze | path to your team's custom playbook JSON in the repository                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `posture`                      | analyze | `true` to score the draft against that playbook's `negotiation_positions`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `fail-on-posture`              | analyze | `ideal\|acceptable\|below-acceptable` — non-zero exit when any dimension of **this** document sits at or below the rung. Implies `posture`; a not-stated dimension never trips it                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `fail-on-divergence`           | analyze | `true` to fail when a posture front diverges **across** the bundle. Implies `posture`; needs 2+ inputs                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `consistency`                  | analyze | `true` to read the inputs **as a bundle** and run the cross-document checks; `only` to report the bundle and nothing else (no per-document report, no `out` needed). A directory is not a bundle — assert it only when the documents belong to the same deal                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `fail-on-consistency`          | analyze | `critical\|warning\|info` — non-zero exit when a **cross-document** finding is at or above it. Implies `consistency`. Separate from `fail-on`, which scores each document alone                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `production-qa`                | analyze | `true` to run production QA over a document production **set** (a directory or `.zip` in `files`) instead of per-document analysis: Bates sequence + privilege-log reconciliation against the single `.csv` member, plus a pre-production handoff sweep                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `fail-on-production-gap`       | analyze | `true` — non-zero exit when production QA finds a **Bates sequence gap**. Implies `production-qa`. The flag exists for exactly this check; until 9.631.0 the Action could not switch it on                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `state`                        | both    | a two-letter state code (`ca`, `ny`, `tx`…). Switches on that state's overlay rules. **Asserted, never inferred** — nothing in a document says which state's law governs its form                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `regime`                       | both    | comma list of privacy regimes: `ccpa,gdpr,gdpr-13,gdpr-14,co,va,tx,or`. Which regimes reach a controller is a fact about the business, not about the text                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `readability`                  | both    | a readability standard id (`fl`, `me`, `mi`, `mn`, `nv`, `oh`, `or`, `mt`, `wv`, `nd`, `ne`, `dc`, `ok` — see [readability.md](readability.md)). Holds the document to that state's minimum Flesch reading ease and its table-of-contents requirement. Without it the score is reported and no finding fires                                                                                                                                                                                                                                                                                                                                                                                        |
| `estate-checks`                | both    | `true` to run the estate-formalities checks (execution requirements for wills and trusts) beside the ordinary rules                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `sec-exhibit`                  | analyze | `true` to add the SEC exhibit checks to the pre-disclosure scan: redaction markers with no first-page omission statement (17 C.F.R. § 229.601(b)(10)(iv)). Implies `delivery`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `court`                        | both    | a filing-format profile id (`frap-default`, `ca9-appellate`, `cal-rules-8.204`): the brief against that court's length, type and cover requirements                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `reply`                        | both    | `true` to read the brief as a **reply** rather than a principal brief, which the profiles hold to a shorter length. Requires `court`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `deadline-profile`             | analyze | a deadline-computation profile id (`frcp-6`, `cal-ccp-12`) for the dates the documents set                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `service-method`               | analyze | the method service was made by, which the profile adds days for. Requires `deadline-profile`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `critical-dates`               | analyze | `true` to compute the critical-dates register. The `dates-md`, `dates-ics` and `deadlines-ics` formats are empty without it                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `checklist`                    | analyze | `true` to compute the closing checklist, which `checklist-md` and `checklist-csv` print                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `definitions`                  | analyze | `true` to compute the defined-terms report, which `definitions-csv` prints                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `certificate`                  | analyze | `true` to write the verification certificate — the `.docx` recording what ran, against which authorities, and the hashes a later `verify` re-derives. Binary, so it requires `out`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `role`, `deal-value`           | analyze | which side the ladder speaks for, and the figure its positions scale against. Both require `playbook-file`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `as-text`                      | analyze | `true` to read every input as UTF-8 text whatever its extension, for a repository that keeps contracts under one this tool does not recognize                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `baseline`                     | analyze | the previous round's documents (path, glob or directory) to score this round against. Implies `posture`, so it requires `playbook-file`; excludes `baseline-coherence`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `baseline-coherence`           | analyze | a `coherence.json` from an earlier run as the baseline, instead of re-analyzing its documents. Implies `posture`; excludes `baseline`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `emit-coherence`               | analyze | a path to write this round's `coherence.json` to, for the next run's `baseline-coherence`. Implies `posture`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `fail-on-coherence-regression` | analyze | `true` — non-zero exit when a posture position moved against you since the baseline. Requires `baseline` or `baseline-coherence`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `emit-consistency`             | analyze | a path to write the cross-document consistency report to as JSON. Implies the bundle run                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `executed`                     | compare | `true` to read `base` as the final draft and `revised` as its **signed copy**: what differs once execution's own fills (signature lines, dates written into blanks, execution legends) are set aside, with a verdict                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `executed-set`                 | compare | `true` to read `base` and `revised` as two **folders** — the finals and the signed copies — pairing each by the document's own title. Unpaired files and tied titles are listed, never guessed. Conformity only: `fail-on`, `posture` and `fail-on-regression` do not apply                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `fail-on-nonconformity`        | compare | `true` — non-zero exit when a signed copy differs from its final outside the execution allowance, **or when its text is too incomplete to compare** (a scan whose text layer covers only some pages gets no verdict, not even "identical"). Requires `executed` or `executed-set`                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `confirm-pairing`              | compare | `true` to confirm that two documents of **different families** are meant to be compared. Without it a cross-family compare refuses rather than diffing two unrelated documents                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `fail-on-regression`           | compare | `true` — non-zero exit when a posture position moved against you between the two versions. Requires `playbook-file`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |

The Action is a **composite** action: it installs only the engine's runtime
dependencies in its own checkout (`npm ci --omit=dev` — `tsx` is a runtime dep,
so the TypeScript CLI runs with no build step; the dev-only `sharp` native build
and Playwright are skipped, while `esbuild`'s postinstall, which `tsx` needs,
still runs) and runs it against your checked-out files. The engine is the
_same_ engine the tab runs, proven byte-identical by the parity test — so a
number on a dashboard describes shipped behavior.

## 2. The `vaulytica` CLI

Vaulytica is not published to npm. The CLI runs from a clone:

```bash
git clone https://github.com/clay-good/vaulytica ~/vaulytica && cd ~/vaulytica && npm ci
```

The launcher is `bin/vaulytica.mjs`; call it by its path from any directory
(`node ~/vaulytica/bin/vaulytica.mjs …`). The examples below are run from the
clone. The four everyday commands are `analyze`, `compare`, `diff` and `verify`:

```bash
# analyze one file → SARIF on stdout
node bin/vaulytica.mjs analyze contract.docx --format sarif

# sweep a deal folder, write reports, fail CI on any critical
node bin/vaulytica.mjs analyze ./deal-room --format html,json,md --out ./out --fail-on critical

# version comparison + clause redline; fail if the revision introduced a critical
node bin/vaulytica.mjs compare base.docx revised.docx --fail-on critical

# the obligations ledger and the negotiation sheet, as files
node bin/vaulytica.mjs analyze msa.docx --playbook-file team.json --posture \\
  --format obligations-csv,posture-sheet --out ./out

# the closing checklist and the deadline calendar, as files
node bin/vaulytica.mjs analyze msa.docx --checklist --critical-dates \\
  --format checklist-md,dates-ics --out ./out

# after closing: every signed copy against its final, paired by title; fail on
# any difference outside the execution allowance, unpaired file or tie
node bin/vaulytica.mjs compare --executed-set ./closing/final ./closing/signed --fail-on-nonconformity

# diff two custom playbooks · re-derive a saved report's hash
node bin/vaulytica.mjs diff team-v1.json team-v2.json --exit-code
node bin/vaulytica.mjs verify report.json original.txt
```

Those four are not the whole surface: the dispatcher exposes **35** commands in
all — the four above plus `init`, `posture-review`, `compare-coherence`, and the 28
`coherence-*` reads of the document-free posture family (`coherence-trend`,
`coherence-arc`, `coherence-matrix`, …). `node bin/vaulytica.mjs --help` prints the
current list; the [reference's command table](reference.md#headless-api--cli)
documents each one's flags and exit codes.

### Configuration file

A repository can pin its settings once, in `vaulytica.config.json`, instead of
repeating them in the Action, the shell and the agent. `analyze`, `compare` and
the MCP server read the nearest one at or above the input (for `compare`, the
base draft), and stop at the repository
root (the first folder holding `.git`), so a stray file in a home folder never
reaches a project. Write an example with:

```bash
node bin/vaulytica.mjs init
```

```json
{
  "$schema": "https://raw.githubusercontent.com/clay-good/vaulytica/main/docs/config.schema.json",
  "fail_on": "critical",
  "formats": ["sarif"],
  "playbook_file": "legal/team-playbook.json",
  "document_types": { "vendors/**/dpa-*.docx": "dpa-controller-processor" },
  "related": ["deal-rooms/*"],
  "exclude": ["drafts/**"]
}
```

| Key                                                                                              | Stands for                                                                                                                   |
| ------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------- |
| `playbook`, `playbook_file`                                                                      | `--playbook`, `--playbook-file`                                                                                              |
| `document_types`                                                                                 | a document type per file, by glob; a typed `--playbook` names one type for every input and wins                              |
| `related`                                                                                        | folders (globs) whose documents are one deal: analyzing one of them runs the cross-document checks, as `--consistency` would |
| `exclude`                                                                                        | files (globs) never analyzed; the run says how many                                                                          |
| `fail_on`, `formats`, `out`                                                                      | `--fail-on`, `--format`, `--out`                                                                                             |
| `deadline_profile`, `service_method`, `court`, `regime`, `state`, `estate_checks`, `readability` | the flags of the same names                                                                                                  |
| `delivery`, `consistency`                                                                        | `--delivery`, `--consistency`                                                                                                |
| `extends`                                                                                        | one base file inside the same folder, one level deep; the file's own keys replace the base's                                 |

The rules, each because the alternative fails silently:

- **A typed flag always wins.** The file is a default, never an override.
- **An unknown key is an error** (exit 1, naming it), so `"fail-on"` for
  `"fail_on"` cannot quietly switch a gate off.
- **A run never applies a file silently.** Every run that read one prints
  `vaulytica: config <path> applied: … ; overridden by flags: …` on stderr, and
  the JSON and `brief-json` reports carry a `config` block with the same lists
  and the file's SHA-256. The path is relative to the input, never absolute.
- **A key a surface cannot use is named, not passed over.** The MCP server
  honours only the keys that shape what is analyzed (`document_types`,
  `playbook`, `playbook_file`, `related` and the asserted packs), so an exit
  gate like `fail_on` does nothing there. Those keys are listed as `ignored` — a
  separate list from `overridden`, which means a value was read and then
  replaced by an argument. Without it, a team that set a gate in the file could
  not tell it had been skipped: silence reads exactly like success. `compare`
  honours the type, the team playbook and the asserted packs (`court`,
  `regime`, `state`, `estate_checks`, `readability`), which it holds both
  drafts to; `fail_on` is named as ignored there, because `compare --fail-on`
  gates what a revision introduced, not every finding.
- **Paths and globs are relative to the file**, and `playbook_file` and
  `extends` are refused when they resolve outside its folder.
- **The file enters no hash.** The settings it selects reach `result_hash`
  exactly as the matching flags do, so a report produced under a file equals the
  one the equivalent flags produce, plus the `config` block.

The Action runs the same CLI in your workspace, so a file at the root of your
repository applies to it too; an Action input is a typed flag and wins. The MCP
server honours the keys that shape what is analyzed (`document_types`,
`playbook`, `playbook_file`, `related`, and the packs `court`, `regime`,
`state`, `estate_checks`, `readability`) for a `path` under an allowed folder,
never above it, and names the file in its result. `docs/config.schema.json` is
the schema, for editor autocomplete.

### Cross-document checks on a folder

`analyze --consistency` reads two or more inputs **as a bundle**. After the
per-document pass it runs the cross-document consistency engine — the same
CC-\* / CROSS-\* rules the browser has run on every multi-document drop since v3
— and prints one line per conflict naming the rule and the documents that
disagree:

```bash
node bin/vaulytica.mjs analyze ./deal-room --format json --out ./out \
  --emit-consistency ./out/consistency.json \
  --fail-on-consistency critical
```

```
Cross-document (2 documents)  2C 0W 1I
  CC-008  [critical]  Privacy notice promises no third-party disclosure; the DPA authorises sub-processors  (privacy-notice.txt ↔ dpa.txt)
```

For the pure question — _does this deal folder contradict itself?_ —
`--consistency-only` reports the bundle and nothing else: no per-document
report, and therefore no `--out`.

```bash
node bin/vaulytica.mjs analyze ./deal-room --consistency-only \\
  --emit-consistency ./consistency.json --fail-on-consistency critical
```

It is **assertion-gated**, because a directory is not a bundle: "these two
documents name different governing law" is a conflict only between documents
from the same deal, and pointed at sixty unrelated specimens the engine has
~1,300 such observations to make. Say `--consistency` when the inputs really do
belong together. (`--emit-consistency` and `--fail-on-consistency` imply it.)
The terminal prints the worst 20 findings and a count of the rest; the full run
goes to `--emit-consistency`.

With `--format html` the conflicts also reach the standalone report, as a
"Cross-document consistency" appendix mirroring the DOCX's — including the
"checked, found nothing" case, because that is a different statement from "never
checked". With `--format sarif` they reach **code scanning** too: each one is a
result on the document its first excerpt names — once per bundle, not once per
document — carrying a location for **every** contributing document, so the alert
says what the document was compared against. A SARIF rendered without
`--consistency` is byte-identical to one from before the flag existed.

The **gate is opt-in** as well. `--fail-on-consistency` is a
separate flag from `--fail-on` precisely so that turning cross-document checks on
cannot change the exit code of a job that was already passing —
`--fail-on` scores each document alone and keeps doing exactly that.
`--emit-consistency` writes the whole run, `result_hash` included, for archiving
or diffing.

### Gating your own ladder

```bash
node bin/vaulytica.mjs analyze redline.docx --playbook-file team.json --posture \\
  --fail-on-posture below-acceptable
```

Exit 2 when any dimension of **this** document sits at or below the rung named,
with each breach printed by dimension. It is the direct answer to _does this
draft sit below our floor?_ — `--fail-on-divergence` compares the documents to
each other, and `--fail-on-coherence-regression` compares the package to a
baseline. A dimension the draft says nothing about is **not stated**, not a
shortfall, and never trips the gate.

### Gating the pre-disclosure scan

`--delivery` finds what a draft should not carry out of the building — an SSN, a
card number, a direct line. Its findings live **outside** `run.findings`, behind
their own `delivery_hash`, so `--fail-on` — which reads the run — never saw them:
`--delivery --fail-on critical` passed a document carrying an unmasked SSN.
`--fail-on-delivery <sev>` gates on them.

```bash
node bin/vaulytica.mjs analyze outgoing.docx --delivery --fail-on-delivery critical
```

It is a separate flag for the same reason `--fail-on-consistency` is — switching
a check on must not change the exit code of a job that was already passing — so
`--fail-on` alone still does not gate. What it no longer does is stay quiet
about it: that combination now warns on stderr and names the flag.

Exit codes are CI-meaningful. **`1` means the tool could not do the job you
asked for** and **`2` means a gate you asked for was breached**.

A **`1` that still produced a report** is worth knowing about: since 9.666.0, a
file the tool cannot open — a corrupt `.docx`, a PDF with no valid structure —
no longer takes the whole run down with it. The readable documents in a folder
are analyzed and their report is written; each unreadable file is named with
its reason as it is skipped, and the end of the run rolls them up:

```
vaulytica: 1 of 6 input(s) could not be read and are ABSENT from this report —
the analysis below covers only the rest:
  - deal-room/amendment.docx: Corrupted zip: can't find end of central directory
```

The exit code stays **1** in that case on purpose. A partial bundle reported as
success is worse than the crash it replaces, so **CI cannot pass on a deal room
the tool could only half read** — but the five documents it _could_ read are no
longer lost to the sixth it could not. A single unreadable input is still a
hard error: there is nothing to survive for.

`analyze` has seven gates, each scoped to what it reads:

| Gate                             | Breaches on                                                                                         |
| -------------------------------- | --------------------------------------------------------------------------------------------------- |
| `--fail-on <sev>`                | a finding in the run, for a single document                                                         |
| `--fail-on-delivery <sev>`       | a pre-disclosure (`HANDOFF-*`) finding — these sit outside the run, so `--fail-on` never sees them  |
| `--fail-on-posture <rung>`       | a dimension of **this** document at or below the rung (a not-stated dimension never counts)         |
| `--fail-on-consistency <sev>`    | a cross-document conflict in the bundle                                                             |
| `--fail-on-divergence`           | a posture front the documents disagree on                                                           |
| `--fail-on-coherence-regression` | a binding floor that moved to a worse stated rung vs. a baseline                                    |
| `--fail-on-production-gap`       | a Bates gap in a production set (`--production-qa`)                                                 |
| `--fail-on-nonconformity`        | a signed copy differing from its final, **or one too incomplete to compare** (`compare --executed`) |
| `--fail-on-regression`           | a posture position the revision moved against you (`compare --posture`)                             |

All nine are reachable from the Action as inputs of the same name. Until
9.1002.0 two were not: `fail-on-coherence-regression` needs a **baseline
round**, which no input modelled, and the executed-copy gate had no mode to
hang on. Both now have inputs (`baseline` / `baseline-coherence`, and
`executed` / `executed-set`), and `action-flag-coverage.test.ts` fails the
build if a tenth gate ships without one.

`compare` uses `2` the same way, when the revision introduced a finding at or
above the threshold. The rest: `1` for a playbook diff change (`--exit-code`)
and for a usage error, `3` when a report fails to reproduce, and `4` when the
saved report body was tampered with — its findings no longer hash to its own
recorded `result_hash` (checked before the document is re-analyzed).

Each gate is a **separate flag on purpose**: adding a check to the tool must
never change the exit code of a job that was already passing. The cost of that
choice is that a gate you did not ask for stays silent, so where silence would
be dangerous the tool says something instead — `--delivery --fail-on critical`
warns on stderr that the pre-disclosure findings it just reported are not what
`--fail-on` reads.

**Stream contract.** With a format a **program parses** active — anything whose
artifact is `.json`, `.csv` or `.ics` — stdout carries exactly one serialized
artifact, and every human summary, note, and progress line goes to stderr. So
`vaulytica analyze x.docx --format json | jq .`, `--format obligations-csv >
o.csv` and `--format dates-ics > deadlines.ics` all just work, and a pipeline
never has to strip a prefix line.

This list used to be the literal three (`json`, `sarif`, `csv`) and six more
machine-parsed formats had shipped since without joining it, so
`obligations-csv` wrote a CSV whose header row was the third line and
`dates-ics` wrote a file no calendar application would open (fixed in 9.658.0).
It is derived from the artifact's own extension now, so a format added tomorrow
is covered the day it is added.

Human formats keep stdout on purpose: `md`, `checklist-md`, `dates-md`,
`posture-md`, `html` and `posture-sheet` are read by a person, and the summary
line is context rather than corruption. Exit codes are unaffected by the format
choice. The contract is pinned per subcommand — and, since 9.658.0, over every
format the CLI accepts — by `tests/integration/cli-stream-contract.test.ts`.

Inside this repository the same commands run through `npm run cli -- <command>`.

## 3. Plain `node` (no install step)

The binary is a thin launcher over the TypeScript entry, so any environment with
the dependencies installed can call it directly — no global install, no bundler:

```bash
node bin/vaulytica.mjs analyze contract.pdf --format sarif --fail-on warning
```

## Distribution: the site, the repository, and a clone

Nothing is published to npm, by decision. The tool reaches people three ways:
the static site (the browser app), this repository (the GitHub Action, pinned
by tag), and a clone (the CLI and the local MCP server). `package.json` stays
`private: true`, so an accidental `npm publish` is refused.

The launcher resolves the engine, the knowledge base and the playbooks relative
to its own file, so `node /path/to/vaulytica/bin/vaulytica.mjs` works from any
directory.

## Posture in CI (unchanged)

- **No socket during analysis.** The DKB ships with the tool; the engine never
  fetches anything. `npm`'s dependency install is ordinary CI infrastructure —
  the _analysis_ of your documents reaches no network.
- **Deterministic.** Same documents + same engine + same DKB → byte-identical
  `result_hash` on the runner and on a developer's laptop. A CI finding is the
  finding, reproducibly.
- **No AI, citable, lints-not-drafts.** The headless surface is a deterministic
  rendering of the same run; every finding still traces to a numbered rule and a
  pinned public source. See [`architecture.md`](architecture.md) and
  [`determinism.md`](determinism.md).
