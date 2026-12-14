# Architecture

Vaulytica is one product split into five pipeline stages — ingest, extract, classify, run, report — plus a sixth stage (the **Deterministic Knowledge Base**, or DKB) that ships as a static data asset. Every stage runs in the user's browser. There is no backend.

```mermaid
flowchart TB
    user[Person with a contract<br/>and a browser]

    subgraph browser["The user's browser (this is the entire product)"]
        direction TB
        ingest[Ingest layer<br/>PDF.js · mammoth.js · Tesseract.js WASM]
        normalize[Normalizer<br/>structured document tree]
        extract[Extractors<br/>parties · dates · amounts ·<br/>definitions · sections · crossrefs<br/>· obligations · jurisdictions · classifier]
        engine[Rule Engine<br/>131 launch · 1,946 total rules<br/>+ 22 cross-document checks]
        playbook[Playbook matcher<br/>NDA · employment · MSA · lease · IC · SaaS · …]
        dkb[(Deterministic<br/>Knowledge Base<br/>shipped as static asset)]
        report[Report builder<br/>DOCX · JSON · SARIF · HTML ·<br/>fix-list · .ics · comparison redline]
    end

    cdn[(Cloudflare Pages<br/>static asset CDN)]
    download[Downloaded Word doc<br/>on the user's disk]

    user -- "drops a file" --> ingest
    cdn -. "one-time download<br/>of HTML, JS, DKB" .-> browser
    ingest --> normalize --> extract --> engine
    extract --> playbook
    dkb --> engine
    dkb --> playbook
    engine --> report
    playbook --> report
    report -- "browser download" --> download
```

## Stage 1 — Ingest ([src/ingest/](../src/ingest/))

The ingest layer turns a `File` (PDF or DOCX) or pasted text into a **normalized DocumentTree** — a tree of sections, paragraphs, and runs with stable IDs and contiguous character offsets.

| Source      | Module                               | Notes                                                                                                                |
| ----------- | ------------------------------------ | -------------------------------------------------------------------------------------------------------------------- |
| `.pdf`      | [`pdf.ts`](../src/ingest/pdf.ts)     | Wraps `pdfjs-dist` (legacy build). Heading detection via font-size jump heuristics.                                  |
| `.docx`     | [`docx.ts`](../src/ingest/docx.ts)   | Wraps `mammoth`'s `convertToHtml`; the pure `parseDocxHtml` is exposed for tests.                                    |
| Scanned PDF | [`ocr.ts`](../src/ingest/ocr.ts)     | Lazy-loaded `tesseract.js`. Fires only when the PDF text layer is empty and the caller opts in via `allowOcr: true`. |
| Pasted text | [`paste.ts`](../src/ingest/paste.ts) | ATX + Setext heading detection.                                                                                      |

Determinism contract: same bytes in → same tree out. The normalizer (`normalize.ts`) assigns stable IDs (`s1.p2.r0`) and contiguous offsets so every downstream extractor can refer to positions identically. Order-independence is part of the contract and is guarded separately: a document analyzes identically whatever ran before it in the same process (`determinism-guard.test.ts`), which is what catches a module-level `/g` regex whose `lastIndex` survives a call.

Two further concerns live here rather than in the rule layer, because a rule that has to know about them is a rule that will be written 1,946 times:

- **A presentation form is not a different word.** A ligature (`ﬁ`), fullwidth ASCII (`Ｓｅｃｔｉｏｎ`), a numero sign, a roman-numeral form, and the HYPHEN a PDF emits (U+2010, and Word's non-breaking U+2011) all render as ordinary characters and match none of them. `normalize.ts` folds each back before any rule runs. Every one was found the same way — rewrite the corpus in the form a real file carries and diff the findings ([`format-invariance.test.ts`](../tests/integration/format-invariance.test.ts)) — and every one moved a finding on a large fraction of the corpus, because the fixtures are hand-typed on a keyboard and no example-based test could see it.
- **A word broken across a line is one word.** A justified column marks the break with a hyphen — "confiden-" then "tial" — using the same character, in the same position, as the hyphen a drafter wrote in "month-to-month". [`hyphenation.ts`](../src/ingest/hyphenation.ts) tells them apart on evidence from the document itself: the joined form is used only when the document writes that word as one word somewhere else, and the hyphen is kept otherwise. The default is the conservative one, so a document's existing result can only change on positive evidence. What the conservatism still costs is a committed list in `format-invariance.test.ts` that may only shrink.
- **Page furniture is not content.** A page number, a running header, a Bates stamp, a privilege legend, pleading-paper line numbers and a footnote marker are all removed before any rule runs ([`page-furniture.ts`](../src/ingest/page-furniture.ts), [`line-numbers.ts`](../src/ingest/line-numbers.ts), `normalize.ts`). Deleting the interrupting line is only half of it: a page break falls mid-sentence, so the two halves are rejoined — but only when they are unambiguously halves, and never across a heading, an attachment title or a signature line.
- **What the file carries that its text does not say.** A DOCX redline reaches the engine as the all-changes-accepted text; hidden `w:vanish` text reaches it although no reader sees it; DOCX comments and PDF annotations never reach it at all. None of that changes _what_ is analyzed — that is a decision for the reader — so the ingest declares it in `IngestResult.warnings` ([`docx-notices.ts`](../src/ingest/docx-notices.ts), `pdf.ts`), and every surface renders it — the tab, the CLI's stderr, the JSON report, the HTML report's cover, an "About This Input" section in the DOCX report, placed ahead of the findings because it qualifies the text every one of them was drawn from, and note-level `VAULYTICA-INPUT-NOTICE` results in the SARIF export — carried as results rather than invocation notifications because CI and code scanning annotate on results.
- **A document the rules cannot read.** Every rule, extractor and playbook in this repo is written against English legal prose, so a Spanish or German contract does not fail — it matches almost nothing and returns a short findings list indistinguishable from a clean one (a measured 3 findings against the English original's 23). [`language.ts`](../src/ingest/language.ts) screens each document by function-word density over a bounded 2,000-word sample, sets `IngestResult.language`, and leads the warnings with a notice that a short findings list is not a clean result. The English floor sits well below the weakest of the 327 English specimens, all of which are pinned as English so the constant cannot drift up into accusing real documents.

## Stage 2 — Extract ([src/extract/](../src/extract/))

Each extractor is a **pure function** from the `DocumentTree` (and the outputs of any earlier extractor it depends on) to its typed output. The composite `ExtractedData` is the contract the rule engine consumes.

- [`parties.ts`](../src/extract/parties.ts) — preamble + signature blocks
- [`dates.ts`](../src/extract/dates.ts) — ISO + US + prose + relative + named-anchor
- [`amounts.ts`](../src/extract/amounts.ts) — `decimal.js`-backed normalizer for `$1,500,000.00`, `USD 1.5MM`, `C$5,000`/`R$1,200` composite dollar-sign currencies, "one million five hundred thousand," etc.
- [`definitions.ts`](../src/extract/definitions.ts) — defined terms + defined-but-unused tracking
- [`sections.ts`](../src/extract/sections.ts) — dotted-decimal / `Article I` / `§` labels
- [`crossrefs.ts`](../src/extract/crossrefs.ts) — resolves cross-references against the outline
- [`obligations.ts`](../src/extract/obligations.ts) — LEXDEMOD-style modal-verb parser
- [`jurisdictions.ts`](../src/extract/jurisdictions.ts) — governing-law / venue / arbitration-seat normalized against the DKB
- [`classifier.ts`](../src/extract/classifier.ts) — TF-IDF + pattern overlay; pure given a vocab + patterns

## Stage 3 — DKB ([src/dkb/](../src/dkb/), [dkb/dist/](../dkb/dist/))

The DKB is a versioned bundle of nine JSON files plus a manifest, shipped at `/dkb/<version>/`:

```
dkb-manifest.json              # versions, build date, file hashes
dkb-clauses.json               # standard clause library
dkb-jurisdictions.json         # jurisdiction reference
dkb-definitions.json           # definition templates
dkb-dark-patterns.json         # dark-pattern catalog
dkb-statutes.json              # statutory citation index
dkb-classifier-vocab.json      # TF-IDF vocabulary
dkb-classifier-patterns.json   # regex overrides
dkb-mandated-texts.json        # statutory text a document must reproduce
dkb-readability-standards.json # readability statutes (--readability)
```

`loadDkb()` fetches the manifest, then the files, validates every one against [`schema.ts`](../src/dkb/schema.ts), and caches the aggregate in IndexedDB keyed by `manifest.version`. The DKB is rebuilt weekly by [.github/workflows/dkb-rebuild.yml](../.github/workflows/dkb-rebuild.yml); see [data-sources.md](data-sources.md) for the source catalog and [`dkb/build/`](../dkb/build/) for the pipeline.

## Stage 4 — Playbook matcher ([src/playbooks/](../src/playbooks/))

Given the extracted data + the document title, [`matchPlaybook`](../src/playbooks/matcher.ts) scores the document against every playbook's `match_features` (title keywords, required clauses, distinguishing phrases, negative features) and returns the highest-scoring playbook plus a human-readable `reasoning` string. The 12 launch playbooks live as JSON under [`playbooks/`](../playbooks/). If nothing scores above the threshold, `generic-fallback` runs only the general checks — the ones that can apply to any document — and its notice states how many ran.

Matching is done over a **folded** corpus, on both sides: a feature written one way must find a document written another. The folds are the choices an English-speaking drafter makes without changing what the document is — the apostrophe, the optional hyphen (`non-disclosure` / `nondisclosure` / `non disclosure`), the six interchangeable attachment nouns (an American Exhibit is a London Annexure), and the **spelling** (a "Trade Mark Licence Agreement" is a "Trademark License Agreement"). Each fold was added because a real document routed to the wrong playbook without it, and a document routed to the wrong playbook is checked with the wrong rules — the report is not thin, it is about a different document. `-ise` is folded by an explicit stem list, never a blanket `ise` → `ize`, because English is full of `-ise` words that are variants of nothing: advise, premise, exercise, franchise, compromise, enterprise, and `license` itself.

## Stage 5 — Rule engine ([src/engine/](../src/engine/))

The engine is a deterministic executor over a sorted list of `Rule`s. Each `Rule` is `(ctx: RuleContext) => Finding | null`, pure — no time, no randomness, no network, no environment. The runner:

1. Sorts rules lexicographically by id.
2. Applies playbook `rule_overrides` (`skip: true`, `severity: …`).
3. Executes each rule in isolation, capturing execution-log entries for the audit trail.
4. Sorts findings by `(severity, rule_id, document_position)`.
5. Computes a `result_hash` (SHA-256 over the canonicalized `EngineRun` JSON with `result_hash` + `executed_at` blanked).

That hash is the determinism contract. See [determinism.md](determinism.md).

## Stage 6 — Report builder ([src/report/](../src/report/))

The report layer renders one deterministic `EngineRun` into many formats, each a pure function of the run (so each reproduces byte-for-byte):

- **DOCX** (`buildDocxReport`) — cover + proof fields, executive summary, findings (Critical → Warning → Info), obligations ledger, extracted-data appendix, audit trail with full bibliography, verbatim disclaimer block.
- **JSON** (`buildJsonReport`) — the full `EngineRun` plus provenance, model-clause references, jurisdiction overlays, and `clause_evidence` (the surfaces outside the run, so they never move `result_hash`).
- **SARIF 2.1.0** (`buildSarif`) for code-scanning / PR annotation, and a **single-file, script-free HTML report** (`buildHtmlReport`) that prints clean to PDF.
- **Findings-to-action exports** (`exports.ts`) — the fix-list (Markdown / CSV), the obligations ledger (CSV), and deadlines as an **`.ics`** calendar.
- **Bundle / portfolio** (`bundle.ts`, `portfolio.ts`) — the multi-document consolidated report, the documents × key-checks matrix, and the "everything" archive.
- **Version comparison** (`compare.ts`, `compare-docx.ts`) — the finding delta of two runs _plus_ the **clause-level redline** (`clause-diff.ts`): a paragraph-level LCS text diff with an inline word-level redline of every rewritten clause, all outside the comparison `result_hash`.

Every citation is rendered by the shared `citations.ts` formatter, so a finding's pinned source resolves identically in every format (a cross-format completeness test enforces it).

## Headless surface ([tools/cli/](../tools/cli/))

The same engine runs outside the browser via a Node API + CLI, proven **byte-identical** to the tab by `parity.test.ts` (the CLI composes `src/` ingest with the parity-proven `runIngested`). One dispatcher exposes 35 commands. The four everyday ones are `analyze` (run the engine in CI / a folder sweep, `--fail-on` gating), `diff` (structural diff of two custom playbooks), `compare` (version-compare two documents + emit the redline, a CI redline gate), and `verify` (re-derive a saved `result_hash`); the rest are `init` and the posture-coherence reads (`vaulytica --help` lists them). The DKB ships with the tool, so it opens **no socket** — "nothing leaves your machine" holds headless too. `tools/` is build/CI-only and never imported by `src/` (a guard test asserts the direction).

`analyze` over two or more inputs also reads them **as a bundle** when asked: `--consistency` runs the cross-document engine (the CC-\* / CROSS-\* rules the browser has run on every multi-document drop since v3), `--emit-consistency` writes the whole `ConsistencyRun`, and `--fail-on-consistency` gates on it — a flag of its own, so turning cross-document checks on never changes the exit code of a job that was already passing. It is asserted rather than inferred because **a directory is not a bundle**: "these two documents name different governing law" is a conflict only between documents from the same deal. With `--format sarif` or `html` the conflicts ride into code scanning and the standalone report, each attached to the document its first excerpt names.

Every report artifact the tab can download, the CLI can write: the fix list, the closing checklist, the critical-dates register and its `.ics`, the obligations ledger, the deadlines calendar, the negotiation posture and its standalone sheet, and the defined-terms CSV — one `--format` value each, gated on the flag that computes its surface. A reach test (`export-reach.test.ts`) holds that correspondence, because nine of those builders shipped, tested, and callable only from the browser until 9.532.0.

## UI ([src/ui/](../src/ui/), [site/](../site/))

The marketing site and the tool are the **same DOM**. The drop zone transforms in place through six view-states — empty → analyzing → complete, plus comparison-complete, bundle-complete, and error — each verified to render with no horizontal scroll from 320 px to 1280 px (a responsiveness test pins `scrollWidth ≤ clientWidth`). The whole UI is wired by [`main.ts`](../src/ui/main.ts), which boots the dropzone, theme toggle, service-worker registration, and the pipeline. The service worker ([`sw.js`](../site/sw.js)) precaches HTML + assets and serves the DKB stale-while-revalidate so the app works offline.

## Deploy ([.github/workflows/deploy.yml](../.github/workflows/deploy.yml))

Push to `main` → lint + typecheck + test → Vite build → `cloudflare/wrangler-action@v3 pages deploy dist` → Playwright smoke test against `https://vaulytica.com`. Static security headers (strict CSP with no external `connect-src`, Permissions-Policy denying hardware APIs, HSTS, etc.) live in [`vite.config.ts`](../vite.config.ts) and ship as `dist/_headers`.
