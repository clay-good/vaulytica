/**
 * The full analysis pipeline (ingest → extract → DKB → playbook →
 * engine → report). Split out of `main.ts` so the main UI bundle
 * does not eagerly pull pdfjs / mammoth / docx / decimal / zod /
 * tesseract — those weigh several hundred KB and are only needed
 * once the user drops a file.
 *
 * `main.ts` dynamic-imports this module on first file drop. Network
 * fetches for the DKB and playbooks are intentionally kicked off
 * concurrently with the module load.
 */

import { ingestByKind, type AcceptedKind } from "../ingest/multi.js";
import { countRevisions } from "../ingest/docx-notices.js";
import { collectRevisionTexts, type RevisionText } from "../ingest/docx-revisions.js";
import { inflateOoxmlParts } from "../ingest/ooxml.js";
import {
  classifyExtension,
  classifyDataMember,
  extractZipEntries,
  filesToCandidates,
  planBundle,
  rejectionForFilename,
  selectPrivilegeLogMember,
  BUNDLE_CAP_MESSAGE,
  type MultiIngestEntry,
  type PrivilegeLogMember,
} from "../ingest/multi.js";
import type { IngestResult } from "../ingest/types.js";
import { extractAll } from "../extract/index.js";
import { buildV3ReportInputs, hasV3Sections } from "../report/v3/inputs.js";
import { loadDkb } from "../dkb/index.js";
import type { DKB } from "../dkb/types.js";
import {
  matchPlaybook,
  parsePlaybook,
  titleCorpus,
  LAUNCH_PLAYBOOK_IDS,
} from "../playbooks/index.js";
import type { Playbook } from "../playbooks/types.js";
import { activateFiling } from "../filing/activate.js";
import { filingChecksView, type FilingChecksView } from "../filing/checks-view.js";
import type { CourtProfile } from "../filing/court-profile.js";
import type { BriefKind } from "../filing/run-options.js";
import { activatePrivacyNotice } from "../privacy/activate.js";
import { buildRegimeCoverage, type RegimeCoverage } from "../privacy/coverage.js";
import type { RegimeId } from "../privacy/regime-data.js";
import { activateEstateChecks } from "../estate/activate.js";
import { activateReadability } from "../readability/activate.js";
import {
  runWithCustomPlaybook,
  previewCustomPlaybook,
  parseCustomPlaybookJson,
  evaluateNegotiationPosture,
  RULE_CATALOG_VERSION,
  type CustomPlaybook,
  type CustomPlaybookPreview,
  type UnevaluableRule,
  type NegotiationPosture,
} from "../playbooks/index.js";
import {
  ALL_CONSISTENCY_RULES,
  LAUNCH_RULES,
  V3_RULES,
  V4_RULES,
  V5_RULES,
  V6_RULES,
  V7_RULES,
  runEngine,
  runConsistency,
  type ConsistencyDocument,
  type ConsistencyRun,
  type EngineRun,
  type Rule,
} from "../engine/index.js";
import {
  buildDocxReport,
  buildJsonReport,
  sarifBlob,
  htmlReportBlob,
  negotiationSheetBlob,
} from "../report/index.js";
import { dkbCurrency } from "../report/citations.js";
import { reviewedDocxBlob } from "../report/docx-comments.js";
import {
  buildCertificateDocx,
  buildCertificateJson,
  certificateJsonBlob,
} from "../report/certificate.js";
import {
  buildDefinitionsReport,
  definitionsCsvBlob,
  definitionsJsonBlob,
} from "../report/definitions.js";
import {
  buildCriticalDates,
  type CriticalDatesRegister,
  type DeadlineResolution,
} from "../report/critical-dates.js";
import { buildClosingChecklist, type ClosingChecklist } from "../report/closing-checklist.js";
import {
  criticalDatesMarkdownBlob,
  criticalDatesIcsBlob,
  closingChecklistMarkdownBlob,
  closingChecklistCsvBlob,
  negotiationPostureMarkdownBlob,
  negotiationPostureCsvBlob,
  fixListMarkdownBlob,
  fixListCsvBlob,
  obligationsCsvBlob,
  deadlinesIcsBlob,
  collectDeadlines,
} from "../report/exports.js";
import {
  missingCompanions,
  relatedDocuments,
  type CompanionGap,
  type RelatedDocument,
} from "../report/companions.js";
import {
  buildBundleDocxReport,
  buildBundleJsonBlob,
  buildBundleZip,
  type BundleDocument,
} from "../report/bundle.js";
import { buildProductionQaReport, type ProductionQaReport } from "../production/report.js";
import {
  bundlePostureCoherence,
  type PostureCoherence,
  type CoherenceInput,
} from "../report/posture-coherence.js";
import type { CoherenceMovement } from "../report/coherence-movement.js";
import {
  buildPostureCoherenceJson,
  parsePostureCoherenceJson,
} from "../report/posture-coherence.js";
import {
  compareCoherenceTrajectory,
  buildCoherenceTrajectoryJson,
  type CoherenceTrajectory,
} from "../report/coherence-trajectory.js";
import { orderRounds } from "../report/round-order.js";
import { ladderHash, resolvePositionsFromDocument } from "../playbooks/custom-interpreter.js";

export type RoundTrend =
  | { ok: false; errors: string[] }
  | {
      ok: true;
      /** The rounds' file names, in the order the trajectory reads them. */
      names: string[];
      trajectory: CoherenceTrajectory;
      /** The trajectory as `coherence-trend --format json` prints it. */
      json: string;
      /** Set when a round is unpinned, so the ladders could not be compared. */
      ladderNote: string | null;
    };

/**
 * spec-v16/v17 browser surface — the trajectory across saved rounds dropped
 * into the tab, as `coherence-trend` reports it from a CI archive. The rounds
 * are ordered by their file names (the CLI directory walker's policy), each is
 * hash-verified, and rounds scored against different ladders are refused.
 */
export async function runRoundTrend(
  files: ReadonlyArray<{ name: string; text: string }>,
): Promise<RoundTrend> {
  if (files.length < 2) return { ok: false, errors: ["a trend needs two or more saved rounds"] };
  const order = orderRounds([...files], (f) => f.name);
  if (!order.ok) {
    return { ok: false, errors: [`${order.reason}. Name each file with its round number.`] };
  }
  const parsed = await Promise.all(order.items.map((f) => parsePostureCoherenceJson(f.text)));
  const errors = parsed.flatMap((p, i) =>
    p.ok ? [] : p.errors.map((e) => `${order.items[i]!.name}: ${e}`),
  );
  if (errors.length > 0) return { ok: false, errors };
  const ok = parsed as Extract<(typeof parsed)[number], { ok: true }>[];
  const names = order.items.map((f) => f.name);
  const pins = ok.map((p) => p.ladderHash);
  let ladderNote: string | null = null;
  if (pins.some((h) => h === null)) {
    ladderNote =
      "A round was saved without its playbook ladder, so these rounds could not be checked for being scored against the same positions.";
  } else {
    const k = pins.findIndex((h) => h !== pins[0]);
    if (k > 0) {
      return {
        ok: false,
        errors: [
          `${names[0]} and ${names[k]} were scored against different playbooks. ` +
            "A binding floor only compares across rounds scored against the same positions.",
        ],
      };
    }
  }
  const trajectory = await compareCoherenceTrajectory(ok.map((p) => p.coherence));
  return {
    ok: true,
    names,
    trajectory,
    json: buildCoherenceTrajectoryJson(trajectory),
    ladderNote,
  };
}

/**
 * This round's coherence as the artifact `analyze --emit-coherence` writes,
 * pinned to the playbook's ladder (spec-v14/v15), so a round analyzed in the
 * browser feeds `compare-coherence` / `coherence-trend` exactly as a CI round
 * does.
 */
export async function roundCoherenceArtifact(
  coherence: PostureCoherence,
  playbook: CustomPlaybook | null,
): Promise<string> {
  return buildPostureCoherenceJson(coherence, playbook ? await ladderHash(playbook) : null);
}
// spec-v13 Thrust B — re-exported so the two-round comparison flow in `main.ts`
// can diff two coherences and serialize the movement without importing the
// report layer directly (it already dynamic-imports `./pipeline.js`).
export {
  compareCoherence,
  buildCoherenceMovementJson,
  type CoherenceMovement,
  type CoherenceFrontMovement,
  type CoherenceShift,
} from "../report/coherence-movement.js";
import {
  detectV3Family,
  defaultFramesForPlaybook,
  type ComplianceFrame,
  type V3Detection,
  type FrameDefaults,
} from "./v3/index.js";
import { familyDisplayLabel } from "./v3-labels.js";
import { filterRulesByFrames } from "./frame-filter.js";
import { selectMatchCandidates, selectSecondaryFamilies } from "./playbook-candidates.js";
import { runSecondaryFamilies as runSecondaryFamiliesShared } from "../engine/secondary-families.js";
import { selectStateOverlays, type StateOverlayResult } from "../dkb/state-overlays.js";
import type { Finding } from "../engine/finding.js";
import { scanDelivery, type DeliveryReport } from "../delivery/index.js";
import { flattenText } from "../ingest/types.js";
import {
  buildDocumentAbstract,
  buildInventory,
  buildInventoryCsv,
  buildInventoryJson,
} from "../report/abstract.js";
import { reportLinkForFinding } from "../report/report-link.js";
import {
  buildBundleResults,
  buildResultsModel,
  renderResults,
  signerTest,
  type RenderedPage,
  type RenderedResults,
} from "./results-page.js";
import { nearMissOf } from "../playbooks/types.js";
import { resolveJurisdictionId } from "../dkb/jurisdiction-ids.js";

export type PipelineProgress = {
  /** Fraction in [0, 1] after each rule completes. */
  onProgress?: (fraction: number) => void;
  /** Fired once for each rule executed, with the rule and outcome. */
  onRule?: (rule: Rule, fired: boolean) => void;
  /** Fired once after the DKB loads so the UI can surface the version. */
  onDkbLoaded?: (version: string) => void;
};

/**
 * Cached per-document state from the expensive pre-engine phase
 * (ingest + extract + DKB load + playbook match). The complete-state
 * UI retains a `PreparedDocument` so the chip-toggle re-run can call
 * straight into `runReport` without re-parsing the PDF or re-loading
 * the DKB. Spec-v3 §61 / LAUNCH row v3-o follow-up.
 */
export type PreparedDocument = {
  ingest: IngestResult;
  /** ExtractedData — `unknown` here so we can avoid importing the extract barrel just for the type. */
  extracted: import("../extract/types.js").ExtractedData;
  body_text: string;
  dkb: DKB;
  playbook: Playbook;
  /**
   * The matched family's normal pairings (`Playbook.companion_playbooks`),
   * resolved to display names against the full catalog — which is why it is
   * computed here rather than derived from `playbook` at render time. Absent
   * for the 50 families that name no companion, so those reports are
   * byte-unchanged.
   */
  related_documents?: readonly RelatedDocument[];
  source_file: { name: string; sha256: string; size_bytes: number };
  /**
   * The uploaded container bytes, retained ONLY for DOCX uploads so the
   * reviewed-copy export (add-word-comment-export) can annotate a byte-copy
   * of the attorney's own draft. Absent for PDF (no Word container to
   * annotate) and paste input.
   */
  original_docx_bytes?: ArrayBuffer;
  match: {
    playbook_id: string;
    confidence: number;
    reasoning: string;
    /** Unmatched only: the closest family's id (spec-v53 §4). Never its score. */
    near_type?: string;
  };
  /**
   * Secondary families the document *also* clearly contains (spec-v6
   * multi-family activation). A composite agreement (e.g. an MSA with an
   * embedded DPA exhibit) matches one primary playbook but genuinely
   * contains others; each of these runs its own rule set so a present
   * family is not skipped for want of looking — up to
   * `MAX_SECONDARY_FAMILIES`, which 7 of the 312 specimens exceed. Empty for a
   * single-family document.
   */
  secondary_playbooks: Playbook[];
  /**
   * Clearly-present families beyond `MAX_SECONDARY_FAMILIES` that were NOT
   * scanned. Absent (rather than `0`) when the cap did not bite, so every
   * report for the 290 of 312 specimens under the cap is byte-unchanged.
   */
  secondary_families_omitted?: number;
  /**
   * Pre-disclosure / "Clean to Send" scan (spec-v9 Thrust A). Read once over
   * the ORIGINAL container bytes during preparation — it is independent of the
   * rule run, so it does not recompute on a compliance-frame re-run. Carries
   * its own `delivery_hash` outside the engine `result_hash`. Optional so a
   * hand-built `PreparedDocument` (e.g. the parity harness) need not synthesize
   * a container scan; `prepareDocument` always populates it.
   */
  delivery?: DeliveryReport;
};

export type PipelineResult = {
  ingest: IngestResult;
  run: EngineRun;
  /**
   * The results page (add-results-page): what to raise, why, and the key
   * terms — the model, and its markup rendered here in the lazy chunk.
   */
  results: RenderedResults;
  playbook: Playbook;
  match_reasoning: string;
  /** Unmatched only: the closest family's id, for the "what kind of document is this?" link. */
  near_type?: string;
  docx_blob: Blob;
  json_blob: Blob;
  /**
   * v6 Part III findings-to-action exports (Steps 87–88). Built from the
   * same run + extracted data as the DOCX/JSON so the complete-state can
   * offer them without re-running the engine. The fix-list Markdown
   * carries the manual-verify date section; the `.ics` carries only the
   * deterministically resolvable deadlines.
   */
  fixlist_md_blob: Blob;
  fixlist_csv_blob: Blob;
  obligations_csv_blob: Blob;
  deadlines_ics_blob: Blob;
  /**
   * Whether the calendar holds at least one dated entry (simplify-result-
   * downloads). Without one it is only "verify manually" reminders, and the
   * tab lists it under Other formats rather than as one of the three files.
   */
  deadlines_dated: boolean;
  /**
   * v8 Thrust C reach formats (Steps 141–142). Built from the same run so
   * the complete-state can offer the machine-readable SARIF (for CI / code
   * scanning) and the self-contained, print-clean HTML report alongside the
   * Word/JSON downloads — without re-running the engine. Both render the
   * full Thrust-B inline citation.
   */
  sarif_blob: Blob;
  html_blob: Blob;
  /**
   * Reviewed copy (add-word-comment-export): the uploaded DOCX byte-copy
   * with one anchored Word comment per finding. Present only for DOCX
   * uploads with at least one finding — review metadata in the attorney's
   * own draft, never a generated redline.
   */
  reviewed_docx_blob?: Blob;
  /**
   * Verification certificate (add-court-certification-receipt): the
   * one-page no-generative-AI compliance artifact + its tamper-evident
   * JSON companion, built with every report.
   */
  certificate_docx_blob: Blob;
  certificate_json_blob: Blob;
  /** Definitions report (add-defined-terms-report): CSV + JSON exports. */
  definitions_csv_blob: Blob;
  definitions_json_blob: Blob;
  /**
   * The key terms (add-contract-abstract-inventory): the CLI's `abstract-csv`
   * and `abstract-json`, byte for byte.
   */
  abstract_csv_blob: Blob;
  abstract_json_blob: Blob;
  /**
   * A DOCX with tracked changes (add-redline-two-sided-analysis): its two
   * readings, every change rejected and every change accepted, can be compared.
   */
  tracked_changes: boolean;
  /**
   * v3 family auto-detection (spec-v3.md §60, LAUNCH row v3-o). Always
   * computed alongside the v2 playbook match so the UI can surface
   * "we detected: BAA" as a suggestion. `family === "unknown"` when
   * no detector fired with confidence ≥ 1.
   */
  v3_detection: V3Detection;
  /**
   * Default compliance-frame chip-row state for the matched playbook
   * (spec-v3.md §61). The UI renders one chip per `available` frame
   * with `aria-checked` mirroring membership in `on`. Toggling is
   * presentational at this hookup level — engine-side filtering is a
   * follow-up.
   */
  v3_frames: FrameDefaults;
  /**
   * The compliance-frame filter this run was made under (`options.active_frames`),
   * or `undefined` for the unfiltered default run. A comparison re-runs the
   * revision under the SAME filter: with a frame toggled off, a revision run
   * unfiltered drew every frame-gated finding again and reported them "added"
   * (39 on the sample DPA compared against itself).
   */
  active_frames?: ReadonlyArray<ComplianceFrame>;
  /**
   * v6 Part II custom-playbook provenance (Step 92). Present only when a
   * user-supplied playbook was active for the run. Lets the complete-state
   * surface "N findings from your playbook" + any unevaluable rules so the
   * report distinguishes the team's standard from the built-in catalog.
   */
  custom_playbook?: {
    id: string;
    name: string;
    mode: "augment" | "replace";
    custom_finding_count: number;
    builtin_finding_count: number;
    unevaluable: ReadonlyArray<UnevaluableRule>;
  };
  /**
   * Negotiation posture (spec-v10 Thrust A). Present only when the active
   * custom playbook defines `negotiation_positions`. Reports which rung of the
   * team's ideal/acceptable ladder the draft meets on each dimension —
   * advisory, with its own `posture_hash`, outside `run.result_hash`. The
   * Markdown/CSV exports (Thrust B Step 171) and the standalone action-grouped
   * negotiation sheet (Step 170) are the downloadable artifacts.
   */
  negotiation_posture?: NegotiationPosture;
  negotiation_posture_md_blob?: Blob;
  negotiation_posture_csv_blob?: Blob;
  negotiation_sheet_blob?: Blob;
  /**
   * Multi-family activation (spec-v6). Additional families the document
   * clearly contains beyond the primary match, each scanned with its own
   * rule set and surfaced in the report's "additional checks" section. The
   * primary `run` above is unchanged; these are quarantined so the core
   * report stays clean. Empty for a single-family document.
   */
  secondary_families: SecondaryFamilyResult[];
  /**
   * How many further clearly-present families the per-document cap left
   * UNSCANNED, so the tab can say the list above it is incomplete. Absent
   * when the cap did not bite.
   */
  secondary_families_omitted?: number;
  /**
   * Jurisdiction overlays (spec-v6 Part VI §21, Step 101). State-law deltas
   * for the governing-law state(s) the document names, for the families where
   * state law dominates the outcome (employment non-compete, lending usury).
   * Computed deterministically from the matched playbook id + the extracted
   * governing-law references. `undefined` when the family has no overlay
   * catalog or no governing-law state was detected. A citable reference layer
   * — never findings, so the run's `result_hash` is unchanged.
   */
  jurisdiction_overlays?: StateOverlayResult;
  /**
   * Pre-disclosure scan (spec-v9 Thrust A), carried through from the
   * `PreparedDocument`. Surfaced in the complete-state's Delivery section and
   * embedded in the downloadable JSON's `delivery` block. Its `delivery_hash`
   * is independent of `run.result_hash`.
   */
  delivery?: DeliveryReport;
  /**
   * Critical-dates register (spec-v9 Thrust C). The deadlines the document's
   * own temporal terms imply, computed to absolute dates by `anchor ± N`
   * calendar arithmetic, with its own `critical_dates_hash` independent of
   * `run.result_hash`. `undefined` when no derivable date was found. The
   * Markdown/.ics blobs are the calendar artifacts the complete-state offers.
   */
  critical_dates?: CriticalDatesRegister;
  critical_dates_md_blob?: Blob;
  critical_dates_ics_blob?: Blob;
  /**
   * Closing checklist (spec-v9 Thrust B). The consolidated execution-readiness
   * items (signatures, attachments, formalities, unfilled blanks, pre-send
   * cleanup) projected from the run's own findings + the delivery handoff
   * items. `undefined` when no readiness item is present. The Markdown/CSV
   * blobs are the downloadable checklist artifacts.
   */
  closing_checklist?: ClosingChecklist;
  closing_checklist_md_blob?: Blob;
  closing_checklist_csv_blob?: Blob;
  /**
   * add-privacy-notice-pack — the per-regime coverage table when regimes were
   * asserted and the document matched a privacy-notice playbook. A render-side
   * projection of the fired PNOT findings (a rule fires iff its item was NOT
   * detected), outside `run.result_hash`. `undefined` when no regimes were
   * asserted on the run.
   */
  regime_coverage?: RegimeCoverage[];
  /**
   * add-filing-format-lint — the tab's "Court filing rules" block: the FILE
   * results when a chosen court's pack ran, or a note that it did not because
   * the document was not read as a brief. `undefined` when no court was chosen.
   */
  filing_checks?: FilingChecksView;
};

/** One additional detected family's scan results (spec-v6 multi-family activation). */
export type SecondaryFamilyResult = {
  playbook_id: string;
  playbook_name: string;
  findings: Finding[];
  counts: { critical: number; warning: number; info: number };
};

export type PipelineConfig = {
  dkb_base?: string;
  playbook_base?: string;
};

export type PipelineOptions = {
  /**
   * Active compliance frames (spec-v3 §61, LAUNCH row v3-o follow-up).
   * When provided, the engine rule set is filtered via
   * `filterRulesByFrames` before the run: any frame-gated rule whose
   * frames don't intersect this list is excluded. Unframed rules (the
   * V1 launch rules + the V3 deep-rule families like NDA-D / MSA) are
   * always kept regardless. Omit or pass `undefined` to disable
   * frame filtering (default — matches v1/v3/v4 behavior to date).
   */
  active_frames?: ReadonlyArray<ComplianceFrame>;
  /**
   * add-filing-format-lint — the selected court profile and brief kind. When
   * set and the document matches a filing playbook, the FILE pack runs against
   * the profile's limits; otherwise it is ignored and the run is unchanged.
   * Omit to keep the filing pack dormant (default).
   */
  filing?: { profile: CourtProfile; brief_kind: BriefKind };
  /**
   * add-privacy-notice-pack — asserted privacy regimes. When set and the
   * document matches a privacy-notice playbook, the PNOT presence rules for
   * those regimes run. In a bundle, each member activates independently under
   * the same test. Omit to keep the pack dormant (default).
   */
  regimes?: readonly RegimeId[];
  /**
   * add-estate-planning-pack — assert the estate-checks pack. When true and the
   * document is a will/trust/codicil, the EST deepening rules run. Omit to keep
   * the pack dormant (default), preserving existing will/trust hashes.
   */
  estate_checks?: boolean;
  /**
   * The tab's counterpart of the CLI's `--sec-exhibit`: the user asserts the
   * document is an SEC exhibit, so the delivery scan reads its omission legend
   * (HANDOFF-008) even when the document did not route to an SEC-exhibit
   * type. In a bundle every member is held to it, as the CLI does per file.
   * Omit for none (default).
   */
  sec_exhibit?: boolean;
  /**
   * add-estate-planning-pack — normalized `us-xx` state for the verified
   * formalities overlay. Implies the estate-checks assertion. Omit for the
   * jurisdiction-neutral rules (default).
   */
  estate_state?: string;
  /**
   * add-readability-measure — hold the document to an asserted readability
   * statute (`fl`), as the CLI's `--readability`. In a bundle every member is
   * held to it, since the statute is the caller's assertion and not something
   * a document declares. Omit for none (default).
   */
  readability?: string;
  /**
   * add-deadline-computation — resolve the critical-dates register's court-day
   * and business-day offsets under a cited rule (FRCP 6 / CCP 12) and an
   * optional service method, as the CLI's `--deadline-profile` /
   * `--service-method`. Moves only the register (and its own
   * `critical_dates_hash`), never `result_hash`. Omit to leave those offsets
   * "verify manually" (default).
   */
  deadline?: DeadlineResolution;
  /**
   * v6 Part II bring-your-own-playbook (Step 92). When set, the run is
   * driven by the user-supplied playbook: the built-in catalog is narrowed
   * per its `rule_selection` / `rule_overrides` (or dropped entirely in
   * `replace` mode), and the custom-rule interpreter runs over the same
   * document. Custom findings carry `source: "custom-playbook"`; built-in
   * findings are tagged `catalog`. Omit to run the built-in catalog only.
   * The playbook is held in memory and never leaves the tab (Part VII).
   */
  custom_playbook?: CustomPlaybook;
  /**
   * Cross-document consistency toggle (spec-v3 §62). Default `true`.
   * When set to `false`, `runBundlePipeline` skips the consistency
   * pass: it still constructs an empty `ConsistencyRun` (so the
   * bundle DOCX/JSON renderer's contract is preserved) but with an
   * empty rules list, so no findings are emitted and the cross-doc
   * appendix renders as "0 cross-document findings".
   */
  cross_doc_consistency?: boolean;
  /**
   * Cross-document posture **movement** between two rounds (spec-v13 Thrust B/C).
   * When set, `runBundleReport` threads it into the bundle DOCX/JSON so the
   * consolidated report carries a trailing "Posture Movement (Across the
   * Package)" section. Supplied only by the two-round comparison flow after it
   * has diffed this round's coherence against a baseline round's via
   * `compareCoherence`; omitted on a plain bundle run so every bundle golden is
   * byte-unchanged.
   */
  posture_movement?: CoherenceMovement;
};

const DEFAULT_DKB_BASE = "/dkb";
const DEFAULT_PLAYBOOK_BASE = "/playbooks";

let cachedDkb: DKB | null = null;
let cachedPlaybooks: Playbook[] | null = null;
let cachedExtendedPlaybooks: Playbook[] | null = null;

/**
 * Phase 1: ingest + extract + DKB load + playbook match. Slow on
 * first run (PDF parsing, mammoth, DKB fetch); idempotent and pure
 * relative to its inputs. The output is reused across compliance-
 * frame toggle re-runs.
 */

export async function prepareDocument(
  file: File,
  kind: AcceptedKind,
  config: PipelineConfig = {},
  hooks: PipelineProgress = {},
  /**
   * Which reading of a DOCX redline to analyze, and a document type to hold
   * it to — `compareRedline`'s two readings, as the CLI's `runIngested` takes
   * them. The routing match is still computed and recorded either way.
   */
  reading: {
    revisions?: "accepted" | "rejected";
    playbook_id?: string;
    sec_exhibit?: boolean;
  } = {},
): Promise<PreparedDocument> {
  const buffer = await file.arrayBuffer();
  const dkbPromise = ensureDkb(config.dkb_base ?? DEFAULT_DKB_BASE);
  // OCR stays off in the browser (fix-privacy-claim-accuracy):
  // tesseract.js's default worker/wasm/language assets load from a
  // third-party CDN, which the shipped connect-src 'self' CSP blocks —
  // so shipped OCR could never run; the ingest emits an honest
  // scanned-PDF warning instead of failing mid-analysis.
  const ingest: IngestResult = await ingestByKind(
    kind,
    buffer,
    { allowOcr: false },
    reading.revisions ? { revisions: reading.revisions } : undefined,
  );

  const dkb = await dkbPromise;
  hooks.onDkbLoaded?.(dkb.manifest.version);

  const extracted = extractAll(ingest.tree, {
    classifier: { vocab: { vocab: {} }, patterns: dkb.classifier.patterns },
    jurisdictionLookup: resolveJurisdictionId,
  });

  const playbookBase = config.playbook_base ?? DEFAULT_PLAYBOOK_BASE;
  const [launchPlaybooks, extendedPlaybooks] = await Promise.all([
    ensurePlaybooks(playbookBase),
    ensureExtendedPlaybooks(playbookBase),
  ]);
  const titleSource = titleCorpus(ingest.tree, file.name);
  // Walk every section + child paragraph for distinguishing-phrase
  // matching. The classifier categories alone are a poor proxy for
  // body text — a unilateral NDA's `the Disclosing Party` phrasing
  // doesn't show up in the categories but is dispositive for the
  // playbook match.
  const bodyParts: string[] = [];
  const walkSections = (
    sections: ReadonlyArray<{
      paragraphs: ReadonlyArray<{ runs: ReadonlyArray<{ text: string }> }>;
      children: ReadonlyArray<unknown>;
    }>,
  ): void => {
    for (const s of sections) {
      for (const p of s.paragraphs) for (const r of p.runs) bodyParts.push(r.text);
      walkSections(s.children as typeof sections);
    }
  };
  walkSections(ingest.tree.sections as unknown as Parameters<typeof walkSections>[0]);
  const bodyText = bodyParts.join(" ");
  // Family-gated candidate set: launch playbooks always, plus the v3/v4
  // playbooks the document clearly signals (spec-v6 full-catalog wiring).
  const candidates = selectMatchCandidates(launchPlaybooks, extendedPlaybooks, {
    title: titleSource,
    body: bodyText,
    classified: extracted.classified,
    extracted,
  });
  const match = matchPlaybook(extracted, extracted.classified, candidates, {
    title: titleSource,
    body_text: bodyText,
  });
  const pinned = reading.playbook_id
    ? [...launchPlaybooks, ...extendedPlaybooks].find((p) => p.id === reading.playbook_id)
    : undefined;
  const playbook =
    pinned ?? candidates.find((p) => p.id === match.playbook_id) ?? launchPlaybooks[0]!;

  // The matched family's normal pairings, resolved to display names. Computed
  // here because `companion_playbooks` holds playbook IDS and only the full
  // catalog can turn one into a name — `playbook` alone cannot. A reference
  // list, never a gap: a single document knows nothing about what else exists.
  const related_documents = relatedDocuments(playbook.id, [
    ...launchPlaybooks,
    ...extendedPlaybooks,
  ]);

  // Multi-family activation: other families this document clearly contains,
  // run as secondary scans so a present family is not skipped for want of
  // looking — capped at MAX_SECONDARY_FAMILIES (spec-v6).
  const secondarySelection = selectSecondaryFamilies(
    extendedPlaybooks,
    { title: titleSource, body: bodyText, classified: extracted.classified, extracted },
    match.playbook_id,
  );
  const secondary_playbooks = secondarySelection.selected;

  // spec-v9 Thrust A — read the ORIGINAL container bytes once (independent of
  // the rule run, so a frame-toggle re-run never recomputes it). Cross-matter
  // metadata detection uses the extracted party set. Never throws.
  const delivery = await scanDelivery({
    bytes: buffer,
    source: kind === "text" ? "paste" : kind,
    text: flattenText(ingest.tree),
    parties: extracted.parties.map((p) => p.name),
    playbookId: playbook.id,
    ...(reading.sec_exhibit ? { secExhibit: true } : {}),
  });

  return {
    ingest,
    extracted,
    body_text: bodyText,
    dkb,
    playbook,
    ...(related_documents.length > 0 ? { related_documents } : {}),
    source_file: { name: file.name, sha256: ingest.sha256, size_bytes: buffer.byteLength },
    ...(kind === "docx" ? { original_docx_bytes: buffer } : {}),
    match: {
      playbook_id: match.playbook_id,
      confidence: match.confidence,
      reasoning: match.reasoning,
      ...(nearMissOf(match) ? { near_type: nearMissOf(match)!.playbook_id } : {}),
    },
    secondary_playbooks,
    ...(secondarySelection.omitted > 0
      ? { secondary_families_omitted: secondarySelection.omitted }
      : {}),
    delivery,
  };
}

/**
 * Run each clearly-present secondary family's own rule set as a separate
 * scan (spec-v6 multi-family activation). We run ONLY the rules gated to
 * that family (not the ungated launch rules, which already ran in the
 * primary run) so each secondary result is purely that family's specialized
 * checks. Deterministic: the caller pre-sorts `secondaryPlaybooks` and
 * `executed_at` is blanked. Shared by the single-document `runReport` and the
 * multi-document `prepareBundle` so a composite document is scanned the same
 * way whether it arrives alone or inside a bundle.
 */
/**
 * Frame-filtering wrapper over the shared runner. The engine-level owner is
 * `src/engine/secondary-families.ts`; compliance FRAMES are a browser-side
 * chip toggle with no headless equivalent, so that narrowing stays here.
 */
async function runSecondaryFamilies(
  secondaryPlaybooks: ReadonlyArray<Playbook>,
  ctx: {
    tree: PreparedDocument["ingest"]["tree"];
    extracted: PreparedDocument["extracted"];
    dkb: DKB;
    source_file: PreparedDocument["source_file"];
  },
  activeFrames?: ReadonlyArray<ComplianceFrame>,
): Promise<SecondaryFamilyResult[]> {
  const allRules = filterRulesByFrames(
    [
      ...LAUNCH_RULES,
      ...V3_RULES,
      ...V4_RULES,
      ...V5_RULES,
      ...V6_RULES,
      ...V7_RULES,
    ] as readonly Rule[],
    activeFrames,
  );
  return runSecondaryFamiliesShared(secondaryPlaybooks, allRules, ctx);
}

/**
 * Phase 2: run engine (optionally frame-filtered) + build reports +
 * detect v3 family + compute frame defaults. Idempotent given a
 * `PreparedDocument`; expected to be called multiple times for a
 * given prepared payload as the user toggles compliance-frame chips.
 */
export async function runReport(
  prepared: PreparedDocument,
  hooks: PipelineProgress = {},
  options: PipelineOptions = {},
): Promise<PipelineResult> {
  const ruleSet = filterRulesByFrames(
    [
      ...LAUNCH_RULES,
      ...V3_RULES,
      ...V4_RULES,
      ...V5_RULES,
      ...V6_RULES,
      ...V7_RULES,
    ] as readonly Rule[],
    options.active_frames,
  );
  const onRuleProgress = ({
    rule,
    index,
    total,
    fired,
  }: {
    rule: Rule;
    index: number;
    total: number;
    fired: boolean;
  }): void => {
    hooks.onProgress?.((index + 1) / total);
    hooks.onRule?.(rule, fired);
  };

  // v6 Part II: when a user-supplied playbook is active, drive the run
  // through the custom-playbook orchestrator (built-in catalog narrowed +
  // custom interpreter merged). Otherwise run the built-in catalog as before.
  let run: EngineRun;
  let customProvenance: PipelineResult["custom_playbook"];
  let negotiationPosture: NegotiationPosture | undefined;
  if (options.custom_playbook) {
    const custom = await runWithCustomPlaybook({
      rules: ruleSet as readonly Rule[],
      matched_playbook: prepared.playbook,
      custom_playbook: options.custom_playbook,
      tree: prepared.ingest.tree,
      extracted: prepared.extracted,
      dkb: prepared.dkb,
      source_file: prepared.source_file,
      playbook_match_confidence: prepared.match.confidence,
      playbook_match_reasoning: prepared.match.reasoning,
      executed_at: new Date().toISOString(),
      onRule: onRuleProgress,
    });
    run = custom.run;
    customProvenance = {
      id: options.custom_playbook.id,
      name: options.custom_playbook.name,
      mode: options.custom_playbook.mode ?? "augment",
      custom_finding_count: custom.custom_finding_count,
      builtin_finding_count: custom.builtin_finding_count,
      unevaluable: custom.custom.unevaluable,
    };
    // spec-v10 Thrust A — tiered negotiation posture, evaluated when the
    // playbook defines positions. Additive (own posture_hash, outside the run).
    const positions = options.custom_playbook.negotiation_positions;
    if (positions && positions.length > 0) {
      // add-negotiation-ladder-playbooks — size bands from the labeled total, as the CLI does.
      negotiationPosture = await evaluateNegotiationPosture(
        resolvePositionsFromDocument(positions, prepared.ingest.tree),
        {
          tree: prepared.ingest.tree,
          extracted: prepared.extracted,
        },
      );
    }
  } else {
    // add-filing-format-lint — activate the FILE pack when a court profile is
    // selected and a filing playbook matched. A no-op otherwise, so the run is
    // byte-identical to before this feature.
    const filingWiring = activateFiling(
      options.filing,
      prepared.playbook.id,
      prepared.ingest,
      ruleSet as readonly Rule[],
    );
    // add-privacy-notice-pack — layer the PNOT rules for the asserted regimes.
    const privacyWiring = activatePrivacyNotice(
      options.regimes ?? [],
      prepared.playbook.id,
      filingWiring.rules,
    );
    // add-estate-planning-pack — layer the estate-checks rules when asserted.
    const estateWiring = activateEstateChecks(
      options.estate_checks ?? false,
      prepared.playbook.id,
      privacyWiring.rules,
      options.estate_state,
    );
    // add-readability-measure — READ-001/002 when a standard is asserted.
    const readableWiring = activateReadability(options.readability, estateWiring.rules);
    const ruleOptions = { ...(filingWiring.options ?? {}), ...(readableWiring.options ?? {}) };
    run = await runEngine({
      rules: readableWiring.rules,
      ctx: {
        tree: prepared.ingest.tree,
        extracted: prepared.extracted,
        dkb: prepared.dkb,
        playbook: prepared.playbook,
        ...(Object.keys(ruleOptions).length > 0 ? { options: ruleOptions } : {}),
      },
      source_file: prepared.source_file,
      playbook_match_confidence: prepared.match.confidence,
      playbook_match_reasoning: prepared.match.reasoning,
      ...(filingWiring.filing_profile ? { filing_profile: filingWiring.filing_profile } : {}),
      ...(privacyWiring.asserted_regimes
        ? { asserted_regimes: privacyWiring.asserted_regimes }
        : {}),
      ...(estateWiring.estate_checks_asserted ? { estate_checks_asserted: true } : {}),
      ...(estateWiring.asserted_state ? { asserted_state: estateWiring.asserted_state } : {}),
      ...(readableWiring.asserted_readability
        ? { asserted_readability: readableWiring.asserted_readability }
        : {}),
      executed_at: new Date().toISOString(),
      onRule: onRuleProgress,
    });
  }

  // Multi-family activation (spec-v6): run each clearly-present secondary
  // family's own rule set as a separate scan. Skipped when a custom playbook
  // drives the run (its mode already redefines the rule semantics).
  const secondary_families: SecondaryFamilyResult[] = options.custom_playbook
    ? []
    : await runSecondaryFamilies(
        prepared.secondary_playbooks,
        {
          tree: prepared.ingest.tree,
          extracted: prepared.extracted,
          dkb: prepared.dkb,
          source_file: prepared.source_file,
        },
        options.active_frames,
      );

  // spec-v9 Thrust C — compute the critical-dates register (additive, its own
  // hash, outside result_hash). Empty register → omitted, no surfaces shown.
  // add-deadline-computation — an asserted profile resolves court-day offsets.
  const critical_dates = await buildCriticalDates(
    prepared.extracted,
    prepared.ingest.tree,
    options.deadline,
  );
  const hasCriticalDates = critical_dates.register.length > 0;
  // spec-v9 Thrust B — consolidate the closing checklist from the run's own
  // readiness findings plus the delivery handoff items (render-side, outside
  // result_hash). Empty checklist → omitted, no surfaces shown.
  const closing_checklist = buildClosingChecklist(
    run,
    (prepared.delivery?.findings ?? []).map((f) => ({
      rule_id: f.rule_id,
      title: f.title,
      count: f.count,
    })),
  );
  const hasChecklist = closing_checklist.items.length > 0;
  // The v9 "Last Look" surfaces, bundled once and threaded into every output
  // format (DOCX/HTML/SARIF, alongside the JSON block) so the report carries
  // the same Clean-to-send / Ready-to-sign / Critical-dates content everywhere.
  const v9surfaces = {
    delivery: prepared.delivery,
    criticalDates: hasCriticalDates ? critical_dates : undefined,
    closingChecklist: hasChecklist ? closing_checklist : undefined,
    relatedDocuments: prepared.related_documents,
    secondaryFamiliesOmitted: prepared.secondary_families_omitted,
  };
  // The v3 report sections (§§56–58). Same producer the CLI uses, so the two
  // surfaces render the same pages from the same document — the parity this
  // layer never had, because nothing constructed the argument on either side.
  const v3Inputs = buildV3ReportInputs(prepared.ingest.tree, {
    parties: prepared.extracted.parties,
    dkb_build_date: prepared.dkb.manifest.built_at,
  });
  const docx_blob = await buildDocxReport(
    run,
    prepared.ingest,
    prepared.dkb,
    prepared.playbook,
    hasV3Sections(v3Inputs) ? v3Inputs : undefined,
    prepared.extracted,
    secondary_families,
    v9surfaces,
    negotiationPosture,
  );
  const json_blob = buildJsonReport(
    run,
    prepared.ingest,
    prepared.playbook,
    secondary_families,
    prepared.extracted,
    prepared.delivery,
    hasCriticalDates ? critical_dates : undefined,
    hasChecklist ? closing_checklist : undefined,
    negotiationPosture,
    dkbCurrency(prepared.dkb.manifest),
    undefined,
    prepared.related_documents,
    prepared.secondary_families_omitted,
  );
  const fixlist_md_blob = fixListMarkdownBlob(
    run,
    prepared.extracted,
    dkbCurrency(prepared.dkb.manifest),
    prepared.ingest,
  );
  const fixlist_csv_blob = fixListCsvBlob(run, dkbCurrency(prepared.dkb.manifest));
  const obligations_csv_blob = obligationsCsvBlob(prepared.extracted);
  const deadlines_ics_blob = deadlinesIcsBlob(prepared.extracted);
  const deadlines_dated = collectDeadlines(prepared.extracted).events.length > 0;
  // v8 Steps 141–142 — SARIF (machine-readable) + standalone HTML (print-clean),
  // now carrying the v9 surfaces (HANDOFF-*/DATE-* results · the three sections).
  const sarif_blob = sarifBlob(
    run,
    v9surfaces,
    dkbCurrency(prepared.dkb.manifest),
    prepared.ingest,
    undefined,
    // The state-law overlays, so the CI surface carries what the report and the
    // card already show. Outside `run`, exactly as the JSON and HTML paths take
    // it, so `result_hash` is untouched.
    prepared.extracted,
  );
  const html_blob = htmlReportBlob(
    run,
    prepared.ingest,
    prepared.dkb,
    prepared.playbook,
    v9surfaces,
    negotiationPosture,
    secondary_families,
    undefined,
    prepared.extracted,
  );

  const v3_detection = detectV3Family(prepared.extracted, prepared.body_text);
  const v3_frames = defaultFramesForPlaybook(prepared.playbook.id);
  const jurisdiction_overlays = selectStateOverlays(
    run.playbook_id,
    prepared.extracted.jurisdictions,
  );

  // add-filing-format-lint — the chosen court's results, or why they did not run.
  const filing_checks = filingChecksView(run, options.filing);
  // add-privacy-notice-pack — per-regime coverage table (found / not
  // detected), present only when the PNOT pack ran on this document. Same
  // projection the JSON/Markdown/DOCX exports render; outside result_hash.
  const regime_coverage =
    run.asserted_regimes && run.asserted_regimes.length > 0
      ? buildRegimeCoverage(
          run.asserted_regimes as RegimeId[],
          new Set(run.findings.filter((f) => f.rule_id.startsWith("PNOT-")).map((f) => f.rule_id)),
        )
      : undefined;

  const reviewed_docx_blob =
    prepared.original_docx_bytes && run.findings.length > 0
      ? reviewedDocxBlob(prepared.original_docx_bytes, run)
      : undefined;
  const certificate_docx_blob = await buildCertificateDocx(run);
  const certificate_json_blob = certificateJsonBlob(await buildCertificateJson(run));
  const definitionsReport = await buildDefinitionsReport(prepared.extracted, prepared.ingest.tree);
  const definitions_csv_blob = definitionsCsvBlob(definitionsReport);
  const definitions_json_blob = definitionsJsonBlob(definitionsReport);

  const abstract = await buildDocumentAbstract({
    file: run.source_file.name,
    tree: prepared.ingest.tree,
    run,
    playbookName: prepared.playbook.name,
    extracted: prepared.extracted,
    pageCount: prepared.ingest.page_count,
  });
  const abstractInventory = await buildInventory([abstract]);
  const abstract_csv_blob = new Blob([buildInventoryCsv(abstractInventory)], { type: "text/csv" });
  const abstract_json_blob = new Blob([buildInventoryJson(abstractInventory)], {
    type: "application/json",
  });
  const results = renderResults(
    buildResultsModel({
      run,
      abstract,
      delivery: prepared.delivery?.findings,
      isSigner: signerTest(prepared.ingest.tree, prepared.extracted.parties),
      reportUrl: (f) =>
        reportLinkForFinding(run, f, { customPlaybook: Boolean(options.custom_playbook) }),
    }),
  );

  return {
    ingest: prepared.ingest,
    run,
    results,
    playbook: prepared.playbook,
    match_reasoning: prepared.match.reasoning,
    ...(prepared.match.near_type ? { near_type: prepared.match.near_type } : {}),
    docx_blob,
    json_blob,
    fixlist_md_blob,
    fixlist_csv_blob,
    obligations_csv_blob,
    deadlines_ics_blob,
    deadlines_dated,
    sarif_blob,
    html_blob,
    ...(reviewed_docx_blob ? { reviewed_docx_blob } : {}),
    certificate_docx_blob,
    certificate_json_blob,
    definitions_csv_blob,
    definitions_json_blob,
    abstract_csv_blob,
    abstract_json_blob,
    tracked_changes: prepared.original_docx_bytes
      ? hasTrackedChanges(prepared.original_docx_bytes)
      : false,
    v3_detection,
    v3_frames,
    ...(options.active_frames ? { active_frames: options.active_frames } : {}),
    custom_playbook: customProvenance,
    secondary_families,
    ...(prepared.secondary_families_omitted
      ? { secondary_families_omitted: prepared.secondary_families_omitted }
      : {}),
    jurisdiction_overlays,
    ...(regime_coverage ? { regime_coverage } : {}),
    ...(filing_checks ? { filing_checks } : {}),
    delivery: prepared.delivery,
    ...(negotiationPosture
      ? {
          negotiation_posture: negotiationPosture,
          negotiation_posture_md_blob: negotiationPostureMarkdownBlob(negotiationPosture),
          negotiation_posture_csv_blob: negotiationPostureCsvBlob(negotiationPosture),
          negotiation_sheet_blob: negotiationSheetBlob(
            negotiationPosture,
            options.custom_playbook?.name,
          ),
        }
      : {}),
    ...(hasCriticalDates
      ? {
          critical_dates,
          critical_dates_md_blob: criticalDatesMarkdownBlob(critical_dates),
          critical_dates_ics_blob: criticalDatesIcsBlob(critical_dates),
        }
      : {}),
    ...(hasChecklist
      ? {
          closing_checklist,
          closing_checklist_md_blob: closingChecklistMarkdownBlob(closing_checklist),
          closing_checklist_csv_blob: closingChecklistCsvBlob(closing_checklist),
        }
      : {}),
  };
}

/**
 * Built-in catalog rule ids the single-document pipeline runs, in catalog
 * order. Exposed so the (eager) playbook panel can compute a custom-playbook
 * {@link previewCustomPlaybook} preview against the *real* catalog without
 * pulling the whole engine into the marketing-page bundle — the panel
 * dynamic-imports this module (already preloaded on hover/drag) on demand.
 */
export function catalogRuleIds(): string[] {
  return [...LAUNCH_RULES, ...V3_RULES, ...V4_RULES, ...V5_RULES, ...V6_RULES, ...V7_RULES].map(
    (r) => r.id,
  );
}

/**
 * Validate raw playbook JSON text and, on success, compute the catalog-aware
 * preview in one call — the shape the playbook panel renders. Re-exported
 * through this (lazy) chunk so the eager UI bundle stays free of `zod`.
 */
// add-negotiation-ladder-playbooks — party-role resolution for the tab's role
// picker. Re-exported through this (lazy) chunk, like the validator above, so
// the eager UI bundle stays free of `zod`.
export { resolvePositionsForRole } from "../playbooks/index.js";
// add-filing-format-lint — court-profile resolution for the tab's court picker,
// re-exported through this lazy chunk so the eager UI bundle stays free of the
// profile data and `zod`.
export { getCourtProfile } from "../filing/court-profile.js";
// add-deadline-computation — likewise for the tab's deadline-profile picker.
export { getDeadlineProfile } from "../deadlines/profile.js";

export function validateAndPreviewPlaybook(
  text: string,
):
  | { ok: true; playbook: CustomPlaybook; preview: CustomPlaybookPreview }
  | { ok: false; errors: string[] } {
  const parsed = parseCustomPlaybookJson(text);
  if (!parsed.ok) return parsed;
  const preview = previewCustomPlaybook(parsed.playbook, {
    rule_ids: catalogRuleIds(),
    version: RULE_CATALOG_VERSION,
  });
  return { ok: true, playbook: parsed.playbook, preview };
}

/**
 * Run the full pipeline end-to-end. Returns the `PreparedDocument`
 * alongside the `PipelineResult` so the UI can retain it for a
 * later `runReport` call when compliance-frame chips toggle.
 */
export async function runPipeline(
  file: File,
  kind: AcceptedKind,
  hooks: PipelineProgress = {},
  config: PipelineConfig = {},
  options: PipelineOptions = {},
): Promise<PipelineResult & { prepared: PreparedDocument }> {
  // The SEC-exhibit assertion reaches the delivery scan, which runs while the
  // document is prepared; every other option is read by the report.
  const prepared = await prepareDocument(
    file,
    kind,
    config,
    hooks,
    options.sec_exhibit ? { sec_exhibit: true } : {},
  );
  const report = await runReport(prepared, hooks, options);
  return { ...report, prepared };
}

/** A signed copy the tab cannot compare (no text layer), with the reason. */
export class ExecutedRefusedError extends Error {}

/**
 * A signed copy, analyzed to be checked against its final
 * (add-executed-copy-conformity): the CLI's `compareExecuted` — analyzed as
 * itself, and held to the final's type only when routing moved, since a
 * signed copy is one document with its final by construction. An image-only
 * scan has no text to compare, and no surface runs OCR, so it is refused.
 */
export async function runExecutedComparison(
  file: File,
  kind: AcceptedKind,
  finalPlaybookId: string,
  hooks: PipelineProgress = {},
  config: PipelineConfig = {},
  options: PipelineOptions = {},
): Promise<PipelineResult> {
  let signed = await runReport(await prepareDocument(file, kind, config, hooks), hooks, options);
  if (signed.run.playbook_id !== finalPlaybookId) {
    signed = await runReport(
      await prepareDocument(file, kind, config, hooks, { playbook_id: finalPlaybookId }),
      hooks,
      options,
    );
  }
  if (signed.ingest.word_count === 0) {
    throw new ExecutedRefusedError(
      `${file.name} has no text layer, so there is nothing to compare. It looks like an image-only scan, and no Vaulytica surface runs OCR: run OCR on it first (Acrobat, Preview or the scanner's software), then compare again.`,
    );
  }
  return signed;
}

/** A file the tab cannot read as a redline, with the reason (as the CLI's `RedlineRefusedError`). */
export class RedlineRefusedError extends Error {}

/** Whether a DOCX carries tracked changes, so its two readings differ. */
export function hasTrackedChanges(bytes: ArrayBuffer): boolean {
  const c = countRevisions(bytes);
  return c.insertions + c.deletions + c.moves > 0;
}

/**
 * The two readings of one DOCX redline (add-redline-two-sided-analysis):
 * every tracked change rejected, the draft as it stood, and every change
 * accepted, the draft the reviser wants. Mirrors the CLI's `compareRedline`
 * — the same suffixed names (they are inside `result_hash`), the revision
 * held to the rejected reading's type — so the comparison hashes the same on
 * both surfaces. Also returns the revisions' texts and authors, for
 * attribution.
 */
export async function runRedlineComparison(
  file: File,
  hooks: PipelineProgress = {},
  config: PipelineConfig = {},
  options: PipelineOptions = {},
): Promise<{
  base: PipelineResult;
  revised: PipelineResult;
  revisions: RevisionText[];
}> {
  if (!file.name.toLowerCase().endsWith(".docx")) {
    throw new RedlineRefusedError(`${file.name} is not a Word redline (.docx).`);
  }
  const bytes = await file.arrayBuffer();
  if (!hasTrackedChanges(bytes)) {
    throw new RedlineRefusedError(
      `${file.name} has no tracked changes, so both of its readings are the same document.`,
    );
  }
  const reading = (suffix: string): File =>
    new File([bytes], `${file.name}#${suffix}`, { type: file.type });
  const run = async (
    suffix: "rejected" | "accepted",
    playbook_id?: string,
  ): Promise<PipelineResult> =>
    runReport(
      await prepareDocument(reading(suffix), "docx", config, hooks, {
        revisions: suffix,
        ...(playbook_id ? { playbook_id } : {}),
      }),
      hooks,
      options,
    );
  const base = await run("rejected");
  let revised = await run("accepted");
  if (revised.run.playbook_id !== base.run.playbook_id) {
    revised = await run("accepted", base.run.playbook_id);
  }
  const xml = inflateOoxmlParts(bytes, new Set(["word/document.xml"]))["word/document.xml"] ?? "";
  return { base, revised, revisions: collectRevisionTexts(xml) };
}

async function ensureDkb(base: string): Promise<DKB> {
  if (cachedDkb) return cachedDkb;
  cachedDkb = await loadDkb({ base });
  return cachedDkb;
}

async function ensurePlaybooks(base: string): Promise<Playbook[]> {
  if (cachedPlaybooks) return cachedPlaybooks;
  // Parallel fetch — the service worker pre-caches `/playbooks/*` so
  // these are all the same network round-trip in practice, and on
  // a cold load the HTTP/2 multiplexing handles them fine. Order in
  // the result array still mirrors `LAUNCH_PLAYBOOK_IDS` because
  // `Promise.all` preserves index.
  const responses = await Promise.all(
    LAUNCH_PLAYBOOK_IDS.map(async (id) => {
      const res = await fetch(`${base}/${id}.json`);
      if (!res.ok) throw new Error(`failed to load playbook ${id}: ${res.status}`);
      return parsePlaybook(await res.json());
    }),
  );
  cachedPlaybooks = responses;
  return cachedPlaybooks;
}

/**
 * Load the bundled v3 + v4 playbook manifest (`playbooks/extended.json`,
 * spec-v6 full-catalog wiring). One fetch — SW-cached like the launch
 * playbooks. These become match candidates only when the document signals
 * their family (see {@link selectMatchCandidates}); their rules fire via
 * `applies_to_playbooks` once matched. A missing/204 manifest degrades
 * gracefully to launch-only matching (the prior behavior) rather than
 * throwing, so a stale deploy can never break the common path.
 */
async function ensureExtendedPlaybooks(base: string): Promise<Playbook[]> {
  if (cachedExtendedPlaybooks) return cachedExtendedPlaybooks;
  try {
    const res = await fetch(`${base}/extended.json`);
    if (!res.ok) {
      cachedExtendedPlaybooks = [];
      return cachedExtendedPlaybooks;
    }
    const raw = (await res.json()) as unknown[];
    cachedExtendedPlaybooks = raw.map((p) => parsePlaybook(p));
  } catch {
    // Network/parse failure → fall back to launch-only matching.
    cachedExtendedPlaybooks = [];
  }
  return cachedExtendedPlaybooks;
}

export function countsBySeverity(run: EngineRun): {
  critical: number;
  warning: number;
  info: number;
} {
  const out = { critical: 0, warning: 0, info: 0 };
  for (const f of run.findings) out[f.severity]++;
  return out;
}

/* -------------------------------------------------------------------------- */
/* Multi-document bundle pipeline (spec-v4.md §8 / §11, LAUNCH row v4-d)      */
/* -------------------------------------------------------------------------- */

export type BundlePipelineHooks = {
  /** Fraction in [0, 1] across the whole bundle (per-doc progress merged). */
  onProgress?: (fraction: number) => void;
  /** Fired as documents finish ingest, before engine runs. */
  onDocumentReady?: (filename: string, index: number, total: number) => void;
  /** Fired once after the DKB loads. */
  onDkbLoaded?: (version: string) => void;
};

export type BundlePerDocument = {
  filename: string;
  run: EngineRun;
  playbook: Playbook;
  match_reasoning: string;
  /**
   * Per-document ingest + extracted data, retained so the bundle
   * "everything" archive (spec-v8 §25) can emit per-document fix-lists,
   * deadlines `.ics`, and JSON without re-ingesting. Same payloads the
   * per-doc DOCX/JSON were already built from.
   */
  ingest: IngestResult;
  extracted: import("../extract/types.js").ExtractedData;
  /**
   * The member's critical-dates register, under the chosen deadline rule
   * (`options.deadline`) when there is one — the register `analyze <dir>
   * --critical-dates` writes per file. Absent when it would be empty.
   */
  critical_dates?: CriticalDatesRegister;
  docx_blob: Blob;
  json_blob: Blob;
  /** v3 family auto-detection (spec-v3 §60), computed per-doc. */
  v3_detection: V3Detection;
  /**
   * Additional families this document also contains beyond the primary match
   * (spec-v6 multi-family activation). A composite document inside a bundle is
   * scanned the same way it would be if dropped alone — every present family's
   * rule set runs, not just the primary playbook's. Empty for a single-family
   * document. Rides through to the per-doc DOCX/JSON downloads and the
   * consolidated bundle report's per-document subsection.
   */
  secondary_families: SecondaryFamilyResult[];
  /**
   * Clearly-present families the per-document cap left UNSCANNED. Absent when
   * the cap did not bite.
   */
  secondary_families_omitted?: number;
  /**
   * Negotiation posture for this document (spec-v12 Thrust B). Present only
   * when the active custom playbook defines `negotiation_positions`; each
   * document in the bundle is classified against the **same** positions, so
   * the postures can be diffed across the bundle into a cross-document
   * coherence. Additive — its own `posture_hash`, outside `run.result_hash`.
   */
  negotiation_posture?: NegotiationPosture;
  /**
   * The pre-disclosure scan this member would get dropped alone, so its row on
   * the results page counts what its own page would (add-results-page). Feeds
   * the page only: the bundle reports carry `production_deliveries` as before.
   */
  delivery?: DeliveryReport;
};

export type BundlePipelineResult = {
  documents: BundlePerDocument[];
  rejected: Array<{ filename: string; reason: string }>;
  consistency: ConsistencyRun;
  /** The results page for the bundle (extend-results-page-to-bundles-and-comparisons). */
  results: RenderedPage;
  bundle_docx_blob: Blob;
  bundle_json_blob: Blob;
  /**
   * The inventory (add-contract-abstract-inventory): one row per document and
   * one per skipped file — the CLI's `inventory-csv` / `inventory-json`.
   */
  inventory_csv_blob: Blob;
  inventory_json_blob: Blob;
  /**
   * Cross-document negotiation-posture coherence (spec-v12 Thrust B). Present
   * only when the active custom playbook defines `negotiation_positions` (so
   * every document carries a posture against the **same** ladder). Reports,
   * per front, whether the bundle holds one rung (`aligned`), disagrees
   * (`divergent`), is stated by one (`single`), or stated by none (`unstated`),
   * plus the binding floor. Additive — its own `coherence_hash`, outside every
   * `result_hash` and the bundle fingerprint.
   */
  posture_coherence?: PostureCoherence;
  /**
   * Bundle "everything" archive (spec-v8 §25): a single deterministic ZIP
   * holding the consolidated DOCX, the bundle JSON, and per-document
   * fix-list (Markdown + CSV), deadlines `.ics`, and JSON — so a portfolio
   * review is one download instead of a dozen.
   */
  bundle_zip_blob: Blob;
  /**
   * Bundle-level production-QA reconciliation (add-production-qa-pack). Present
   * only when a privilege-log `.csv` rode in with the bundle. The UI surfaces it
   * as a "Production QA" section in the bundle-complete state; both the bundle
   * DOCX and JSON downloads also carry it. Additive — its own
   * `production_qa_hash`, outside the bundle fingerprint.
   */
  production_qa?: ProductionQaReport;
};

/**
 * Cached output from the expensive bundle-pre-engine phase
 * (ingest + extract + per-doc engine + per-doc reports + consistency
 * doc shapes). The bundle-complete UI retains a `PreparedBundle` so
 * the spec-v3 §62 cross-doc consistency toggle can re-run via
 * `runBundleReport` without re-ingesting every document.
 */
/** A bundle member before `runBundleReport` has built its DOCX. */
export type PreparedBundleDocument = Omit<BundlePerDocument, "docx_blob">;

export type PreparedBundle = {
  documents: PreparedBundleDocument[];
  rejected: Array<{ filename: string; reason: string }>;
  /**
   * Per-document tree + extracted payloads needed to re-run the
   * cross-doc consistency engine. Held alongside the per-doc engine
   * runs so a toggle only re-runs the cheap consistency pass.
   */
  consistency_docs: ConsistencyDocument[];
  dkb: DKB;
  /**
   * The single privilege-log `.csv` dropped alongside the documents
   * (add-production-qa-pack), decoded to text. Present only when the bundle
   * carried exactly one `.csv` data member; drives the trailing Production-QA
   * reconciliation in `runBundleReport`. Absent for every ordinary
   * (documents-only) bundle, so those bundles are byte-unchanged.
   */
  privilege_log?: PrivilegeLogMember;
  /**
   * Companion documents the package's own families name but the package does
   * not contain. Computed here because this is the one place that holds both
   * the package and the full catalog the ids must resolve against; rendered by
   * `runBundleReport`. Absent when nothing is missing, so an ordinary bundle
   * is byte-unchanged.
   */
  companion_gaps?: CompanionGap[];
  /**
   * Per-document pre-production HANDOFF scans (add-production-qa-pack),
   * populated only when a privilege log rode in with the bundle. Fed into the
   * production-QA report's delivery roll-up in `runBundleReport`. Absent for an
   * ordinary (documents-only) bundle.
   */
  production_deliveries?: DeliveryReport[];
};

/**
 * Resolve the dropped file list into the raw candidate-bundle shape
 * consumed by `planBundle`. Handles the v4 §8 zip-bundle case: a single
 * `.zip` drop is unpacked client-side and its accepted entries are
 * promoted to the candidate list.
 */
export async function expandBundleInputs(
  files: ReadonlyArray<File>,
  skipped?: Array<{ filename: string; reason: string }>,
): Promise<Array<{ filename: string; bytes: ArrayBuffer; size_bytes: number }>> {
  if (files.length === 1 && files[0]!.name.toLowerCase().endsWith(".zip")) {
    const bytes = await files[0]!.arrayBuffer();
    const names: string[] = [];
    const entries = extractZipEntries(bytes, names);
    for (const n of names) skipped?.push({ filename: n, reason: rejectionForFilename(n) });
    return entries;
  }
  // Defensive: ignore unsupported extensions up-front; `planBundle`
  // would reject them with per-file messages, but for the UI we want a
  // tighter, deterministic list to feed the engine (an unsupported file
  // must not count toward the bundle caps or be read into memory).
  // Documents plus the `.csv` privilege-log data member
  // (add-production-qa-pack) are kept; `prepareBundle` partitions the log
  // out before doc planning. The rest are named in `skipped`, so the
  // "Skipped" list says why the count went down; hidden files (.DS_Store)
  // are clutter the user never chose and stay unnamed.
  const accepted: File[] = [];
  for (const f of files) {
    if (classifyExtension(f.name) !== null || classifyDataMember(f.name) !== null) {
      accepted.push(f);
    } else if (!f.name.startsWith(".")) {
      skipped?.push({ filename: f.name, reason: rejectionForFilename(f.name) });
    }
  }
  return filesToCandidates(accepted);
}

/**
 * Phase 1 (bundle path): ingest + extract + per-doc engine + per-doc
 * reports for every accepted file in the dropped bundle. Mirrors
 * `prepareDocument` for the single-doc path. The output is reused
 * across cross-doc-consistency toggle re-runs (spec-v3 §62) so the
 * toggle costs one consistency pass + one bundle-report rebuild, not
 * a full re-ingest of every document.
 */
export async function prepareBundle(
  files: ReadonlyArray<File>,
  hooks: BundlePipelineHooks = {},
  config: PipelineConfig = {},
  options: PipelineOptions = {},
): Promise<PreparedBundle> {
  if (files.length === 0) throw new Error(BUNDLE_CAP_MESSAGE);

  // 1. Resolve raw bytes (handles single-zip and multi-file). The candidate
  // list may include a `.csv` privilege-log data member (add-production-qa-pack)
  // for either input path — a multi-file/folder drop or a `.zip` bundle.
  const skippedInputs: Array<{ filename: string; reason: string }> = [];
  const candidates = await expandBundleInputs(files, skippedInputs);

  // 1b. Partition the privilege-log `.csv` out of the candidates before doc
  // planning: it is the privilege log, not a document to ingest. Done at the
  // candidate level (not the raw drop) so it works uniformly whether the log was
  // dropped alongside the documents or lived inside a `.zip` bundle.
  const { member: privilege_log, rejected: dataRejected } = selectPrivilegeLogMember(candidates);
  const docCandidates = candidates.filter((c) => classifyDataMember(c.filename) === null);

  const plan = planBundle(docCandidates);
  if (!plan.ok) throw new Error(plan.reason);

  // 2. Load DKB + playbooks in parallel.
  const bundlePlaybookBase = config.playbook_base ?? DEFAULT_PLAYBOOK_BASE;
  const dkbPromise = ensureDkb(config.dkb_base ?? DEFAULT_DKB_BASE);
  const playbooksPromise = ensurePlaybooks(bundlePlaybookBase);
  const extendedPromise = ensureExtendedPlaybooks(bundlePlaybookBase);

  const accepted = plan.entries.filter((e): e is Extract<MultiIngestEntry, { ok: true }> => e.ok);
  const rejected: Array<{ filename: string; reason: string }> = plan.entries
    .filter((e): e is Extract<MultiIngestEntry, { ok: false }> => !e.ok)
    .map((e) => ({ filename: e.filename, reason: e.reason }))
    .concat(dataRejected, skippedInputs);

  if (accepted.length < 2) {
    // Spec-v4 §8: the bundle path is for ≥ 2 ingestable documents.
    // Smaller bundles are routed through the single-doc pipeline by the
    // UI; this error is the defensive fallback if a caller bypasses it.
    throw new Error(`Bundle requires at least 2 ingestable documents; got ${accepted.length}.`);
  }

  // 3. Ingest each accepted entry (parallel). Reuse the cached DKB.
  const dkb = await dkbPromise;
  hooks.onDkbLoaded?.(dkb.manifest.version);
  const launchPlaybooks = await playbooksPromise;
  const extendedPlaybooks = await extendedPromise;

  const total = accepted.length;
  const perDoc: PreparedBundleDocument[] = [];
  // Parallel array keeping each doc's tree + extracted so the
  // consistency pass can re-use them without re-ingesting.
  const consistencyDocs: ConsistencyDocument[] = [];
  // Pre-production HANDOFF sweep per document (add-production-qa-pack): only
  // run when a privilege log rode in with the bundle (i.e. this is a production
  // set about to go out), so an ordinary bundle pays nothing. Fills the
  // production-QA report's delivery roll-up.
  const productionDeliveries: DeliveryReport[] = [];

  // Per-doc progress accumulator: each doc contributes 1/total of the
  // overall bar; within a doc, progress runs 0 → 1 as rules fire.
  const perDocProgress = new Array<number>(total).fill(0);
  const reportTotal = (): void => {
    if (!hooks.onProgress) return;
    const sum = perDocProgress.reduce((a, b) => a + b, 0);
    hooks.onProgress(sum / total);
  };

  for (let i = 0; i < accepted.length; i++) {
    const entry = accepted[i]!;
    // Copy the container bytes before ingest ONLY when a HANDOFF sweep is due —
    // pdfjs may transfer/neuter its input buffer, and the delivery scan (run
    // after ingest, since it needs the extracted text) still needs the raw
    // container. Skipped entirely for csv-free bundles, so they are unaffected.
    const deliveryBytes = privilege_log ? entry.bytes.slice(0) : undefined;
    // And always for the member's own scan, which the results page reads.
    const containerBytes = entry.bytes.slice(0);
    // OCR off — see the single-document note.
    const ingest: IngestResult = await ingestByKind(entry.kind, entry.bytes, { allowOcr: false });

    hooks.onDocumentReady?.(entry.filename, i, total);

    if (deliveryBytes) {
      productionDeliveries.push(
        await scanDelivery({
          bytes: deliveryBytes,
          source: entry.kind === "text" ? "paste" : entry.kind,
          text: flattenText(ingest.tree),
        }),
      );
    }

    const extracted = extractAll(ingest.tree, {
      classifier: { vocab: { vocab: {} }, patterns: dkb.classifier.patterns },
      jurisdictionLookup: resolveJurisdictionId,
    });

    // Walk body text the same way the single-doc pipeline does so the
    // playbook matcher sees comparable surface area.
    const bodyParts: string[] = [];
    const walkSections = (
      sections: ReadonlyArray<{
        paragraphs: ReadonlyArray<{ runs: ReadonlyArray<{ text: string }> }>;
        children: ReadonlyArray<unknown>;
      }>,
    ): void => {
      for (const s of sections) {
        for (const p of s.paragraphs) for (const r of p.runs) bodyParts.push(r.text);
        walkSections(s.children as typeof sections);
      }
    };
    walkSections(ingest.tree.sections as unknown as Parameters<typeof walkSections>[0]);

    const titleSource = titleCorpus(ingest.tree, entry.filename);
    const bundleBody = bodyParts.join(" ");
    const candidates = selectMatchCandidates(launchPlaybooks, extendedPlaybooks, {
      title: titleSource,
      body: bundleBody,
      classified: extracted.classified,
      extracted,
    });
    const match = matchPlaybook(extracted, extracted.classified, candidates, {
      title: titleSource,
      body_text: bundleBody,
    });
    const playbook = candidates.find((p) => p.id === match.playbook_id) ?? launchPlaybooks[0]!;

    const docIndex = i;
    // Frame-filtered rule set (spec-v3 §61). When `options.active_frames`
    // is omitted, this returns the full LAUNCH+V3 set unchanged.
    const ruleSet = filterRulesByFrames(
      [
        ...LAUNCH_RULES,
        ...V3_RULES,
        ...V4_RULES,
        ...V5_RULES,
        ...V6_RULES,
        ...V7_RULES,
      ] as readonly Rule[],
      options.active_frames,
    );
    const sourceFile = {
      name: entry.filename,
      sha256: ingest.sha256,
      size_bytes: entry.size_bytes,
    };
    // add-privacy-notice-pack — layer the PNOT rules for the asserted regimes
    // onto this member, mirroring the single-document path. A no-op (member
    // run byte-identical) unless regimes are asserted AND this member matched
    // a privacy-notice playbook, so regime-free bundles keep their fingerprint.
    // add-filing-format-lint — the filing packs reach each bundle member as
    // they reach the single document (and every file of a CLI directory run):
    // CITE-### on any member that matched a filing playbook, FILE-### too when
    // a court is chosen. Every other member's rule set is returned untouched.
    const filingWiring = activateFiling(
      options.filing,
      playbook.id,
      ingest,
      ruleSet as readonly Rule[],
    );
    const privacyWiring = activatePrivacyNotice(
      options.regimes ?? [],
      playbook.id,
      filingWiring.rules,
    );
    // add-estate-planning-pack — the asserted checks / state reach each bundle
    // member the same way, dormant unless this member matched a will/trust/
    // codicil playbook, so estate-free bundles keep their fingerprint.
    const estateWiring = activateEstateChecks(
      options.estate_checks ?? false,
      playbook.id,
      privacyWiring.rules,
      options.estate_state,
    );
    // add-readability-measure — the asserted statute reaches each bundle member,
    // as it does the single document. Unlike the privacy and estate packs above
    // it is NOT playbook-gated, because nothing in a document says where it was
    // filed: the user's assertion is the whole gate, on one document or on a
    // folder of them. No assertion, no change — the member run and its
    // `result_hash` are byte-identical to before this wiring.
    const readableWiring = activateReadability(options.readability, estateWiring.rules);
    const ruleOptions = { ...(filingWiring.options ?? {}), ...(readableWiring.options ?? {}) };
    const run = await runEngine({
      rules: readableWiring.rules,
      ctx: {
        tree: ingest.tree,
        extracted,
        dkb,
        playbook,
        ...(Object.keys(ruleOptions).length > 0 ? { options: ruleOptions } : {}),
      },
      source_file: sourceFile,
      playbook_match_confidence: match.confidence,
      playbook_match_reasoning: match.reasoning,
      ...(filingWiring.filing_profile ? { filing_profile: filingWiring.filing_profile } : {}),
      ...(privacyWiring.asserted_regimes
        ? { asserted_regimes: privacyWiring.asserted_regimes }
        : {}),
      ...(estateWiring.estate_checks_asserted ? { estate_checks_asserted: true } : {}),
      ...(estateWiring.asserted_state ? { asserted_state: estateWiring.asserted_state } : {}),
      ...(readableWiring.asserted_readability
        ? { asserted_readability: readableWiring.asserted_readability }
        : {}),
      executed_at: new Date().toISOString(),
      onRule: ({ index, total: ruleTotal }) => {
        perDocProgress[docIndex] = (index + 1) / ruleTotal;
        reportTotal();
      },
    });

    // Multi-family activation (spec-v6): scan the other families this document
    // clearly contains so a composite document inside a bundle is treated the
    // same as one dropped alone. Unlike the single-doc path, the bundle's
    // per-doc engine run is always driven by the matched built-in playbook
    // (the custom playbook contributes only its posture positions, spec-v12
    // Thrust B), so the "custom mode redefines rule semantics" rationale that
    // skips secondaries single-doc does not apply here — they always run.
    const secondarySelection = selectSecondaryFamilies(
      extendedPlaybooks,
      { title: titleSource, body: bundleBody, classified: extracted.classified, extracted },
      match.playbook_id,
    );
    const secondary_families = await runSecondaryFamilies(
      secondarySelection.selected,
      { tree: ingest.tree, extracted, dkb, source_file: sourceFile },
      options.active_frames,
    );

    // spec-v12 Thrust B — per-document negotiation posture, evaluated when the
    // active custom playbook defines positions. Every document in the bundle is
    // classified against the **same** positions so the postures can be diffed
    // into a cross-document coherence. Additive (own posture_hash, independent
    // of which rule set drove the engine run above).
    // spec-v9 Thrust C / add-deadline-computation — the member's critical-dates
    // register, under the chosen deadline rule, as `analyze <dir>
    // --critical-dates` builds one per file. Outside every hash but its own.
    const critical_dates = await buildCriticalDates(extracted, ingest.tree, options.deadline);

    let negotiation_posture: NegotiationPosture | undefined;
    const bundlePositions = options.custom_playbook?.negotiation_positions;
    if (bundlePositions && bundlePositions.length > 0) {
      // add-negotiation-ladder-playbooks — each member's own labeled total picks its band.
      negotiation_posture = await evaluateNegotiationPosture(
        resolvePositionsFromDocument(bundlePositions, ingest.tree),
        {
          tree: ingest.tree,
          extracted,
        },
      );
    }

    // No DOCX here: it carries the §59 appendix, which needs the consistency
    // run, and that only exists in `runBundleReport`.
    const json_blob = buildJsonReport(
      run,
      ingest,
      playbook,
      secondary_families,
      extracted,
      undefined,
      undefined,
      undefined,
      undefined,
      dkbCurrency(dkb.manifest),
      undefined,
      undefined,
      secondarySelection.omitted,
    );

    const v3_detection = detectV3Family(extracted, bodyParts.join(" "));

    // The same scan, with the same inputs, as a document dropped alone.
    const delivery = await scanDelivery({
      bytes: containerBytes,
      source: entry.kind === "text" ? "paste" : entry.kind,
      text: flattenText(ingest.tree),
      parties: extracted.parties.map((p) => p.name),
      playbookId: playbook.id,
      ...(options.sec_exhibit ? { secExhibit: true } : {}),
    });

    perDoc.push({
      filename: entry.filename,
      delivery,
      run,
      playbook,
      match_reasoning: match.reasoning,
      ingest,
      extracted,
      json_blob,
      v3_detection,
      secondary_families,
      ...(secondarySelection.omitted > 0
        ? { secondary_families_omitted: secondarySelection.omitted }
        : {}),
      negotiation_posture,
      ...(critical_dates.register.length > 0 ? { critical_dates } : {}),
    });
    consistencyDocs.push({
      doc_id: `doc-${i + 1}-${entry.filename}`,
      source_file_name: entry.filename,
      playbook_id: playbook.id,
      tree: ingest.tree,
      extracted,
    });
  }

  // The companion field is a pointer between playbooks, so it can only be
  // resolved where the whole catalog is in hand — here, not in the renderer.
  const companion_gaps = missingCompanions(
    perDoc.map((d) => ({ playbook_id: d.playbook.id })),
    [...launchPlaybooks, ...extendedPlaybooks],
  );

  return {
    documents: perDoc,
    rejected,
    consistency_docs: consistencyDocs,
    dkb,
    ...(privilege_log ? { privilege_log } : {}),
    ...(productionDeliveries.length > 0 ? { production_deliveries: productionDeliveries } : {}),
    ...(companion_gaps.length > 0 ? { companion_gaps } : {}),
  };
}

/**
 * Phase 2 (bundle path): run the cross-doc consistency engine and
 * build the consolidated bundle DOCX + JSON. Cheap relative to
 * `prepareBundle` — the per-doc engine runs are already in the
 * `PreparedBundle`. Called both as part of the full pipeline and
 * standalone when the user flips the spec-v3 §62 consistency toggle
 * in the bundle-complete state.
 */
export async function runBundleReport(
  prepared: PreparedBundle,
  options: PipelineOptions = {},
): Promise<BundlePipelineResult> {
  // Cross-document consistency. When the user has toggled the §62
  // consistency switch off, the rules list collapses to an empty
  // array — the runner still produces a valid `ConsistencyRun`, but
  // findings + execution_log are empty so the cross-doc appendix
  // renders as "0 cross-document findings".
  const consistencyEnabled = options.cross_doc_consistency !== false;
  const consistency = await runConsistency({
    rules: consistencyEnabled ? ALL_CONSISTENCY_RULES : [],
    documents: prepared.consistency_docs,
    dkb: prepared.dkb,
    executed_at: new Date().toISOString(),
  });

  // Each member's own DOCX, built here rather than in `prepareBundle` so it
  // carries the §59 consistency appendix — as the CLI's per-document report
  // for the same bundle always has. With the toggle off the run is passed as
  // absent, not empty: an empty run prints "No cross-document conflicts were
  // detected", which is a claim about checks that did not run.
  const documents: BundlePerDocument[] = [];
  for (const d of prepared.documents) {
    const v3 = buildV3ReportInputs(d.ingest.tree, {
      parties: d.extracted.parties,
      dkb_build_date: prepared.dkb.manifest.built_at,
      ...(consistencyEnabled ? { consistency } : {}),
    });
    const docx_blob = await buildDocxReport(
      d.run,
      d.ingest,
      prepared.dkb,
      d.playbook,
      hasV3Sections(v3) ? v3 : undefined,
      d.extracted,
      d.secondary_families,
      d.secondary_families_omitted
        ? { secondaryFamiliesOmitted: d.secondary_families_omitted }
        : undefined,
    );
    documents.push({ ...d, docx_blob });
  }

  // spec-v12 Thrust B — cross-document posture coherence. Computed only when
  // every document carries a posture (the active custom playbook defined
  // positions, applied to all of them against the same ladder). A bundle is
  // always ≥2 documents, so when postures are present there is something to
  // compare; absent positions, the coherence is omitted and every bundle
  // golden is unchanged.
  const coherenceInputs: CoherenceInput[] = prepared.documents
    .filter((d) => d.negotiation_posture)
    .map((d) => ({ document: d.filename, posture: d.negotiation_posture! }));
  const posture_coherence =
    coherenceInputs.length === prepared.documents.length && coherenceInputs.length >= 2
      ? await bundlePostureCoherence(coherenceInputs)
      : undefined;

  // add-production-qa-pack — when a privilege-log `.csv` rode in with the
  // bundle, reconcile Bates numbering (from the document filenames) and the
  // log against the produced set. The privilege log's own filename is a member
  // too (matching the CLI's `--production-qa`). Held outside the bundle
  // fingerprint; omitted for csv-free bundles so they stay byte-identical.
  const production_qa: ProductionQaReport | undefined = prepared.privilege_log
    ? await buildProductionQaReport({
        filenames: [...prepared.documents.map((d) => d.filename), prepared.privilege_log.filename],
        logCsv: prepared.privilege_log.csv,
        deliveries:
          prepared.production_deliveries && prepared.production_deliveries.length > 0
            ? prepared.production_deliveries
            : undefined,
      })
    : undefined;

  // Disambiguate `doc_id` when two members share a basename (e.g. `sub1/x.pdf`
  // and `sub2/x.pdf` in a zip). Otherwise both collapse to `doc-x.pdf`, and the
  // "everything" archive (keyed by doc_id) silently overwrites one document's
  // exports while the bundle JSON emits duplicate ids. Suffix ONLY collisions,
  // so a bundle of uniquely-named members is byte-identical to before.
  const nameCounts = new Map<string, number>();
  for (const d of prepared.documents)
    nameCounts.set(d.filename, (nameCounts.get(d.filename) ?? 0) + 1);
  const nameIndex = new Map<string, number>();
  const docIdFor = (filename: string): string => {
    if ((nameCounts.get(filename) ?? 0) <= 1) return `doc-${filename}`;
    const n = (nameIndex.get(filename) ?? 0) + 1;
    nameIndex.set(filename, n);
    return `doc-${n}-${filename}`;
  };

  const bundleInput: {
    documents: BundleDocument[];
    consistency: typeof consistency;
    dkb: DKB;
    rejected?: ReadonlyArray<{ filename: string; reason: string }>;
    consistency_enabled?: boolean;
    posture_coherence?: PostureCoherence;
    posture_movement?: CoherenceMovement;
    production_qa?: ProductionQaReport;
    companion_gaps?: ReadonlyArray<CompanionGap>;
  } = {
    documents: prepared.documents.map((d) => ({
      doc_id: docIdFor(d.filename),
      source_file_name: d.filename,
      // Prefer the v3 family label when the detector fired with non-
      // "unknown"; fall back to the playbook name (e.g. "Mutual NDA",
      // "SaaS — Vendor") for v2-launch families that the v3 detector
      // doesn't cover.
      detected_family: familyDisplayLabel(d.v3_detection.family, d.playbook.name),
      detection_confidence: d.v3_detection.confidence,
      playbook_deprecated: d.playbook.deprecated === true ? true : undefined,
      playbook_superseded_by: d.playbook.deprecated === true ? d.playbook.superseded_by : undefined,
      run: d.run,
      // Thread the per-doc payloads so the "everything" archive can emit
      // per-document fix-list/CSV/ICS/JSON (spec-v8 §25).
      extracted: d.extracted,
      ingest: d.ingest,
      ...(d.critical_dates ? { critical_dates: d.critical_dates } : {}),
      secondary_families: d.secondary_families.length > 0 ? d.secondary_families : undefined,
      ...(d.secondary_families_omitted
        ? { secondary_families_omitted: d.secondary_families_omitted }
        : {}),
    })),
    consistency,
    dkb: prepared.dkb,
    rejected: prepared.rejected.length > 0 ? prepared.rejected : undefined,
    consistency_enabled: consistencyEnabled,
    posture_coherence,
    // spec-v13 Thrust C — when the two-round comparison flow supplies a movement
    // (this round diffed against a baseline round), the consolidated DOCX/JSON
    // carries the trailing "Posture Movement (Across the Package)" section.
    // Absent on a plain bundle run, so every bundle golden is byte-unchanged.
    posture_movement: options.posture_movement,
    production_qa,
    // add-companion-documents — the families this package names but does not
    // contain. Absent on a package with no gaps, so every bundle golden that
    // had none is byte-unchanged.
    companion_gaps: prepared.companion_gaps,
  };
  const bundle_docx_blob = await buildBundleDocxReport(bundleInput);
  const bundle_json_blob = await buildBundleJsonBlob(bundleInput);
  // spec-v8 §25 — the "everything" archive: consolidated DOCX + bundle JSON +
  // per-document fix-list/CSV/ICS/JSON in one deterministic ZIP.
  const bundle_zip_blob = await buildBundleZip({
    ...bundleInput,
    include_per_document_exports: true,
  });

  const abstracts = await Promise.all(
    documents.map((d) =>
      buildDocumentAbstract({
        file: d.filename,
        tree: d.ingest.tree,
        run: d.run,
        playbookName: d.playbook.name,
        extracted: d.extracted,
        pageCount: d.ingest.page_count,
      }),
    ),
  );
  const inventory = await buildInventory(
    abstracts,
    prepared.rejected.map((r) => ({ file: r.filename, reason: r.reason })),
  );
  const inventory_csv_blob = new Blob([buildInventoryCsv(inventory)], { type: "text/csv" });
  const inventory_json_blob = new Blob([buildInventoryJson(inventory)], {
    type: "application/json",
  });

  const results = buildBundleResults({
    documents: documents.map((d, i) => ({
      filename: d.filename,
      model: buildResultsModel({
        run: d.run,
        abstract: abstracts[i]!,
        delivery: d.delivery?.findings,
        isSigner: signerTest(d.ingest.tree, d.extracted.parties),
        reportUrl: (f) =>
          reportLinkForFinding(d.run, f, { customPlaybook: Boolean(options.custom_playbook) }),
      }),
    })),
    conflicts: consistency.findings,
  });

  return {
    documents,
    rejected: prepared.rejected,
    consistency,
    results,
    bundle_docx_blob,
    bundle_json_blob,
    bundle_zip_blob,
    inventory_csv_blob,
    inventory_json_blob,
    posture_coherence,
    production_qa,
  };
}

/**
 * Run the full multi-document analysis pipeline. Mirrors `runPipeline`
 * for the single-doc path but fans out across N documents and folds in
 * the cross-document consistency engine.
 *
 * The bundle DOCX / JSON cover all per-doc engine runs plus the
 * cross-doc findings. Each document's own per-doc DOCX / JSON are
 * returned alongside so the UI can surface them as secondary
 * downloads. The returned `prepared` field gives the UI everything
 * it needs to call `runBundleReport` directly on a consistency
 * toggle without re-ingesting (spec-v3 §62 follow-up).
 */
export async function runBundlePipeline(
  files: ReadonlyArray<File>,
  hooks: BundlePipelineHooks = {},
  config: PipelineConfig = {},
  options: PipelineOptions = {},
): Promise<BundlePipelineResult & { prepared: PreparedBundle }> {
  const prepared = await prepareBundle(files, hooks, config, options);
  const report = await runBundleReport(prepared, options);
  hooks.onProgress?.(1);
  return { ...report, prepared };
}
