/**
 * UI entry point — the lightest reasonable starting bundle.
 *
 * Only the drop zone, theme toggle, state renderer, progress bar,
 * ticker, and service-worker registrar are eagerly imported. The full
 * analysis pipeline (pdfjs, mammoth, docx, decimal, zod, tesseract)
 * is dynamic-imported on first file drop via `./pipeline.js`. This
 * keeps the initial marketing-page bundle under the 4G budget called
 * out in spec §27 / LAUNCH.md row (l) while still loading the heavy
 * code well before the user finishes thinking about which contract
 * to drop.
 */

import { bindDropzone, validateFile, type AcceptedKind } from "./dropzone.js";
import { renderState, select, type DropzoneState } from "./states.js";
import { createProgressBar } from "./progress.js";
import { createRuleTicker } from "./ticker.js";
import { registerServiceWorker } from "./sw-register.js";
import { buildReviewCoverage, reviewCoverageSentence } from "../report/review-coverage.js";
import { erroredRuleNotice } from "../report/execution-log.js";
import { buildClauseEvidence, clauseEvidenceSentence } from "../report/clause-evidence.js";
import { hydrateDkbValidation } from "./dkb-validation.js";
import { V3_FAMILY_LABELS } from "./v3-labels.js";
import { scopeForPlaybook } from "../verticals/registry.js";
import { bindPlaybookPanel, type LoadedPlaybook } from "./playbook-panel.js";
import { bindRegimePanel } from "./regime-panel.js";
import { bindEstatePanel, type EstateAssertion } from "./estate-panel.js";
import { bindReadabilityPanel } from "./readability-panel.js";
import { bindCourtPanel, type CourtAssertion } from "./court-panel.js";
import { bindDeadlinePanel, type DeadlineAssertion } from "./deadline-panel.js";
import type { RegimeId } from "../privacy/regime-data.js";
import {
  reportLinkForFinding,
  reportLinkForRun,
  reportLinkForUnmatched,
} from "../report/report-link.js";

/**
 * The user-supplied playbook currently loaded in the tab (spec-v6 Part II,
 * Step 92), or `null`. Held in memory only — never uploaded (Part VII). When
 * set, the next single-document analysis enforces it.
 */
let activeCustomPlaybook: LoadedPlaybook | null = null;

// add-privacy-notice-pack — regimes asserted in the tab (the `--regime`
// counterpart). Empty = pack dormant. Applied to single-document analyses
// and to every bundle member (each member activates only if it matched a
// privacy-notice playbook).
let activeRegimes: readonly RegimeId[] = [];

// add-estate-planning-pack — the tab counterpart of `--estate-checks` /
// `--state`. Nothing asserted = pack dormant. Applied to single-document
// analyses and frame-toggle re-runs; the pack activates only when the
// document matched a will / trust / codicil playbook.
let activeEstate: EstateAssertion = { checks: false };
/** add-readability-measure — the asserted readability statute, if any. */
let activeReadability: string | undefined;
/**
 * add-filing-format-lint — the court chosen in the tab (the `--court` /
 * `--reply` counterpart). Undefined = FILE pack dormant. Resolved to its
 * profile inside the lazy pipeline chunk by {@link assertedPacks}.
 */
let activeCourt: CourtAssertion;
/**
 * add-deadline-computation — the counting rule chosen in the tab (the
 * `--deadline-profile` / `--service-method` counterpart). Undefined = the
 * register's court-day offsets stay "verify manually".
 */
let activeDeadline: DeadlineAssertion;
/** The CLI's `--sec-exhibit`: the document is asserted to be an SEC exhibit. */
let activeSecExhibit = false;

/**
 * The asserted-pack options every analysis takes — privacy regimes, estate
 * checks, readability statute and court — read from the panels in ONE place.
 * Each was once threaded by hand into four call sites (one document, its
 * frame-toggle re-run, a dropped folder, a revised deal round), and the
 * readability statute was forgotten at two of them; spreading this instead
 * keeps every path on the same assertions. The court profile resolves in the
 * lazy pipeline chunk, so `pipeline` is that module.
 */
function assertedPacks(
  pipeline: Pick<typeof import("./pipeline.js"), "getCourtProfile" | "getDeadlineProfile">,
): Pick<
  import("./pipeline.js").PipelineOptions,
  | "regimes"
  | "estate_checks"
  | "estate_state"
  | "readability"
  | "filing"
  | "deadline"
  | "sec_exhibit"
> {
  const profile = activeCourt && pipeline.getCourtProfile(activeCourt.id);
  const counting = activeDeadline && pipeline.getDeadlineProfile(activeDeadline.id);
  return {
    regimes: activeRegimes.length > 0 ? activeRegimes : undefined,
    estate_checks: activeEstate.checks || undefined,
    estate_state: activeEstate.state,
    readability: activeReadability,
    filing: profile ? { profile, brief_kind: activeCourt!.brief_kind } : undefined,
    deadline: counting
      ? { profile: counting, service_method: activeDeadline!.service_method }
      : undefined,
    sec_exhibit: activeSecExhibit || undefined,
  };
}

/**
 * Preload the analysis pipeline as a side-effect of user intent —
 * dragover, mouse-over, or idle. The chunk download usually races
 * the user's "pick a file" gesture so the first analysis has the
 * bundle in cache.
 */
function preloadPipeline(): void {
  void import("./pipeline.js");
}

export async function bootUi(opts: {
  dropzone: HTMLElement;
  /**
   * Sibling element that hosts the folder-pick affordance. Kept outside
   * the dropzone so the dropzone (role="button") never contains a
   * nested interactive control. Defaults to the `#dropzone-extras` node
   * if one exists in the document.
   */
  folderPickContainer?: HTMLElement | null;
  /** The paste-text panel (`#paste-panel`). Absent, there is no paste path. */
  pastePanel?: HTMLElement | null;
  /**
   * Container hosting the bring-your-own-playbook panel (spec-v6 Part II,
   * Step 92). Defaults to the `#playbook-panel` node if one exists. When
   * absent, the playbook affordance is simply not rendered.
   */
  playbookPanelContainer?: HTMLElement | null;
  /**
   * Container hosting the privacy-regime assertion panel
   * (add-privacy-notice-pack). Defaults to the `#regime-panel` node if one
   * exists. When absent, the affordance is simply not rendered.
   */
  regimePanelContainer?: HTMLElement | null;
  /**
   * Container hosting the estate-checks assertion panel
   * (add-estate-planning-pack). Defaults to the `#estate-panel` node if one
   * exists. When absent, the affordance is simply not rendered.
   */
  estatePanelContainer?: HTMLElement | null;
  /** Container for the readability-statute assertion (add-readability-measure). */
  readabilityPanelContainer?: HTMLElement | null;
  /** Container for the court-profile picker (add-filing-format-lint). */
  courtPanelContainer?: HTMLElement | null;
  /** Container for the deadline-profile picker (add-deadline-computation). */
  deadlinePanelContainer?: HTMLElement | null;
  secExhibitPanelContainer?: HTMLElement | null;
}): Promise<void> {
  if (opts.playbookPanelContainer) {
    bindPlaybookPanel(opts.playbookPanelContainer, {
      onActiveChange: (playbook) => {
        activeCustomPlaybook = playbook;
      },
    });
  }

  if (opts.regimePanelContainer) {
    bindRegimePanel(opts.regimePanelContainer, {
      onChange: (regimes) => {
        activeRegimes = regimes;
      },
    });
  }

  if (opts.estatePanelContainer) {
    bindEstatePanel(opts.estatePanelContainer, {
      onChange: (assertion) => {
        activeEstate = assertion;
      },
    });
  }

  if (opts.readabilityPanelContainer) {
    bindReadabilityPanel(opts.readabilityPanelContainer, {
      onChange: (standard) => {
        activeReadability = standard;
      },
    });
  }

  if (opts.courtPanelContainer) {
    bindCourtPanel(opts.courtPanelContainer, {
      onChange: (court) => {
        activeCourt = court;
      },
    });
  }

  if (opts.deadlinePanelContainer) {
    bindDeadlinePanel(opts.deadlinePanelContainer, {
      onChange: (deadline) => {
        activeDeadline = deadline;
      },
    });
  }

  const secToggle = opts.secExhibitPanelContainer?.querySelector<HTMLInputElement>(
    '[data-role="sec-exhibit"]',
  );
  if (secToggle) {
    secToggle.addEventListener("click", (e) => e.stopPropagation());
    secToggle.addEventListener("change", (e) => {
      e.stopPropagation();
      activeSecExhibit = secToggle.checked;
    });
  }

  renderState(opts.dropzone, { kind: "empty" });
  bindDropzone(opts.dropzone, {
    onFile: (r) => {
      if (!r.ok) {
        setState(opts.dropzone, { kind: "error", message: r.reason });
        return;
      }
      void runFile(opts.dropzone, r.file, r.kind);
    },
    onFiles: (files) => {
      void runBundle(opts.dropzone, files);
    },
    onRounds: (files) => {
      void runRounds(opts.dropzone, files);
    },
    onDragState: (active) => {
      opts.dropzone.classList.toggle("is-dragging", active);
      if (active) preloadPipeline();
    },
    folderPickContainer: opts.folderPickContainer,
    pastePanel: opts.pastePanel,
  });
}

/**
 * spec-v16/v17 browser surface — saved rounds (`*.coherence.json`) dropped
 * into the tab: the trajectory `coherence-trend` reports from a CI archive.
 */
async function runRounds(dz: HTMLElement, files: File[]): Promise<void> {
  try {
    setState(dz, { kind: "analyzing", filename: `${files.length} saved rounds` });
    const { runRoundTrend } = await import("./pipeline.js");
    const texts = await Promise.all(
      files.map(async (f) => ({ name: f.name, text: await f.text() })),
    );
    const trend = await runRoundTrend(texts);
    if (!trend.ok) {
      setState(dz, { kind: "error", message: trend.errors.join(" ") });
      return;
    }
    const { buildTrendResults } = await import("./results-page.js");
    setState(dz, {
      kind: "coherence-trend-complete",
      results: buildTrendResults(trend.names, trend.trajectory.fronts),
      round_names: trend.names,
      fronts: trend.trajectory.fronts.map((f) => ({
        dimension: f.dimension,
        floors: f.floors,
        trajectory: f.trajectory,
        net_floor_movement: f.net_floor_movement,
      })),
      trajectory_counts: trend.trajectory.trajectory_counts,
      ladder_note: trend.ladderNote,
      json_blob: new Blob([trend.json], { type: "application/json" }),
      json_filename: "vaulytica-trajectory.json",
    });
  } catch (err) {
    setState(dz, { kind: "error", message: err instanceof Error ? err.message : String(err) });
  }
}

function setState(dz: HTMLElement, state: DropzoneState): void {
  renderState(dz, state);
}

function baseFilename(filename: string): string {
  const i = filename.lastIndexOf(".");
  return i > 0 ? filename.slice(0, i) : filename;
}

async function runFile(dz: HTMLElement, file: File, kind: AcceptedKind): Promise<void> {
  try {
    setState(dz, { kind: "analyzing", filename: file.name });
    const pipelineModule = await import("./pipeline.js");
    const { runPipeline, runReport, countsBySeverity } = pipelineModule;
    type PreparedDocument = import("./pipeline.js").PreparedDocument;
    const progress = createProgressBar(select(dz, "progress")!);
    const ticker = createRuleTicker(select(dz, "ticker")!);
    progress.reset();
    const result = await runPipeline(
      file,
      kind,
      {
        onProgress: (fraction) => progress.set(fraction),
        onRule: (rule) => ticker.push(rule.id, rule.name),
        onDkbLoaded: (version) =>
          setState(dz, { kind: "analyzing", filename: file.name, dkb_version: version }),
      },
      {},
      {
        custom_playbook: activeCustomPlaybook ?? undefined,
        ...assertedPacks(pipelineModule),
      },
    );

    const stem = baseFilename(file.name);

    // Build a re-runnable closure: on chip toggle, call `runReport`
    // against the cached `PreparedDocument` with the new frames and
    // refresh the complete-state. The PDF / DKB are NOT re-fetched
    // — re-run is fast (engine + report build only).
    let rerunInFlight = false;
    let pendingFrames: ReadonlyArray<string> | null = null;
    const rerun = async (frames: ReadonlyArray<string>): Promise<void> => {
      if (rerunInFlight) {
        // Coalesce: keep the most recent toggle and apply once the
        // current run finishes.
        pendingFrames = frames;
        return;
      }
      rerunInFlight = true;
      // The toggle that called us still has focus. Re-rendering replaces it,
      // so note which chip it was and hand focus back to it afterward.
      const focusedFrame =
        document.activeElement instanceof HTMLElement
          ? document.activeElement.getAttribute("data-frame")
          : null;
      try {
        setState(dz, { kind: "analyzing", filename: file.name });
        const fresh = await runReport(result.prepared as PreparedDocument, undefined, {
          // ComplianceFrame is a string-literal union; the chip ids
          // we put in `frames` are always members because they come
          // from `result.v3_frames.available` (defaultFramesForPlaybook).
          active_frames: frames as readonly never[],
          // Preserve the active playbook across frame-toggle re-runs.
          custom_playbook: activeCustomPlaybook ?? undefined,
          // ...and the asserted packs (regimes, estate, readability, court).
          ...assertedPacks(pipelineModule),
        });
        renderCompleteState(dz, file.name, stem, fresh, countsBySeverity, frames, rerun, file);
        if (focusedFrame) restoreChipFocus(dz, focusedFrame);
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        setState(dz, { kind: "error", message });
      } finally {
        rerunInFlight = false;
        if (pendingFrames !== null) {
          const next = pendingFrames;
          pendingFrames = null;
          void rerun(next);
        }
      }
    };

    renderCompleteState(
      dz,
      file.name,
      stem,
      result,
      countsBySeverity,
      result.v3_frames.on,
      rerun,
      file,
    );
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    setState(dz, { kind: "error", message });
  }
}

/**
 * After a compliance-frame re-run, reopen the fold that holds the chips and
 * put focus back on the chip the user toggled.
 */
function restoreChipFocus(dz: HTMLElement, frame: string): void {
  const chip = dz.querySelector<HTMLElement>(
    `[data-role="compliance-frame-chips"] [data-frame="${CSS.escape(frame)}"]`,
  );
  if (!chip) return;
  const fold = chip.closest("details");
  if (fold) fold.open = true;
  chip.focus();
}

/**
 * Render the post-analysis complete-state. Factored so the initial
 * run and the chip-toggle re-run share the same DOM-projection logic
 * (filenames, family chip, compliance-frame chip row + handler).
 */
function renderCompleteState(
  dz: HTMLElement,
  filename: string,
  stem: string,
  result: {
    playbook: { name: string; deprecated?: boolean; superseded_by?: string };
    match_reasoning: string;
    near_type?: string;
    run: import("./pipeline.js").PipelineResult["run"];
    results: import("./pipeline.js").PipelineResult["results"];
    /** Carried so version comparison can build a clause-level redline of the base doc. */
    ingest: import("./pipeline.js").PipelineResult["ingest"];
    /** A DOCX with tracked changes: its two readings can be compared. */
    tracked_changes?: boolean;
    /** The frame filter the run was made under; a comparison reuses it. */
    active_frames?: import("./pipeline.js").PipelineResult["active_frames"];
    docx_blob: Blob;
    json_blob: Blob;
    fixlist_md_blob: Blob;
    fixlist_csv_blob: Blob;
    obligations_csv_blob: Blob;
    deadlines_ics_blob: Blob;
    deadlines_dated: boolean;
    sarif_blob: Blob;
    html_blob: Blob;
    v3_detection: import("./pipeline.js").PipelineResult["v3_detection"];
    v3_frames: import("./pipeline.js").PipelineResult["v3_frames"];
    custom_playbook?: import("./pipeline.js").PipelineResult["custom_playbook"];
    secondary_families?: import("./pipeline.js").PipelineResult["secondary_families"];
    secondary_families_omitted?: number;
    review_coverage?: string;
    rule_errored?: string;
    clause_evidence?: string;
    jurisdiction_overlays?: import("./pipeline.js").PipelineResult["jurisdiction_overlays"];
    regime_coverage?: import("./pipeline.js").PipelineResult["regime_coverage"];
    filing_checks?: import("./pipeline.js").PipelineResult["filing_checks"];
    delivery?: import("./pipeline.js").PipelineResult["delivery"];
    critical_dates?: import("./pipeline.js").PipelineResult["critical_dates"];
    critical_dates_md_blob?: Blob;
    critical_dates_ics_blob?: Blob;
    closing_checklist?: import("./pipeline.js").PipelineResult["closing_checklist"];
    closing_checklist_md_blob?: Blob;
    closing_checklist_csv_blob?: Blob;
    negotiation_posture?: import("./pipeline.js").PipelineResult["negotiation_posture"];
    negotiation_posture_md_blob?: Blob;
    negotiation_posture_csv_blob?: Blob;
    negotiation_sheet_blob?: Blob;
    reviewed_docx_blob?: Blob;
    certificate_docx_blob: Blob;
    certificate_json_blob: Blob;
    definitions_csv_blob: Blob;
    definitions_json_blob: Blob;
    abstract_csv_blob: Blob;
    abstract_json_blob: Blob;
  },
  countsBySeverity: (r: import("./pipeline.js").PipelineResult["run"]) => {
    critical: number;
    warning: number;
    info: number;
  },
  activeFrames: ReadonlyArray<string>,
  onFramesChange: (frames: ReadonlyArray<string>) => void,
  /** The dropped file, for "Compare both sides of this redline". */
  file?: File,
): void {
  // Links to the report page (spec-v53 §4). None while a custom playbook is
  // loaded: a reader's own rule and playbook ids are theirs.
  const reportOpts = { customPlaybook: Boolean(result.custom_playbook) };
  const resultReportUrl = reportLinkForRun(result.run, reportOpts);
  const unmatchedReportUrl = result.run.classification_notice
    ? reportLinkForUnmatched(result.run, result.near_type, reportOpts)
    : null;
  setState(dz, {
    kind: "complete",
    filename,
    results: result.results,
    playbook_name: result.playbook.name,
    playbook_deprecation:
      result.playbook.deprecated === true
        ? { superseded_by: result.playbook.superseded_by }
        : undefined,
    match_reasoning: result.match_reasoning,
    input_warnings: result.ingest.warnings,
    counts: countsBySeverity(result.run),
    docx_blob: result.docx_blob,
    json_blob: result.json_blob,
    docx_filename: `${stem} - review.docx`,
    json_filename: `${stem}-vaulytica.json`,
    exports: {
      fixlist_md_blob: result.fixlist_md_blob,
      fixlist_csv_blob: result.fixlist_csv_blob,
      obligations_csv_blob: result.obligations_csv_blob,
      deadlines_ics_blob: result.deadlines_ics_blob,
      deadlines_dated: result.deadlines_dated,
      sarif_blob: result.sarif_blob,
      html_blob: result.html_blob,
      fixlist_md_filename: `${stem}-vaulytica-fixlist.md`,
      fixlist_csv_filename: `${stem}-vaulytica-fixlist.csv`,
      obligations_csv_filename: `${stem}-vaulytica-obligations.csv`,
      deadlines_ics_filename: `${stem} - dates.ics`,
      sarif_filename: `${stem}-vaulytica.sarif.json`,
      html_filename: `${stem}-vaulytica-report.html`,
      // spec-v9 Thrust C — critical-dates calendar / register, present only when non-empty.
      critical_dates_ics_blob: result.critical_dates_ics_blob,
      critical_dates_md_blob: result.critical_dates_md_blob,
      critical_dates_ics_filename: `${stem}-vaulytica-critical-dates.ics`,
      critical_dates_md_filename: `${stem}-vaulytica-critical-dates.md`,
      // spec-v9 Thrust B — closing checklist, present only when there is a readiness item.
      closing_checklist_md_blob: result.closing_checklist_md_blob,
      closing_checklist_csv_blob: result.closing_checklist_csv_blob,
      closing_checklist_md_filename: `${stem}-vaulytica-closing-checklist.md`,
      closing_checklist_csv_filename: `${stem}-vaulytica-closing-checklist.csv`,
      // spec-v10 Thrust B — negotiation posture export + sheet, present only with positions.
      negotiation_posture_md_blob: result.negotiation_posture_md_blob,
      negotiation_posture_csv_blob: result.negotiation_posture_csv_blob,
      negotiation_sheet_blob: result.negotiation_sheet_blob,
      negotiation_posture_md_filename: `${stem}-vaulytica-negotiation-posture.md`,
      negotiation_posture_csv_filename: `${stem}-vaulytica-negotiation-posture.csv`,
      negotiation_sheet_filename: `${stem}-vaulytica-negotiation-sheet.html`,
      // add-word-comment-export — the reviewed copy of the uploaded DOCX.
      reviewed_docx_blob: result.reviewed_docx_blob,
      reviewed_docx_filename: `${stem} - with comments.docx`,
      // add-court-certification-receipt — the verification certificate.
      certificate_docx_blob: result.certificate_docx_blob,
      certificate_json_blob: result.certificate_json_blob,
      certificate_docx_filename: `${stem}.certificate.docx`,
      certificate_json_filename: `${stem}.certificate.json`,
      // add-defined-terms-report — the definitions report.
      definitions_csv_blob: result.definitions_csv_blob,
      definitions_json_blob: result.definitions_json_blob,
      definitions_csv_filename: `${stem}-vaulytica-definitions.csv`,
      definitions_json_filename: `${stem}-vaulytica-definitions.json`,
      // add-contract-abstract-inventory — the key terms, as the CLI writes them.
      abstract_csv_blob: result.abstract_csv_blob,
      abstract_json_blob: result.abstract_json_blob,
      abstract_csv_filename: `${stem}.abstract.csv`,
      abstract_json_filename: `${stem}.abstract.json`,
    },
    v3_family:
      result.v3_detection.family === "unknown"
        ? undefined
        : {
            family: result.v3_detection.family,
            label: V3_FAMILY_LABELS[result.v3_detection.family] ?? result.v3_detection.family,
            confidence: result.v3_detection.confidence,
          },
    v3_frames: {
      available: result.v3_frames.available,
      on: activeFrames,
      hint: result.v3_frames.hint,
    },
    on_frames_change: onFramesChange,
    // v6 Part II bring-your-own-playbook provenance (Step 92). Present only
    // when a user-supplied playbook drove this run.
    custom_playbook: result.custom_playbook
      ? {
          name: result.custom_playbook.name,
          mode: result.custom_playbook.mode,
          custom_finding_count: result.custom_playbook.custom_finding_count,
          unevaluable_count: result.custom_playbook.unevaluable.length,
        }
      : undefined,
    // v6 multi-family activation (full-catalog wiring). Additional families
    // the document also contains, surfaced as a labeled "also checked" block.
    secondary_families:
      result.secondary_families && result.secondary_families.length > 0
        ? result.secondary_families.map((f) => ({
            playbook_id: f.playbook_id,
            playbook_name: f.playbook_name,
            counts: f.counts,
          }))
        : undefined,
    secondary_families_omitted: result.secondary_families_omitted,
    // The attorney-review caveat, computed the same way the DOCX and HTML
    // reports compute it — a render-side projection of the run's findings,
    // outside `result_hash`.
    review_coverage: reviewCoverageSentence(buildReviewCoverage(result.run.findings)),
    // A rule that threw is swallowed as silence; the tab has to say so.
    rule_errored: erroredRuleNotice(result.run.execution_log),
    // How checkable the findings are — the other half of "what do these rest
    // on". JSON-only since spec-v8 §25.
    clause_evidence: clauseEvidenceSentence(buildClauseEvidence(result.run)),
    // v6 Part VI §21 jurisdiction overlays (Step 101). State-law deltas for
    // the governing-law state(s) the document names, surfaced as a citable
    // reference block. Hidden unless the family is state-sensitive and a
    // covered (or honestly-uncovered) governing-law state was detected.
    jurisdiction_overlays:
      result.jurisdiction_overlays &&
      (result.jurisdiction_overlays.matched.length > 0 ||
        result.jurisdiction_overlays.detected_states.length > 0)
        ? {
            family: result.jurisdiction_overlays.family,
            states_in_catalog: result.jurisdiction_overlays.states_in_catalog,
            matched: result.jurisdiction_overlays.matched.map((o) => ({
              state_name: o.state_name,
              posture: o.posture,
              topic: o.topic,
              headline: o.headline,
              summary: o.summary,
              recommendation: o.recommendation,
              citation: { source: o.citation.source, source_url: o.citation.source_url },
            })),
            uncovered_states: result.jurisdiction_overlays.uncovered_states,
          }
        : undefined,
    // spec-v9 Thrust A — pre-disclosure ("Clean to Send") scan over the
    // original container bytes. Surfaced as a prominent block above the counts;
    // presence-only, never a clean bill of health.
    delivery: result.delivery
      ? {
          inspectable: result.delivery.inspectable,
          note: result.delivery.note,
          summary: result.delivery.summary,
          findings: result.delivery.findings.map((f) => ({
            rule_id: f.rule_id,
            severity: f.severity,
            title: f.title,
            description: f.description,
            count: f.count,
            evidence: f.evidence,
          })),
        }
      : undefined,
    // spec-v9 Thrust C — critical-dates register. The deadlines the document's
    // own terms compute to, as absolute dates; no relative-to-today value.
    critical_dates: result.critical_dates
      ? {
          resolved_count: result.critical_dates.resolved_count,
          unresolved_count: result.critical_dates.unresolved_count,
          rows: result.critical_dates.register.map((r) => ({
            rule_id: r.rule_id,
            kind: r.kind,
            resolved: r.resolved,
            computed_date: r.computed_date,
            window: r.window,
            trigger: r.trigger,
            anchor: r.anchor,
            responsible: r.responsible,
            section: r.section,
            reason: r.reason,
            // add-deadline-computation — how a date was counted under the chosen rule.
            steps: r.deadline_steps?.map((s) => `${s.rule}: ${s.detail}`),
          })),
        }
      : undefined,
    // spec-v9 Thrust B — closing checklist (readiness consolidation).
    closing_checklist: result.closing_checklist
      ? {
          open_count: result.closing_checklist.open_count,
          items: result.closing_checklist.items.map((i) => ({
            category: i.category,
            rule_id: i.rule_id,
            label: i.label,
            detail: i.detail,
            section: i.section,
          })),
        }
      : undefined,
    // spec-v10 Thrust A — tiered negotiation posture (custom playbook only).
    negotiation_posture: result.negotiation_posture
      ? {
          counts: result.negotiation_posture.counts,
          positions: result.negotiation_posture.positions.map((p) => ({
            dimension: p.dimension,
            tier: p.tier,
            guidance: p.guidance,
            detail: p.detail,
            reason: p.reason,
            section_id: p.section_id,
            section_label: p.section_label,
            // add-negotiation-ladder-playbooks — v3 ladder detail.
            met_rung: p.met_rung,
            size_band: p.size_band,
            approved_language: p.approved_language,
          })),
        }
      : undefined,
    // add-document-vertical-framework — the unmatched-document banner (rides
    // inside the hashed run) and the active pack's scope-of-review statement.
    classification_notice: result.run.classification_notice
      ? {
          message: result.run.classification_notice.message,
          ...(unmatchedReportUrl ? { report_url: unmatchedReportUrl } : {}),
        }
      : undefined,
    ...(resultReportUrl ? { report_url: resultReportUrl } : {}),
    scope_of_review: scopeForPlaybook(result.run.playbook_id),
    // add-privacy-notice-pack — per-regime coverage table, computed in the
    // lazy pipeline chunk; undefined when no regimes were asserted.
    regime_coverage: result.regime_coverage,
    // add-filing-format-lint — the chosen court's results, or why they did not run.
    filing_checks: result.filing_checks,
    // v6 Part I comparison (Step 90). The base run is the one currently
    // rendered, so a frame-toggle re-run rebinds compare to the fresh run.
    on_compare: (revisedFile) => {
      void runComparison(
        dz,
        filename,
        result.run,
        result.ingest.tree,
        result.negotiation_posture,
        revisedFile,
        result.active_frames,
      );
    },
    ...(result.tracked_changes && file
      ? { on_compare_redline: () => void runRedline(dz, file) }
      : {}),
    on_check_signed: (signedFile) => {
      void runSigned(
        dz,
        filename,
        result.run,
        result.ingest.tree,
        signedFile,
        result.active_frames,
      );
    },
  });
}

/**
 * A signed copy against this final (add-executed-copy-conformity): the
 * comparison, plus whether the copy is identical to the final once what
 * execution fills in is set aside. The CLI's `compare --executed`.
 */
async function runSigned(
  dz: HTMLElement,
  finalDisplayName: string,
  finalRun: import("./pipeline.js").PipelineResult["run"],
  finalTree: import("../ingest/types.js").DocumentTree,
  signedFile: File,
  /** The final's frame filter, so the signed copy is read under the same one. */
  finalFrames?: import("./pipeline.js").PipelineResult["active_frames"],
): Promise<void> {
  try {
    const checked = validateFile(signedFile);
    if (!checked.ok) {
      setState(dz, { kind: "error", message: checked.reason });
      return;
    }
    setState(dz, { kind: "analyzing", filename: signedFile.name });
    const executedPipeline = await import("./pipeline.js");
    const { runExecutedComparison } = executedPipeline;
    const { checkConformity } = await import("../report/conformity.js");
    const { incompleteTextReason } = await import("../report/_incomplete-text.js");
    const progress = createProgressBar(select(dz, "progress")!);
    const ticker = createRuleTicker(select(dz, "ticker")!);
    progress.reset();
    const signed = await runExecutedComparison(
      signedFile,
      checked.kind,
      finalRun.playbook_id,
      {
        onProgress: (fraction) => progress.set(fraction),
        onRule: (rule) => ticker.push(rule.id, rule.name),
      },
      {},
      // The signed copy runs under the final's assertions, or a finding an
      // asserted pack produced on the final would read as "resolved".
      {
        custom_playbook: activeCustomPlaybook ?? undefined,
        ...assertedPacks(executedPipeline),
        active_frames: finalFrames,
      },
    );
    await showComparison(dz, {
      baseRun: finalRun,
      baseTree: finalTree,
      basePosture: undefined,
      revised: signed,
      baseName: finalRun.source_file.name || finalDisplayName,
      revisedName: signedFile.name,
      stem: `${baseFilename(finalRun.source_file.name)}-vs-${baseFilename(signedFile.name)}`,
      conformity: await checkConformity(finalTree, signed.ingest.tree, {
        ...(incompleteTextReason(signed.ingest)
          ? { executedTextIncomplete: incompleteTextReason(signed.ingest)! }
          : {}),
      }),
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    setState(dz, { kind: "error", message });
  }
}

/**
 * The two readings of one Word redline (add-redline-two-sided-analysis): every
 * tracked change rejected against every change accepted, the CLI's
 * `compare --redline` on the same bytes. Each introduced or resolved finding
 * names the authors of the changes it quotes, in the Word report and the JSON.
 */
async function runRedline(dz: HTMLElement, file: File): Promise<void> {
  try {
    setState(dz, { kind: "analyzing", filename: file.name });
    const redlinePipeline = await import("./pipeline.js");
    const { runRedlineComparison } = redlinePipeline;
    const progress = createProgressBar(select(dz, "progress")!);
    const ticker = createRuleTicker(select(dz, "ticker")!);
    progress.reset();
    const { base, revised, revisions } = await runRedlineComparison(
      file,
      {
        onProgress: (fraction) => progress.set(fraction),
        onRule: (rule) => ticker.push(rule.id, rule.name),
      },
      {},
      // Both readings run under the user's asserted packs, like any analysis.
      { custom_playbook: activeCustomPlaybook ?? undefined, ...assertedPacks(redlinePipeline) },
    );
    await showComparison(dz, {
      baseRun: base.run,
      baseTree: base.ingest.tree,
      basePosture: base.negotiation_posture,
      revised,
      baseName: `${file.name} (every change rejected)`,
      revisedName: `${file.name} (every change accepted)`,
      stem: `${baseFilename(file.name)}-redline`,
      revisions,
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    setState(dz, { kind: "error", message });
  }
}

/**
 * v6 Part I version comparison (Step 90). Runs the engine on the revised
 * document, diffs it against the base run, and renders the comparison-complete
 * state. A cross-family pairing is refused with a clear message and a
 * "Compare anyway" action that confirms the pairing (spec-v6 §5).
 */
async function runComparison(
  dz: HTMLElement,
  baseDisplayName: string,
  baseRun: import("./pipeline.js").PipelineResult["run"],
  baseTree: import("../ingest/types.js").DocumentTree,
  basePosture: import("./pipeline.js").PipelineResult["negotiation_posture"],
  revisedFile: File,
  /** The base's frame filter, so the revision is read under the same one. */
  baseFrames?: import("./pipeline.js").PipelineResult["active_frames"],
): Promise<void> {
  try {
    const checked = validateFile(revisedFile);
    if (!checked.ok) {
      setState(dz, { kind: "error", message: checked.reason });
      return;
    }
    const kind = checked.kind;
    setState(dz, { kind: "analyzing", filename: revisedFile.name });
    const revisedPipeline = await import("./pipeline.js");
    const { runPipeline } = revisedPipeline;
    const progress = createProgressBar(select(dz, "progress")!);
    const ticker = createRuleTicker(select(dz, "ticker")!);
    progress.reset();
    // The revised run reuses the active custom playbook so its negotiation
    // posture is classified against the *same* ladder as the base (spec-v11) —
    // a posture movement is only meaningful when both drafts were measured
    // against identical positions.
    const revised = await runPipeline(
      revisedFile,
      kind,
      {
        onProgress: (fraction) => progress.set(fraction),
        onRule: (rule) => ticker.push(rule.id, rule.name),
      },
      {},
      // ...and under the base's asserted packs (regimes, estate, readability,
      // court, deadline rule). Without them every finding those packs drew on
      // the base read as "resolved" in a revision that changed nothing.
      {
        custom_playbook: activeCustomPlaybook ?? undefined,
        ...assertedPacks(revisedPipeline),
        active_frames: baseFrames,
      },
    );

    await showComparison(dz, {
      baseRun,
      baseTree,
      basePosture,
      revised,
      baseName: baseRun.source_file.name || baseDisplayName,
      revisedName: revisedFile.name,
      stem: `${baseFilename(baseRun.source_file.name)}-vs-${baseFilename(revisedFile.name)}`,
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    setState(dz, { kind: "error", message });
  }
}

/**
 * Render a comparison of two runs: the finding delta, the clause redline and,
 * when both drafts carry one, the posture movement. Shared by "Compare a
 * revised version…" and a redline's two readings. A cross-family pairing is
 * refused with a "Compare anyway" action (spec-v6 §5).
 */
async function showComparison(
  dz: HTMLElement,
  input: {
    baseRun: import("./pipeline.js").PipelineResult["run"];
    baseTree: import("../ingest/types.js").DocumentTree;
    basePosture: import("./pipeline.js").PipelineResult["negotiation_posture"];
    revised: import("./pipeline.js").PipelineResult;
    baseName: string;
    revisedName: string;
    stem: string;
    /** A redline's tracked changes, for naming whose change a finding quotes. */
    revisions?: readonly import("../ingest/docx-revisions.js").RevisionText[];
    /** A signed copy against its final: the conformity verdict. */
    conformity?: import("../report/conformity.js").Conformity;
  },
): Promise<void> {
  const {
    baseRun,
    baseTree,
    basePosture,
    revised,
    baseName,
    revisedName,
    stem,
    revisions,
    conformity,
  } = input;
  const { conformityLine } = await import("../report/conformity.js");
  const { attributeRevisions } = await import("../report/redline-attribution.js");
  const {
    compareRuns,
    comparabilityOf,
    buildComparisonDocx,
    buildComparisonJson,
    buildComparisonJsonObject,
    buildClauseDiff,
    comparePosture,
  } = await import("../report/index.js");
  const { buildComparisonResults } = await import("./results-page.js");
  const revisedRun = revised.run;
  // Clause-level redline (spec-v8 Part XVIII): a verbatim text diff of the two
  // documents, rendered into the DOCX/JSON and summarized in the UI. Outside
  // the comparison result_hash.
  const clauseDiff = buildClauseDiff(baseTree, revised.ingest.tree);
  // Negotiation-posture movement (spec-v11): how each rung moved between the
  // two drafts. Only when both were classified against the same positions.
  const postureMovement =
    basePosture && revised.negotiation_posture
      ? await comparePosture(basePosture, revised.negotiation_posture)
      : undefined;

  const build = async (confirmPairing: boolean): Promise<void> => {
    const cmp = await compareRuns(baseRun, revisedRun, { confirmPairing });
    const authors = revisions ? attributeRevisions(cmp, revisions) : undefined;
    const docx = await buildComparisonDocx(cmp, clauseDiff, postureMovement, authors, conformity);
    // The same JSON `compare --redline` / `compare --executed --format json` writes.
    const json =
      authors || conformity
        ? new Blob(
            [
              JSON.stringify(
                {
                  ...buildComparisonJsonObject(cmp, clauseDiff, postureMovement),
                  ...(authors ? { revision_authors: authors } : {}),
                  ...(conformity ? { conformity } : {}),
                },
                null,
                2,
              ),
            ],
            { type: "application/json" },
          )
        : buildComparisonJson(cmp, clauseDiff, postureMovement);
    const { resolved, introduced, unchanged } = cmp.delta.counts;
    const verdict =
      introduced.total === 0 && resolved.total === 0
        ? "No change to the risk surface."
        : introduced.critical > 0
          ? "Read the introduced findings first — this revision created at least one critical finding."
          : resolved.total > introduced.total
            ? "Net improvement: more findings resolved than introduced."
            : introduced.total > resolved.total
              ? "Net regression: more findings introduced than resolved."
              : "Mixed: equal findings resolved and introduced.";
    setState(dz, {
      kind: "comparison-complete",
      ...(conformity
        ? {
            conformity: {
              line: conformityLine(conformity),
              set_aside: conformity.set_aside.length,
              // 🚨 This was `identical: conformity.verdict === "identical"`.
              // A boolean cannot carry three states, so a document whose text
              // came back incomplete read as `false` — indistinguishable in
              // the DOM from a signed copy that genuinely differs, which is
              // the exact conflation the third verdict was added to stop.
              verdict: conformity.verdict,
            },
          }
        : {}),
      results: buildComparisonResults({
        introduced: cmp.delta.introduced,
        unchanged: cmp.delta.unchanged,
        resolved: cmp.delta.resolved,
        delivery: revised.delivery?.findings,
        // A resolved finding was the base draft's; the rest are the revision's.
        reportUrl: (f) =>
          reportLinkForFinding(cmp.delta.resolved.includes(f) ? baseRun : revisedRun, f, {
            customPlaybook: Boolean(activeCustomPlaybook),
          }),
      }),
      base_filename: baseName,
      revised_filename: revisedName,
      verdict,
      counts: {
        resolved,
        introduced,
        unchanged,
        carried_clean_count: cmp.delta.carried_clean_count,
      },
      dkb_mismatch: cmp.dkb_mismatch,
      clause_diff: {
        added: clauseDiff.added.length,
        removed: clauseDiff.removed.length,
        changed: clauseDiff.changed.length,
        renumbered: clauseDiff.renumbered.length,
        truncated: clauseDiff.truncated,
      },
      posture_movement: postureMovement
        ? {
            counts: postureMovement.counts,
            dimensions: postureMovement.dimensions.map((d) => ({
              dimension: d.dimension,
              base_tier: d.base_tier,
              revised_tier: d.revised_tier,
              movement: d.movement,
            })),
          }
        : undefined,
      docx_blob: docx,
      json_blob: json,
      docx_filename: `${stem}-comparison.docx`,
      json_filename: `${stem}-comparison.json`,
      on_reset: () => setState(dz, { kind: "empty" }),
    });
  };

  const comparability = comparabilityOf(baseRun, revisedRun);
  if (!comparability.comparable) {
    setState(dz, {
      kind: "error",
      message: comparability.reason ?? "These documents are not comparable.",
      action: {
        label: "Compare anyway",
        // This runs from a DOM handler LONG AFTER `runComparison` returned,
        // so the try/catch below is no longer on the stack. Fire-and-forget
        // here left a failing rebuild as an unhandled rejection: no error
        // state, no feedback, the dropzone frozen on this very screen with
        // the user's one recovery action apparently doing nothing. Every
        // other async entry point in this file reports its own failures;
        // this one has to do it explicitly.
        on_click: () => {
          void build(true).catch((err: unknown) => {
            setState(dz, {
              kind: "error",
              message: err instanceof Error ? err.message : String(err),
            });
          });
        },
      },
    });
    return;
  }
  await build(false);
}

async function runBundle(
  dz: HTMLElement,
  files: File[],
  options: { cross_doc_consistency?: boolean } = {},
): Promise<void> {
  try {
    const summary =
      files.length === 1 && files[0]!.name.toLowerCase().endsWith(".zip")
        ? files[0]!.name
        : `${files.length} files`;
    setState(dz, { kind: "analyzing", filename: summary });
    const bundlePipeline = await import("./pipeline.js");
    const { runBundlePipeline } = bundlePipeline;
    type PreparedBundle = import("./pipeline.js").PreparedBundle;
    const progress = createProgressBar(select(dz, "progress")!);
    const ticker = createRuleTicker(select(dz, "ticker")!);
    progress.reset();

    const result = await runBundlePipeline(
      files,
      {
        onProgress: (fraction) => progress.set(fraction),
        onDocumentReady: (filename) => ticker.push("DOC", filename),
        onDkbLoaded: (version) =>
          setState(dz, { kind: "analyzing", filename: summary, dkb_version: version }),
      },
      {},
      {
        cross_doc_consistency: options.cross_doc_consistency,
        // spec-v12 Thrust B — thread the active custom playbook so each document
        // gets a posture against the same positions, diffed into a
        // cross-document coherence card. The playbook drives only the posture
        // here (not the per-doc engine run); absent positions, no coherence.
        custom_playbook: activeCustomPlaybook ?? undefined,
        // The asserted packs reach each bundle member; each is dormant per
        // member unless that member matched the pack's playbook.
        ...assertedPacks(bundlePipeline),
      },
    );
    // Retain the prepared bundle so a consistency toggle can re-run
    // just the consistency pass + bundle-report rebuild without
    // re-ingesting every document (spec-v3 §62 follow-up).
    const prepared: PreparedBundle = result.prepared;
    // Await it: renderBundleComplete is async, so an unawaited call turns any
    // failure during result assembly/rendering into an unhandled rejection that
    // skips this try/catch, leaving the dropzone stuck on "analyzing".
    await renderBundleComplete(dz, prepared, result, options.cross_doc_consistency !== false);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    setState(dz, { kind: "error", message });
  }
}

async function rerunBundleReport(
  dz: HTMLElement,
  prepared: import("./pipeline.js").PreparedBundle,
  active: boolean,
): Promise<void> {
  try {
    const { runBundleReport } = await import("./pipeline.js");
    const result = await runBundleReport(prepared, { cross_doc_consistency: active });
    await renderBundleComplete(dz, prepared, result, active);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    setState(dz, { kind: "error", message });
  }
}

async function renderBundleComplete(
  dz: HTMLElement,
  prepared: import("./pipeline.js").PreparedBundle,
  result: Awaited<ReturnType<typeof import("./pipeline.js").runBundleReport>>,
  crossDocActive: boolean,
): Promise<void> {
  const { countsBySeverity, roundCoherenceArtifact } = await import("./pipeline.js");

  // Aggregate per-doc severity counts across the whole bundle.
  const counts = { critical: 0, warning: 0, info: 0 };
  for (const d of result.documents) {
    const c = countsBySeverity(d.run);
    counts.critical += c.critical;
    counts.warning += c.warning;
    counts.info += c.info;
  }

  const detectedFamilies = result.documents
    .map((d) => d.v3_detection.family)
    .filter((f) => f !== "unknown")
    .map((f) => V3_FAMILY_LABELS[f] ?? f);
  // Per-doc summary cards (spec-v3 §62). Each card surfaces the
  // filename, detected family (when known), matched playbook,
  // per-doc finding totals, and two download buttons that save
  // that document's own DOCX / JSON report so multi-doc users can
  // drill into a single file without re-running the analysis.
  const documentSummaries = result.documents.map((d) => {
    const stem = baseFilename(d.filename);
    return {
      filename: d.filename,
      family_label:
        d.v3_detection.family === "unknown"
          ? undefined
          : (V3_FAMILY_LABELS[d.v3_detection.family] ?? d.v3_detection.family),
      detection_confidence:
        d.v3_detection.family === "unknown" ? undefined : d.v3_detection.confidence,
      playbook_name: d.playbook.name,
      playbook_deprecated: d.playbook.deprecated === true ? true : undefined,
      counts: countsBySeverity(d.run),
      secondary_families:
        d.secondary_families.length > 0
          ? d.secondary_families.map((f) => ({
              playbook_name: f.playbook_name,
              counts: f.counts,
            }))
          : undefined,
      secondary_families_omitted: d.secondary_families_omitted,
      input_warnings: d.ingest.warnings.length > 0 ? d.ingest.warnings : undefined,
      classification_notice: d.run.classification_notice?.message,
      docx_blob: d.docx_blob,
      json_blob: d.json_blob,
      docx_filename: `${stem}-vaulytica.docx`,
      json_filename: `${stem}-vaulytica.json`,
    };
  });
  setState(dz, {
    kind: "bundle-complete",
    results: result.results,
    document_count: result.documents.length,
    counts,
    cross_doc_findings: result.consistency.findings.length,
    bundle_docx_blob: result.bundle_docx_blob,
    bundle_json_blob: result.bundle_json_blob,
    bundle_docx_filename: "vaulytica-bundle.docx",
    bundle_json_filename: "vaulytica-bundle.json",
    bundle_zip_blob: result.bundle_zip_blob,
    bundle_zip_filename: "vaulytica-bundle.zip",
    inventory_csv_blob: result.inventory_csv_blob,
    inventory_json_blob: result.inventory_json_blob,
    inventory_csv_filename: "vaulytica-inventory.csv",
    inventory_json_filename: "vaulytica-inventory.json",
    detected_families: detectedFamilies.length > 0 ? detectedFamilies : undefined,
    documents: documentSummaries,
    // spec-v12 Thrust B — cross-document posture coherence, present only when
    // the active custom playbook defined positions (every doc carries one).
    posture_coherence: result.posture_coherence
      ? {
          dimensions: result.posture_coherence.dimensions.map((d) => ({
            dimension: d.dimension,
            coherence: d.coherence,
            tiers: d.tiers.map((t) => ({ document: t.document, tier: t.tier })),
            weakest_tier: d.weakest_tier,
            weakest_documents: d.weakest_documents,
          })),
          counts: result.posture_coherence.counts,
        }
      : undefined,
    // add-production-qa-pack — Bates + privilege-log reconciliation, present only
    // when a privilege-log .csv rode in with the bundle.
    production_qa: result.production_qa
      ? {
          member_count: result.production_qa.member_count,
          bates_count: result.production_qa.bates.length,
          log_present: result.production_qa.log_present,
          log_warnings: result.production_qa.log_warnings,
          findings: result.production_qa.findings.map((f) => ({
            code: f.code,
            severity: f.severity,
            title: f.title,
            detail: f.detail,
          })),
          delivery_sweep: result.production_qa.delivery_rollup
            ? {
                members_scanned: result.production_qa.delivery_rollup.members_scanned,
                flags: Object.values(result.production_qa.delivery_rollup.by_check).reduce(
                  (a, b) => a + b,
                  0,
                ),
                uninspectable: result.production_qa.delivery_rollup.uninspectable,
              }
            : undefined,
          production_qa_hash: result.production_qa.production_qa_hash,
        }
      : undefined,
    rejected: result.rejected.length > 0 ? result.rejected : undefined,
    cross_doc_active: crossDocActive,
    // Spec-v3 §62 toggle: re-runs only the consistency pass + bundle
    // report rebuild via the cached PreparedBundle, so the flip
    // doesn't re-ingest every document.
    on_consistency_toggle: (active) => {
      void rerunBundleReport(dz, prepared, active);
    },
    // spec-v13 Thrust B — "Compare a revised round…" affordance. Offered only
    // when this round produced a posture coherence (a positions-bearing custom
    // playbook was active), so there is a binding floor to track across rounds.
    // Picking the revised round's files re-analyzes them against the *same*
    // playbook, diffs the two coherences, and transitions to the
    // bundle-comparison-complete state.
    coherence_json_blob: result.posture_coherence
      ? new Blob([await roundCoherenceArtifact(result.posture_coherence, activeCustomPlaybook)], {
          type: "application/json",
        })
      : undefined,
    coherence_json_filename: "vaulytica-round.coherence.json",
    on_compare_round: result.posture_coherence
      ? (files) => {
          void runBundleComparison(dz, result.posture_coherence!, result.documents.length, files);
        }
      : undefined,
  });
}

/**
 * spec-v13 Thrust B — cross-document posture movement across two rounds. Runs the
 * full bundle pipeline on the revised round's files against the *same* active
 * playbook as the baseline round, computes its v12 coherence, diffs it against
 * the baseline coherence via `compareCoherence`, and renders the
 * bundle-comparison-complete state. The two-round deliverable DOCX is the revised
 * round's consolidated report with a trailing "Posture Movement (Across the
 * Package)" section (Thrust C). A revised round that yields no coherence (fewer
 * than two documents classified against the playbook's positions) is a hard
 * error, not a silent no-op — mirroring the headless `--baseline` contract.
 */
async function runBundleComparison(
  dz: HTMLElement,
  baseCoherence: import("../report/posture-coherence.js").PostureCoherence,
  baseDocumentCount: number,
  files: File[],
): Promise<void> {
  try {
    const summary =
      files.length === 1 && files[0]!.name.toLowerCase().endsWith(".zip")
        ? files[0]!.name
        : `${files.length} files`;
    setState(dz, { kind: "analyzing", filename: summary });
    const roundPipeline = await import("./pipeline.js");
    const { runBundlePipeline, runBundleReport, compareCoherence, buildCoherenceMovementJson } =
      roundPipeline;
    const progress = createProgressBar(select(dz, "progress")!);
    const ticker = createRuleTicker(select(dz, "ticker")!);
    progress.reset();

    const revised = await runBundlePipeline(
      files,
      {
        onProgress: (fraction) => progress.set(fraction),
        onDocumentReady: (filename) => ticker.push("DOC", filename),
      },
      {},
      {
        custom_playbook: activeCustomPlaybook ?? undefined,
        // Keep the revised round's member runs on the same asserted packs as
        // the baseline round, or the comparison would move for that alone.
        ...assertedPacks(roundPipeline),
      },
    );

    if (!revised.posture_coherence) {
      setState(dz, {
        kind: "error",
        message:
          "The revised round produced no posture coherence. It needs at least two documents, each classified against your active playbook's positions — load the same positions-bearing playbook you used for the baseline round, and a revised round of two or more documents.",
      });
      return;
    }

    // The movement is the diff of the two coherences (baseline → revised),
    // matched by negotiation front (dimension). Both were scored against the
    // same active playbook, so the comparison is on one ladder.
    const movement = await compareCoherence(baseCoherence, revised.posture_coherence);

    // The two-round deliverable: rebuild the revised round's consolidated DOCX
    // with the movement section appended (Thrust C). Reuses the prepared bundle,
    // so no document is re-ingested.
    const deliverable = await runBundleReport(revised.prepared, {
      custom_playbook: activeCustomPlaybook ?? undefined,
      posture_movement: movement,
    });

    const movementJson = buildCoherenceMovementJson(movement);
    const { buildRoundResults } = await import("./results-page.js");
    setState(dz, {
      kind: "bundle-comparison-complete",
      results: buildRoundResults(movement.fronts),
      base_document_count: baseDocumentCount,
      revised_document_count: revised.documents.length,
      coherence_movement: {
        floor_counts: movement.floor_counts,
        shift_counts: movement.shift_counts,
        movement_hash: movement.movement_hash,
        fronts: movement.fronts.map((f) => ({
          dimension: f.dimension,
          base_coherence: f.base_coherence,
          revised_coherence: f.revised_coherence,
          base_floor: f.base_floor,
          revised_floor: f.revised_floor,
          floor_movement: f.floor_movement,
          coherence_shift: f.coherence_shift,
        })),
      },
      docx_blob: deliverable.bundle_docx_blob,
      json_blob: new Blob([movementJson], { type: "application/json" }),
      docx_filename: "vaulytica-bundle-movement.docx",
      json_filename: "vaulytica-posture-movement.json",
      on_reset: () => setState(dz, { kind: "empty" }),
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    setState(dz, { kind: "error", message });
  }
}

// Auto-boot on DOMContentLoaded when imported from index.html.
if (typeof document !== "undefined") {
  const start = (): void => {
    const dz = document.getElementById("dropzone");
    if (!dz) return;
    const folderHost = document.getElementById("dropzone-extras") ?? undefined;
    const playbookHost = document.getElementById("playbook-panel") ?? undefined;
    const regimeHost = document.getElementById("regime-panel") ?? undefined;
    const estateHost = document.getElementById("estate-panel") ?? undefined;
    const readabilityHost = document.getElementById("readability-panel") ?? undefined;
    const courtHost = document.getElementById("court-panel") ?? undefined;
    const deadlineHost = document.getElementById("deadline-panel") ?? undefined;
    const secExhibitHost = document.getElementById("sec-exhibit-panel") ?? undefined;
    void bootUi({
      dropzone: dz,
      folderPickContainer: folderHost,
      pastePanel: document.getElementById("paste-panel"),
      playbookPanelContainer: playbookHost,
      regimePanelContainer: regimeHost,
      estatePanelContainer: estateHost,
      readabilityPanelContainer: readabilityHost,
      courtPanelContainer: courtHost,
      deadlinePanelContainer: deadlineHost,
      secExhibitPanelContainer: secExhibitHost,
    });
    void registerServiceWorker({ badge: document.getElementById("offline-badge") });
    void hydrateDkbValidation();
    // Preload on first user-intent signal (focus, pointer-enter,
    // touch). This avoids Lighthouse flagging the vendor chunks as
    // `unused-javascript` on initial load, while still warming the
    // bundle well before the user finishes their gesture.
    const triggerPreload = (): void => preloadPipeline();
    const opts = { once: true, passive: true } as AddEventListenerOptions;
    dz.addEventListener("pointerenter", triggerPreload, opts);
    dz.addEventListener("focus", triggerPreload, opts);
    dz.addEventListener("touchstart", triggerPreload, opts);
  };
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", start, { once: true });
  } else {
    start();
  }
}
