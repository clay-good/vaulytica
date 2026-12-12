/**
 * Custom-playbook interpreter (spec-v6 Part II §9, Step 93).
 *
 * Evaluates a validated {@link CustomPlaybook}'s `custom_rules` and
 * `required_clauses` against a document's extracted facts and produces
 * findings. It is the enforcement half of bring-your-own-playbook: the
 * schema (Step 91) defines the bounded DSL; this module reads those
 * predicates — as data, never code — and decides which fire.
 *
 * Posture (spec-v6 §3): a pure function of `(playbook, tree, extracted)`.
 * No AI, no network, no `eval`. Same inputs → byte-identical findings and
 * `result_hash` (the same canonicalization discipline as the engine).
 *
 * Semantics. Each predicate states the condition that must hold for a
 * *compliant* document; a finding fires when it is **false**. A predicate
 * the engine cannot evaluate on this document (e.g. a `numeric_threshold`
 * whose metric is never stated) is reported as **unevaluable** — never a
 * false pass and never a false finding (spec-v6 "no fabricated answers").
 * A `numeric_threshold` is violated when *any* matched value breaks the
 * assertion (no stated value may contradict the team's position).
 *
 * Citability (spec-v6 §9, §97): a rule's `citation` becomes the finding's
 * source attribution; a rule with no citation produces a finding marked
 * `uncited (team policy)`, never silently uncited.
 */

import type { DocumentTree, Section } from "../ingest/types.js";
import { sectionLabels } from "../extract/sections.js";
import { flattenText } from "../ingest/types.js";
import type { ExtractedData } from "../extract/types.js";
import type { Finding, Severity } from "../engine/finding.js";
import { SEVERITY_RANK } from "../engine/finding.js";
import type { SourceCitation } from "../dkb/types.js";
import { sha256Hex } from "../ingest/hash.js";
import { PERIOD_COUNT, countValue } from "../extract/counts.js";
import { SELF_NAMED_NOUN_ALT } from "../extract/instrument-nouns.js";
import { extractDealValue } from "../extract/deal-value.js";
import { AMOUNT_IN_WORDS, CURRENCY_GLYPHS, wordAmountValue } from "../extract/amounts.js";
import { stableStringify } from "../engine/runner.js";
import type {
  CustomPlaybook,
  CustomPredicate,
  CustomRule,
  NegotiationPosition,
  NumericComparator,
} from "./custom-playbook.js";

/**
 * Result of resolving a playbook's positions for a chosen party role
 * (add-negotiation-ladder-playbooks). On success the positions have their
 * role-specific ladder applied and `role_variants` stripped, so every
 * downstream consumer (evaluation, `ladderHash`, the negotiation sheet) sees a
 * concrete single-role ladder and needs no role awareness.
 */
export type RoleResolution =
  | { ok: true; positions: NegotiationPosition[]; role?: string }
  | { ok: false; error: string };

/**
 * Apply the selected party role to a playbook's negotiation positions
 * (add-negotiation-ladder-playbooks). A position's `role_variants[role]`, when
 * present, REPLACES its base ladder; otherwise the base is used. Because the
 * role is resolved into concrete `ideal`/`acceptable`/`rungs` BEFORE anything
 * hashes them, `ladderHash` distinguishes roles automatically and no existing
 * (roleless) ladder's hash moves.
 *
 * Honest failures, never a silent default: if any position varies by role and
 * no role was selected, or a role is passed that the playbook does not declare,
 * this returns `{ ok: false }` with a readable message.
 */
export function resolvePositionsForRole(
  playbook: CustomPlaybook,
  role: string | undefined,
): RoleResolution {
  const positions = playbook.negotiation_positions ?? [];
  const declared = playbook.party_roles ?? [];
  const anyVariants = positions.some((p) => Object.keys(p.role_variants ?? {}).length > 0);

  if (role !== undefined) {
    if (declared.length === 0) {
      return { ok: false, error: `--role "${role}" but this playbook declares no party_roles` };
    }
    if (!declared.includes(role)) {
      return {
        ok: false,
        error: `--role "${role}" is not a declared party_role (choose one of: ${declared.join(", ")})`,
      };
    }
  } else if (anyVariants) {
    return {
      ok: false,
      error: `this playbook's positions vary by party role; pass --role (one of: ${declared.join(", ")})`,
    };
  }

  const resolved = positions.map((p) => {
    const variant = role !== undefined ? p.role_variants?.[role] : undefined;
    // Strip role_variants from the resolved position either way, so the ladder
    // downstream is concrete and single-role.
    const { role_variants: _drop, ...base } = p;
    if (!variant) return base;
    return {
      dimension: p.dimension,
      ideal: variant.ideal,
      acceptable: variant.acceptable,
      ...(variant.rungs ? { rungs: variant.rungs } : {}),
      ...(variant.guidance ? { guidance: variant.guidance } : {}),
      ...(variant.approved_language ? { approved_language: variant.approved_language } : {}),
    };
  });

  return { ok: true, positions: resolved, ...(role !== undefined ? { role } : {}) };
}

/**
 * Apply the deal size (`--deal-value`) to a playbook's positions
 * (add-negotiation-ladder-playbooks). For a position with `size_bands`, the
 * band with the highest `min_value` at or below the resolved deal value wins;
 * its ladder REPLACES the base for that position. When no deal value is known,
 * or the value falls below every band, the base ladder is the default — and the
 * resolver stamps `_resolved_band` so the report can say which applied, never a
 * silent guess. Like the role resolver, this runs BEFORE anything hashes the
 * ladder, so `ladderHash` distinguishes deal sizes and a bandless position is a
 * byte-identical no-op. Runs after role resolution (a role-varying position
 * carries no bands, so it passes through unchanged).
 */
export function resolvePositionsForDealValue(
  positions: readonly NegotiationPosition[],
  dealValue: number | undefined,
  /**
   * How the deal value was obtained, for honest reporting — e.g. "auto-detected
   * from 'total contract value': $5,000,000". When given and a band applies,
   * the `_resolved_band` note names the source so an auto-detected value is
   * never mistaken for an explicit `--deal-value`. Omit for the explicit path.
   */
  valueSource?: string,
): NegotiationPosition[] {
  return positions.map((p) => {
    const bands = p.size_bands ?? [];
    if (bands.length === 0) return p;
    const { size_bands: _drop, ...base } = p;
    const applicable = dealValue === undefined ? [] : bands.filter((b) => b.min_value <= dealValue);
    if (applicable.length === 0) {
      const why =
        dealValue === undefined ? "default (no --deal-value)" : "default (below all bands)";
      return { ...base, _resolved_band: why };
    }
    const band = applicable.reduce((hi, b) => (b.min_value > hi.min_value ? b : hi));
    const label = band.label ?? `≥ ${band.min_value}`;
    return {
      dimension: p.dimension,
      ideal: band.ideal,
      acceptable: band.acceptable,
      ...(band.rungs ? { rungs: band.rungs } : {}),
      ...(band.guidance ? { guidance: band.guidance } : {}),
      ...(band.approved_language ? { approved_language: band.approved_language } : {}),
      _resolved_band: valueSource ? `${label} (${valueSource})` : label,
    };
  });
}

/**
 * Resolve `size_bands` from the document itself when the caller gave no deal
 * value (add-negotiation-ladder-playbooks): only an explicitly LABELED total
 * ("total contract value: $X") counts, never a guess, and the resolved band
 * names its source; an unlabeled document keeps each position's base ladder and
 * the band note says so. The ONE implementation behind the CLI's `--posture`
 * (without `--deal-value`) and the tab's single-document and folder postures —
 * the tab once skipped this step, so the same draft and playbook graded
 * differently there than from the CLI. A playbook with no bands is returned
 * as-is, so its posture and `ladderHash` are unchanged.
 */
export function resolvePositionsFromDocument(
  positions: readonly NegotiationPosition[],
  tree: DocumentTree,
): readonly NegotiationPosition[] {
  if (!positions.some((p) => p.size_bands?.length)) return positions;
  const dv = extractDealValue(tree);
  // Plain, locale-independent formatting (deterministic; no Intl/ICU).
  const source = dv ? `auto-detected from "${dv.label}": $${dv.value}` : undefined;
  return resolvePositionsForDealValue(positions, dv?.value, source);
}

export type CustomPlaybookFinding = Finding & {
  source: "custom-playbook";
  /** "cited" when the rule carried a citation, else "uncited (team policy)". */
  citation_provenance: "cited" | "uncited (team policy)";
};

export type UnevaluableRule = {
  rule_id: string;
  /** Why the predicate could not be evaluated on this document. */
  reason: string;
};

export type CustomPlaybookRun = {
  playbook_id: string;
  mode: "augment" | "replace";
  findings: CustomPlaybookFinding[];
  /** Rules whose predicate could not be checked on this document. */
  unevaluable: UnevaluableRule[];
  /** SHA-256 over the canonical findings + unevaluable list. */
  result_hash: string;
};

type DocFacts = {
  /** Full flattened document text, lower-cased once for matching. */
  textLower: string;
  /** Section id → that section's concatenated text (lower-cased). */
  sectionTextLower: Map<string, string>;
  /**
   * The same text with its ORIGINAL case. Matching is done lower-cased, but
   * capitalization is the one reliable signal that separates a run-in heading
   * ("Confidentiality Obligations.") from an ordinary sentence that happens to
   * open with the same word ("Confidentiality obligations survive
   * termination."). See {@link startsClause}.
   */
  sectionText: Map<string, string>;
  /** Section id → heading (lower-cased). */
  sectionHeadingLower: Map<string, string>;
  extracted: ExtractedData;
};

type PredicateOutcome =
  | { kind: "compliant" }
  | {
      kind: "violated";
      detail: string;
      section_id?: string;
      clause_text?: string;
      position?: number;
    }
  | { kind: "unevaluable"; reason: string };

// ---------------------------------------------------------------------------
// Negotiation posture (spec-v10 Thrust A)
// ---------------------------------------------------------------------------

/** Which rung of a team's ideal/acceptable ladder the draft currently meets. */
export type NegotiationTier = "ideal" | "acceptable" | "below-acceptable" | "unevaluable";

export type NegotiationPositionResult = {
  dimension: string;
  tier: NegotiationTier;
  /** The author's guidance for the tier reached (or walk-away when below). */
  guidance?: string;
  /** The evaluator's plain explanation of why this tier (from the violated predicate). */
  detail?: string;
  /**
   * The highest intermediate rung the draft met, when the position defines
   * `rungs` and the draft sits at the `acceptable` tier (above the floor but
   * below ideal) — add-negotiation-ladder-playbooks. **Detail only:** it
   * refines *where* above the floor the draft landed and is NOT part of
   * `posture_hash` (which hashes only dimension + tier), so the binary floor
   * and the coherence subsystem are unaffected. Absent when no rung is met or
   * the position has no rungs.
   */
  met_rung?: string;
  /**
   * The deal-size band applied to this position (add-negotiation-ladder-
   * playbooks), or a "default (…)" note when no band applied. Detail only, set
   * from the resolver's `_resolved_band`; NOT part of `posture_hash`. Absent
   * when the position defines no `size_bands`.
   */
  size_band?: string;
  /** A short excerpt of the clause that set the tier, when known. */
  excerpt?: string;
  section_id?: string;
  /**
   * What the document calls that section — its heading as written. Display
   * only, outside `posture_hash`; the views printed `section_id` ("§s4").
   */
  section_label?: string;
  /** Why unevaluable, when the metric/clause is not stated in the document. */
  reason?: string;
  /**
   * The team's pre-approved fallback language for this dimension, carried
   * through ONLY on a below-acceptable row (where it is actionable). Quoted in
   * the negotiation sheet, attributed to the playbook. Not part of
   * `posture_hash` (which hashes only dimension + tier).
   * (add-negotiation-ladder-playbooks.)
   */
  approved_language?: string;
};

export type NegotiationPosture = {
  positions: NegotiationPositionResult[];
  counts: { ideal: number; acceptable: number; below_acceptable: number; unevaluable: number };
  /** SHA-256 over the canonical posture — additive, namespaced apart from `result_hash`. */
  posture_hash: string;
};

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

export async function runCustomPlaybook(
  playbook: CustomPlaybook,
  input: {
    tree: DocumentTree;
    extracted: ExtractedData;
    /**
     * Every clause category the loaded classifier can emit
     * ({@link detectableCategories}).
     *
     * 🚨 Required, not optional, and that is the point. `required_clauses`
     * accepts a free string (`z.string().min(1)`), the DKB ships 103 vocab
     * categories while the product's patterns emit 21, and a category outside
     * those 21 can never appear in `extracted.classified`. Read as "absent"
     * that produced a **critical finding asserting a clause was missing from a
     * document that plainly contained it** — `change-of-control` and
     * `base-salary` both reproduce it. An optional parameter would have let
     * every caller keep the bug by saying nothing, which is the failure mode
     * `jurisdiction_id` shipped with for the whole product's history.
     *
     * The same invariant is enforced for the 286 SHIPPED playbooks by
     * `tests/integration/required-clauses-live.test.ts`, where violating it
     * only costs match weight. On a user's own playbook it manufactures a
     * false accusation, so here it must be answered, not scored.
     */
    detectable: ReadonlySet<string>;
  },
): Promise<CustomPlaybookRun> {
  const facts = buildDocFacts(input.tree, input.extracted);
  const findings: CustomPlaybookFinding[] = [];
  const unevaluable: UnevaluableRule[] = [];

  for (const rc of playbook.required_clauses ?? []) {
    if (!input.detectable.has(rc.category)) {
      // Not "missing" — unaskable. The honest answer is that this run cannot
      // speak to the category, which is what the `unevaluable` channel is for
      // and what the UI already reports ("N custom rules could not be
      // evaluated on this document").
      unevaluable.push({
        rule_id: `required-clause:${rc.category}`,
        reason:
          `no clause of category "${rc.category}" can be detected by the loaded ` +
          `classifier, so this document cannot be checked against it — ` +
          `detectable categories: ${[...input.detectable].sort().join(", ")}`,
      });
      continue;
    }
    const present = facts.extracted.classified.some((c) => c.category === rc.category);
    if (!present) {
      findings.push(
        makeCustomFinding({
          id: `required-clause:${rc.category}`,
          rule_version: playbook.id,
          severity: rc.severity,
          title: `Required clause missing: ${rc.category}`,
          description: `This playbook requires a ${rc.category} clause; none was detected.`,
          explanation: `Your playbook lists "${rc.category}" as a required clause, but no clause of that category was found in the document.`,
          clause_text: "(no matching clause found)",
        }),
      );
    }
  }

  for (const rule of playbook.custom_rules ?? []) {
    const outcome = evaluatePredicate(rule.assert, facts);
    if (outcome.kind === "unevaluable") {
      unevaluable.push({ rule_id: rule.id, reason: outcome.reason });
      continue;
    }
    if (outcome.kind === "compliant") continue;
    findings.push(
      makeCustomFinding({
        id: rule.id,
        rule_version: playbook.id,
        severity: rule.severity,
        title: rule.title,
        description: rule.description,
        explanation: `${rule.description} ${outcome.detail}`.trim(),
        clause_text: outcome.clause_text ?? "(no matching clause found)",
        section_id: outcome.section_id,
        position: outcome.position,
        citation: citationFor(rule),
      }),
    );
  }

  findings.sort(cmpFinding);
  unevaluable.sort((a, b) => a.rule_id.localeCompare(b.rule_id, "en"));

  const result_hash = await sha256Hex(
    stableStringify({
      playbook_id: playbook.id,
      // The evidence is part of the finding, so it is part of the hash. Keying
      // on rule + severity + section alone made the hash blind to *what* was
      // wrong: a rule firing on different violating text at a different offset
      // in the same section produced a byte-identical hash, so a consumer using
      // it to detect "did the findings change" saw no change when the evidence
      // had changed completely.
      findings: findings.map((f) => ({
        rule_id: f.rule_id,
        severity: f.severity,
        section_id: f.excerpt.section_id ?? "",
        position: f.document_position,
        clause_text: f.excerpt.text,
        citation_provenance: f.citation_provenance,
      })),
      unevaluable: unevaluable.map((u) => ({ rule_id: u.rule_id, reason: u.reason })),
    }),
  );

  return {
    playbook_id: playbook.id,
    mode: playbook.mode ?? "augment",
    findings,
    unevaluable,
    result_hash,
  };
}

/**
 * Evaluate a playbook's tiered negotiation positions against the document
 * (spec-v10 Thrust A). Pure and deterministic: reuses the SAME predicate
 * evaluator the custom rules use, so a tier is classified by exactly the
 * deterministic logic that already ships — no new fuzzy matching. The posture
 * is advisory and carries its own `posture_hash`, namespaced apart from the
 * engine `result_hash`.
 */
export async function evaluateNegotiationPosture(
  positions: readonly NegotiationPosition[],
  input: { tree: DocumentTree; extracted: ExtractedData },
): Promise<NegotiationPosture> {
  const facts = buildDocFacts(input.tree, input.extracted);
  const labelOf = sectionLabels(input.tree);
  const results = positions.map((pos) => {
    const classified = classifyPosition(pos, facts);
    const label = labelOf(classified.section_id);
    const r = label ? { ...classified, section_label: label } : classified;
    // Attach the resolver's deal-size-band note as detail (outside posture_hash).
    return pos._resolved_band ? compact({ ...r, size_band: pos._resolved_band }) : r;
  });
  // Deterministic order: by dimension label (machine-independent).
  results.sort((a, b) => a.dimension.localeCompare(b.dimension, "en"));
  const counts = { ideal: 0, acceptable: 0, below_acceptable: 0, unevaluable: 0 };
  for (const r of results) {
    if (r.tier === "ideal") counts.ideal += 1;
    else if (r.tier === "acceptable") counts.acceptable += 1;
    else if (r.tier === "below-acceptable") counts.below_acceptable += 1;
    else counts.unevaluable += 1;
  }
  const posture_hash = await sha256Hex(
    stableStringify({ positions: results.map((r) => ({ dimension: r.dimension, tier: r.tier })) }),
  );
  return { positions: results, counts, posture_hash };
}

/**
 * Stable fingerprint of a playbook's negotiation-posture **ladder** (spec-v15).
 *
 * A coherence is a set of rungs on a team's ladder; comparing rungs computed
 * from two *different* ladders is nonsense (the spec-v10 §3 cross-ladder
 * contract, the same one v6 enforces for cross-family compares and v11 for
 * cross-ladder movements). v14's saved-coherence artifact can be diffed against
 * a later round, but nothing verified the two rounds shared a ladder. This hash
 * is the verification key: SHA-256 over exactly what determines which tier a
 * document lands on — each position's `dimension` and its `ideal`/`acceptable`
 * predicates (sorted by dimension, machine-independent), plus the named
 * `thresholds` those predicates may reference. Per-tier `guidance` is
 * display-only and **excluded**, so editing advisory negotiation text never
 * changes the ladder identity. A playbook with no `negotiation_positions` has
 * no ladder; returns `null`.
 */
export async function ladderHash(playbook: CustomPlaybook): Promise<string | null> {
  const positions = playbook.negotiation_positions;
  if (!positions || positions.length === 0) return null;
  return sha256Hex(
    stableStringify({
      positions: [...positions]
        .sort((a, b) => a.dimension.localeCompare(b.dimension, "en"))
        .map((p) => ({ dimension: p.dimension, ideal: p.ideal, acceptable: p.acceptable })),
      thresholds: playbook.thresholds ?? {},
    }),
  );
}

/**
 * Classify one position into a tier. The ladder is monotone: `ideal` is the
 * stricter predicate, `acceptable` the looser floor. We report
 * `below-acceptable` ONLY when both tiers are evaluable and both fail — if
 * either tier is unevaluable (the metric/clause is not stated), the position
 * is honestly `unevaluable`, never a false "walk-away" on absent data.
 */
function classifyPosition(pos: NegotiationPosition, facts: DocFacts): NegotiationPositionResult {
  const dimension = pos.dimension;
  const ideal = evaluatePredicate(pos.ideal, facts, "ideal");
  if (ideal.kind === "compliant") {
    return compact({ dimension, tier: "ideal", guidance: pos.guidance?.ideal });
  }
  const acceptable = evaluatePredicate(pos.acceptable, facts);
  if (acceptable.kind === "compliant") {
    return compact({
      dimension,
      tier: "acceptable",
      guidance: pos.guidance?.acceptable,
      detail: ideal.kind === "violated" ? ideal.detail : undefined,
      excerpt: ideal.kind === "violated" ? excerptOf(ideal.clause_text) : undefined,
      section_id: ideal.kind === "violated" ? ideal.section_id : undefined,
      // Detail-only refinement: the highest intermediate rung the draft met,
      // between the floor and ideal. Never affects `tier` or `posture_hash`.
      met_rung: highestMetRung(pos, facts),
    });
  }
  if (ideal.kind === "violated" && acceptable.kind === "violated") {
    return compact({
      dimension,
      tier: "below-acceptable",
      guidance: pos.guidance?.walk_away,
      detail: acceptable.detail,
      excerpt: excerptOf(acceptable.clause_text ?? ideal.clause_text),
      section_id: acceptable.section_id ?? ideal.section_id,
      // The team's fallback language is actionable only when below the floor.
      approved_language: pos.approved_language,
    });
  }
  const reason =
    acceptable.kind === "unevaluable"
      ? acceptable.reason
      : ideal.kind === "unevaluable"
        ? ideal.reason
        : "could not be evaluated on this document";
  return compact({ dimension, tier: "unevaluable", reason });
}

/**
 * The highest intermediate rung the draft met (add-negotiation-ladder-playbooks).
 * Rungs are ordered best-first, so the first whose predicate holds is the
 * highest reached. Pure detail — the caller only reaches here when the draft
 * already meets the `acceptable` floor, so the `tier` is fixed regardless.
 * Returns `undefined` when the position has no rungs or none are met.
 */
function highestMetRung(pos: NegotiationPosition, facts: DocFacts): string | undefined {
  for (const rung of pos.rungs ?? []) {
    if (evaluatePredicate(rung.predicate, facts).kind === "compliant") return rung.label;
  }
  return undefined;
}

/** Drop undefined fields so the canonical posture body is stable and minimal. */
function compact(r: NegotiationPositionResult): NegotiationPositionResult {
  const out = { ...r } as Record<string, unknown>;
  for (const k of Object.keys(out)) if (out[k] === undefined) delete out[k];
  return out as NegotiationPositionResult;
}

/** Short, location-only excerpt of a clause for the posture report. */
function excerptOf(text: string | undefined): string | undefined {
  if (!text) return undefined;
  const t = text.trim();
  return t.length <= 160 ? t : t.slice(0, 159) + "…";
}

// ---------------------------------------------------------------------------
// Predicate evaluation
// ---------------------------------------------------------------------------

/**
 * Which rung of the ladder a predicate is being evaluated for, so a violation
 * can say what it actually violated.
 *
 * 🚨 A position that MEETS the floor but misses the ideal is reported at the
 * `acceptable` tier with the IDEAL rung's violation as its "what we found" —
 * that is the point, it says why the draft is not ideal. But every message was
 * written as a statement about the playbook as a whole, so one row of the
 * negotiation posture read:
 *
 *   | Governing law | **Acceptable** | Governing law is New York; your
 *   | playbook **allows only Delaware**. | New York or California **are
 *   | acceptable**. |
 *
 * — a flat contradiction between two adjacent columns, in an artifact a deal
 * lead takes into a negotiation. The playbook allows New York; the IDEAL
 * does not. Naming the rung is the difference.
 */
type LadderRung = "ideal" | "floor";

/** How to refer to what a violated predicate came from, in prose. */
function rungRef(rung: LadderRung): string {
  return rung === "ideal" ? "your ideal position" : "your playbook";
}

function evaluatePredicate(
  p: CustomPredicate,
  facts: DocFacts,
  rung: LadderRung = "floor",
): PredicateOutcome {
  switch (p.kind) {
    case "clause_present": {
      const hit = findClause(p.pattern, p.section_heading, facts);
      if (hit) return { kind: "compliant" };
      return {
        kind: "violated",
        detail: `No clause matching ${describeClauseTarget(p.pattern, p.section_heading)} was found.`,
      };
    }
    case "clause_absent": {
      const hit = findClause(p.pattern, p.section_heading, facts);
      if (!hit) return { kind: "compliant" };
      return {
        kind: "violated",
        detail: `A clause matching ${describeClauseTarget(p.pattern, p.section_heading)} is present, but ${rungRef(rung)} forbids it.`,
        section_id: hit.section_id,
        clause_text: hit.text,
        position: hit.position,
      };
    }
    case "defined_term_present": {
      const present = facts.extracted.definitions.entries.some(
        (e) => norm(e.term) === norm(p.term),
      );
      if (present) return { kind: "compliant" };
      return { kind: "violated", detail: `The term "${p.term}" is not defined in the document.` };
    }
    case "governing_law_in": {
      const gov = facts.extracted.jurisdictions.filter((j) => j.clause_kind === "governing-law");
      // A governing-law reference is usable if it carries either a resolved
      // DKB id or a non-empty raw jurisdiction name. Both matter: the product
      // pipeline fills `jurisdiction_id` for the 50 states and DC
      // (`wire-jurisdiction-id-resolution`), and leaves it absent for every
      // other jurisdiction — "England and Wales", "Ireland", or a clause that
      // states a formula instead of a place. So authors may write
      // `allowed: ["Delaware", "New York"]` (names) or `["us-de", "us-ny"]`
      // (DKB ids), and both resolve.
      //
      // 🚨 The id half of this comparison was unreachable until the lookup was
      // wired, which made `allowed: ["us-de"]` match nothing and report a
      // Delaware-law document VIOLATED. The comment above promised a form the
      // code could not deliver, and every unit test here supplied
      // `jurisdiction_id` by hand, so nothing disagreed.
      const usable = gov.filter((g) => g.jurisdiction_id || norm(g.raw_text));
      if (usable.length === 0) {
        return {
          kind: "unevaluable",
          reason: "no governing-law clause was found in the document",
        };
      }
      const allowed = p.allowed.map((a) => norm(a));
      const isAllowed = (g: (typeof usable)[number]): boolean => {
        const id = g.jurisdiction_id?.toLowerCase();
        const raw = norm(g.raw_text);
        // Match on the jurisdiction NAME after stripping location affixes
        // ("State of Delaware", "the laws of Virginia", "Delaware law" all
        // reduce to the bare name). Whole-name equality — NOT substring
        // containment, which falsely matched "Virginia" against "West
        // Virginia" (a different state) and passed a high-stakes governing-law
        // check it should have failed.
        const rawName = stripLawAffixes(raw);
        return allowed.some(
          (a) => a === id || a === raw || a === rawName || stripLawAffixes(a) === rawName,
        );
      };
      if (usable.some(isAllowed)) return { kind: "compliant" };
      const found = usable.map((g) => g.jurisdiction_id ?? g.raw_text).join(", ");
      const g0 = usable[0]!;
      return {
        kind: "violated",
        detail: `Governing law is ${found}; ${rungRef(rung)} allows only ${p.allowed.join(", ")}.`,
        section_id: g0.position.section_id,
        clause_text: g0.raw_text,
        position: g0.position.start,
      };
    }
    case "clause_mutual": {
      // Locate the clause (the explicit pattern wins; otherwise the bounded
      // per-category anchor), then classify it as mutual or one-way with a
      // deterministic marker scan — no model, no fuzzy logic (spec-v10 §C).
      const anchor = p.pattern ?? MUTUAL_CLAUSE_ANCHORS[p.clause];
      const hit = findClause(anchor, p.section_heading, facts);
      if (!hit) {
        return {
          kind: "unevaluable",
          reason: `no ${p.clause} clause was found to assess mutuality`,
        };
      }
      // Scan a window of the FULL section text AROUND the matched clause for
      // reciprocity markers — NOT hit.text, which is a capped 480-char PREFIX of
      // the section. Scanning the prefix misreads a mutual clause located past
      // the cap as one-way, and lets stray "mutual" language earlier in the
      // section mask a genuinely one-way clause. The window (some text before
      // the anchor, more after) is the clause's own neighbourhood.
      const section = facts.sectionTextLower.get(hit.section_id) ?? hit.text;
      const cased = facts.sectionText.get(hit.section_id) ?? section;
      const [scanFrom, scanTo] = mutualityWindow(section, hit.position, cased);
      const scanText = section.slice(scanFrom, scanTo);
      const mutual = MUTUALITY_MARKERS.some((m) => scanText.includes(m));
      if (mutual) return { kind: "compliant" };
      return {
        kind: "violated",
        detail: `The ${p.clause} clause appears one-way — it carries no mutual / each-party / both-parties language; ${rungRef(rung)} requires it to be mutual.`,
        section_id: hit.section_id,
        clause_text: hit.text,
        position: hit.position,
      };
    }
    case "cross_ref_resolves": {
      const dangling = facts.extracted.crossrefs.filter((c) => c.unresolved);
      if (dangling.length === 0) return { kind: "compliant" };
      const first = dangling[0]!;
      return {
        kind: "violated",
        detail: `${dangling.length} internal cross-reference${dangling.length === 1 ? "" : "s"} did not resolve (e.g. "${first.raw_text}").`,
        section_id: first.position.section_id,
        clause_text: first.raw_text,
        position: first.position.start,
      };
    }
    case "numeric_threshold": {
      const values = extractMetricValues(p.metric, facts);
      if (values.length === 0) {
        return {
          kind: "unevaluable",
          reason: `could not locate a value for "${p.metric}" in the document`,
        };
      }
      const offending = values.filter((v) => !compare(v, p.comparator, p.value));
      if (offending.length === 0) return { kind: "compliant" };
      return {
        kind: "violated",
        detail: `Found ${p.metric} = ${offending.join(", ")}; ${rungRef(rung)} requires ${p.metric} ${comparatorWord(p.comparator)} ${p.value}.`,
      };
    }
  }
}

// ---------------------------------------------------------------------------
// Clause matching
// ---------------------------------------------------------------------------

type ClauseHit = { section_id: string; text: string; position: number };

function findClause(
  pattern: string | undefined,
  sectionHeading: string | undefined,
  facts: DocFacts,
): ClauseHit | null {
  const patternLower = pattern?.toLowerCase();
  const headingLower = sectionHeading?.toLowerCase();

  if (headingLower !== undefined) {
    // Restrict to sections whose heading contains the target heading.
    for (const [sid, heading] of facts.sectionHeadingLower) {
      if (!heading.includes(headingLower)) continue;
      const sectionText = facts.sectionTextLower.get(sid) ?? "";
      if (patternLower === undefined) {
        return { section_id: sid, text: cap(sectionText), position: 0 };
      }
      const at = sectionText.indexOf(patternLower);
      if (at >= 0) return { section_id: sid, text: cap(sectionText), position: at };
    }
    return null;
  }

  // Heading not constrained: search the whole document for the pattern.
  if (patternLower !== undefined) {
    const at = facts.textLower.indexOf(patternLower);
    if (at >= 0) {
      // Attribute the hit to the section whose text contains it, when known.
      for (const [sid, sectionText] of facts.sectionTextLower) {
        const local = sectionText.indexOf(patternLower);
        if (local >= 0) return { section_id: sid, text: cap(sectionText), position: local };
      }
      return { section_id: "", text: pattern ?? "", position: at };
    }
  }
  return null;
}

/**
 * Default location anchor for each `clause_mutual` category (spec-v10 §C). A
 * `pattern` on the predicate overrides this; otherwise the clause is found by
 * its category's stem so an author can write `{ clause: "indemnification" }`
 * without restating the search text.
 */
const MUTUAL_CLAUSE_ANCHORS: Record<string, string> = {
  indemnification: "indemnif",
  termination: "terminat",
  confidentiality: "confidential",
};

/**
 * Reciprocity markers (lower-cased) that make a clause mutual. A located
 * clause carrying any of these is compliant; one with none is reported
 * one-way. Bounded and deterministic — the §3 "no fuzzy logic" contract.
 */
const MUTUALITY_MARKERS = [
  "mutual",
  "each party",
  "both parties",
  "either party",
  "neither party",
  "respective",
  "reciprocal",
];

function describeClauseTarget(pattern?: string, heading?: string): string {
  const parts: string[] = [];
  if (heading) parts.push(`section heading "${heading}"`);
  if (pattern) parts.push(`pattern "${pattern}"`);
  return parts.join(" + ") || "the requested clause";
}

// ---------------------------------------------------------------------------
// Numeric metric extraction (bounded; deterministic; conservative)
//
// Each metric maps to text patterns over the document. A metric that cannot
// be located returns [] → the rule is reported unevaluable, never guessed.
// ---------------------------------------------------------------------------

/**
 * A metric's number, in any of its three spellings.
 *
 * Every count-valued metric below was written `(\d+)` — digits only. That is
 * the same blindness `counts.ts` was written to end: "sixty (60) days" is the
 * dominant form in a drafted instrument, but the plain-language style guides a
 * growing share of commercial drafting follows drop the numeral entirely, and
 * "thirty days' written notice" was invisible here. These recognizers live in
 * the playbook interpreter rather than under `src/engine/rules`, which is why
 * the sweep that fixed 68 rule recognizers never reached them.
 *
 * The cost was not a missing number. A metric that locates no value is
 * reported **unevaluable**, so the dimension drops off the negotiation ladder
 * silently: measured over the corpus, rewriting every "30 days" as "thirty
 * days" turned an `ideal` verdict and three `below-acceptable` ones into
 * `unevaluable` — a walk-away signal disappearing rather than a number
 * changing.
 *
 * Digits come FIRST in the alternation on purpose. `PERIOD_COUNT`'s numeral
 * branch is `\d{1,3}`, and `countValue` reads a span's first three digits, so
 * routing "term of 1095 days" through it would yield 109. The leading `\d+`
 * takes any-length numerals whole, and {@link metricNumber} only falls back to
 * the word table when the span is not a numeral at all.
 *
 * Sums (`$`) and percentages are deliberately NOT folded here — a rate is
 * routinely fractional ("one and one-half percent"), and no integer word
 * table holds that.
 */
const METRIC_NUMBER = `(?:\\d+(?:\\.\\d+)?|${PERIOD_COUNT})`;

/**
 * A cap stated in DIGITS, in whatever currency the document uses.
 *
 * These read a digit CLASS — `[\d,]+`, whatever figure the document happens to
 * carry — not a literal US statutory threshold, and `currency-glyph.test.ts`
 * draws exactly that line: a recognizer that reads a class must admit the
 * other glyphs. They read `\$` alone, so a liability cap of €500,000 or
 * £250,000 was not a wrong number, it was **no** number — the dimension went
 * unevaluable and dropped off the ladder, which is the same silent failure as
 * an unread period.
 *
 * The window exclusion is `[^.${CURRENCY_GLYPHS}]` rather than `[^.$]` for the
 * same reason: it exists to stop the window at an intervening money figure,
 * and a euro figure interrupts just as a dollar one does.
 */
function capInDigits(subject: string): RegExp {
  return new RegExp(
    `${subject}[^.${CURRENCY_GLYPHS}]{0,120}?[${CURRENCY_GLYPHS}]\\s?([\\d,]+(?:\\.\\d+)?)`,
    "g",
  );
}

/** The mirror of {@link capInDigits}: the figure stated before the subject. */
function digitsBeforeCap(subject: string): RegExp {
  return new RegExp(
    `[${CURRENCY_GLYPHS}]\\s?([\\d,]+(?:\\.\\d+)?)[^.${CURRENCY_GLYPHS}]{0,60}?${subject}`,
    "g",
  );
}

/**
 * A cap stated in WORDS — "liability … is limited to Three Million Dollars".
 *
 * The digit patterns above read `$` within 120 characters of "liab", which is
 * loose enough that "limited liability company … in consideration of Four
 * Hundred Eighty Thousand Dollars" would report a purchase price as a
 * liability cap. That looseness is pre-existing and left alone; this pattern
 * is new, so it is held to a stricter standard instead of inheriting the
 * weakness: the sum must be introduced by actual CAP language.
 *
 * Measured over the corpus, the gate keeps all seven genuine word-sum caps
 * ("LIMITED TO THREE MILLION DOLLARS", "shall not exceed Five Hundred Thousand
 * Dollars", "WILL NOT EXCEED ONE HUNDRED DOLLARS") and drops the one match
 * that is not a cap at all.
 */
function capInWords(subject: string): RegExp {
  return new RegExp(
    // 🚨 The gap was 60 and a GREATER-OF cap does not fit in it. `api-terms.txt`
    // reads "LIMITED TO THE GREATER OF THE FEES YOU PAID IN THE PRIOR TWELVE
    // MONTHS AND FIVE THOUSAND DOLLARS": 65 characters from the trigger to the
    // first number word. It used to be located only because
    // `AMOUNT_IN_WORDS` could START at the conjunction "AND", four characters
    // earlier, which squeaked inside 60. That was luck, not reach — and the
    // "AND" in "the greater of X and Y" is not part of the number, so when the
    // amount pattern was bounded (to kill a ReDoS) and stopped swallowing it,
    // the cap went unlocated.
    //
    // 80 covers the greater-of phrasing with room; the gap still cannot cross
    // a sentence or a currency glyph, which is what keeps it from reaching
    // into the next clause for a number.
    `${subject}[^.${CURRENCY_GLYPHS}]{0,120}?(?:limited\\s+to|(?:shall|will|must)?\\s*not\\s+exceed|capped\\s+at)[^.${CURRENCY_GLYPHS}]{0,80}?(${AMOUNT_IN_WORDS})`,
    "g",
  );
}

/** The value of a {@link METRIC_NUMBER} span, or null when it states none. */
function metricNumber(raw: string | undefined): number | null {
  if (raw === undefined) return null;
  if (/^\d+(?:\.\d+)?$/.test(raw)) return Number(raw);
  // `countValue` yields 0 for a span it cannot parse. A zero-length notice or
  // cure period is not a value any of these metrics can mean, so treat it as
  // "not located" — the metric stays honestly unevaluable rather than
  // comparing against a number the document never stated.
  const v = countValue(raw);
  return v > 0 ? v : null;
}

function extractMetricValues(metric: string, facts: DocFacts): number[] {
  const text = facts.textLower;
  const out: number[] = [];
  const all = (re: RegExp, map: (m: RegExpExecArray) => number | null): void => {
    let m: RegExpExecArray | null;
    const r = new RegExp(re.source, re.flags.includes("g") ? re.flags : re.flags + "g");
    while ((m = r.exec(text)) !== null) {
      const v = map(m);
      if (v !== null && Number.isFinite(v)) out.push(v);
      // Defensive: a zero-width match would not advance lastIndex and would
      // spin forever (same hazard as rules/_helpers.ts allMatches). Every
      // metric pattern requires at least one digit or one number word — none
      // can match empty — but guard the reusable loop so a future nullable
      // pattern can't hang the tab (spec-v8 §5).
      if (m[0].length === 0) r.lastIndex += 1;
    }
  };

  switch (metric) {
    case "notice_period_days":
      // `days'` — an apostrophe with NO trailing "s" — is the possessive of a
      // plural noun, and "sixty (60) days' written notice" is how a contract
      // ordinarily states a notice period. The class here used to be
      // `(?:['’]s)?`, which demands "days's": not English, and not written
      // in any of the 327 specimens. It cost the corpus 94 documents — the
      // metric located a notice period in 14 and now locates one in 108 — so
      // the ladder dimension went unevaluable on almost every document that
      // plainly states its notice, which reads as silence rather than as a
      // wrong answer. Optional `s` covers all three spellings: `days`,
      // `days'`, `days's`.
      all(
        new RegExp(
          `(${METRIC_NUMBER})\\s+(?:calendar\\s+|business\\s+)?days(?:['’]s?)?\\s+(?:prior\\s+|advance\\s+)?(?:written\\s+)?notice`,
          "g",
        ),
        (m) => metricNumber(m[1]),
      );
      all(
        new RegExp(
          `notice\\s+(?:period\\s+)?of\\s+(?:at\\s+least\\s+)?(${METRIC_NUMBER})\\s+(?:calendar\\s+|business\\s+)?days`,
          "g",
        ),
        (m) => metricNumber(m[1]),
      );
      break;
    case "term_length_days":
      all(new RegExp(`term\\s+of\\s+(${METRIC_NUMBER})\\s+(year|month|day)s?`, "g"), (m) =>
        withUnit(metricNumber(m[1]), m[2]!),
      );
      all(new RegExp(`(${METRIC_NUMBER})[\\s-](year|month|day)\\s+term`, "g"), (m) =>
        withUnit(metricNumber(m[1]), m[2]!),
      );
      // The commonest term clause names no "term of" at all: "This Agreement
      // begins on the Effective Date and continues for three (3) years". The
      // subject has to be the INSTRUMENT, and that is the whole difference
      // between a term and a SURVIVAL period — "this obligation continues for
      // five (5) years" is not how long the contract lasts. Anchoring on a
      // bare `this \w+` reads three specimens' survival clauses as their term;
      // anchoring on `SELF_NAMED_INSTRUMENT_NOUNS`, the list that already owns
      // "the noun an instrument calls itself", reads twelve more real terms
      // and none of the three. Corpus reach 28 -> 40 of 327, every added span
      // checked by hand.
      all(
        new RegExp(
          `\\bthis\\s+(?:${SELF_NAMED_NOUN_ALT.toLowerCase()})[^.]{0,90}?` +
            `\\b(?:(?:shall|will|must)\\s+)?(?:continues?|remains?\\s+in\\s+(?:full\\s+force\\s+and\\s+)?effect)` +
            `\\s+for\\s+(?:a\\s+period\\s+of\\s+)?(${METRIC_NUMBER})\\s+(year|month|day)s?`,
          "g",
        ),
        (m) => withUnit(metricNumber(m[1]), m[2]!),
      );
      // "The Term is ten (10) years", "The initial term shall be one (1) year".
      all(
        new RegExp(
          `\\b(?:the\\s+)?(?:initial\\s+)?term\\s+(?:is|(?:shall|will|must)\\s+be)\\s+(${METRIC_NUMBER})\\s+(year|month|day)s?`,
          "g",
        ),
        (m) => withUnit(metricNumber(m[1]), m[2]!),
      );
      break;
    case "payment_term_days":
      all(new RegExp(`\\bnet\\s*(${METRIC_NUMBER})\\b`, "g"), (m) => metricNumber(m[1]));
      all(
        new RegExp(
          `within\\s+(${METRIC_NUMBER})\\s+days[^.]{0,40}?(?:invoice|payment|receipt)`,
          "g",
        ),
        (m) => metricNumber(m[1]),
      );
      break;
    case "liability_cap_multiple":
      all(
        new RegExp(
          `(${METRIC_NUMBER})\\s*(?:x|times|×)\\s+(?:the\\s+)?(?:total\\s+|aggregate\\s+|annual\\s+|trailing\\s+)*(?:fees|amounts?\\s+paid)`,
          "g",
        ),
        (m) => metricNumber(m[1]),
      );
      // The commonest liability cap in commercial contracting states no
      // multiplier at all: "each party's total liability is limited to the
      // fees paid in the twelve (12) months before the event giving rise to
      // the claim". That IS a cap of one times fees — a negotiator calls it a
      // 1x cap — and the multiplier pattern above cannot see it, because the
      // document never writes the "1x". Over the 327-specimen corpus the
      // multiplier pattern locates a value in ZERO documents and this one
      // locates twenty, so without it the dimension the shipped `saas-buyer`
      // ladder leads with ("Liability cap must be at least 12x fees",
      // severity critical) is unevaluable on every document the repo has —
      // and an unevaluable dimension does not read as a wrong answer, it
      // drops off the ladder silently.
      //
      // The base must be the FEES. A cap stated as a sum ("limited to One
      // Million Dollars ($1,000,000)", "not exceed the escrow amount") is not
      // a multiple of anything and stays out; `liability_cap_amount` is the
      // metric that reads those. A greater-of cap ("the greater of the fees
      // paid in the twelve (12) months and $500,000") is admitted for its fee
      // component, which is what this metric names.
      all(
        new RegExp(
          `liab[a-z]*[^.]{0,120}?(?:limited\\s+to|(?:shall|will|is|are|must)?\\s*not\\s+exceed|capped\\s+at)` +
            `\\s+(?:the\\s+greater\\s+of\\s+)?(?:the\\s+)?(?:total\\s+|aggregate\\s+|annual\\s+|trailing\\s+)*` +
            `(?:fees|amounts?(?:\\s+\\w+){0,3}?\\s+paid)`,
          "g",
        ),
        () => 1,
      );
      break;
    case "liability_cap_amount":
      all(capInDigits("liab[a-z]*"), (m) => Number(m[1]!.replace(/,/g, "")));
      all(digitsBeforeCap("liab[a-z]*"), (m) => Number(m[1]!.replace(/,/g, "")));
      all(capInWords("liab[a-z]*"), (m) => wordAmountValue(m[1]!));
      break;
    // spec-v10 Thrust C — temporal dimensions (Step 173).
    case "cure_period_days":
      all(
        new RegExp(
          `cure[a-z]*[^.]{0,40}?within\\s+(${METRIC_NUMBER})\\s+(?:calendar\\s+|business\\s+)?days`,
          "g",
        ),
        (m) => metricNumber(m[1]),
      );
      all(
        new RegExp(
          `within\\s+(${METRIC_NUMBER})\\s+(?:calendar\\s+|business\\s+)?days[^.]{0,40}?(?:to\\s+)?cure\\b`,
          "g",
        ),
        (m) => metricNumber(m[1]),
      );
      all(
        new RegExp(
          `cure\\s+period\\s+of\\s+(${METRIC_NUMBER})\\s+(?:calendar\\s+|business\\s+)?days`,
          "g",
        ),
        (m) => metricNumber(m[1]),
      );
      break;
    case "auto_renewal_notice_days":
      all(
        new RegExp(
          `(?:auto(?:matic(?:ally)?)?[\\s-]*renew\\w*|renew\\w*\\s+automatically)[^.]{0,160}?(${METRIC_NUMBER})\\s+(?:calendar\\s+|business\\s+)?days`,
          "g",
        ),
        (m) => metricNumber(m[1]),
      );
      all(
        new RegExp(
          `(?:non-?renewal|not\\s+to\\s+renew|intent\\s+not\\s+to\\s+renew)[^.]{0,80}?(${METRIC_NUMBER})\\s+(?:calendar\\s+|business\\s+)?days`,
          "g",
        ),
        (m) => metricNumber(m[1]),
      );
      all(
        new RegExp(
          `(${METRIC_NUMBER})\\s+(?:calendar\\s+|business\\s+)?days[^.]{0,60}?(?:before|prior\\s+to)[^.]{0,40}?(?:renew|the\\s+end\\s+of\\s+the[^.]{0,20}?term|expir)`,
          "g",
        ),
        (m) => metricNumber(m[1]),
      );
      break;
    // spec-v10 Thrust C — financial dimensions (Step 174).
    case "indemnity_cap_amount":
      all(capInDigits("indemnif[a-z]*"), (m) => Number(m[1]!.replace(/,/g, "")));
      all(digitsBeforeCap("indemnif[a-z]*"), (m) => Number(m[1]!.replace(/,/g, "")));
      all(capInWords("indemnif[a-z]*"), (m) => wordAmountValue(m[1]!));
      break;
    case "uptime_sla_percent":
      all(/(?:up\s?time|availability|service\s+level)[^.%]{0,80}?(\d{2,3}(?:\.\d+)?)\s*%/g, (m) =>
        Number(m[1]),
      );
      all(/(\d{2,3}(?:\.\d+)?)\s*%[^.]{0,40}?(?:up\s?time|availability)/g, (m) => Number(m[1]));
      break;
    default:
      return [];
  }
  return out;
}

/** {@link unitToDays} over a possibly-absent {@link metricNumber} result. */
function withUnit(n: number | null, unit: string): number | null {
  return n === null ? null : unitToDays(n, unit);
}

function unitToDays(n: number, unit: string): number {
  if (unit === "year") return n * 365;
  if (unit === "month") return n * 30;
  return n;
}

function compare(value: number, comparator: NumericComparator, threshold: number): boolean {
  switch (comparator) {
    case "gte":
      return value >= threshold;
    case "lte":
      return value <= threshold;
    case "gt":
      return value > threshold;
    case "lt":
      return value < threshold;
    case "eq":
      return value === threshold;
  }
}

function comparatorWord(c: NumericComparator): string {
  return { gte: "≥", lte: "≤", gt: ">", lt: "<", eq: "=" }[c];
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function buildDocFacts(tree: DocumentTree, extracted: ExtractedData): DocFacts {
  const sectionTextLower = new Map<string, string>();
  const sectionText = new Map<string, string>();
  const sectionHeadingLower = new Map<string, string>();
  const walk = (sections: Section[]): void => {
    for (const s of sections) {
      let text = s.heading ? s.heading + "\n" : "";
      for (const p of s.paragraphs) {
        for (const r of p.runs) text += r.text;
        text += "\n";
      }
      sectionTextLower.set(s.id, text.toLowerCase());
      sectionText.set(s.id, text);
      sectionHeadingLower.set(s.id, (s.heading ?? "").toLowerCase());
      walk(s.children);
    }
  };
  walk(tree.sections);
  return {
    textLower: flattenText(tree).toLowerCase(),
    sectionTextLower,
    sectionText,
    sectionHeadingLower,
    extracted,
  };
}

function norm(s: string): string {
  return s.trim().toLowerCase().replace(/\s+/g, " ");
}

/**
 * Reduce a normalized governing-law phrase to its bare jurisdiction name by
 * stripping common leading ("state of", "commonwealth of", "the laws of the
 * state of") and trailing ("law", "laws", "jurisdiction") affixes. Lets
 * "State of Delaware" / "the laws of Delaware" / "Delaware law" all match an
 * allowed "Delaware" while keeping distinct names (Virginia vs West Virginia)
 * distinct — the input is already `norm`-ed (lowercased, single-spaced).
 */
function stripLawAffixes(s: string): string {
  return s
    .replace(
      /^(?:the\s+)?(?:laws?\s+of\s+)?(?:the\s+)?(?:state\s+of\s+|commonwealth\s+of\s+|province\s+of\s+)?/,
      "",
    )
    .replace(/\s+(?:law|laws|jurisdiction)$/, "")
    .trim();
}

/**
 * Window (chars before / after the clause anchor) the `clause_mutual` marker
 * scan reads, so reciprocity language that sits just before ("each party
 * shall…") or after the anchor is seen.
 */
const MUTUAL_SCAN_BACK = 240;
const MUTUAL_SCAN_FWD = 520;

/**
 * The slice of `section` the mutuality scan may read: the character window
 * around the anchor, clipped at the nearest NEIGHBOURING CLAUSE on either side.
 *
 * The window alone bled. Sections routinely run several clauses together, and
 * a confidentiality clause is almost always drafted "each party" — so a
 * genuinely one-way indemnity followed 300 characters later by ordinary mutual
 * confidentiality boilerplate read as MUTUAL, and the rule reported the
 * document compliant. Silent false compliance is the worst outcome for this
 * predicate: it is the enforcement core of the bring-your-own-playbook
 * feature, and the author gets a clean report rather than a warning.
 *
 * The clip is deliberately conservative, because narrowing this window in the
 * wrong place produces the OPPOSITE error — accusing genuinely mutual drafting
 * of being one-way. The only cut points are CLAUSE OPENINGS: an anchor stem
 * that follows a sentence or paragraph break, as in "… this Agreement.
 * Confidentiality. Each party …". A stem merely NAMED inside a clause ("any
 * breach of the confidentiality provisions") is not a boundary — clipping
 * there truncated the clause before its own "shall be mutual … each party"
 * tail and accused it of being one-way, which an earlier revision of this
 * function did. Prose containing no clause opening keeps the full window.
 *
 * (The scan reads `sectionTextLower`, so a run-in heading cannot be recognized
 * by its capitalization — the anchors are the signal available here.)
 */
function mutualityWindow(section: string, position: number, cased: string): [number, number] {
  let from = Math.max(0, position - MUTUAL_SCAN_BACK);
  let to = Math.min(section.length, position + MUTUAL_SCAN_FWD);
  // Every clause opening this section names, including this clause's own. The
  // opening at or before the anchor is where this clause begins, so nothing
  // earlier belongs to it; the next opening after the anchor is where the
  // following clause takes over.
  for (const stem of Object.values(MUTUAL_CLAUSE_ANCHORS)) {
    for (let at = section.indexOf(stem); at !== -1; at = section.indexOf(stem, at + 1)) {
      if (!startsClause(section, at, stem, cased)) continue;
      if (at <= position) from = Math.max(from, at);
      else {
        to = Math.min(to, at);
        break;
      }
    }
  }
  return [from, Math.max(from, to)];
}

/**
 * Whether the stem at `at` opens a clause, rather than merely being mentioned
 * inside one.
 *
 * This distinction is the whole safety margin of {@link mutualityWindow}, and
 * it needs TWO signals, because each alone fails in a different direction:
 *
 * - The stem must sit in a RUN-IN HEADING token — a word terminated by "."
 *   ("Indemnification. Client shall …"). Without this, a clause that merely
 *   NAMES another doctrine ("any breach of the confidentiality provisions") or
 *   lists one ("the following survive: confidentiality; indemnification") was
 *   read as a boundary, truncating the clause before its own "shall be mutual
 *   … each party" tail and accusing compliant drafting of being one-way.
 * - That token must OPEN a sentence or paragraph, so an ordinary sentence
 *   ending in the same word ("… releases its obligations of confidentiality.")
 *   is not mistaken for a heading. A numbering token is allowed to sit in
 *   between, because "4) Indemnification." and "5) Confidentiality." are
 *   ordinary commercial drafting — and a check that looked only at the single
 *   preceding character rejected them, letting the two clauses bleed together
 *   and reporting a one-way indemnity as mutual.
 */
const CLAUSE_LEAD_IN =
  /(?:^|[.\n:;])[ \t]*(?:\(?[0-9]{1,3}[.)]|\([0-9a-z]{1,3}\)|[0-9]+(?:\.[0-9]+)+\.?)?[ \t]*$/;

/**
 * How many words a run-in heading may carry BEYOND the anchor stem itself.
 *
 * Three covers the commercial forms — "Confidentiality Obligations.",
 * "Limitation of Liability.", "Indemnification and Defense of Claims." — and
 * stops well short of a sentence. The bound is the safety margin: every extra
 * word admitted is another place the window can be clipped, and clipping in the
 * wrong place is the FALSE-ACCUSATION direction for this predicate. A prose
 * sentence that happens to open with a stem ("Confidentiality of the Disclosed
 * Information shall be maintained, and each party …") runs past three words
 * before reaching its period and is therefore still rejected.
 */
const MAX_HEADING_EXTRA_WORDS = 3;

/**
 * Words that disqualify a token from being a run-in heading.
 *
 * A heading is a NOUN PHRASE — "Indemnification and Defense", "Limitation of
 * Liability". A short SENTENCE that happens to open with an anchor stem
 * ("Indemnification is reciprocal.") is not a heading, but once extra words are
 * allowed the two are indistinguishable in lowercased text. The finite verbs,
 * modals and negations below never appear in a run-in heading and always appear
 * in such a sentence, so they separate the two cases.
 *
 * This is not cosmetic. Without it, "Indemnification is reciprocal." was read as
 * a clause opening, the window was clipped before the clause's own "each party
 * shall indemnify the other" tail, and genuinely mutual drafting was accused of
 * being one-way — the exact false-accusation direction the clip is conservative
 * about, reintroduced by widening the heading token. An adversarial probe caught
 * it against the version of this fix that lacked this list.
 */
/**
 * The lowercase words a real run-in heading still carries — "Limitation **of**
 * Liability.", "Indemnification **and** Defense." Drafters leave these
 * uncapitalized inside an otherwise title-cased heading, so the capitalization
 * test has to admit them by name. The list is closed and short on purpose:
 * every word on it is one more way a sentence can pass for a heading.
 */
const HEADING_CONNECTIVES = new Set(["of", "and", "or", "for", "to", "the"]);

/**
 * A second, redundant guard behind the capitalization test: these never appear
 * in a run-in heading but do appear in a sentence, so they still reject a
 * Title-Cased sentence ("Indemnification Is Reciprocal.") that capitalization
 * alone would wave through. Kept deliberately, because an earlier version of
 * this fix relied on a list like this ALONE and an adversarial pass broke it —
 * English verbs are unbounded, so a denylist cannot be the primary signal.
 */
const NOT_IN_HEADING = new Set([
  "is",
  "are",
  "was",
  "were",
  "be",
  "been",
  "shall",
  "will",
  "may",
  "must",
  "can",
  "should",
  "would",
  "has",
  "have",
  "had",
  "does",
  "do",
  "did",
  "not",
  "no",
  "each",
  "any",
  "such",
  "this",
  "these",
  "that",
]);

function startsClause(section: string, at: number, stem: string, cased: string): boolean {
  let end = at + stem.length;
  // A multi-word heading may only be read out of the ORIGINAL-case text, and
  // only when the two strings line up index-for-index. `toLowerCase()` is
  // length-preserving for every script this corpus contains, but not for all of
  // Unicode, so a length mismatch falls back to the single-word rule rather
  // than reading capitalization off a drifted offset.
  const caseAligned = cased.length === section.length;
  // Walk the heading token: letter-runs joined by SINGLE spaces, ending at ".".
  // The single-space rule keeps the token from crossing a comma, semicolon or
  // newline, so only an uninterrupted title phrase can qualify.
  let extraWords = 0;
  for (;;) {
    while (end < section.length && section[end]! >= "a" && section[end]! <= "z") end++;
    if (section[end] === ".") break;
    if (section[end] !== " " || extraWords >= MAX_HEADING_EXTRA_WORDS) return false;
    if (!caseAligned) return false;
    extraWords += 1;
    end += 1;
    // A space only continues the heading if a word actually follows it.
    const wordStart = end;
    while (end < section.length && section[end]! >= "a" && section[end]! <= "z") end++;
    if (end === wordStart) return false;
    // THE discriminator. A run-in heading is capitalized — "Confidentiality
    // Obligations." — and an ordinary sentence opening with the same stem is
    // not: "Confidentiality obligations survive termination." Only the case of
    // the original text separates the two, and getting it wrong here clips the
    // clause before its own mutual tail and accuses compliant drafting of being
    // one-way. Lowercase connectives inside a heading ("Limitation of
    // Liability.", "Indemnification and Defense.") stay allowed by name.
    const word = section.slice(wordStart, end);
    const initial = cased[wordStart]!;
    const capitalized = initial >= "A" && initial <= "Z";
    if (!capitalized && !HEADING_CONNECTIVES.has(word)) return false;
    if (NOT_IN_HEADING.has(word)) return false;
  }
  return CLAUSE_LEAD_IN.test(section.slice(Math.max(0, at - 24), at));
}

/** Trim a section's text for a finding excerpt (first 480 chars). */
function cap(text: string): string {
  const t = text.trim();
  return t.length <= 480 ? t : t.slice(0, 479) + "…";
}

function citationFor(rule: CustomRule): SourceCitation | undefined {
  if (!rule.citation) return undefined;
  return {
    id: `custom:${rule.id}`,
    source: rule.citation.reference,
    source_url: rule.citation.url ?? "",
    retrieved_at: "",
    license: "Team policy",
    license_url: "",
  };
}

function makeCustomFinding(args: {
  id: string;
  rule_version: string;
  severity: Severity;
  title: string;
  description: string;
  explanation: string;
  clause_text: string;
  section_id?: string;
  position?: number;
  citation?: SourceCitation;
}): CustomPlaybookFinding {
  const position = args.position ?? 0;
  return {
    id: args.id,
    rule_id: args.id,
    rule_version: args.rule_version,
    severity: args.severity,
    title: args.title,
    description: args.description,
    excerpt: {
      text: args.clause_text,
      section_id: args.section_id,
      start_offset: position,
      end_offset: position,
    },
    explanation: args.explanation,
    source_citations: args.citation ? [args.citation] : [],
    document_position: position,
    source: "custom-playbook",
    citation_provenance: args.citation ? "cited" : "uncited (team policy)",
  };
}

/** Mirror of the engine's finding sort: (severity rank, rule_id, position). */
function cmpFinding(a: Finding, b: Finding): number {
  const sevA = SEVERITY_RANK[a.severity];
  const sevB = SEVERITY_RANK[b.severity];
  if (sevA !== sevB) return sevA - sevB;
  if (a.rule_id !== b.rule_id) return a.rule_id < b.rule_id ? -1 : 1;
  return a.document_position - b.document_position;
}
