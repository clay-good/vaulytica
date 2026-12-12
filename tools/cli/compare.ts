/**
 * `vaulytica compare <base> <revised>` — headless version comparison.
 *
 * The browser compares a base and a revised document and shows the finding
 * delta (resolved / introduced / unchanged) plus the clause-level redline.
 * This is that same comparison, headless, over the parity-proven Node engine
 * (`analyzeFile` → the SAME engine the tab runs) — so a CI pipeline can gate a
 * pull request on "did this revision introduce a finding at or above <sev>?"
 * and attach the redline as an artifact. The DKB ships with the tool; no socket.
 *
 *   tsx tools/cli/run.ts compare base.docx revised.docx \
 *       [--playbook <id>] [--format json|markdown] \
 *       [--fail-on critical|warning|info] [--confirm-pairing]
 *   tsx tools/cli/run.ts compare --redline counterparty-markup.docx [same flags]
 *   tsx tools/cli/run.ts compare --executed-set ./final ./signed [--fail-on-nonconformity]
 *
 * `--executed-set` checks a closing set: each final in the first folder
 * against its signed copy in the second, paired by the document's own title
 * (add-executed-copy-conformity). Unpaired files and tied titles are listed.
 *
 * `--redline` compares the two readings of one Word redline: every tracked
 * change rejected (the draft as it stood) against every change accepted (the
 * draft the reviser wants), so the finding delta is what the markup fixed,
 * broke and removed (add-redline-two-sided-analysis).
 *
 * `--fail-on <sev>` exits non-zero (code 2) when the *introduced* bucket holds
 * a finding at or above <sev> — the revision created new exposure. A
 * cross-family pairing (the two documents matched different playbooks) is
 * refused unless `--confirm-pairing` is passed, mirroring the UI.
 *
 * `--fail-on-regression` (spec-v11 Thrust C) exits non-zero (code 2) when the
 * posture movement holds any **regressed** dimension — a front that moved to a
 * strictly worse rung on the team's own ladder. It requires `--posture` (there
 * is no movement to gate without it). The gate is the well-ordered rung
 * worsening only; `now-unstated` (a term that dropped off the ladder) is
 * reported but does not trip it — per the §3 honesty contract a dropped front
 * is not conflated with a rung regression. A team that wants to gate on a
 * dropped term composes it from the JSON `posture_movement.counts`.
 *
 * Build/CI-only; never imported by `src/`.
 */

import { readFile, writeFile } from "node:fs/promises";
import {
  compareExecuted,
  compareExecutedSet,
  compareFiles,
  compareRedline,
  ExecutedRefusedError,
  RedlineRefusedError,
} from "./api.js";
import { checkPackArgs, packOptionsFrom, parsePackFlag, type PackArgs } from "./pack-flags.js";
import {
  CONFIG_KEYS,
  discoverConfig,
  discoveryStart,
  documentTypeFor,
  namedTypeIds,
  provenance,
  provenanceLine,
  type ConfigKey,
  type ConfigProvenance,
} from "./config.js";
import { isDocumentType } from "./api.js";
import { closingSetConforms, closingSetMarkdown } from "../../src/report/closing-set.js";
import { conformityLine, type Conformity } from "../../src/report/conformity.js";
import { buildComparisonBrief, comparisonBriefMarkdown } from "./comparison-brief.js";
import {
  buildComparisonJsonObject,
  type Comparison,
  type SeverityCounts,
} from "../../src/report/compare.js";
import { type ClauseDiff } from "../../src/report/clause-diff.js";
import { buildComparisonDocx } from "../../src/report/compare-docx.js";
import { type PostureMovement } from "../../src/report/posture-movement.js";
import { parseCustomPlaybookJson } from "../../src/playbooks/custom-playbook.js";
import type { Severity } from "../../src/engine/index.js";

const SEVERITY_RANK: Record<Severity, number> = { critical: 0, warning: 1, info: 2 };

type CompareArgs = PackArgs & {
  base: string;
  revised: string;
  /** `--redline <file.docx>`: the two readings of one redline, in place of two files. */
  redline?: string;
  /** `--executed`: the revised file is the SIGNED copy of the base, the final draft. */
  executed: boolean;
  /** `--executed-set <finalDir> <signedDir>`: a closing set, paired by title. */
  executedSet: boolean;
  /** `--fail-on-nonconformity`: exit 2 when the signed copy differs outside the allowance. */
  failOnNonconformity: boolean;
  playbook?: string;
  /** spec-v11 — a custom playbook file whose positions drive `--posture`. */
  playbookFile?: string;
  /** spec-v11 — diff the negotiation posture between the two drafts. */
  posture: boolean;
  format: "json" | "markdown" | "docx";
  /** Where a binary format is written. Required for, and only used by, `docx`. */
  out?: string;
  failOn?: Severity;
  /** spec-v11 Thrust C — exit non-zero when any posture dimension regressed. */
  failOnRegression: boolean;
  confirmPairing: boolean;
  /** Explicit DKB artifact directory; default resolves the latest `dkb/dist/` version. */
  dkb?: string;
};

/**
 * A value-taking flag must be given a value, and a flag is not a value.
 *
 * The twin of `requireValue` in `run.ts`, kept local because `run.ts` imports
 * this module and the dependency cannot run the other way. `analyze` grew this
 * guard after `--playbook --delivery` silently disabled the delivery scan;
 * `compare`'s parser had the identical unguarded `argv[++i]` on its three
 * free-form flags. The enum-validated flags (`--format`, `--fail-on`) reject a
 * flag-shaped value already, as a side effect of validating it.
 */
function requireValue(flag: string, val: string | undefined): string {
  if (val === undefined || val.startsWith("--")) {
    throw new Error(`${flag} requires a value`);
  }
  return val;
}

export function parseCompareArgs(argv: string[]): CompareArgs {
  const positional: string[] = [];
  const args: Partial<CompareArgs> = {
    format: "markdown",
    confirmPairing: false,
    posture: false,
    failOnRegression: false,
    executed: false,
    executedSet: false,
    failOnNonconformity: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i]!;
    const packValues = parsePackFlag(flag, argv[i + 1], args);
    if (packValues !== undefined) {
      i += packValues;
      continue;
    }
    switch (flag) {
      case "--playbook":
        args.playbook = requireValue(flag, argv[++i]);
        break;
      case "--playbook-file":
        args.playbookFile = requireValue(flag, argv[++i]);
        break;
      case "--posture":
        args.posture = true;
        break;
      case "--format": {
        const v = argv[++i];
        if (v !== "json" && v !== "markdown" && v !== "docx")
          throw new Error(`--format must be json|markdown|docx`);
        args.format = v;
        break;
      }
      case "--fail-on": {
        const v = argv[++i];
        if (v !== "critical" && v !== "warning" && v !== "info") {
          throw new Error(`--fail-on must be critical|warning|info`);
        }
        args.failOn = v;
        break;
      }
      case "--fail-on-regression":
        args.failOnRegression = true;
        break;
      case "--confirm-pairing":
        args.confirmPairing = true;
        break;
      case "--out":
        args.out = requireValue(flag, argv[++i]);
        break;
      case "--dkb":
        args.dkb = requireValue(flag, argv[++i]);
        break;
      case "--redline":
        args.redline = requireValue(flag, argv[++i]);
        break;
      case "--executed":
        args.executed = true;
        break;
      case "--executed-set":
        args.executedSet = true;
        break;
      case "--fail-on-nonconformity":
        args.failOnNonconformity = true;
        break;
      default:
        if (flag.startsWith("--")) throw new Error(`unknown flag "${flag}"`);
        positional.push(flag);
    }
  }
  if (args.redline !== undefined && positional.length > 0) {
    throw new Error(
      "--redline reads one file; pass either --redline <file.docx> or <base> <revised>",
    );
  }
  if (args.redline === undefined && positional.length !== 2) {
    throw new Error(
      "usage: compare <base> <revised> | --redline <file.docx> | --executed <final> <signed> | --executed-set <final-dir> <signed-dir> [--fail-on-nonconformity] [--playbook <id>] [--playbook-file <path>] [--posture] [--format json|markdown|docx] [--out <path>] [--fail-on <sev>] [--fail-on-regression] [--confirm-pairing] [--dkb <dir>] [--court <id> [--reply]] [--regime <ids>] [--estate-checks] [--state <xx>] [--readability <id>]",
    );
  }
  if (args.executed && args.redline !== undefined) {
    throw new Error("--executed compares a final with its signed copy; it does not take --redline");
  }
  if (args.executedSet) {
    if (args.executed || args.redline !== undefined) {
      throw new Error(
        "--executed-set takes two folders; it does not combine with --executed or --redline",
      );
    }
    if (args.format === "docx") {
      throw new Error("--executed-set writes markdown or json");
    }
    if (args.posture || args.failOn || args.failOnRegression) {
      throw new Error(
        "--executed-set checks conformity only; --posture, --fail-on and --fail-on-regression do not apply",
      );
    }
  }
  if (args.failOnNonconformity && !args.executed && !args.executedSet) {
    throw new Error(
      "--fail-on-nonconformity requires --executed <final> <signed> or --executed-set <final-dir> <signed-dir>",
    );
  }
  if (args.posture && !args.playbookFile) {
    throw new Error("--posture requires --playbook-file <path>");
  }
  if (args.failOnRegression && !args.posture) {
    throw new Error("--fail-on-regression requires --posture");
  }
  // Binary: there is no "just pipe it" fallback, and writing a .docx to a
  // terminal is a corrupted file, not an inconvenience.
  if (args.format === "docx" && !args.out) {
    throw new Error("--format docx produces a binary .docx and requires --out <path>");
  }
  if (args.out && args.format !== "docx") {
    throw new Error("--out is only used by --format docx; the text formats go to stdout");
  }
  return {
    base: args.redline ?? positional[0]!,
    revised: args.redline ?? positional[1]!,
    ...(args.redline ? { redline: args.redline } : {}),
    ...(args.playbook ? { playbook: args.playbook } : {}),
    ...(args.playbookFile ? { playbookFile: args.playbookFile } : {}),
    posture: args.posture!,
    format: args.format!,
    ...(args.out ? { out: args.out } : {}),
    ...(args.failOn ? { failOn: args.failOn } : {}),
    failOnRegression: args.failOnRegression!,
    executed: args.executed!,
    executedSet: args.executedSet!,
    failOnNonconformity: args.failOnNonconformity!,
    confirmPairing: args.confirmPairing!,
    // `--dkb` was parsed into `args` and then dropped here, so a run that pinned
    // an explicit DKB directory silently used the default one instead — the
    // opposite of what a caller pinning the DKB is asking for.
    ...(args.dkb ? { dkb: args.dkb } : {}),
    // The pack flags, carried for the same reason: dropped here, they parse
    // and then assert nothing.
    ...(args.court ? { court: args.court } : {}),
    ...(args.reply ? { reply: true } : {}),
    ...(args.regimes ? { regimes: args.regimes } : {}),
    ...(args.estateChecks ? { estateChecks: true } : {}),
    ...(args.estateState ? { estateState: args.estateState } : {}),
    ...(args.readability ? { readability: args.readability } : {}),
  };
}

/** True when the introduced bucket holds a finding at or above `threshold`. */
export function introducedBreaches(counts: SeverityCounts, threshold: Severity): boolean {
  const rank = SEVERITY_RANK[threshold];
  if (rank >= SEVERITY_RANK.info && counts.info > 0) return true;
  if (rank >= SEVERITY_RANK.warning && counts.warning > 0) return true;
  return counts.critical > 0;
}

function countPhrase(c: SeverityCounts): string {
  return `${c.total} (${c.critical}C ${c.warning}W ${c.info}I)`;
}

/**
 * True when the posture movement holds a regressed dimension (spec-v11 Thrust
 * C). The gate is the well-ordered rung worsening only; `now-unstated` is
 * reported but never trips it (§3 honesty — a dropped front is not a rung
 * regression).
 */
export function postureRegressed(pm: PostureMovement): boolean {
  return pm.counts.regressed > 0;
}

/** Movement labels for the Markdown posture-movement section. */
const MOVEMENT_LABEL: Record<string, string> = {
  improved: "improved",
  regressed: "regressed",
  unchanged: "unchanged",
  "newly-stated": "newly stated",
  "now-unstated": "no longer stated",
  appeared: "added dimension",
  disappeared: "removed dimension",
};

function tierShort(tier: string | null): string {
  if (tier === null) return "—";
  return (
    {
      ideal: "ideal",
      acceptable: "acceptable",
      "below-acceptable": "below floor",
      unevaluable: "not stated",
    }[tier] ?? tier
  );
}

/** Render the negotiation-posture movement as a Markdown section (pure, spec-v11). */
export function formatPostureMovementMarkdown(pm: PostureMovement): string {
  const c = pm.counts;
  const lines: string[] = [];
  lines.push("## Negotiation posture movement");
  lines.push("");
  lines.push(`- Movement hash: \`${pm.movement_hash}\``);
  lines.push(
    `- ${c.improved} improved · ${c.regressed} regressed · ${c.unchanged} unchanged · ` +
      `${c["newly-stated"]} newly stated · ${c["now-unstated"]} no longer stated`,
  );
  lines.push("");
  lines.push("| Dimension | Movement | Base | Revised |");
  lines.push("|---|---|---|---|");
  for (const d of pm.dimensions) {
    lines.push(
      `| ${d.dimension} | ${MOVEMENT_LABEL[d.movement] ?? d.movement} | ${tierShort(d.base_tier)} | ${tierShort(d.revised_tier)} |`,
    );
  }
  lines.push("");
  return lines.join("\n");
}

/** Render the comparison + redline as a human-readable Markdown summary (pure). */
export function formatCompareMarkdown(
  cmp: Comparison,
  clauseDiff: ClauseDiff,
  postureMovement?: PostureMovement,
  /** The round's sections (fixed / introduced / remaining …), already rendered. */
  round?: string,
  /** A redline's attribution: finding id → the authors of the changes it quotes. */
  authors?: Record<string, string[]>,
): string {
  const by = (id: string): string =>
    authors?.[id]?.length ? ` _(tracked change by ${authors[id]!.join(", ")})_` : "";
  const { resolved, introduced, unchanged } = cmp.delta.counts;
  const lines: string[] = [];
  lines.push(`# Comparison: ${cmp.base.name} → ${cmp.revised.name}`);
  lines.push("");
  lines.push(`- Comparison hash: \`${cmp.result_hash}\``);
  lines.push(`- Base: \`${cmp.base.result_hash}\` (${cmp.base.playbook_id})`);
  lines.push(`- Revised: \`${cmp.revised.result_hash}\` (${cmp.revised.playbook_id})`);
  if (cmp.dkb_mismatch) lines.push(`- ⚠ DKB version mismatch — not strictly apples-to-apples.`);
  if (cmp.family_mismatch) lines.push(`- ⚠ Cross-family pairing (confirmed).`);
  lines.push("");
  lines.push("## Finding delta");
  lines.push("");
  lines.push("| Bucket | Findings |");
  lines.push("|---|---|");
  lines.push(`| Resolved | ${countPhrase(resolved)} |`);
  lines.push(`| Introduced | ${countPhrase(introduced)} |`);
  lines.push(`| Unchanged | ${countPhrase(unchanged)} |`);
  lines.push(`| Carried clean | ${cmp.delta.carried_clean_count} |`);
  lines.push("");
  if (cmp.delta.introduced.length > 0) {
    lines.push("### Introduced findings");
    lines.push("");
    for (const f of cmp.delta.introduced) {
      lines.push(`- **[${f.severity.toUpperCase()}] ${f.rule_id}** — ${f.title}${by(f.id)}`);
    }
    lines.push("");
  }
  // What this round fixed, caused and left — named, where the table above only
  // counts. The Markdown used to name the introduced findings and nothing else.
  if (round) lines.push(round);
  lines.push("## Document redline");
  lines.push("");
  lines.push(
    `${clauseDiff.changed.length} rewritten · ${clauseDiff.added.length} added · ` +
      `${clauseDiff.removed.length} removed · ` +
      (clauseDiff.renumbered.length > 0 ? `${clauseDiff.renumbered.length} renumbered · ` : "") +
      `${clauseDiff.unchanged_count} unchanged` +
      (clauseDiff.truncated ? " _(large documents — approximate)_" : ""),
  );
  lines.push("");
  for (const pair of clauseDiff.changed) {
    lines.push(`- **${pair.revised.heading || pair.revised.id}**: ${renderWordDiff(pair)}`);
  }
  lines.push("");
  if (postureMovement) {
    lines.push(formatPostureMovementMarkdown(postureMovement));
  }
  return lines.join("\n") + "\n";
}

/** The signed copy against the final, as the section a reviewer reads first. */
export function formatConformityMarkdown(c: Conformity): string {
  const lines: string[] = ["# Signed copy against the final", "", `**${conformityLine(c)}**`, ""];
  lines.push(`- Conformity hash: \`${c.conformity_hash}\``);
  if (c.signature_blocks.final !== c.signature_blocks.executed) {
    lines.push(
      `- Signature blocks: ${c.signature_blocks.final} in the final, ${c.signature_blocks.executed} in the signed copy.`,
    );
  }
  lines.push("");
  const { removed, added, changed } = c.differences;
  if (removed.length + added.length + changed.length > 0) {
    lines.push("## Differences outside the execution allowance", "");
    for (const pair of changed) lines.push(`- **Changed:** ${renderWordDiff(pair)}`);
    for (const r of removed) lines.push(`- **In the final only:** ${r.text}`);
    for (const a of added) lines.push(`- **In the signed copy only:** ${a.text}`);
    lines.push("");
  }
  if (c.set_aside.length > 0) {
    lines.push("## Set aside as execution", "");
    for (const s of c.set_aside)
      lines.push(`- ${s.side === "final" ? "Final" : "Signed"} · ${s.reason}: ${s.text}`);
    lines.push("");
  }
  return lines.join("\n") + "\n";
}

/** Inline redline of a rewritten clause: ~~removed~~ / **added** Markdown. */
function renderWordDiff(pair: ClauseDiff["changed"][number]): string {
  if (!pair.word_diff) return `"${pair.base.text}" → "${pair.revised.text}"`;
  return pair.word_diff
    .map((s) => {
      const t = s.text;
      if (s.status === "removed") return `~~${t}~~`;
      if (s.status === "added") return `**${t}**`;
      return t;
    })
    .join("");
}

/**
 * Apply the nearest `vaulytica.config.json` above the base draft
 * (add-project-config-file). `compare` honours the keys that shape WHAT is
 * analyzed — the document type, the team playbook and the asserted packs — so
 * a comparison in a repository that asserts, say, a readability statute holds
 * both drafts to it, as `analyze` holds each one. Gates, formats and output
 * folders mean something else here (`--fail-on` gates what a revision
 * INTRODUCED), so they are named as not applied, never silently dropped. A
 * typed flag always wins.
 */
export async function applyCompareConfig(
  args: CompareArgs,
  typed: readonly string[],
): Promise<ConfigProvenance | undefined> {
  const target = args.redline ?? args.base;
  const start = await discoveryStart(target, process.cwd());
  // A ConfigError's message names the file and the key; `main` prints it.
  const config = await discoverConfig(start);
  if (config === null) return undefined;
  for (const id of namedTypeIds(config)) {
    if (!(await isDocumentType(id))) {
      throw new Error(
        `${config.path}: "${id}" is not a document type id (list them with the MCP list_document_types tool, or see docs/reference.md)`,
      );
    }
  }
  const v = config.values;
  const applied: ConfigKey[] = [];
  const overridden: ConfigKey[] = [];
  const typedFlag = (flag: string): boolean => typed.includes(flag);
  /** Apply one key unless its flag was typed. */
  const take = (key: ConfigKey, flag: string, apply: () => void): void => {
    if (v[key] === undefined) return;
    if (typedFlag(flag)) overridden.push(key);
    else {
      apply();
      applied.push(key);
    }
  };
  // The type: a typed --playbook, then the base draft's glob, then the file's
  // playbook. The revision is held to the same type.
  const globType = v.document_types !== undefined ? documentTypeFor(config, target) : undefined;
  take("document_types", "--playbook", () => {
    if (globType !== undefined) args.playbook = globType;
  });
  take("playbook", "--playbook", () => {
    if (globType === undefined) args.playbook = v.playbook;
  });
  take("playbook_file", "--playbook-file", () => (args.playbookFile = v.playbook_file));
  // The packs go through the same parser the flags do: one set of messages.
  const pack = (key: ConfigKey, flag: string, value: string | undefined): void =>
    take(key, flag, () => {
      try {
        parsePackFlag(flag, value, args);
      } catch (e) {
        throw new Error(`${config.path}: ${e instanceof Error ? e.message : String(e)}`, {
          cause: e,
        });
      }
    });
  pack("court", "--court", v.court);
  pack("regime", "--regime", v.regime?.join(","));
  pack("state", "--state", v.state);
  take("estate_checks", "--estate-checks", () => {
    if (v.estate_checks) args.estateChecks = true;
  });
  pack("readability", "--readability", v.readability);

  const seen = new Set<string>([...applied, ...overridden]);
  const ignored = CONFIG_KEYS.filter((k) => v[k] !== undefined && !seen.has(k));
  const p = provenance(config, start, applied, overridden, ignored);
  process.stderr.write(provenanceLine(p));
  return p;
}

export async function runCompare(argv: string[]): Promise<void> {
  const args = parseCompareArgs(argv);
  const config = await applyCompareConfig(args, argv);
  checkPackArgs(args);

  // spec-v11 — load + validate the custom playbook whose positions drive the
  // posture movement. A malformed file is a hard error, never a silent no-op.
  let customPlaybook: import("../../src/playbooks/custom-playbook.js").CustomPlaybook | undefined;
  if (args.playbookFile) {
    const text = await readFile(args.playbookFile, "utf8").catch(() => null);
    if (text === null) {
      process.stderr.write(`cannot read playbook file: ${args.playbookFile}\n`);
      process.exitCode = 1;
      return;
    }
    const parsed = parseCustomPlaybookJson(text);
    if (!parsed.ok) {
      process.stderr.write(
        `invalid playbook ${args.playbookFile}:\n  ${parsed.errors.join("\n  ")}\n`,
      );
      process.exitCode = 1;
      return;
    }
    customPlaybook = parsed.playbook;
    if (args.posture && !customPlaybook.negotiation_positions?.length) {
      process.stderr.write(`--posture: ${args.playbookFile} defines no negotiation_positions.\n`);
    }
  }

  const compareOpts = {
    playbookId: args.playbook,
    customPlaybook,
    posture: args.posture,
    confirmPairing: args.confirmPairing,
    dkbDir: args.dkb,
    ...packOptionsFrom(args),
  };
  if (args.executedSet) {
    const set = await compareExecutedSet(args.base, args.revised, compareOpts);
    process.stdout.write(
      args.format === "json"
        ? JSON.stringify({ ...set, ...(config ? { config } : {}) }, null, 2) + "\n"
        : closingSetMarkdown(set),
    );
    if (args.failOnNonconformity && !closingSetConforms(set)) {
      // 🚨 The message used to name four causes — a difference, an unpaired
      // file, a tie, an unreadable copy — and an undetermined pair is none of
      // them, so the gate failed while describing something that had not
      // happened. Same defect as the single-pair message, which this now
      // matches: the gate exists to stop a false clear, not to assert a
      // difference the comparison could not make.
      const undetermined = set.rows.filter((r) => r.verdict === "could-not-determine").length;
      process.stderr.write(
        `\n✗ the closing set has a difference, an unpaired file, a tie, an unreadable copy` +
          (undetermined > 0
            ? ` or a pair whose conformity could not be determined (${undetermined} of ${set.rows.length})`
            : "") +
          ` (--fail-on-nonconformity)\n`,
      );
      process.exitCode = 2;
    }
    return;
  }
  let fileComparison: Awaited<ReturnType<typeof compareFiles>> & { conformity?: Conformity };
  try {
    fileComparison = args.redline
      ? await compareRedline(args.redline, compareOpts)
      : args.executed
        ? await compareExecuted(args.base, args.revised, compareOpts)
        : await compareFiles({ path: args.base }, { path: args.revised }, compareOpts);
  } catch (e) {
    if (!(e instanceof RedlineRefusedError) && !(e instanceof ExecutedRefusedError)) throw e;
    process.stderr.write(`${e.message}\n`);
    process.exitCode = 1;
    return;
  }
  const { conformity } = fileComparison;
  const {
    comparison: cmp,
    clause_diff: clauseDiff,
    posture_movement: postureMovement,
  } = fileComparison;

  if (args.format === "docx") {
    // The comparison as the artifact a reviewer circulates, not a terminal
    // dump. Same builder the browser's compare view downloads; it was the last
    // report builder with no headless caller.
    const blob = await buildComparisonDocx(
      cmp,
      clauseDiff,
      postureMovement,
      fileComparison.revision_authors,
      conformity,
    );
    await writeFile(args.out!, Buffer.from(await blob.arrayBuffer()));
    process.stderr.write(`wrote comparison report → ${args.out}\n`);
  } else if (args.format === "json") {
    process.stdout.write(
      JSON.stringify(
        {
          ...buildComparisonJsonObject(cmp, clauseDiff, postureMovement),
          ...(fileComparison.revision_authors
            ? { revision_authors: fileComparison.revision_authors }
            : {}),
          ...(conformity ? { conformity } : {}),
          ...(config ? { config } : {}),
        },
        null,
        2,
      ) + "\n",
    );
  } else {
    if (conformity) process.stdout.write(formatConformityMarkdown(conformity));
    process.stdout.write(
      formatCompareMarkdown(
        cmp,
        clauseDiff,
        postureMovement,
        comparisonBriefMarkdown(buildComparisonBrief(fileComparison)),
        fileComparison.revision_authors,
      ),
    );
  }

  if (args.failOnNonconformity && conformity && conformity.verdict !== "identical") {
    // 🚨 The message used to say "the signed copy differs from the final" for
    // every non-identical verdict. With `could-not-determine` that is a false
    // statement about the document — the comparison could not be made — and
    // the gate exists to stop a false clear, not to manufacture a difference.
    process.stderr.write(
      conformity.verdict === "could-not-determine"
        ? `\n✗ conformity could not be determined: ${conformity.unverified_reason ?? "the signed copy's text is incomplete"} (--fail-on-nonconformity)\n`
        : `\n✗ the signed copy differs from the final outside the execution allowance (--fail-on-nonconformity)\n`,
    );
    process.exitCode = 2;
  }

  if (args.failOn && introducedBreaches(cmp.delta.counts.introduced, args.failOn)) {
    process.stderr.write(
      `\n✗ this revision introduced a finding at or above --fail-on ${args.failOn}\n`,
    );
    process.exitCode = 2;
  }

  // spec-v11 Thrust C — gate on a posture regression. Reported alongside the
  // introduced-finding gate; either tripping sets exit code 2.
  if (args.failOnRegression && postureMovement && postureRegressed(postureMovement)) {
    const n = postureMovement.counts.regressed;
    process.stderr.write(
      `\n✗ this revision regressed ${n} posture dimension${n === 1 ? "" : "s"} (--fail-on-regression)\n`,
    );
    process.exitCode = 2;
  }
}
