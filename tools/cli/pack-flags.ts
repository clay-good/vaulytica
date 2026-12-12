/**
 * The asserted-pack flags shared by `analyze` and `compare`: `--court`,
 * `--reply`, `--regime`, `--estate-checks`, `--state` and `--readability`.
 *
 * Each pack is something the reader ASSERTS about a document (which court it
 * is filed in, which privacy law it answers to), so the engine never infers
 * it. The tab threads the same assertions into every comparison; this module
 * is why `compare` can reproduce one headless, with `analyze`'s own messages.
 */

import { READABILITY_STANDARDS, readabilityStandard } from "../../src/readability/standards.js";
import { COURT_PROFILE_IDS, getCourtProfile } from "../../src/filing/court-profile.js";
import type { CourtProfile } from "../../src/filing/court-profile.js";
import type { BriefKind } from "../../src/filing/run-options.js";
import { REGIME_IDS } from "../../src/privacy/regime-data.js";
import type { RegimeId } from "../../src/privacy/regime-data.js";
import { normalizeUsStateId } from "../../src/dkb/estate-formalities.js";

/** The `--regime` values a user types; `gdpr` stands for both GDPR articles. */
export const REGIME_FLAG_VALUES = [
  "ccpa",
  "gdpr",
  "gdpr-13",
  "gdpr-14",
  "co",
  "va",
  "tx",
  "or",
] as const;

export type PackArgs = {
  /** `--court <id>`: filing-format lint under a court profile. */
  court?: string;
  /** `--reply`: the brief is a reply, which most courts hold to a shorter limit. */
  reply?: boolean;
  /** `--regime <ids>`: privacy-notice regimes, resolved (`gdpr` → both articles). */
  regimes?: string[];
  /** `--estate-checks`: the EST deepening rules on a will, trust or codicil. */
  estateChecks?: boolean;
  /** `--state <xx>`: normalized `us-xx`; implies estate checks. */
  estateState?: string;
  /** `--readability <id>`: an asserted readability statute. */
  readability?: string;
};

/**
 * Parse one pack flag into `args`. Returns how many values after the flag it
 * consumed (0 or 1), or `undefined` when `flag` is not a pack flag.
 */
export function parsePackFlag(
  flag: string,
  val: string | undefined,
  args: PackArgs,
): number | undefined {
  switch (flag) {
    case "--court":
      if (!val || val.startsWith("--")) {
        throw new Error(`--court requires a profile id (one of: ${COURT_PROFILE_IDS.join(", ")})`);
      }
      if (!COURT_PROFILE_IDS.includes(val)) {
        throw new Error(
          `unknown --court profile "${val}" (valid: ${COURT_PROFILE_IDS.join(", ")})`,
        );
      }
      args.court = val;
      return 1;
    case "--reply":
      args.reply = true;
      return 0;
    case "--regime": {
      if (!val || val.startsWith("--")) {
        throw new Error(`--regime requires a value (${REGIME_FLAG_VALUES.join(", ")})`);
      }
      const requested = val
        .split(",")
        .map((r) => r.trim().toLowerCase())
        .filter(Boolean);
      const resolved: string[] = [];
      for (const r of requested) {
        if (r === "gdpr") {
          resolved.push("gdpr-13", "gdpr-14");
        } else if ((REGIME_IDS as readonly string[]).includes(r)) {
          resolved.push(r);
        } else {
          throw new Error(`unknown --regime "${r}" (valid: ${REGIME_FLAG_VALUES.join(", ")})`);
        }
      }
      // The same defect `--format` carried: a repeated flag ADDS. Swept
      // here as the second instance of the class — `--regime gdpr --regime
      // ccpa` asserted only ccpa, and the regime checks a caller asked for
      // simply did not run. Unlike `--format` this union stays tolerant of
      // a repeat, because `--regime gdpr,gdpr` always was.
      args.regimes = [...new Set([...(args.regimes ?? []), ...resolved])];
      return 1;
    }
    case "--estate-checks":
      args.estateChecks = true;
      return 0;
    case "--readability": {
      const ids = READABILITY_STANDARDS.map((s) => s.id);
      if (!val || val.startsWith("--")) {
        throw new Error(`--readability requires a standard: ${ids.join(", ")}`);
      }
      if (!readabilityStandard(val)) {
        throw new Error(`unknown --readability "${val}" (known: ${ids.join(", ")})`);
      }
      args.readability = val.toLowerCase();
      return 1;
    }
    case "--state": {
      if (!val || val.startsWith("--")) {
        throw new Error('--state requires a two-letter state value (e.g. "pa" or "us-pa")');
      }
      const normalized = normalizeUsStateId(val);
      if (!normalized) {
        throw new Error(`unknown --state "${val}" (expected a US state code, e.g. pa, la, co)`);
      }
      args.estateState = normalized;
      return 1;
    }
    default:
      return undefined;
  }
}

/**
 * Refuse a combination that would parse and then do nothing. `--reply` only
 * shortens a court profile's limits, so without one it changed nothing and the
 * run said nothing. Called after the project configuration is applied, since
 * a typed `--reply` with the file's `court` is a valid pair.
 */
export function checkPackArgs(args: PackArgs): void {
  if (args.reply && !args.court) {
    throw new Error("--reply requires --court (the court profile whose reply limits apply)");
  }
}

/** Build the filing activation from parsed args, or undefined when no `--court`. */
export function filingOptionFrom(
  args: PackArgs,
): { profile: CourtProfile; brief_kind: BriefKind } | undefined {
  if (!args.court) return undefined;
  const profile = getCourtProfile(args.court);
  if (!profile) return undefined; // already validated in parsePackFlag; defensive
  return { profile, brief_kind: args.reply ? "reply" : "principal" };
}

/** The analysis options the pack flags stand for; empty when none was given. */
export function packOptionsFrom(args: PackArgs): {
  filing?: { profile: CourtProfile; brief_kind: BriefKind };
  regimes?: RegimeId[];
  estateChecks?: boolean;
  estateState?: string;
  readability?: string;
} {
  const filing = filingOptionFrom(args);
  return {
    ...(filing ? { filing } : {}),
    ...(args.regimes ? { regimes: args.regimes as RegimeId[] } : {}),
    ...(args.estateChecks ? { estateChecks: true } : {}),
    ...(args.estateState ? { estateState: args.estateState } : {}),
    ...(args.readability ? { readability: args.readability } : {}),
  };
}
