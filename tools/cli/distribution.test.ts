import { describe, expect, it } from "vitest";
import { execFileSync } from "node:child_process";
import { readFileSync, existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import yaml from "js-yaml";

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const BIN = join(REPO_ROOT, "bin", "vaulytica.mjs");

describe("vaulytica bin launcher (spec-v8 §22 distribution)", () => {
  // Both tests below spawn `node --import tsx tools/cli/run.ts`. Cold tsx
  // start is slow, so each allows the CHILD 60s — but the child allowance is
  // only half of it: vitest's own per-test timeout defaults to 5s and this
  // repo sets no global override, so the 60s was silently capped at 5s and the
  // test failed as "Test timed out in 5000ms" whenever the machine was busy
  // enough for a cold tsx start to cross five seconds. The vitest timeout has
  // to be raised to match the intent the child timeout already declares.
  const SPAWN_TIMEOUT_MS = 60_000;

  it(
    "runs the CLI and prints usage with --help",
    () => {
      const out = execFileSync(process.execPath, [BIN, "--help"], {
        encoding: "utf8",
        timeout: SPAWN_TIMEOUT_MS,
      });
      expect(out).toContain("vaulytica — deterministic legal-document linter");
      expect(out).toContain("analyze");
      expect(out).toContain("compare");
    },
    SPAWN_TIMEOUT_MS,
  );

  it(
    "propagates a non-zero exit code from the CLI",
    () => {
      let code = 0;
      try {
        execFileSync(process.execPath, [BIN, "nonsense-command"], {
          stdio: "pipe",
          timeout: SPAWN_TIMEOUT_MS,
        });
      } catch (e) {
        code = (e as { status?: number }).status ?? -1;
      }
      expect(code).not.toBe(0);
    },
    SPAWN_TIMEOUT_MS,
  );
});

describe("package.json distribution metadata", () => {
  const pkg = JSON.parse(readFileSync(join(REPO_ROOT, "package.json"), "utf8"));

  it("exposes a `vaulytica` bin pointing at the launcher that exists", () => {
    expect(pkg.bin.vaulytica).toBe("bin/vaulytica.mjs");
    expect(existsSync(join(REPO_ROOT, pkg.bin.vaulytica))).toBe(true);
  });

  it("declares tsx as a runtime dependency (the bin runs TS through it)", () => {
    expect(pkg.dependencies.tsx).toBeDefined();
    expect(pkg.devDependencies?.tsx).toBeUndefined();
  });

  it("ships the engine, CLI, starter DKB, and playbooks in the published files", () => {
    for (const needed of [
      "src/",
      "tools/cli/",
      "tools/accuracy/",
      "dkb/dist/v0.0.1-starter/",
      "playbooks/",
      "bin/",
    ]) {
      expect(pkg.files).toContain(needed);
    }
  });
});

describe("action.yml (GitHub composite Action)", () => {
  const actionText = readFileSync(join(REPO_ROOT, "action.yml"), "utf8");
  const action = yaml.load(actionText) as {
    name: string;
    runs: { using: string; steps: Array<{ run?: string; env?: Record<string, string> }> };
    inputs: Record<string, { default?: string }>;
  };

  it("is a valid composite action that installs deps and launches the bin", () => {
    expect(action.runs.using).toBe("composite");
    expect(action.runs.steps.length).toBeGreaterThanOrEqual(2);
    const runs = action.runs.steps.map((s) => s.run ?? "").join("\n");
    // Must install with --omit=dev (not --ignore-scripts): tsx needs esbuild's
    // postinstall to configure its binary, which --ignore-scripts would skip
    // and break the runner; --omit=dev still skips the dev-only sharp build.
    expect(runs).toContain("npm ci --omit=dev");
    expect(runs).not.toContain("--ignore-scripts");
    expect(runs).toContain('node "$VAULYTICA_BIN"');
    // The bin is resolved from the action's own checkout.
    expect(actionText).toContain("${{ github.action_path }}/bin/vaulytica.mjs");
  });

  it("exposes the documented inputs with safe defaults", () => {
    for (const input of [
      "command",
      "files",
      "base",
      "revised",
      "format",
      "fail-on",
      "playbook",
      "out",
    ]) {
      expect(action.inputs[input]).toBeDefined();
    }
    expect(action.inputs.command!.default).toBe("analyze");
    // `format` defaults to empty, not "sarif": sarif is analyze-only, and
    // handing it to `compare` (which takes json|markdown) made the action
    // fail on every run. The step below re-applies the sarif default for
    // every command except compare, so analyze's behavior is unchanged.
    expect(action.inputs.format!.default).toBe("");
  });

  it("applies the sarif default to analyze but never to compare or production QA", () => {
    const runs = action.runs.steps.map((s) => s.run ?? "").join("\n");
    expect(runs).toContain('if [ -z "$FORMAT" ] && [ "$CMD" != "compare" ] &&');
    // …nor to production QA, which writes JSON or its CSV and refuses the rest.
    expect(runs).toContain('[ "${PRODUCTION_QA:-}" != "true" ]');
    expect(runs).toContain('FORMAT="sarif"');
    // An explicitly-supplied format is still forwarded for either command.
    expect(runs).toContain('[ -n "$FORMAT" ] && args+=(--format "$FORMAT")');
  });
});
