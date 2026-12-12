/**
 * `analyze <production> --production-qa --format csv` (add-production-qa-pack
 * task 6). The task was recorded done with "reconciliation CSV (via the
 * guarded `csvField`)", and nothing wrote one: the mode printed JSON whatever
 * `--format` said. Through the real launcher, so the stream and the exit code
 * are what is asserted.
 */
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";

const BIN = join(process.cwd(), "bin", "vaulytica.mjs");
const dir = mkdtempSync(join(tmpdir(), "vaul-prodqa-csv-"));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

/** Three Bates-numbered members with a gap at 000003, and a privilege log. */
const production = (() => {
  const root = join(dir, "production");
  mkdirSync(root, { recursive: true });
  for (const n of ["000001", "000002", "000004"]) {
    writeFileSync(join(root, `ACME_${n}.txt`), `Produced document ACME_${n}.\n`);
  }
  writeFileSync(
    join(root, "privlog.csv"),
    "BegBates,EndBates,Privilege,Description\nACME_000002,ACME_000002,Attorney-Client,Email\n",
  );
  return root;
})();

const cli = (...args: string[]) => {
  const r = spawnSync(process.execPath, [BIN, "analyze", production, "--production-qa", ...args], {
    encoding: "utf8",
    timeout: 120_000,
  });
  return { status: r.status, stdout: r.stdout, stderr: r.stderr };
};

describe("production QA as a reconciliation CSV", { timeout: 240_000 }, () => {
  it("prints the CSV under --format csv, with the rows the JSON report holds", () => {
    const json = cli();
    expect(json.status).toBe(0);
    const report = JSON.parse(json.stdout) as { findings: { code: string }[] };
    expect(report.findings.some((f) => f.code === "PROD-001")).toBe(true);

    const csv = cli("--format", "csv");
    expect(csv.status).toBe(0);
    const lines = csv.stdout.trimEnd().split("\r\n");
    expect(lines[0]).toBe("code,severity,title,detail");
    expect(lines.slice(1).map((l) => l.split(",")[0])).toEqual(report.findings.map((f) => f.code));
  });

  it("refuses a per-document format rather than printing JSON under its name", () => {
    const r = cli("--format", "sarif");
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("--production-qa writes one format");
  });
});
