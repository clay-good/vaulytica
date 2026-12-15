/**
 * Unit tests for the pure helpers in `./pipeline.ts` that don't need
 * the full DKB / playbook stack. `runBundlePipeline` itself is exercised
 * end-to-end through the Playwright suite in `tests/e2e/v4/` — those
 * tests need a real served page. The bundle-input expansion is pure,
 * synchronous-ish, and worth pinning here because it's the first step
 * of every multi-doc run.
 */

import { describe, expect, it } from "vitest";
import { zipSync, strToU8 } from "fflate";
import { expandBundleInputs } from "./pipeline.js";

function fakeBlobFile(name: string, bytes: Uint8Array, type = ""): File {
  // Copy into a fresh ArrayBuffer so the File constructor sees a
  // non-SharedArrayBuffer-backed view (matters under `strict` TS lib).
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return new File([copy.buffer], name, { type });
}

describe("expandBundleInputs", () => {
  it("passes through a multi-file drop as candidate shapes", async () => {
    const a = fakeBlobFile("a.pdf", strToU8("a-bytes"));
    const b = fakeBlobFile("b.docx", strToU8("b-bytes"));
    const candidates = await expandBundleInputs([a, b]);
    expect(candidates.map((c) => c.filename).sort()).toEqual(["a.pdf", "b.docx"]);
    expect(candidates[0]!.bytes.byteLength).toBeGreaterThan(0);
    expect(candidates[0]!.size_bytes).toBe(candidates[0]!.bytes.byteLength);
  });

  it("leaves unsupported extensions out of the multi-file path, and names them", async () => {
    // The dropzone already filters folder-pick + drag-drop to .pdf/.docx,
    // but multi-file paste / picker could include arbitrary mime types.
    // `expandBundleInputs` should defensively drop anything classify-
    // unsupported so `planBundle` sees a tighter list.
    const ok = fakeBlobFile("contract.pdf", strToU8("pdf"));
    const junk = fakeBlobFile("cover.png", strToU8("png"));
    const rtf = fakeBlobFile("notes.rtf", strToU8("notes"));
    const skipped: Array<{ filename: string; reason: string }> = [];
    const candidates = await expandBundleInputs([ok, junk, rtf], skipped);
    expect(candidates.map((c) => c.filename)).toEqual(["contract.pdf"]);
    // Left out of the run, but named for the "Skipped" list: the user chose
    // these files, and a bundle that silently shrinks reads as a lost file.
    expect(skipped.map((s) => s.filename)).toEqual(["cover.png", "notes.rtf"]);
    expect(skipped[0]!.reason).toContain('not "cover.png"');
  });

  it("does not name hidden files a folder or archive carries", async () => {
    const skipped: Array<{ filename: string; reason: string }> = [];
    await expandBundleInputs(
      [fakeBlobFile("a.pdf", strToU8("a")), fakeBlobFile(".DS_Store", strToU8("x"))],
      skipped,
    );
    expect(skipped).toEqual([]);
  });

  it("keeps text files as bundle members, as the command line does", async () => {
    // spec-v50 §1: `.txt` and `.md` are documents on every surface.
    const pdf = fakeBlobFile("contract.pdf", strToU8("pdf"));
    const txt = fakeBlobFile("side-letter.txt", strToU8("Side letter"));
    const md = fakeBlobFile("terms.md", strToU8("# Terms"));
    const candidates = await expandBundleInputs([pdf, txt, md]);
    expect(candidates.map((c) => c.filename).sort()).toEqual([
      "contract.pdf",
      "side-letter.txt",
      "terms.md",
    ]);
  });

  it("expands a single .zip drop via the zip-bundle path", async () => {
    // Build a zip with two documents + one ignored image.
    const archive = zipSync({
      "first.pdf": strToU8("aaa"),
      "second.docx": strToU8("bbb"),
      "cover.png": strToU8("ignored"),
    });
    const zipFile = fakeBlobFile("docs.zip", archive, "application/zip");
    const skipped: Array<{ filename: string; reason: string }> = [];
    const candidates = await expandBundleInputs([zipFile], skipped);
    expect(candidates.map((c) => c.filename).sort()).toEqual(["first.pdf", "second.docx"]);
    expect(skipped.map((s) => s.filename)).toEqual(["cover.png"]);
    // The image is not a candidate per spec-v4 §8 (zip path); it is named
    // in `skipped` instead.
    for (const c of candidates) {
      expect(c.bytes.byteLength).toBeGreaterThan(0);
      expect(c.size_bytes).toBe(c.bytes.byteLength);
    }
  });

  it("zip-bundle path is byte-stable across runs (determinism contract)", async () => {
    const archive = zipSync({
      "first.pdf": strToU8("aaa"),
      "second.docx": strToU8("bbb"),
    });
    const zipFile = fakeBlobFile("docs.zip", archive);
    const a = await expandBundleInputs([zipFile]);
    const b = await expandBundleInputs([zipFile]);
    expect(a.map((c) => c.filename)).toEqual(b.map((c) => c.filename));
    // Per src/ingest/multi.ts `extractZipEntries` sorts entries
    // lexicographically; verify the contract holds end-to-end.
    expect(a.map((c) => c.filename)).toEqual(["first.pdf", "second.docx"]);
  });

  it("a single non-zip file is treated as multi-file path of length 1", async () => {
    // Edge case: drop a single .pdf via the multi-file input. The
    // dropzone routes ≥2 files OR a single .zip to `onFiles`; a single
    // .pdf should normally go via `onFile`, but defensively
    // `expandBundleInputs` should handle the case anyway (caller may
    // pass anything).
    const a = fakeBlobFile("only.pdf", strToU8("solo"));
    const candidates = await expandBundleInputs([a]);
    expect(candidates).toHaveLength(1);
    expect(candidates[0]!.filename).toBe("only.pdf");
  });

  it("zip path with no accepted entries returns an empty list", async () => {
    // An archive containing only ignored files (RTF, images, etc.)
    // returns [] from `extractZipEntries`. `runBundlePipeline` then
    // bails out at the `accepted.length < 2` guard.
    const archive = zipSync({
      "notes.rtf": strToU8("hi"),
      "logo.png": strToU8("png"),
    });
    const zipFile = fakeBlobFile("empty.zip", archive);
    const candidates = await expandBundleInputs([zipFile]);
    expect(candidates).toHaveLength(0);
  });
});

describe("roundCoherenceArtifact — a browser round saved as the CI artifact", () => {
  it("is the ladder-pinned artifact analyze --emit-coherence writes, and verifies", async () => {
    const { roundCoherenceArtifact } = await import("./pipeline.js");
    const { bundlePostureCoherence, buildPostureCoherenceJson, parsePostureCoherenceJson } =
      await import("../report/posture-coherence.js");
    const { ladderHash } = await import("../playbooks/custom-interpreter.js");
    const playbook = {
      negotiation_positions: [
        {
          dimension: "Cap",
          ideal: { kind: "clause_present", clause: "liability_cap" },
          acceptable: { kind: "clause_present", clause: "liability_cap" },
        },
      ],
    } as never;
    const coherence = await bundlePostureCoherence(
      ["msa.docx", "order.docx"].map((document) => ({
        document,
        posture: {
          positions: [{ dimension: "Cap", tier: "acceptable" as const }],
          counts: { ideal: 0, acceptable: 1, below_acceptable: 0, unevaluable: 0 },
          posture_hash: "t",
        },
      })),
    );
    const saved = await roundCoherenceArtifact(coherence, playbook);
    expect(saved).toBe(buildPostureCoherenceJson(coherence, await ladderHash(playbook)));
    const parsed = await parsePostureCoherenceJson(saved);
    expect(parsed.ok && parsed.ladderHash).toMatch(/^[0-9a-f]{64}$/);
    // No playbook, no ladder to pin: an unpinned artifact, as the CLI writes one.
    const unpinned = await parsePostureCoherenceJson(await roundCoherenceArtifact(coherence, null));
    expect(unpinned.ok && unpinned.ladderHash).toBeNull();
  });
});
