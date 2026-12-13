import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { DEFINITION_LEAD_WORD } from "./definition-lead.js";

describe("DEFINITION_LEAD_WORD", () => {
  const lead = new RegExp(
    String.raw`^\((?:(?:${DEFINITION_LEAD_WORD}),?\s+){0,6}(?:the\s+)?"X"\)$`,
  );
  it.each([
    '(hereinafter "X")',
    '(hereinafter, "X")',
    '(hereafter the "X")',
    '(referred to herein as the "X")',
    '(hereinafter referred to as the "X")',
    '(hereinafter called the "X")',
    '(also known as "X")',
    '(HEREINAFTER "X")',
  ])("reads %s", (paren) => {
    expect(lead.test(paren)).toBe(true);
  });

  // The list has ONE owner. Every recognizer that reads a defining
  // parenthetical once carried its own copy, and the copies disagreed: a
  // party's role was lost under a word the definitions extractor knew.
  it("is the only list of lead words in src/extract", () => {
    const dir = join(import.meta.dirname, ".");
    const owners = readdirSync(dir)
      .filter((f) => f.endsWith(".ts") && !f.endsWith(".test.ts") && f !== "definition-lead.ts")
      .filter((f) =>
        /\bhereinafter\b/.test(
          readFileSync(join(dir, f), "utf8").replace(/^\s*(?:\/\/|\*).*$/gm, ""),
        ),
      );
    // syllables.ts counts the word's syllables; it does not read a parenthetical.
    expect(owners.filter((f) => f !== "syllables.ts")).toEqual([]);
  });
});
