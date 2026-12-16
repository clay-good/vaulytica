import { describe, expect, it } from "vitest";
import { join } from "node:path";

import { outputStems } from "./inputs.js";

const ROOM = ["room/deal.md", "room/deal.txt", "room/deal.md.txt"];

describe("outputStems — a name one input falls back to is another's stem", () => {
  it.each([
    ["a folder", "room"],
    ["a glob", undefined],
  ])("gives every input from %s its own report", (_label, root) => {
    const stems = outputStems(ROOM, root);
    expect(stems.get("room/deal.md")).toBe("deal.md");
    expect(stems.get("room/deal.txt")).toBe("deal.txt");
    expect(stems.get("room/deal.md.txt")).toBe("deal.md.txt");
  });

  it("follows the chain, whatever order the inputs come in", () => {
    const chain = [...ROOM, "room/deal.md.txt.pdf"];
    for (const inputs of [chain, [...chain].reverse()]) {
      const stems = outputStems(inputs, "room");
      expect(new Set(stems.values()).size).toBe(4);
      expect(stems.get("room/deal.md.txt.pdf")).toBe("deal.md.txt.pdf");
    }
  });

  it("leaves a pair that never collided as it was named before", () => {
    const stems = outputStems(["room/nda.pdf", "room/nda.pdf.txt"], "room");
    expect([...stems.values()]).toEqual(["nda", "nda.pdf"]);
  });

  it("compares within one folder, not across them", () => {
    const stems = outputStems(["r/a/deal.md", "r/a/deal.txt", "r/b/deal.md.txt"], "r");
    expect(stems.get("r/b/deal.md.txt")).toBe(join("b", "deal.md"));
  });
});
