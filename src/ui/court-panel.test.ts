/** The tab's court-profile picker (add-filing-format-lint, the `--court` counterpart). */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { COURT_PROFILE_IDS, getCourtProfile } from "../filing/court-profile.js";
import { bindCourtPanel } from "./court-panel.js";

/** The picker exactly as the page ships it: the static `#court-panel` markup. */
function shippedPanel(): HTMLElement {
  const html = readFileSync(join(process.cwd(), "site", "index.html"), "utf8");
  const doc = new DOMParser().parseFromString(html, "text/html");
  const panel = doc.getElementById("court-panel");
  expect(panel, "site/index.html has no #court-panel").not.toBeNull();
  const host = document.createElement("div");
  host.innerHTML = panel!.innerHTML;
  return host;
}

describe("court panel", () => {
  it("offers exactly the shipped court profiles — the static markup cannot drift", () => {
    const options = [
      ...shippedPanel().querySelectorAll<HTMLOptionElement>('[data-role="court-profile"] option'),
    ];
    expect(options[0]!.value, "the first option must choose nothing").toBe("");
    const ids = options.slice(1).map((o) => o.value);
    expect(ids).toEqual([...COURT_PROFILE_IDS]);
    for (const id of ids) expect(getCourtProfile(id)).toBeDefined();
  });

  it("chooses nothing by default, reports a chosen court and the reply toggle", () => {
    const host = shippedPanel();
    const onChange = vi.fn();
    bindCourtPanel(host, { onChange });
    const select = host.querySelector<HTMLSelectElement>('[data-role="court-profile"]')!;
    const reply = host.querySelector<HTMLInputElement>('[data-role="court-reply"]')!;
    expect(select.value).toBe("");
    expect(reply.checked).toBe(false);

    select.value = "frap-default";
    select.dispatchEvent(new Event("change"));
    expect(onChange).toHaveBeenLastCalledWith({ id: "frap-default", brief_kind: "principal" });

    reply.checked = true;
    reply.dispatchEvent(new Event("change"));
    expect(onChange).toHaveBeenLastCalledWith({ id: "frap-default", brief_kind: "reply" });

    select.value = "";
    select.dispatchEvent(new Event("change"));
    expect(onChange).toHaveBeenLastCalledWith(undefined);
  });
});
