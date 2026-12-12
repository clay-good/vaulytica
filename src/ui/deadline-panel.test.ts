/** The tab's deadline-profile picker (add-deadline-computation, the `--deadline-profile` counterpart). */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { DEADLINE_PROFILE_IDS, SERVICE_METHODS, getDeadlineProfile } from "../deadlines/profile.js";
import { bindDeadlinePanel } from "./deadline-panel.js";

/** The picker exactly as the page ships it: the static `#deadline-panel` markup. */
function shippedPanel(): HTMLElement {
  const html = readFileSync(join(process.cwd(), "site", "index.html"), "utf8");
  const panel = new DOMParser().parseFromString(html, "text/html").getElementById("deadline-panel");
  expect(panel, "site/index.html has no #deadline-panel").not.toBeNull();
  const host = document.createElement("div");
  host.innerHTML = panel!.innerHTML;
  return host;
}

const values = (host: HTMLElement, role: string): string[] =>
  [...host.querySelectorAll<HTMLOptionElement>(`[data-role="${role}"] option`)].map((o) => o.value);

describe("deadline panel", () => {
  it("offers exactly the shipped profiles and service methods — the markup cannot drift", () => {
    const host = shippedPanel();
    const profiles = values(host, "deadline-profile");
    expect(profiles[0], "the first rule option must choose nothing").toBe("");
    expect(profiles.slice(1)).toEqual([...DEADLINE_PROFILE_IDS]);
    for (const id of profiles.slice(1)) expect(getDeadlineProfile(id)).toBeDefined();
    const methods = values(host, "deadline-service");
    expect(methods[0], "the first service option must state nothing").toBe("");
    expect(methods.slice(1)).toEqual([...SERVICE_METHODS]);
  });

  it("chooses nothing by default, then reports the rule and the service method", () => {
    const host = shippedPanel();
    const onChange = vi.fn();
    bindDeadlinePanel(host, { onChange });
    const profile = host.querySelector<HTMLSelectElement>('[data-role="deadline-profile"]')!;
    const service = host.querySelector<HTMLSelectElement>('[data-role="deadline-service"]')!;
    expect(profile.value).toBe("");
    expect(service.value).toBe("");

    // A service method alone asserts nothing: it only adjusts a chosen rule.
    service.value = "mail";
    service.dispatchEvent(new Event("change"));
    expect(onChange).toHaveBeenLastCalledWith(undefined);

    profile.value = "frcp-6";
    profile.dispatchEvent(new Event("change"));
    expect(onChange).toHaveBeenLastCalledWith({ id: "frcp-6", service_method: "mail" });

    service.value = "";
    service.dispatchEvent(new Event("change"));
    expect(onChange).toHaveBeenLastCalledWith({ id: "frcp-6" });

    profile.value = "";
    profile.dispatchEvent(new Event("change"));
    expect(onChange).toHaveBeenLastCalledWith(undefined);
  });
});
