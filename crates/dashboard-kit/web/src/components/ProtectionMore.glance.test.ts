import { describe, expect, it } from "vitest";
import { glanceOf, type ProtectionMoreReport } from "./ProtectionMore";

const step = { label: "x", command: "innerwarden x", line: "x." };
const REPORT: ProtectionMoreReport = {
  rules: [{ id: "atr", label: "Agent screening (ATR)", on: 85, off: 1, where: "built in" }],
  own_rules: [{ id: "a", title: "a", type: "sigma", file: "/a", state: "wont_load", reason: "bad" }],
  exceptions: [{ what: "npm run build*", kind: "allow", since: "2026-12-03T10:00:00Z", undo: "x" }],
  notifications: { on: false, channels: [] },
  hardening: { at: "2026-12-03T10:00:00Z", findings: [{ state: "suggest", title: "SSH root login" }, { state: "ok", title: "Firewall" }], step },
  drill: { at: "2026-12-03T10:00:00Z", stopped: 9, total: 9, refused_ordinary: 0, step },
};

/**
 * The Rules and settings part in one row: each card's answer, linked to it.
 *
 * FAILS ON REVERT: count a rule that does not load as fine, hide that
 * nobody is told, or show the Pro checks on Community.
 */
describe("the part at a glance", () => {
  it("says each card's answer, and what needs a look", () => {
    const glance = glanceOf(REPORT, true);
    expect(glance.map((entry) => entry.words)).toEqual(["85 rules on, 1 not loading", "1 exception", "Notifications off", "1 server setting to fix", "Drill: 9 of 9 stopped"]);
    expect(glance.find((entry) => entry.words === "Notifications off")?.tone).toBe("attention");
    expect(glance.at(-1)?.tone).toBe("ok");
    expect(glance.every((entry) => entry.target.startsWith("protection-"))).toBe(true);
  });

  it("leaves the Pro checks out of Community's row", () => {
    expect(glanceOf(REPORT, false).map((entry) => entry.target)).toEqual(["protection-rules-title", "protection-exceptions-title", "protection-notify-title"]);
  });
});
