import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it } from "vitest";

import { setPlanOf } from "../plan-of";
import { agentMayRun } from "./AskAgent";
import { glanceOf, notifyAsk, ProtectionMore, wontLoadAsk, type OwnRule, type ProtectionMoreReport } from "./ProtectionMore";

afterEach(() => setPlanOf("pro"));

const report = (over: Partial<ProtectionMoreReport> = {}): ProtectionMoreReport => ({
  rules: [{ id: "sigma", label: "Sigma rules", on: 12, off: 0, where: "/etc/innerwarden/rules" }],
  exceptions: [{ what: "npm test", kind: "allow", since: "2026-12-01T10:00:00Z", undo: "Revoke exc-1a2b3c4d on the Exclusions page" }],
  notifications: { on: true, channels: ["slack"] },
  own_rules: [{ id: "a", title: "My rule", type: "sigma", file: "/etc/innerwarden/rules/mine.yml", state: "runs" }],
  ...over,
});

const render = (value: ProtectionMoreReport | null | undefined) => renderToStaticMarkup(<ProtectionMore shared={{ report: value }} />);
const section = (html: string, id: string) => {
  const start = html.indexOf(`aria-labelledby="${id}"`);
  return html.slice(start, html.indexOf("</section>", start));
};

describe("amber only where a person is waited on, emerald only for a confirmed reading", () => {
  /**
   * FAILS ON REVERT: an exception (a decision already made) was amber, a set
   * channel and a parsed rule were emerald.
   */
  it("draws an exception, a set channel and a rule that loads in the neutral tone", () => {
    const html = render(report());
    expect(section(html, "protection-exceptions-title")).not.toContain("amber");
    expect(section(html, "protection-notify-title")).not.toContain("emerald");
    expect(section(html, "protection-rules-title")).not.toContain("emerald");
    expect(glanceOf(report(), true).find((entry) => entry.target === "protection-notify-title")?.tone).toBe("off");
  });

  it("keeps amber where the person is waited on", () => {
    const html = render(report({ notifications: { on: false, channels: [] }, own_rules: [{ id: "b", title: "Broken", type: "sigma", file: "/x.yml", state: "wont_load", reason: "unknown field" }] }));
    expect(section(html, "protection-notify-title")).toContain("amber");
    expect(html).toContain('data-own-rule="wont_load"');
  });
});

describe("the person's own agent can help where the Rules part waits on them", () => {
  /** FAILS ON REVERT: no ask on a channel that is off or on a rule that does not load. */
  it("offers the ask when nobody is told and on each rule that does not load, and not otherwise", () => {
    const off = render(report({ notifications: { on: false, channels: [], step: { label: "Send to Slack", command: "sudo innerwarden-ctl notify slack", line: "Asks for the webhook." } }, own_rules: [{ id: "b", title: "Broken", type: "sigma", file: "/x.yml", state: "wont_load", reason: "unknown field" }] }));
    expect(off.split("data-ask-agent").length - 1).toBe(2);
    expect(render(report()).split("data-ask-agent").length - 1).toBe(0);
  });

  it("never hands the agent the command that writes a channel: the token is the person's", () => {
    const ask = notifyAsk(report({ notifications: { on: false, channels: [], step: { label: "Send to Slack", command: "sudo innerwarden-ctl notify slack", line: "Asks for the webhook." } } }));
    expect(ask.command).toBeUndefined();
    expect(ask.task).toContain("never you");
    // The step is there as fenced data, for the agent to explain.
    expect(ask.context?.join(" ")).toContain("sudo innerwarden-ctl notify slack");
  });

  it("asks about a rule that does not load with the server's own reason, as data", () => {
    const rule: OwnRule = { id: "b", title: "Broken", type: "sigma", file: "/x.yml", state: "wont_load", reason: "unknown field" };
    const ask = wontLoadAsk(rule);
    expect(ask.command).toBeUndefined();
    expect(agentMayRun(ask.command)).toBe(true);
    expect(ask.context).toEqual(["Rule: Broken (sigma).", "File: /x.yml.", "Why it does not load, as the server says: unknown field."]);
  });
});

describe("the Rules part says when it has nothing to show", () => {
  /** FAILS ON REVERT: reading and a host that did not answer both drew nothing under the heading. */
  it("says it is reading, and says the host did not answer", () => {
    expect(render(undefined)).toContain("Reading the rules and settings");
    expect(render(null)).toContain("did not answer for its rules and settings");
  });
});
