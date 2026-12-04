import { describe, expect, it } from "vitest";
import { ENTERPRISE_UNKNOWN_POSTURE, POSTURES, editionLabel, enforceCommand, enforceHint, onboardingAsk, onboardingSteps, postureFor } from "./Home";
import { agentMayRun } from "../components/AskAgent";

describe("the unknown posture on a paid host", () => {
  // REGRESSION ANCHOR. Observed on the production box: the Enterprise Overview
  // led with "0 Decisions recorded" and Community copy saying "this version
  // records guardrail decisions", while 6,047 incidents sat in that host's
  // graph. The zero was correct -- the agent-guard hook is not installed there
  // -- but the sentence around it read as "the product is doing nothing".
  //
  // FAILS ON REVERT: point the enterprise branch back at POSTURES.unknown.
  it("does not reuse the community wording", () => {
    expect(ENTERPRISE_UNKNOWN_POSTURE.title).not.toBe(POSTURES.unknown.title);
    expect(ENTERPRISE_UNKNOWN_POSTURE.body).not.toBe(POSTURES.unknown.body);
    expect(POSTURES.unknown.body).toMatch(/this version/i);
    expect(ENTERPRISE_UNKNOWN_POSTURE.body).not.toMatch(/this version/i);
  });

  it("is the copy an enterprise host actually gets", () => {
    // The behaviour, not just the constants. A test that only compared the two
    // objects passed with the selection reverted.
    expect(postureFor("unknown", "enterprise")).toBe(ENTERPRISE_UNKNOWN_POSTURE);
    expect(postureFor("unknown", "community")).toBe(POSTURES.unknown);
    expect(postureFor("unknown", undefined)).toBe(POSTURES.unknown);
    // Every other mode is shared: only the unknown case was mis-worded.
    expect(postureFor("partial", "enterprise")).toBe(POSTURES.partial);
  });

  it("says why the counter is zero instead of implying nothing is protected", () => {
    const body = ENTERPRISE_UNKNOWN_POSTURE.body.toLowerCase();
    expect(body).toContain("not running on this host");
    // It points at the screen that answers it, by the name the paid tab
    // carries: "Protection" (the route is still `posture`).
    expect(ENTERPRISE_UNKNOWN_POSTURE.body).toContain("See Protection");
    expect(ENTERPRISE_UNKNOWN_POSTURE.title).toContain("Protection");
    expect(`${ENTERPRISE_UNKNOWN_POSTURE.title} ${ENTERPRISE_UNKNOWN_POSTURE.body}`).not.toContain("Posture");
  });
});

describe("the dashboard names the edition that is installed", () => {
  // REGRESSION ANCHOR. The hero eyebrow was the literal string "InnerWarden
  // Community" on every host. A paid box announced itself as the free product,
  // and an operator who upgraded saw no change at all -- which reads as the
  // upgrade not having taken.
  //
  // FAILS ON REVERT: hardcode the label again and the enterprise case trips.
  it("says Pro on a paid host and Community on a free one", () => {
    expect(editionLabel("enterprise")).toBe("InnerWarden Pro");
    expect(editionLabel("enterprise", "pro")).toBe("InnerWarden Pro");
    expect(editionLabel("community")).toBe("InnerWarden Community");
  });

  /**
   * FAILS ON REVERT: key the name on the shell again and a Community host
   * drawn by the paid shell (one layout for both plans) says "InnerWarden
   * Enterprise" under a header that says Community.
   */
  it("names the plan, not the shell, on the one layout both plans share", () => {
    expect(editionLabel("enterprise", "community")).toBe("InnerWarden Community");
    expect(editionLabel("enterprise", "pro")).not.toContain("Enterprise");
  });

  it("follows an upgrade without anything else changing", () => {
    // The whole point: same screen, same code path, the plan flips, and the
    // product the operator is looking at is renamed to match.
    const before = editionLabel("enterprise", "community");
    const after = editionLabel("enterprise", "pro");
    expect(after).not.toBe(before);
    expect(after).toContain("Pro");
  });

  it("claims neither tier before the edition resolves", () => {
    // Guessing here would put a tier on screen we cannot back yet.
    expect(editionLabel(undefined)).toBe("InnerWarden");
  });
});

describe("the enforce step names a command that exists", () => {
  // REGRESSION ANCHOR. Step 3 hardcoded `innerwarden enforce`, absent from a
  // Pro host, and then named `innerwarden exec-gate enforce`, which NO CLI
  // has: the Pro gate is the ctl's (`sudo innerwarden-ctl exec-gate enforce
  // --pid`, after a clean rehearsal, as the public skill's pilot guide runs
  // it). And it keyed on the shell, so a Community host on the paid shell
  // was handed the Pro command.
  //
  // FAILS ON REVERT: hardcode either string, or key on the shell, and a case trips.
  it("sends a Pro host to the ctl's exec-gate, spelled as the ctl spells it", () => {
    expect(enforceCommand("enterprise", "pro")).toBe("sudo innerwarden-ctl exec-gate enforce --pid <agent pid>");
    expect(enforceCommand("enterprise")).not.toContain("innerwarden exec-gate");
  });

  it("keeps the Community command on Community, whichever shell draws it", () => {
    expect(enforceCommand("community")).toBe("innerwarden enforce");
    expect(enforceCommand("enterprise", "community")).toBe("innerwarden enforce");
    expect(enforceHint("enterprise", "community")).not.toContain("rehearsal");
  });

  it("falls back to the Community command before the edition resolves", () => {
    // The free CLI is the safe default: naming a paid-only command to someone
    // who does not have it is the failure being fixed.
    expect(enforceCommand(undefined)).toBe("innerwarden enforce");
  });

  it("does not promise a blind flip on the paid gate", () => {
    expect(enforceHint("enterprise", "pro")).toContain("rehearsal");
  });
});

/**
 * The onboarding panel's steps and its ask follow the plan, and every command
 * is one the public skill names.
 *
 * FAILS ON REVERT: key them on the shell and a Community host on the paid
 * shell is told to run `innerwarden-ctl`, which it does not have.
 */
describe("the onboarding panel speaks the plan's own commands", () => {
  it("gives Community its CLI and Pro its ctl", () => {
    expect(onboardingSteps("enterprise", "community").map((step) => step.command)).toEqual(["innerwarden setup", "innerwarden dashboard", "innerwarden enforce"]);
    expect(onboardingSteps("community", "pro").map((step) => step.command)).toEqual(["innerwarden setup", "innerwarden dashboard", "innerwarden enforce"]);
    const pro = onboardingSteps("enterprise", "pro");
    expect(pro.map((step) => step.command)).toEqual(["sudo innerwarden-ctl agent connect --unit <systemd unit>", undefined, "sudo innerwarden-ctl exec-gate enforce --pid <agent pid>"]);
    // On Pro the decisions are on this page; `innerwarden dashboard` there opens the free one.
    expect(pro[1].body).toContain("on this page");
  });

  it("asks the reader's agent to find and explain, never to choose watching or blocking", () => {
    const community = onboardingAsk("enterprise", "community", 0);
    expect(community.command).toBe("innerwarden agents list");
    expect(community.task).toContain("I choose");
    expect(agentMayRun(community.command)).toBe(true);
    const pro = onboardingAsk("enterprise", "pro");
    expect(pro.command).toBe("sudo innerwarden-ctl agent connect --unit <systemd unit>");
    expect(agentMayRun(pro.command)).toBe(true);
    // The facts go fenced, as data.
    expect(community.context).toContain("Agent integrations configured: 0.");
  });
});
