import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it } from "vitest";

import type { DashboardBootstrap, ProtectionLayer } from "../api/v1";
import { parseDashboardBootstrap, parseDashboardPosture } from "../api/validate";
import { lastStep } from "../posture/lastStep";
import { setPlanOf } from "../plan-of";
import { hostSoftenedReason, Posture } from "./Posture";
import bootstrapWire from "../../tests/fixtures/enterprise/cases-bootstrap.json";
import postureWire from "../../tests/fixtures/enterprise/posture-verdict-waiting.json";

afterEach(() => setPlanOf("pro"));

/**
 * One host answer, read on the Protection screen. The posture is the shape a
 * host served with live data: Response controls protecting, the
 * Execution Gate set to watch first and Host visibility working, the Secret
 * Read Guard not turned on, the DNS Guard unreadable, and the host's verdict
 * {protecting 1, containing_unproven 0, working 2, not_enabled 1,
 * cannot_verify 1, needs_operator 0, waiting 1, softened []}.
 *
 * The bootstrap pins no assurance matrix, so this page's own veto cannot
 * prove any control: the case where the page and the host used to disagree.
 *
 * On that read the screen said "1 Containing, not proven", "0 Need you" and
 * "1 step is yours" beside two "Your step" badges, while the Overview said
 * "3 of 5 on, 1 needs you".
 */
const EVALUATED = "2026-09-27T12:00:00Z";
const bootstrap: DashboardBootstrap = parseDashboardBootstrap(bootstrapWire);
const withVerdict = parseDashboardPosture(postureWire);
const verdict = withVerdict.verdict;

function render(posture = withVerdict): string {
  return renderToStaticMarkup(<Posture bootstrap={bootstrap} posture={posture} current evaluatedAt={EVALUATED} />);
}

/** The count chips over the ring, as `state: count`. */
function chips(html: string): Record<string, number> {
  const out: Record<string, number> = {};
  for (const match of html.matchAll(/<li data-state="(\w+)"[^>]*>(?:<span aria-hidden="true"[^>]*><\/span>)?<span class="font-semibold tabular-nums">(\d+)<\/span>/g)) {
    out[match[1]] = Number(match[2]);
  }
  return out;
}

const count = (html: string, needle: string) => html.split(needle).length - 1;

describe("the Protection screen says the host's verdict when it sends one", () => {
  it("reads the fixture's verdict whole", () => {
    // The reader drops a verdict whose parts do not add up; every test below
    // would pass vacuously on the fallback if this one were dropped.
    expect(verdict).toMatchObject({ protecting: 1, containing_unproven: 0, working: 2, not_enabled: 1, cannot_verify: 1, needs_operator: 0, waiting: 1, softened: [] });
  });

  /**
   * FAILS ON REVERT: count the chips off the pills and they read 0 Need you,
   * 1 Containing not proven and 0 Protecting on this payload.
   */
  it("gives the chips the host's numbers, and what needs the reader is the host's waiting", () => {
    expect(chips(render())).toEqual({ proven: 1, working: 2, not_enabled: 1, cannot_verify: 1, needs_operator: 1 });
  });

  /**
   * FAILS ON REVERT: the page's own veto put the control the host counted
   * protecting under "Containing, not proven", on its chip and on its row.
   */
  it("shows the control the host counted protecting as protecting, on the row too", () => {
    const html = render();
    expect(html).not.toContain("Containing, not proven");
    expect(html).toContain("Protecting");
    // The headline is the host's own sentence, the one the chips now count.
    expect(html).toContain(verdict?.sentence ?? "missing");
  });

  /**
   * FAILS ON REVERT: the page chose its own badges and put "Your step" on the
   * Execution Gate, which watches on purpose and only offers to block, while
   * the host waited on the Secret Read Guard's command, and the guard the host
   * waited on read "Optional".
   */
  it("badges the control the host waits on, with its command, and only that one", () => {
    const html = render();
    expect(html).toContain("1 step is yours.");
    const badged = rows(html, "you");
    expect(badged).toHaveLength(verdict?.waiting ?? -1);
    expect(badged[0]).toContain("Secret Read Guard");
    expect(badged[0]).toContain("Turn it on");
    expect(badged[0]).toContain("innerwarden-config-sign secret-guard arm --apply");
    expect(html).not.toContain("Missing: Configured");
  });

  /** FAILS ON REVERT: the Execution Gate's offer wore "Your step" and counted as the reader's. */
  it("leaves a guard that watches on purpose as an offer, with no badge", () => {
    const offered = rows(render(), "offer");
    expect(offered).toHaveLength(1);
    expect(offered[0]).toContain("Execution Gate");
    expect(offered[0]).toContain("When you are ready for it to block");
    expect(offered[0]).not.toContain("Your step");
    expect(offered[0]).toContain("innerwarden-config-sign exec-gate arm");
  });

  /**
   * The case the two readings could not both survive: the Execution Gate
   * blocking and proven, the Secret Read Guard off with its command. The
   * host waits on one control; the page must badge one.
   * FAILS ON REVERT: "1 step is yours." over no badge at all.
   */
  it("badges as many steps as the host's waiting when the gate blocks and a guard is off", () => {
    const layers = withVerdict.layers.map((layer) => (layer.id === "independent_host_execution" ? enforced(layer) : layer));
    if (verdict === undefined) throw new Error("fixture has no verdict");
    const html = render({ ...withVerdict, layers, verdict: { ...verdict, protecting: 2, working: 1, waiting: 1 } });
    expect(html).toContain("1 step is yours.");
    const badged = rows(html, "you");
    expect(badged).toHaveLength(1);
    expect(badged[0]).toContain("Secret Read Guard");
  });
});

/** The panel rows wearing `owner`, each as its own markup. */
function rows(html: string, owner: string): string[] {
  return html.split(`data-last-step-owner="${owner}"`).slice(1).map((part) => part.split("</li>")[0]);
}

/** The same control, set to block and proven on this host. */
function enforced(layer: ProtectionLayer): ProtectionLayer {
  const yes = { state: "yes", evidence: [], reason_code: null } as unknown as ProtectionLayer["convergence"]["configured"];
  return {
    ...layer,
    disposition: "proven",
    disposition_reason: "Independent host execution is blocking, and that was verified on this host.",
    required_next_step: null,
    desired_mode: "enforce",
    effective_mode: "enforce",
    claim_state: "active",
    convergence: { configured: yes, loaded: yes, running: yes, enforcing: yes, verified_effective: yes },
  };
}

describe("a host with no verdict is read as before", () => {
  const older = { ...withVerdict, verdict: undefined };

  it("counts the chips off the pills, with the page's own veto", () => {
    // No assurance matrix on this bootstrap, so the veto softens the one
    // control the host reports proven, exactly as the screen did before.
    expect(chips(render(older))).toEqual({ softened: 1, working: 2, not_enabled: 1, cannot_verify: 1, needs_operator: 0 });
  });

  it("still never asks the reader to turn a guard on as a step that is theirs", () => {
    const html = render(older);
    expect(count(html, 'data-last-step-owner="you"')).toBe(1);
    expect(rows(html, "you")[0]).toContain("Execution Gate");
    expect(count(html, 'data-last-step-owner="optional"')).toBe(1);
    expect(count(html, 'data-last-step-owner="offer"')).toBe(0);
    expect(html).toContain("1 step is yours.");
    expect(html).not.toContain("Missing: Configured");
  });
});

describe("a control the host softened says why, in the host's terms", () => {
  /**
   * FAILS ON REVERT: with the page's veto deciding, the row's sentence read
   * "is set up and reporting", a state the host never sent and no reason.
   */
  it("wears the host's containing chip and the host's reason on its row", () => {
    const layers = withVerdict.layers;
    const proven = layers.find((layer) => layer.disposition === "proven");
    if (proven === undefined || verdict === undefined) throw new Error("fixture has no proven control");
    const softenedVerdict = { ...verdict, protecting: 0, containing_unproven: 1, softened: [proven.id] };
    const html = render({ ...withVerdict, verdict: softenedVerdict });
    expect(chips(html)).toMatchObject({ softened: 1, needs_operator: 1 });
    expect(chips(html).proven).toBeUndefined();
    expect(html).toContain("Containing, not proven");
    expect(html).toContain(hostSoftenedReason(proven));
  });
});

describe("the last step of a guard not turned on", () => {
  const off = (reason: string): Pick<ProtectionLayer, "convergence" | "disposition_reason" | "known_gaps" | "disposition"> => {
    const no = { state: "no", evidence: [], reason_code: "control_not_configured" } as unknown as ProtectionLayer["convergence"]["configured"];
    return {
      disposition: "not_enabled",
      disposition_reason: reason,
      convergence: { configured: no, loaded: no, running: no, enforcing: no, verified_effective: no },
      known_gaps: [],
    };
  };

  /** FAILS ON REVERT: every stage at "no" made it the reader's step, "Missing: Configured". */
  it("is optional, names no missing stage and leaves its command on its own card", () => {
    const step = lastStep(off("Secret Read Guard has not been turned on yet. Nothing is wrong. Turn it on with `innerwarden-config-sign secret-guard arm --apply`."));
    expect(step.owner).toBe("optional");
    expect(step.missing).toBeUndefined();
    expect(step.command).toBeUndefined();
    expect(step.why).toContain("Its card below has the command that turns it on.");
    expect(lastStep(off("Secret Read Guard has not been turned on on this host.")).why).not.toContain("command");
  });

  /** FAILS ON REVERT: with the host waiting on its command it read "Optional", and the header counted a step nobody wore. */
  it("is the reader's step, with the host's command, when the host waits on it", () => {
    const step = lastStep({ ...off("Secret Read Guard has not been turned on yet. Nothing is wrong. Turn it on with `innerwarden-config-sign secret-guard arm --apply`."), required_next_step: "innerwarden-config-sign secret-guard arm --apply" }, true);
    expect(step).toEqual({ owner: "you", why: "Turn it on: it does nothing until this command runs.", command: "innerwarden-config-sign secret-guard arm --apply" });
  });

  it("stays optional when the host sent a verdict and waits on nothing", () => {
    expect(lastStep({ ...off("Secret Read Guard has not been turned on on this host."), required_next_step: null }, true).owner).toBe("optional");
  });
});
