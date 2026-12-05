import { describe, expect, it } from "vitest";
import type { ProtectionLayer } from "../api/v1";
import { commandIn, lastStep, requiredStep } from "./lastStep";

type Stage = ProtectionLayer["convergence"]["configured"];
const stage = (state: Stage["state"], reason_code: string | null = null): Stage => ({ state, evidence: [], reason_code }) as Stage;
function layer(stages: [Stage["state"], Stage["state"], Stage["state"], Stage["state"], Stage["state"]], reasons: Partial<Record<"enforcing" | "verified_effective", string>> = {}, disposition_reason?: string): Pick<ProtectionLayer, "convergence" | "disposition_reason" | "known_gaps" | "disposition"> {
  return {
    convergence: {
      configured: stage(stages[0]),
      loaded: stage(stages[1]),
      running: stage(stages[2]),
      enforcing: stage(stages[3], reasons.enforcing ?? null),
      verified_effective: stage(stages[4], reasons.verified_effective ?? null),
    } as ProtectionLayer["convergence"],
    known_gaps: [],
    ...(disposition_reason ? { disposition_reason } : {}),
  };
}

/**
 * The owner's question on the Protection screen: why is every guard not at
 * the last step, and what do I do. Each answer is read from what the host
 * sent; the four cases are the ones the live box showed on 3 Dec 2026.
 */
describe("what stands between a guard and its last step", () => {
  it("is nothing for a verified guard", () => {
    expect(lastStep(layer(["yes", "yes", "yes", "yes", "yes"])).owner).toBe("done");
  });

  it("ends at Running for a guard that only watches", () => {
    const step = lastStep(layer(["yes", "yes", "yes", "not_applicable", "not_applicable"], { enforcing: "visibility_capability" }));
    expect(step.owner).toBe("watch_only");
    expect(step.command).toBeUndefined();
  });

  it("is the reader's step, with the host's own command, for a guard set to watch", () => {
    const step = lastStep(
      layer(["yes", "yes", "yes", "not_applicable", "not_applicable"], { enforcing: "control_not_in_enforce" }, "DNS resolution control is watching. When you are ready for it to block, run `innerwarden-config-sign dns-guard arm`."),
    );
    expect(step.owner).toBe("you");
    // The host reports Enforcing as not applying while it watches.
    expect(step.missing).toBeUndefined();
    expect(step.command).toBe("innerwarden-config-sign dns-guard arm");
  });

  it("is ours when a blocking guard's program proof could not be read", () => {
    for (const reason of ["execution_gate_prog_provenance_unreadable", "secret_read_gate_build_unrecognised", "secret_read_gate_prog_record_missing"]) {
      const step = lastStep(layer(["yes", "yes", "yes", "yes", "unknown"], { verified_effective: reason }));
      expect(step.owner).toBe("innerwarden");
      expect(step.missing).toBe("Verified");
      expect(step.why).toContain("Nothing for you to change");
    }
  });

  describe("with the host's verdict, the host says who it waits on", () => {
    const watching = (required: string | null) => ({
      ...layer(["yes", "yes", "yes", "not_applicable", "not_applicable"], { enforcing: "control_not_in_enforce" }, "Execution Gate is watching. When you are ready for it to block, run `innerwarden-config-sign exec-gate arm`."),
      disposition: "working_as_configured" as const,
      required_next_step: required,
    });

    /** FAILS ON REVERT: the offer wore "Your step" though the host counted nothing for it. */
    it("offers a watching guard's next step without making it the reader's", () => {
      const step = lastStep(watching(null), true);
      expect(step.owner).toBe("offer");
      expect(step.missing).toBeUndefined();
      expect(step.command).toBe("innerwarden-config-sign exec-gate arm");
      expect(step.why).toContain("When you are ready for it to block");
    });

    it("is the reader's step when the host requires it, with the host's command", () => {
      const step = lastStep(watching("innerwarden-config-sign exec-gate arm --apply"), true);
      expect(step.owner).toBe("you");
      expect(step.command).toBe("innerwarden-config-sign exec-gate arm --apply");
    });

    it("is the reader's step when the host says the control needs them, command or not", () => {
      const step = lastStep({ ...layer(["yes", "yes", "unknown", "unknown", "unknown"]), disposition: "needs_operator", disposition_reason: "Its sensor stopped reporting.", required_next_step: null }, true);
      expect(step.owner).toBe("you");
      expect(step.why).toBe("Its sensor stopped reporting.");
    });

    it("is ours, in the host's words, for a control nobody could read", () => {
      const step = lastStep({ ...layer(["yes", "no", "no", "no", "no"]), disposition: "cannot_verify", disposition_reason: "It could not be read on this host.", required_next_step: null }, true);
      expect(step.owner).toBe("innerwarden");
      expect(step.why).toBe("It could not be read on this host.");
    });

    it("keeps an older host's reading when no verdict came", () => {
      expect(lastStep(watching(null)).owner).toBe("you");
    });

    it("reads a blank required step as none", () => {
      expect(requiredStep({ required_next_step: "  " })).toBeUndefined();
      expect(requiredStep({})).toBeUndefined();
      expect(requiredStep({ required_next_step: " a b " })).toBe("a b");
    });
  });

  /**
   * A DNS Guard set to watch while nothing InnerWarden set up sends the AI
   * agent's lookups to it: the host waits on the command that routes them.
   * Its card draws Enforcing as "does not apply"; the step read "Missing:
   * Enforcing" and "switch it to blocking" over the routing command.
   */
  describe("a step the host waits on, beside a stage that does not apply", () => {
    const ROUTE = "sudo innerwarden-config-sign dns-guard scope-agent --pid <agent pid> --apply";
    const watching = {
      ...layer(
        ["yes", "yes", "yes", "not_applicable", "not_applicable"],
        { enforcing: "control_not_in_enforce", verified_effective: "control_not_in_enforce" },
        `DNS resolution control is watching what it is asked, but nothing InnerWarden set up sends your AI agent's lookups to it, so it may be recording none of them. Send them through it with \`${ROUTE}\`.`,
      ),
      disposition: "working_as_configured" as const,
      required_next_step: ROUTE,
    };
    /** The same guard set to block: Verified applies, and is not known. */
    const blocking = {
      ...layer(
        ["yes", "yes", "yes", "yes", "unknown"],
        { verified_effective: "dns_guard_not_scoped_to_agent" },
        `DNS resolution control is blocking what it is asked, but nothing InnerWarden set up sends your AI agent's lookups to it, so it is not shown as protecting the agent. Send them through it with \`${ROUTE}\`.`,
      ),
      disposition: "working_as_configured" as const,
      required_next_step: ROUTE,
    };

    /** FAILS ON REVERT: "Missing: Enforcing" and the page's sentence about blocking. */
    it("names what the host says is missing, never the stage", () => {
      const step = lastStep(watching, true);
      expect(step.owner).toBe("you");
      expect(step.missing).toBeUndefined();
      expect(step.why).toContain("nothing InnerWarden set up sends your AI agent's lookups to it");
      expect(step.why).not.toContain("switch it to blocking");
      expect(step.command).toBe(ROUTE);
    });

    it("still names the stage when it applies", () => {
      const step = lastStep(blocking, true);
      expect(step.owner).toBe("you");
      expect(step.missing).toBe("Verified");
      expect(step.command).toBe(ROUTE);
    });

    it("never names a stage that does not apply, whatever the control", () => {
      // An older host, no verdict: the stages alone, first one not so is "not applicable".
      const step = lastStep(layer(["yes", "yes", "yes", "not_applicable", "unknown"], {}, "Run `a b` to finish."));
      expect(step.owner).toBe("you");
      expect(step.missing).toBeUndefined();
    });
  });

  it("never guesses a stage the host did not explain", () => {
    expect(lastStep(layer(["yes", "yes", "unknown", "unknown", "unknown"])).owner).toBe("unknown");
  });

  it("reads the first command a host sentence names", () => {
    expect(commandIn("run `a b` then `c`")).toBe("a b");
    expect(commandIn("no command")).toBeUndefined();
    expect(commandIn(undefined)).toBeUndefined();
  });
});
