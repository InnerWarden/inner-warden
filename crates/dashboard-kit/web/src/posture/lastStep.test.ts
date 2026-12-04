import { describe, expect, it } from "vitest";
import type { ProtectionLayer } from "../api/v1";
import { commandIn, lastStep } from "./lastStep";

type Stage = ProtectionLayer["convergence"]["configured"];
const stage = (state: Stage["state"], reason_code: string | null = null): Stage => ({ state, evidence: [], reason_code }) as Stage;
function layer(stages: [Stage["state"], Stage["state"], Stage["state"], Stage["state"], Stage["state"]], reasons: Partial<Record<"enforcing" | "verified_effective", string>> = {}, disposition_reason?: string): Pick<ProtectionLayer, "convergence" | "disposition_reason" | "known_gaps"> {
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
    expect(step.missing).toBe("Enforcing");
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

  it("never guesses a stage the host did not explain", () => {
    expect(lastStep(layer(["yes", "yes", "unknown", "unknown", "unknown"])).owner).toBe("unknown");
  });

  it("reads the first command a host sentence names", () => {
    expect(commandIn("run `a b` then `c`")).toBe("a b");
    expect(commandIn("no command")).toBeUndefined();
    expect(commandIn(undefined)).toBeUndefined();
  });
});
