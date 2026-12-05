import { describe, expect, it } from "vitest";
import type { ProtectionLayer } from "../api/v1";
import type { ProtectionMoreReport } from "../components/ProtectionMore";
import { partStatus, type ControlPill } from "./Posture";

const pill = (disposition: ControlPill["disposition"]): ControlPill =>
  ({ name: "x", mode: "x", scope: "x", freshness: "x", tone: "neutral", verified: false, disposition, softened: false, reason: "x" }) as ControlPill;

type LayerFacts = Pick<ProtectionLayer, "convergence" | "disposition_reason" | "known_gaps">;
const stage = (state: "yes" | "no" | "unknown" | "not_applicable", reason_code?: string) => ({ state, ...(reason_code ? { reason_code } : {}) });

/** A guard at its last step. */
const verified = { convergence: { configured: stage("yes"), loaded: stage("yes"), running: stage("yes"), enforcing: stage("yes"), verified_effective: stage("yes") }, disposition_reason: null, known_gaps: [] } as unknown as LayerFacts;
/** A guard set to watch first, on purpose: the reader's step, with the host's command. */
const watching = {
  convergence: { configured: stage("yes"), loaded: stage("yes"), running: stage("yes"), enforcing: stage("not_applicable", "control_not_in_enforce"), verified_effective: stage("not_applicable") },
  disposition_reason: "When you are ready for it to block, run `innerwarden-config-sign dns-guard arm`.",
  known_gaps: [],
} as unknown as LayerFacts;

const report = (over: Partial<ProtectionMoreReport> = {}): ProtectionMoreReport => ({ rules: [], exceptions: [], notifications: { on: true, channels: ["slack"] }, ...over });

/**
 * The Host controls card says what the ring and the verdict agree on, and
 * only what the screen read: never on Community, never while refreshing.
 *
 * FAILS ON REVERT: print the ring's "N of M working", which the verdict's
 * sentence contradicts, or say all is well while a control needs the reader.
 */
describe("the state on the Host controls card", () => {
  it("says whether a control needs the reader, and nothing the verdict contradicts", () => {
    expect(partStatus("pro", [pill("proven"), pill("working_as_configured")], true, [verified, verified]).guards).toEqual({ words: "Nothing needs you" });
    expect(partStatus("pro", [pill("proven"), pill("needs_operator")], true, [verified, verified]).guards).toEqual({ words: "1 needs you", attention: true });
  });

  /**
   * FAILS ON REVERT: count only the dispositions and the card says "Nothing
   * needs you" over the panel's "1 step is yours", the step found by scrolling.
   */
  it("says a step that is the reader's to take when ready, without calling it a fault", () => {
    const state = partStatus("pro", [pill("proven"), pill("working_as_configured")], true, [verified, watching]).guards;
    expect(state).toEqual({ words: "1 step is yours, when ready" });
    expect(state?.attention).toBeUndefined();
  });

  it("says nothing it did not read", () => {
    expect(partStatus("community", [pill("proven")], true, [verified]).guards).toBeUndefined();
    expect(partStatus("pro", [pill("proven")], false, [verified]).guards).toBeUndefined();
    expect(partStatus("pro", [], true, []).guards).toBeUndefined();
  });
});

/**
 * FAILS ON REVERT: leave the Rules card without a state and a rule that does
 * not load, or nobody told about a waiting case, is found only by opening it.
 */
describe("the state on the Rules and settings card", () => {
  it("names what waits on the person there", () => {
    const broken = report({ notifications: { on: false, channels: [] }, own_rules: [{ id: "a", title: "A", type: "sigma", file: "/x.yml", state: "wont_load" }] });
    expect(partStatus("pro", [], true, [], broken).rules).toEqual({ words: "1 rule does not load, nobody is told", attention: true });
    expect(partStatus("community", [], true, [], report({ notifications: { on: false, channels: [] } })).rules).toEqual({ words: "Nobody is told", attention: true });
  });

  it("is calm when nothing waits, and silent before the report is read", () => {
    expect(partStatus("pro", [], true, [], report()).rules).toEqual({ words: "Nothing needs you" });
    expect(partStatus("pro", [], true, [], undefined).rules).toBeUndefined();
    expect(partStatus("pro", [], true, [], null).rules).toBeUndefined();
  });
});
