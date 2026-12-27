import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it } from "vitest";

import type { CapabilityStatus, DashboardBootstrap, DashboardPosture, EvidenceRef, PostureVerdict, ProtectionLayer, ScopeRef } from "../api/v1";
import { parseDashboardPosture, postureVerdictOf } from "../api/validate";
import { yoursLine } from "../components/LastStepPanel";
import { setPlanOf } from "../plan-of";
import { partStatus, Posture, verdictWords } from "./Posture";

afterEach(() => setPlanOf("pro"));

const watching = {
  id: "dns",
  capability_ids: ["dns_guard"],
  convergence: { configured: { state: "yes" }, loaded: { state: "yes" }, running: { state: "yes" }, enforcing: { state: "not_applicable", reason_code: "control_not_in_enforce" }, verified_effective: { state: "not_applicable" } },
  disposition_reason: "DNS Guard is watching. When you are ready for it to block, run `innerwarden-config-sign dns-guard arm`.",
  known_gaps: [],
} as unknown as ProtectionLayer;

/** The host's verdict on the wire, consistent unless a test breaks it. */
const wire = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
  total: 5,
  protecting: 0,
  containing_unproven: 3,
  working: 2,
  not_enabled: 0,
  cannot_verify: 0,
  needs_operator: 0,
  on: 5,
  waiting: 1,
  softened: ["exec_gate", "secret_read", "dns"],
  sentence: "3 containing but not proven, 2 working. 1 step is yours.",
  calm: false,
  ...over,
});

const verdict = (over: Record<string, unknown> = {}): PostureVerdict => {
  const read = postureVerdictOf(wire(over)).verdict;
  if (read === undefined) throw new Error("fixture verdict dropped");
  return read;
};

/**
 * On one render the same five guards got four verdicts: the ring "5 of 5
 * working", the headline "3 containing but not proven, 2 working", a card
 * "Nothing needs you" and a panel "1 step is yours".
 *
 * FAILS ON REVERT: without the reader the verdict never reaches the page;
 * without the readers of it each part counts the layers its own way again.
 */
describe("the kit reads the host's one verdict, or none", () => {
  it("keeps a verdict whose parts add up", () => {
    expect(postureVerdictOf(wire()).verdict?.on).toBe(5);
  });

  it("drops it whole when it contradicts itself, and is absent when not sent", () => {
    const broken = [
      { total: 6 },
      { on: 2 },
      { waiting: 6 },
      { softened: ["exec_gate"] },
      { softened: ["Exec Gate", "b", "c"] },
      { working: -1, total: 2 },
      { working: 1.5 },
      { sentence: "  " },
      { sentence: "x".repeat(301) },
      { sentence: "All good​. 1 step is yours." },
      { calm: true },
      { calm: true, waiting: 0, sentence: "5 on." },
      { calm: false, waiting: 0, sentence: "5 on. Nothing needs you." },
      { calm: true, waiting: 0, needs_operator: 1, containing_unproven: 2, softened: ["a", "b"], sentence: "Nothing needs you." },
    ];
    for (const over of broken) expect(postureVerdictOf(wire(over)), JSON.stringify(over)).toEqual({});
    expect(postureVerdictOf(undefined)).toEqual({});
    expect(postureVerdictOf(null)).toEqual({});
  });

  it("carries the verdict through the posture reader, and drops only it when it is bad", () => {
    const body = { schema_version: "innerwarden.dashboard.v1", generated_at: "2026-07-18T12:00:01Z", layers: [], gaps: [] };
    expect(parseDashboardPosture({ ...body, verdict: wire() }).verdict?.sentence).toBe("3 containing but not proven, 2 working. 1 step is yours.");
    const bad = parseDashboardPosture({ ...body, verdict: wire({ total: 9 }) });
    expect(bad.verdict).toBeUndefined();
    expect(bad.generated_at).toBe("2026-07-18T12:00:01Z");
  });

  it("calls the guards calm only when the host said so", () => {
    const calm = verdict({ waiting: 0, sentence: "3 containing but not proven, 2 working. Nothing needs you.", calm: true });
    expect(verdictWords(calm)).toEqual({ words: "Nothing needs you" });
    expect(verdictWords(verdict())).toEqual({ words: "1 step is yours, when ready" });
    expect(verdictWords(verdict({ waiting: 2, needs_operator: 2, containing_unproven: 1, softened: ["a"], working: 2, on: 3 }))).toEqual({ words: "2 need you", attention: true });
    // Not calm and nothing waiting (a control that cannot be verified): no
    // calm words, and the lit count is never called working.
    expect(verdictWords(verdict({ waiting: 0, cannot_verify: 1, working: 1, on: 4, sentence: "1 cannot be verified." }))).toEqual({ words: "4 of 5 on" });
  });
});

describe("the ring, the Host guards card and the panel say the host's verdict", () => {
  it("gives the Host guards card the verdict's line, not its own count", () => {
    // The layer carries a step that is the reader's: the page's own count
    // says so, and the host's calm verdict wins over it.
    expect(partStatus("pro", [], true, [watching], undefined).guards).toEqual({ words: "1 step is yours, when ready" });
    const calm = verdict({ waiting: 0, sentence: "3 containing but not proven, 2 working. Nothing needs you.", calm: true });
    expect(partStatus("pro", [], true, [watching], undefined, calm).guards).toEqual({ words: "Nothing needs you" });
  });

  it("says the panel's line from the verdict, and calm only when the host said so", () => {
    expect(yoursLine(0, verdict())).toBe("1 step is yours.");
    expect(yoursLine(3, verdict({ waiting: 0, sentence: "3 containing but not proven, 2 working. Nothing needs you.", calm: true }))).toBe("Nothing waits on you here.");
    expect(yoursLine(0, verdict({ waiting: 0, cannot_verify: 1, working: 1, on: 4, sentence: "1 cannot be verified." }))).toBeUndefined();
    // No verdict: the page's own count, as before.
    expect(yoursLine(0)).toBe("Nothing waits on you here.");
    expect(yoursLine(2)).toBe("2 steps are yours.");
  });

  it("lights the ring with the host's count, said as on, never working", () => {
    const one = verdict({ total: 1, protecting: 1, containing_unproven: 0, softened: [], working: 0, on: 1, waiting: 0, sentence: "1 protecting. Nothing needs you.", calm: true });
    const posture: DashboardPosture = { schema_version: "innerwarden.dashboard.v1", generated_at: GENERATED, layers: [layer()], gaps: [], summary: one.sentence, verdict: one };
    const html = renderToStaticMarkup(<Posture bootstrap={fullBootstrap} posture={posture} current evaluatedAt={GENERATED} />);
    expect(html).toContain("1 of 1 host controls on");
    expect(html).toContain("of 1 on</span>");
    expect(html).not.toContain("host controls working");
    const without = renderToStaticMarkup(<Posture bootstrap={fullBootstrap} posture={{ ...posture, verdict: undefined }} current evaluatedAt={GENERATED} />);
    expect(without).toContain("1 of 1 host controls on");
    expect(without).not.toContain("host controls working");
  });
});

/**
 * A host that sends no verdict (Community, or a paid host older than the
 * verdict) whose assurance veto softened three proven controls: the page said
 * "5 of 5 working" in the ring beside "5 host controls: 3 containing but not
 * proven, 2 working" in the headline, two counts of the same five controls.
 *
 * FAILS ON REVERT: with the ring's fallback word back to "working" the ring
 * reads "5 of 5 host controls working".
 */
describe("without a verdict the ring and the headline count the same controls", () => {
  const proven = (id: string): ProtectionLayer => ({ ...layer(), id, label: id });
  const working = (id: string, capabilityId: string): ProtectionLayer => ({
    ...layer(),
    id,
    label: id,
    capability_ids: [capabilityId],
    claim_state: "not_covered",
    disposition: "working_as_configured",
    covered_action_classes: [],
    convergence: {
      ...converged(),
      enforcing: { state: "not_applicable", evidence: [{ ...evidence }], reason_code: "visibility_capability" },
      verified_effective: { state: "not_applicable", evidence: [{ ...evidence }], reason_code: "visibility_capability" },
    },
  });
  // No matrix pinned: the veto cannot vouch for a proof, so every proven
  // control is softened to "Containing, not proven".
  const unpinned: DashboardBootstrap = { ...fullBootstrap, assurance_matrix: null };
  const posture: DashboardPosture = {
    schema_version: "innerwarden.dashboard.v1",
    generated_at: GENERATED,
    layers: [proven("gate-a"), proven("gate-b"), proven("gate-c"), working("watch-a", "host_visibility"), working("watch-b", "host_visibility")],
    gaps: [],
    summary: "3 protecting, 2 working.",
  };
  const html = renderToStaticMarkup(<Posture bootstrap={unpinned} posture={posture} current evaluatedAt={GENERATED} />);
  const ring = /role="img" aria-label="(\d+) of (\d+) host controls ([a-z ]+)"/.exec(html);
  const headline = /<h3 id="posture-verdict-title"[^>]*>([^<]*)<\/h3>/.exec(html)?.[1];

  it("is the case this pins: three softened, two plainly working", () => {
    expect(headline).toBe("5 host controls: 3 containing but not proven, 2 working. Nothing needs you.");
    expect(ring).not.toBeNull();
  });

  it("lights the five the headline names and never calls them working", () => {
    const [, lit, total, word] = ring ?? [];
    expect(`${lit} of ${total} ${word}`).toBe("5 of 5 on");
    // The headline's own parts add up to what the ring lights.
    const parts = [...(headline ?? "").matchAll(/(\d+) (?:protecting|containing but not proven|working)/g)].map((match) => Number(match[1]));
    expect(parts.reduce((sum, count) => sum + count, 0)).toBe(Number(lit));
    expect(html).not.toContain("host controls working");
    expect(html).not.toContain("of 5 working</span>");
    expect(html).toContain("of 5 on</span>");
  });
});

// The full host fixture of `Posture.hold.render.test.tsx`: one proven control.
const matrix = {
  id: "innerwarden.assurance-matrix",
  version: "AM-090-v1",
  canonicalization: "YAML-TO-RFC8785-JCS" as const,
  digest: `sha256:${"a".repeat(64)}`,
};

const OBSERVED = "2026-07-18T12:00:00Z";
const GENERATED = "2026-07-18T12:00:01Z";

const evidence: EvidenceRef = {
  id: "ev-1",
  kind: "runtime_verification",
  source: { id: "kernel_state", kind: "kernel_state", authority: "canonical", version: "1", completeness: "complete", limitations: [] },
  observed_at: OBSERVED,
  integrity: "verified",
  redaction: [],
  freshness: { observed_at: OBSERVED, budget_seconds: 30, state: "fresh", age_seconds: 1 },
};

const scope: ScopeRef = { id: "host-1", kind: "host", display_name: "pilot host", verification: "host_verified", evidence: [{ ...evidence }] };

const stage = () => ({ state: "yes" as const, evidence: [{ ...evidence }], reason_code: null });
const converged = () => ({ configured: stage(), loaded: stage(), running: stage(), enforcing: stage(), verified_effective: stage() });
const freshness = () => ({ observed_at: OBSERVED, budget_seconds: 30, state: "fresh" as const, age_seconds: 1 });

function capability(): CapabilityStatus {
  return {
    id: "kernel_execution_control",
    tier: "enterprise_core",
    availability: "available",
    entitlement: "valid",
    support: "supported",
    desired_mode: "enforce",
    effective_mode: "enforce",
    convergence: converged(),
    rollout_state: "enforcing",
    health: "healthy",
    scope: [{ ...scope }],
    covered_action_classes: ["process_execution"],
    bypass_classes: [],
    known_uncovered_paths: [],
    freshness: freshness(),
    last_evidence: { ...evidence },
    sources: [],
    claims: [{
      id: "claim-1", statement: "covered executions are blocked", semantic_key: null, status: "verified",
      versions: [{ ...matrix }],
      population: "host-1", environment: "linux",
      observed_at: OBSERVED, reviewed_at: OBSERVED, expires_at: "2026-07-18T13:00:00Z",
      scope: [{ ...scope }], action_classes: ["process_execution"],
      evidence: [{ ...evidence }], limitations: [],
    }],
    reason_code: null,
    summary: "fresh verified enforcement",
  };
}

const fullBootstrap: DashboardBootstrap = {
  schema_version: "innerwarden.dashboard.v1",
  generated_at: GENERATED,
  edition: "enterprise",
  product_version: "0.16.4",
  community_contract: { id: "CJC-090", version: "CJC-090-v1", canonicalization: "RAW-UTF8-BYTES-SHA256", digest: `sha256:${"d".repeat(64)}` },
  assurance_matrix: matrix,
  authorization_matrix: null,
  platform: { os: "linux", architecture: "x86_64", enterprise_candidate: true, reason_code: null },
  session: { authenticated: true, actor_id: "operator", role: "security_operator", scopes: [] },
  capabilities: [capability()],
  highest_priority_gap: null,
  privacy: { storage: [], redactions: [], egress: [] },
};

function layer(): ProtectionLayer {
  return {
    id: "independent_host_execution",
    label: "Independent host execution",
    capability_ids: ["kernel_execution_control"],
    claim_state: "active",
    disposition: "proven",
    effective_mode: "enforce",
    desired_mode: "enforce",
    effective_scope: [{ ...scope }],
    covered_action_classes: ["process_execution"],
    known_gaps: [],
    freshness: freshness(),
    convergence: converged(),
    evidence: [{ ...evidence }],
  };
}

