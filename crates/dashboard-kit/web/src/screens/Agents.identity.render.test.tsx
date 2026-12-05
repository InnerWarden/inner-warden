import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import type { AgentInventory, AgentSubject } from "../api/v1";
import { AGENT_IDENTITY_SLOT, Agents, IDENTITY_YIELD_STYLE } from "./Agents";

const NOW = Date.UTC(2026, 7, 7, 12, 0, 0);
const subject: AgentSubject = {
  agent_id: "agent-3f2a9c1d5e8b",
  principal: null,
  product: "OpenClaw",
  provider: "openclaw",
  agent_class: "coding",
  runtime: null,
  model: null,
  identity_confidence: "declared",
  identity_evidence: [],
  sessions: [],
  capabilities: [],
  guardrail_mode: "warn",
  guardrail_configured_at: new Date(NOW - 86_400_000).toISOString(),
  guardrail_recorded_activity: 0,
  guardrail_last_observed_at: null,
} as AgentSubject;

/**
 * One card read "Declared only" (the agent's own record) above a live "Host
 * verified" instance: two answers to one question on one row.
 *
 * FAILS ON REVERT: without the slot and the rule a host layer has nowhere to
 * say what it proved, and the kit's badge stays beside it.
 */
describe("the row's identity: the host's proof, when it has one, over the agent's own record", () => {
  it("gives each row a slot for the host's proven identity, beside the kit's badge", () => {
    const html = renderToStaticMarkup(<Agents inventory={{ schema_version: "innerwarden.dashboard.v1", generated_at: new Date(NOW).toISOString(), availability: "available", discovery_limited: false, subjects: [subject] } as unknown as AgentInventory} nowMs={NOW} />);
    expect(html).toContain(`${AGENT_IDENTITY_SLOT}="agent-3f2a9c1d5e8b"`);
    expect(html).toContain("data-kit-identity");
    expect(html).toContain("Declared only");
    expect(html).toContain(IDENTITY_YIELD_STYLE);
  });

  it("hides the kit's badge only on a row whose slot a layer filled", () => {
    expect(IDENTITY_YIELD_STYLE).toBe("[data-agent-head]:has([data-agent-identity-slot]:not(:empty)) [data-kit-identity]{display:none}");
  });
});
