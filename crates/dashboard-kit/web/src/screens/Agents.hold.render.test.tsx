import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import { DASHBOARD_SCHEMA_VERSION, type AgentInventory } from "../api/v1";
import { parseAgentInventory } from "../api/validate";
import { agentAsk, agentStatusLine, Agents } from "./Agents";

const HELD_LINE = "Not running: held by a person's stop";
const STOPPED_LINE = "Not running: its service is stopped";

const NOW = Date.UTC(2026, 11, 4, 15, 0, 0);
// The host's own step (agent `dashboard/agent_hold.rs`), word for word.
const RESUME = { label: "Resume this agent", command: "sudo innerwarden-ctl agent resume openclaw-gateway.service", line: "Lets it start and run again, as it was before the stop. Only a person can do this; an agent asking is refused." };
const HELD_WORDS = "Stopped by a person and held: OpenClaw is frozen and cannot start again until a person resumes it.";
const STOPPED_WORDS = "Not running: nothing of OpenClaw runs on this host now.";

/** A subject on the wire: guardrail seen two minutes ago, so without the hold its line is green. */
function wireSubject(hold?: unknown): Record<string, unknown> {
  return {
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
    guardrail_mode: "enforce",
    guardrail_configured_at: new Date(NOW - 86_400_000).toISOString(),
    guardrail_recorded_activity: 12,
    guardrail_last_observed_at: new Date(NOW - 120_000).toISOString(),
    ...(hold === undefined ? {} : { hold }),
  };
}

function inventory(hold?: unknown): AgentInventory {
  return parseAgentInventory({ schema_version: DASHBOARD_SCHEMA_VERSION, generated_at: new Date(NOW).toISOString(), availability: "available", discovery_limited: false, subjects: [wireSubject(hold)] });
}

const held = { state: "held", unit: "openclaw-gateway.service", frozen: true, words: HELD_WORDS, resume_step: RESUME };
const stopped = { state: "stopped", unit: "openclaw-gateway.service", frozen: null, words: STOPPED_WORDS };

/**
 * A stopped agent read as running: the row said the guardrail was seen two
 * minutes ago, in green, under a person's stop.
 *
 * FAILS ON REVERT: without the reader the hold never reaches the row; without
 * the row the line stays green and nothing names the stop or the way back.
 */
describe("the kit reads the host's hold", () => {
  it("keeps a held agent with its way back, and a stopped one without", () => {
    expect(inventory(held).subjects[0].hold).toEqual(held);
    expect(inventory(stopped).subjects[0].hold).toEqual(stopped);
  });

  it("reads absence, and null, as not read: no hold", () => {
    expect(inventory().subjects[0].hold).toBeUndefined();
    expect(inventory(null).subjects[0].hold).toBeUndefined();
  });

  it("drops a malformed hold alone, keeping the agent", () => {
    const bad = [
      { ...held, state: "paused" },
      { ...held, unit: "openclaw-gateway" },
      { ...held, unit: "../etc.service" },
      { ...held, frozen: "yes" },
      { ...held, words: "  " },
      { ...held, words: "x".repeat(301) },
      { ...stopped, resume_step: RESUME },
      { ...held, resume_step: { ...RESUME, command: 7 } },
    ];
    for (const hold of bad) {
      const [subject] = inventory(hold).subjects;
      expect(subject.hold, JSON.stringify(hold)).toBeUndefined();
      expect(subject.agent_id).toBe("agent-3f2a9c1d5e8b");
    }
  });
});

/** The text of the row's status line, and its classes. */
function statusOf(html: string): { text: string; classes: string } {
  const match = html.match(/<p data-agent-status="" class="([^"]*)">([^<]*)<\/p>/);
  if (!match) throw new Error("no status line");
  return { classes: match[1], text: match[2].replace(/&#x27;/g, "'") };
}

describe("a held or stopped agent says so on its row", () => {
  it("says not running, never the green guardrail line", () => {
    const [plain] = inventory().subjects;
    expect(agentStatusLine(plain, NOW).observed).toBe(true);
    const [subject] = inventory(held).subjects;
    expect(agentStatusLine(subject, NOW)).toEqual({ text: HELD_LINE, observed: false });
  });

  it("draws the held line in the row head in slate", () => {
    const html = renderToStaticMarkup(<Agents inventory={inventory(held)} nowMs={NOW} />);
    const status = statusOf(html);
    expect(status.text).toBe(HELD_LINE);
    expect(status.classes).toContain("text-slate-700");
    expect(status.classes).not.toContain("emerald");
    // The row read "Blocking risky actions, last seen 2m ago" in green under the stop.
    expect(html).not.toContain("Blocking risky actions");
    expect(html).not.toContain("last seen");
  });

  it("names a stopped agent as not running too", () => {
    const html = renderToStaticMarkup(<Agents inventory={inventory(stopped)} nowMs={NOW} />);
    expect(statusOf(html).text).toBe(STOPPED_LINE);
  });

  it("leaves the host's sentence and the resume to the host layer's hold block, so neither shows twice", () => {
    const html = renderToStaticMarkup(<Agents inventory={inventory(held)} nowMs={NOW} />);
    expect(html).not.toContain(RESUME.command);
    expect(html).not.toContain("data-agent-resume");
    expect(html).not.toContain("data-agent-hold");
  });

  it("tells the agent the host's sentence and never hands it the resume command", () => {
    const [subject] = inventory(held).subjects;
    const ask = agentAsk(subject, NOW);
    const context = (ask.context ?? []).join("\n");
    expect(context).toContain(HELD_LINE);
    expect(context).toContain(HELD_WORDS);
    expect(JSON.stringify(ask)).not.toContain("agent resume");
  });
});
