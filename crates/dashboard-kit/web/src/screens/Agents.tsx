import { useState } from "react";
import type { AgentHold, AgentInventory, AgentSubject, IdentityConfidence } from "../api/v1";
import { AskAgent, CommandCopy, SkillLine, type AgentAsk } from "../components/AskAgent";
import { joinClasses } from "../components/cardGrid";
import { StatusBadge } from "../components/StatusBadge";
import { TruncatedId } from "../components/TruncatedId";
import { EYEBROW_CYAN_WIDE, LEAD, NOTE } from "../components/classes";

// ─────────────────────────── guardrail liveness ──────────────────────────────
//
// Port of the producer's intent-vs-live rule (guardrail_liveness in the paid
// agent, and the shared-bundle downgrade that fixed the sixteen-days-of-zero
// "Already configured" card): a positive, present-tense mode may only be shown
// when a dated observation inside the budget backs it. A policy row is intent,
// not a running guardrail, and the absence of evidence is never promoted into
// the presence of one.

/** A dated observation older than this cannot be called "live". */
export const LIVE_OBSERVATION_MAX_AGE_SECS = 24 * 60 * 60;

export type GuardrailObservation = "observed" | "not_observed_recently" | "never_observed" | "unknown";

function parseTime(value: string | null | undefined): number | null {
  if (!value) return null;
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? null : parsed;
}

export function guardrailObservation(subject: AgentSubject, nowMs: number): GuardrailObservation {
  const observed = parseTime(subject.guardrail_last_observed_at);
  if (observed !== null) {
    const age = Math.floor((nowMs - observed) / 1000);
    // Closed at zero: a future-dated observation (clock skew, a writer we do
    // not control) is not evidence of anything.
    return age >= 0 && age <= LIVE_OBSERVATION_MAX_AGE_SECS ? "observed" : "not_observed_recently";
  }
  const activity = subject.guardrail_recorded_activity;
  if (activity === 0) return "never_observed";
  if (typeof activity === "number") return "not_observed_recently";
  return "unknown";
}

/** Coarse age in words; the point is the order of magnitude, not precision. */
export function humanAge(seconds: number): string {
  const secs = Math.max(0, seconds);
  if (secs < 90) return "less than a minute";
  if (secs < 5_400) return `${Math.floor(secs / 60)}m`;
  if (secs < 172_800) return `${Math.floor(secs / 3_600)}h`;
  return `${Math.floor(secs / 86_400)}d`;
}

function modeVerb(mode: string | null | undefined): string {
  switch ((mode ?? "").toLowerCase()) {
    case "block":
    case "enforce":
      return "Blocking risky actions";
    case "warn":
    case "monitor":
    case "observe":
      return "Screening actions";
    default:
      return "Guardrail active";
  }
}

function configuredClause(subject: AgentSubject, nowMs: number): string {
  const configured = parseTime(subject.guardrail_configured_at);
  if (configured === null) return "Configured";
  const age = Math.floor((nowMs - configured) / 1000);
  return age >= 0 ? `Configured ${humanAge(age)} ago` : "Configured";
}

/**
 * The ONE status line per card, and the only place a present-tense mode word
 * may appear. Positive wording requires observation "observed"; every other
 * state leads with "Configured", never with the mode's verb.
 */
export const NO_GUARDRAIL = "No guardrail recorded for this agent";

/**
 * Where a host layer says what it PROVED about the agent's running instance
 * (its trust, read by the host), in the row's head beside the kit's badge.
 * The kit's badge is what the agent's own record says ("Declared only"): one
 * card read "Declared only" above a live "Host verified" instance. When a
 * layer fills this slot, the kit's badge yields to it (`IDENTITY_YIELD_STYLE`):
 * the host's proof is the stronger reading, and two answers to one question
 * on one row was the defect.
 */
export const AGENT_IDENTITY_SLOT = "data-agent-identity-slot";

/** PURE. The rule that hides the kit's own identity badge on a row whose identity slot a host layer filled. */
export const IDENTITY_YIELD_STYLE = `[data-agent-head]:has([${AGENT_IDENTITY_SLOT}]:not(:empty)) [data-kit-identity]{display:none}`;

/**
 * PURE. The row's status line. A held or stopped agent reads the host's own
 * sentence, never green: a guardrail last seen before a person's stop must
 * not make a stopped agent look like it runs. Otherwise the guardrail line.
 */
export function agentStatusLine(subject: AgentSubject, nowMs: number): { text: string; observed: boolean } {
  if (subject.hold) return { text: subject.hold.words, observed: false };
  return guardrailStatusLine(subject, nowMs);
}

/** The chip a held or stopped agent shows in its head, beside its identity, never hidden by it. */
export function holdBadge(hold: AgentHold): { status: string; label: string; title: string } {
  if (hold.state === "held") {
    return { status: "held", label: "Held by a person", title: `A person's stop holds ${hold.unit}: it cannot start again until a person resumes it.` };
  }
  return { status: "stopped", label: "Not running", title: `Nothing of ${hold.unit} runs on this host now. InnerWarden did not stop it.` };
}

export function guardrailStatusLine(subject: AgentSubject, nowMs: number): { text: string; observed: boolean } {
  if (!subject.guardrail_mode && subject.guardrail_configured_at == null && subject.guardrail_recorded_activity == null && subject.guardrail_last_observed_at == null) {
    return { text: NO_GUARDRAIL, observed: false };
  }
  const observation = guardrailObservation(subject, nowMs);
  const observedAt = parseTime(subject.guardrail_last_observed_at);
  switch (observation) {
    case "observed": {
      const age = humanAge(Math.floor((nowMs - (observedAt ?? nowMs)) / 1000));
      return { text: `${modeVerb(subject.guardrail_mode)}, last seen ${age} ago`, observed: true };
    }
    case "not_observed_recently": {
      if (observedAt !== null) {
        const age = Math.floor((nowMs - observedAt) / 1000);
        if (age >= 0) return { text: `${configuredClause(subject, nowMs)}, last seen ${humanAge(age)} ago`, observed: false };
      }
      return { text: `${configuredClause(subject, nowMs)}, activity recorded at an unknown time`, observed: false };
    }
    case "never_observed":
      return { text: `${configuredClause(subject, nowMs)}, never observed`, observed: false };
    default:
      return { text: `${configuredClause(subject, nowMs)}, no activity evidence`, observed: false };
  }
}

// ────────────────────────────── identity ─────────────────────────────────────

/** Card identity: the human product name leads; the registry id is the fallback. */
export function agentDisplay(agent: Pick<AgentSubject, "agent_id" | "product" | "provider" | "agent_class">): {
  heading: string;
  headingIsId: boolean;
  subtitle: string;
} {
  const product = agent.product?.trim();
  const provider = agent.provider?.trim();
  // An "unknown" class row would render a lone "Unknown" subtitle: a datum that
  // carries nothing. Rows render only when they carry data.
  const classLabel = agent.agent_class === "unknown" ? undefined : humanize(agent.agent_class);
  const parts = [provider, classLabel].filter((part): part is string => Boolean(part));
  return {
    heading: product && product.length > 0 ? product : agent.agent_id,
    headingIsId: !(product && product.length > 0),
    subtitle: parts.join(" · "),
  };
}

export const IDENTITY_TOOLTIP =
  "This identity is not host verified. Renaming, wrapping, self-registration or a familiar vendor label does not establish trust or protection.";

export function identityTooltip(confidence: IdentityConfidence): string | undefined {
  return confidence === "host_verified" ? undefined : IDENTITY_TOOLTIP;
}

// ─────────────────────────────── footnote ────────────────────────────────────

/**
 * The discovery-bounded truth, kept as a quiet footnote instead of a warning.
 * The old amber role="status" banner rendered on every load forever (the
 * producer always bounds discovery), which taught operators that amber means
 * nothing. The fact stays; the alarm does not.
 */
export function discoveryFootnote(limited: boolean): { kind: "footnote"; text: string } | null {
  if (!limited) return null;
  return {
    kind: "footnote",
    text: "Showing agents recorded by the local registry. An agent not listed here may still be running.",
  };
}

export const EMPTY_STATE = {
  title: "No agents connected yet.",
  action: "Run innerwarden agents connect to put a guardrail on an agent.",
  command: "innerwarden agents connect",
} as const;

// ─────────────────────────────── order ───────────────────────────────────────
//
// One list, one row per agent, so ten agents read as ten lines and not as ten
// tall cards. The agents a person has to do something for come first: no
// guardrail at all, then one configured and not seen working, then the ones
// seen working. Within each, by name, so the order does not move between
// reads.

const ORDER: Record<GuardrailObservation | "none", number> = { none: 0, never_observed: 1, unknown: 2, not_observed_recently: 3, observed: 4 };

export function agentStanding(subject: AgentSubject, nowMs: number): GuardrailObservation | "none" {
  return guardrailStatusLine(subject, nowMs).text === NO_GUARDRAIL ? "none" : guardrailObservation(subject, nowMs);
}

/** PURE. The list's order: the ones to act on first, then by name. */
export function orderAgents(subjects: readonly AgentSubject[], nowMs: number): AgentSubject[] {
  const name = (subject: AgentSubject) => agentDisplay(subject).heading.toLowerCase();
  return [...subjects].sort((a, b) => ORDER[agentStanding(a, nowMs)] - ORDER[agentStanding(b, nowMs)] || name(a).localeCompare(name(b)));
}

/** PURE. The sentence over the list: how many, and how many seen working. */
export function agentsSummary(subjects: readonly AgentSubject[], nowMs: number): string {
  const total = subjects.length;
  const seen = subjects.filter((subject) => agentStanding(subject, nowMs) === "observed").length;
  const none = subjects.filter((subject) => agentStanding(subject, nowMs) === "none").length;
  const parts = [`${seen} seen working in the last day`];
  if (none > 0) parts.push(`${none} with no guardrail recorded`);
  const rest = total - seen - none;
  if (rest > 0) parts.push(`${rest} configured, not seen working`);
  return `${total} ${total === 1 ? "agent" : "agents"}: ${parts.join(", ")}.`;
}

/** The agent the address opens (`?agent=`), when it names one on the list. */
export function openFromAddress(subjects: readonly AgentSubject[], search = typeof window === "undefined" ? "" : window.location.search): string | null {
  const wanted = new URLSearchParams(search).get("agent");
  if (subjects.length === 1) return subjects[0].agent_id;
  return subjects.some((subject) => subject.agent_id === wanted) ? wanted : null;
}

function writeAddress(agentId: string | null) {
  if (typeof window === "undefined") return;
  const url = new URL(window.location.href);
  if (agentId === null) url.searchParams.delete("agent");
  else url.searchParams.set("agent", agentId);
  window.history.replaceState(window.history.state, "", url.toString());
}

// ─────────────────────────────── screen ──────────────────────────────────────

export const CONNECT_ASK: AgentAsk = {
  task: "Connect the AI agents on this machine to InnerWarden, then prove that each one is screened.",
  command: EMPTY_STATE.command,
};

/** How to connect one more agent: the command, the same step asked of the agent, and where it learns how. */
function ConnectPanel({ first }: { first: boolean }) {
  return (
    <section data-agents-connect="" aria-labelledby="agents-connect-title" className="rounded-2xl border border-slate-200 bg-white p-5">
      <h2 id="agents-connect-title" className="text-sm font-semibold text-slate-950">{first ? EMPTY_STATE.title : "Connect another agent"}</h2>
      <p className="mt-1 text-sm leading-6 text-slate-600">
        Run this on the machine the agent works on. It finds the agents there and puts InnerWarden in front of each one. Or ask the agent to do it for you.
      </p>
      <CommandCopy command={EMPTY_STATE.command} />
      <AskAgent ask={CONNECT_ASK} className="mt-3" />
      <SkillLine className="mt-3" />
    </section>
  );
}

export function Agents({ inventory, stale = false, nowMs }: { inventory: AgentInventory; stale?: boolean; nowMs?: number }) {
  const now = nowMs ?? Date.now();
  const footnote = discoveryFootnote(inventory.discovery_limited);
  const ordered = orderAgents(inventory.subjects, now);
  const [open, setOpen] = useState<string | null>(() => openFromAddress(inventory.subjects));
  const toggle = (agentId: string) => {
    const next = open === agentId ? null : agentId;
    setOpen(next);
    if (inventory.subjects.length > 1) writeAddress(next);
  };
  return (
    <div data-tour="agents" className="space-y-6">
      <style>{IDENTITY_YIELD_STYLE}</style>
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className={EYEBROW_CYAN_WIDE}>Agents</p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight text-slate-950">Your AI agents</h1>
          <p className={LEAD}>
            Each AI agent on this machine, whether InnerWarden is in front of it, and whether that was seen working. Open one for what it ran and what you can change.
          </p>
        </div>
        {/* Said only when the list may be wrong: the route answering is no news. */}
        {stale || inventory.availability !== "available" ? <StatusBadge status={stale ? "stale" : inventory.availability} /> : null}
      </div>

      {inventory.subjects.length > 0 ? (
        <section aria-labelledby="agents-list-title" className="space-y-2">
          <h2 id="agents-list-title" data-agents-summary="" className="text-sm font-medium text-slate-700">{agentsSummary(inventory.subjects, now)}</h2>
          <div data-agents-list="" className="divide-y divide-slate-200 overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-sm">
            {ordered.map((agent) => (
              <AgentCard key={agent.agent_id} agent={agent} stale={stale} nowMs={now} open={open === agent.agent_id} onToggle={() => toggle(agent.agent_id)} single={inventory.subjects.length === 1} />
            ))}
          </div>
        </section>
      ) : null}

      <ConnectPanel first={inventory.subjects.length === 0} />

      {footnote ? <p className={NOTE}>{footnote.text}</p> : null}
    </div>
  );
}

/** What the agent is asked about one agent: the row's own facts, never more. */
export function agentAsk(agent: AgentSubject, nowMs: number): AgentAsk {
  const display = agentDisplay(agent);
  return {
    task: `Explain what InnerWarden shows for my AI agent ${display.heading}, and tell me whether anything needs doing.`,
    context: [`The dashboard says: ${agentStatusLine(agent, nowMs).text.replace(/\.$/, "")}.`],
  };
}

function AgentCard({ agent, stale, nowMs, open, onToggle, single }: { agent: AgentSubject; stale: boolean; nowMs: number; open: boolean; onToggle: () => void; single: boolean }) {
  const display = agentDisplay(agent);
  const status = agentStatusLine(agent, nowMs);
  const hold = agent.hold ? holdBadge(agent.hold) : undefined;
  const resume = agent.hold?.resume_step;
  const tooltip = identityTooltip(agent.identity_confidence);
  const bodyId = `agent-body-${agent.agent_id}`;
  const detailRows: Array<[string, string | null]> = [
    ["Principal", agent.principal],
    ["Runtime", agent.runtime],
    ["Model", agent.model],
  ];
  const presentRows = detailRows.filter((row): row is [string, string] => row[1] !== null && row[1] !== undefined);
  const name = display.headingIsId ? <TruncatedId value={display.heading} labelClassName="text-slate-950 text-base" /> : display.heading;
  return (
    // Every child but the head is the agent's detail, the host's layers'
    // slots included, so a closed row hides all of it with one rule.
    <article data-agent-row={agent.agent_id} data-open={open ? "true" : "false"} className={joinClasses("min-w-0 px-4 sm:px-5", open ? "pb-5" : "[&>:not([data-agent-head])]:hidden")}>
      {/* Columns line up from lg: name, status, the host's chip, identity, the arrow. */}
      <div data-agent-head="" className="relative grid min-w-0 grid-cols-[minmax(0,1fr)_auto] items-center gap-x-4 gap-y-1 py-3.5 lg:grid-cols-[minmax(0,13rem)_minmax(0,1fr)_auto_auto_1rem]">
        <div className="min-w-0">
          <h2 className="[overflow-wrap:anywhere] text-base font-semibold text-slate-950">
            {single ? (
              name
            ) : (
              <button type="button" aria-expanded={open} aria-controls={bodyId} onClick={onToggle} className="text-left after:absolute after:inset-0 after:content-[''] focus:outline-none focus-visible:underline">
                {name}
              </button>
            )}
          </h2>
          {display.subtitle ? <p className="text-xs font-medium text-slate-500">{display.subtitle}</p> : null}
        </div>
        <p data-agent-status="" className={`col-span-2 min-w-0 text-sm font-medium lg:col-span-1 ${status.observed ? "text-emerald-800" : "text-slate-700"}`}>{status.text}</p>
        {/* Under the status on a phone, their own columns from lg. */}
        <div className="col-span-2 flex flex-wrap items-center gap-2 empty:hidden lg:contents">
          <span data-agent-head-slot={agent.agent_id} className="relative z-10 inline-flex lg:justify-self-end" />
          {/* One grid column: the host's proven identity when a layer draws
              it, else the agent's own record. */}
          <span className="relative z-10 inline-flex shrink-0 items-center gap-2 lg:justify-self-end">
            {hold ? (
              <span data-agent-hold={hold.status} title={hold.title} className="inline-flex">
                <StatusBadge status={hold.status} label={hold.label} />
              </span>
            ) : null}
            <span {...{ [AGENT_IDENTITY_SLOT]: agent.agent_id }} className="inline-flex empty:hidden" />
            <span data-kit-identity="" title={tooltip} className="inline-flex">
              <StatusBadge status={stale ? "stale" : agent.identity_confidence} />
            </span>
          </span>
        </div>
        {single ? (
          <span className="hidden lg:block" />
        ) : (
          <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth={1.8} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" className={`col-start-2 row-start-1 h-4 w-4 shrink-0 justify-self-end text-slate-500 transition-transform lg:col-start-auto lg:row-start-auto ${open ? "rotate-180" : ""}`}>
            <path d="M4 6l4 4 4-4" />
          </svg>
        )}
      </div>

      <div id={bodyId} data-agent-body="" className="border-t border-slate-100 pt-4">
        {presentRows.length > 0 ? (
          <dl className="mb-3 grid gap-3 sm:grid-cols-3">
            {presentRows.map(([label, value]) => (
              <div key={label}>
                <dt className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">{label}</dt>
                <dd className="mt-1 [overflow-wrap:anywhere] text-sm font-medium text-slate-900">{value}</dd>
              </div>
            ))}
          </dl>
        ) : null}
        {resume ? (
          // The way back from a person's stop is the person's own step: a
          // command to copy, never something to ask an agent to run.
          <div data-agent-resume="" className="mb-3">
            <p className="text-sm font-semibold text-slate-900">{resume.label}</p>
            <p className="text-sm text-slate-700">{resume.line}</p>
            <CommandCopy command={resume.command} className="mt-1.5" />
          </div>
        ) : null}
        <AskAgent ask={agentAsk(agent, nowMs)} label="Ask your AI agent about it" />
      </div>
    </article>
  );
}

function humanize(value: string): string {
  const text = value.replace(/[._-]+/g, " ").replace(/\s+/g, " ").trim();
  return text ? text.charAt(0).toUpperCase() + text.slice(1) : "";
}
