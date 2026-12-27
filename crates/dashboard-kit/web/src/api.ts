import { DASHBOARD_FETCH_TIMEOUT_MS, requestDeadline } from "./api/client";
// The shape the thin Rust API (`innerwarden dashboard`) serves. Newer binaries
// add posture and outcome evidence; every addition stays optional so the UI also
// works with the original graph-only contract.
/// The HOST-WIDE posture reported by `guard/meta`. Deliberately unchanged: the
/// screens that render it hold exhaustive `Record<GuardrailMode, ...>` copy
/// tables, and no producer sends a per-agent liveness verdict on this field.
export type GuardrailMode = "not_configured" | "monitor" | "enforce" | "mixed" | "partial" | "unknown";

/// One agent's guardrail mode, which is a strictly wider question than the host
/// posture above.
///
/// `configured_not_observed` is not a sixth kind of "configured". It is what a
/// producer sends when a policy row exists and NOTHING has been seen going
/// through it, and it is deliberately outside the set the card is allowed to
/// render as an assurance.
export type AgentGuardrailMode = GuardrailMode | "configured_not_observed";

/// What the live half says about a guardrail actually running.
export type GuardrailObservation =
  | "observed"
  | "not_observed_recently"
  | "never_observed"
  | "unknown";
export type DecisionOutcome = "allowed" | "blocked" | "would_block" | "screened" | "unknown";
export type DecisionMode = "monitor" | "enforce" | "check" | "unknown";

export type DashboardMeta = {
  version?: string;
  exposed?: boolean;
  edition?: string;
  guardrail?: {
    mode?: GuardrailMode | string;
    guarded_agents?: number;
  };
  /**
   * True when the paid Active Defence host stack is installed on this machine.
   *
   * Optional because the server omits it when false, so an older server and a
   * host without Active Defence are the same bytes. Read it as `?? false`.
   *
   * INSTALLED, never ARMED. The server finds a binary on disk; it runs
   * unprivileged and cannot read kernel state, so nothing downstream may turn
   * this into a claim that something is being enforced.
   */
  active_defence_installed?: boolean;
  /**
   * The host install named by its licence, beside `active_defence_installed`:
   * `pro` where a licence is, `free_tier` where none is, `unknown` where that
   * could not be read. Absent from an older server, which is read as
   * `unknown` (`hostInstallOf`): InnerWarden Pro only on the server's `pro`.
   */
  host_install?: string;
  /**
   * True when the binary on disk has been replaced since this process
   * started: `version` is then this process, not the installation, and
   * `update_note` says what to do. Omitted when nothing is pending.
   */
  update_pending?: boolean;
  /** The server's own sentence for `update_pending`, printed as sent. */
  update_note?: string;
};

export type CategoryCount = { name: string; count: number };
export type DecisionSummary = {
  id?: string;
  session: string;
  command: string;
  recommendation?: string;
  outcome?: DecisionOutcome | string;
  mode_at_decision?: DecisionMode | string;
  recorded_at_ms?: number;
  categories: string[];
  decided_by: string;
  /**
   * The unified case this decision belongs to, when the server serves a Cases
   * screen and this decision has a case there. Optional and additive: the free
   * server does not send it, and a decision the server could not place in a
   * case must render as text, not as a link to nowhere.
   */
  case_id?: string;
  /**
   * The program the KERNEL refused to start while this command ran, when the
   * host holds a kernel record of it (an exec-gate denial in the agent's own
   * unit, at the same time).
   *
   * Without it a command the rules allowed read "Allowed" on this page while
   * the kernel had stopped part of it: `id && sudo -n true` was allowed by
   * the rules, and the kernel refused `/usr/bin/sudo`. Optional: absent means
   * no kernel record, not that the kernel allowed it.
   */
  kernel_stopped?: string;
  /**
   * The agent instance the host's sensor proved for this decision's case, when
   * a paid host with agent identity on could prove one. Two agents of one
   * product are told apart by `instance_id`, never by a name. Absent means no
   * instance was proven, and then the line names no agent: a hook's or a
   * launcher's label is not proof of which agent ran the command.
   */
  agent_instance?: ProvenAgent;
};
/** An agent instance the host's sensor proved (`agent_instance` on the wire). */
export type ProvenAgent = {
  instance_id: string;
  /** The launcher's label the sensor recorded, or null. */
  agent_type: string | null;
  /** The type in words, for display only. */
  agent_name: string;
  trust: "host_verified" | "observed";
};
export type BlockSummary = DecisionSummary;
export type Overview = {
  sessions: number;
  commands: number;
  blocked: number; // Legacy name: this counts deny verdicts, not proven blocks.
  review: number;
  allowed: number;
  top_categories: CategoryCount[];
  recent_blocks: BlockSummary[];
  deny_verdicts?: number;
  review_verdicts?: number;
  allow_verdicts?: number;
  unknown_verdicts?: number;
  actual_blocks?: number;
  would_block?: number;
  screened?: number;
  outcomes_unknown?: number;
  /** Denies whose outcome was not a block. A cross of two partitions, counted
   * by the producer; never derive it from the marginals beside it. */
  denies_without_block?: number;
  recent_decisions?: DecisionSummary[];
  /**
   * What the HOST has waiting, when this build has a host at all.
   *
   * This screen is the agent layer's, and it carried no sign that the host
   * side was holding anything, so an operator reading a healthy agent picture
   * had no way to know. The number existed the whole time, on a paid endpoint
   * this page does not call.
   *
   * Counted per distinct external ADDRESS, not per case, and that difference
   * is the point. Measured on a production host 2026-09-22: 851 incidents that
   * day, 42 of them with no decision or awaiting confirmation, behind EIGHT
   * addresses, among them a rootkit finding and a log-tampering one. Eight is
   * a number somebody can act on; 851 is a wall.
   *
   * ABSENT, never zero, on a build with no host layer: Community has none, and
   * a rendered zero would be this product making a claim about something it
   * cannot see. The screen renders nothing when the field is missing.
   */
  host_attention?: {
    addresses_waiting: number;
    /** What the number counts, in the producer's own words, so a reader can
     * check it without leaving the screen (behind "What these numbers
     * count"). */
    counts: string;
    /**
     * Today's host findings in the waiting queue that the address count
     * leaves out, one per finding: a finding whose latest decision leaves it
     * to a person, a high or critical one nothing has decided on, and a
     * critical one, or one on the threat floor (a kind the product never
     * closes on its own, such as a rootkit or a reverse shell), that no person
     * has answered, when the address count cannot include it (it names no
     * outside address, only an allowlisted one, a cloud provider's or one
     * blocked for another finding, the host reads it as its own traffic, or it
     * is kept for research only). The paid host counts them by the queue's own
     * rule, including a containment the record stands behind, which takes a
     * finding out of the queue and so out of this count.
     *
     * Served because a line reading "Nothing on the host is waiting for you"
     * sat over a queue holding an undecided privilege escalation: it named no
     * address, so the address count read 0 and the way to the queue was
     * hidden.
     *
     * Optional: an older host does not send it, and the line then reads the
     * addresses alone, exactly as before. A value that is not a non-negative
     * whole number is read as not sent.
     */
    findings_waiting_off_the_line?: number;
    /** What `findings_waiting_off_the_line` counts, in the producer's words. */
    findings_waiting_off_the_line_counts?: string;
  };
  /**
   * What waits on a person, by the server's one definition: the cases its
   * Cases filter `status=waiting` lists, counted in `window`, the span that
   * filter is opened with. `today` is how many of them arrived today.
   *
   * When sent, the Overview's waiting line reads this and links to exactly
   * that list, and `host_attention` is not read. Optional: an older host
   * sends none, and the line reads `host_attention` as before. Read through
   * `waitingCount`, never directly.
   */
  waiting?: {
    count: number;
    window: "1h" | "24h" | "7d" | "30d" | "all";
    today?: number;
    /**
     * `false` when the server counted from a capped read of its newest
     * records: the count is then a floor, "At least N" (`readCount.ts`).
     */
    complete?: boolean;
  };
  /**
   * The hero sentence, computed by the host from the SAME counters this
   * payload carries.
   *
   * The screen used to choose its own copy from a table keyed on the guardrail
   * mode, and on a paid host that mode reads `unknown`, which selected a
   * constant asserting the decision counter reads zero. Measured on
   * live.innerwarden.com 2026-08-31: the page displayed "Guardrail decisions
   * not recorded here ... so that counter reads zero" while this very endpoint
   * answered `commands: 8, deny_verdicts: 5, allowed: 3, actual_blocks: 1`.
   *
   * Optional because an older host does not send it; the screen falls back to
   * its table when it is absent, so a mixed fleet keeps working.
   */
  headline?: { label: string; title: string; body: string };
  /**
   * The Overview's three questions, answered by the host: messages to the AI
   * agent (`agent_messages`), what the agent did (`agent_actions`), and
   * attacks on the server (`server_attacks`). One card each; see `lanes.ts`.
   *
   * ABSENT, never empty, on a host that does not answer them (Community,
   * which has no host store, and every paid host older than the field), and
   * the screen then renders exactly as it did before lanes existed: absent is
   * not zero. Each lane is validated on its own (`overviewLaneCards`), and one
   * the screen cannot show honestly is dropped, not completed.
   */
  lanes?: Partial<Record<"agent_messages" | "agent_actions" | "server_attacks", OverviewLaneWire>>;
};

/** One lane as the host sends it. Read through `parseLaneCard`, never directly. */
export type OverviewLaneWire = {
  /** The lane this card is about; the same value as the key it is sent under. */
  lane?: "agent_messages" | "agent_actions" | "server_attacks";
  /** `no_source`: nothing on this host feeds the lane, so it has no number. */
  availability: "available" | "no_source";
  /**
   * The span `count` covers, as the `window` the Cases list takes: `7d` for
   * the two agent lanes, `24h` for the server's.
   */
  window?: "1h" | "24h" | "7d" | "30d" | "all";
  /**
   * What `count_of` names, in that window. NOT a count of the cases the lane
   * lists: the agent's lane counts the COMMANDS it tried, and its Cases lane
   * shows one row per session. Absent when `no_source`: absent is not zero.
   */
  count?: number;
  /** The noun the card prints after `count`. */
  count_of?: "messages" | "commands" | "findings";
  /** The host's own sentence about the lane, or what is not being read yet. */
  sentence: string;
  /**
   * Cases of the lane in the waiting queue, in `window`. `null` for the
   * server's lane, whose sentence carries today's waiting figures.
   */
  waiting?: number | null;
  /** The newest case in the lane, titled as the Cases list titles it. */
  latest?: { title: string; at: string; case_id?: string | null } | null;
  /**
   * How `count` splits by what finally happened, one part per outcome, each
   * thing counted once: a command the guardrail refused and the kernel also
   * stopped is one part, not two. `label` is the host's words for the part,
   * written for its count ("refused before they ran", "stopped by the
   * kernel", "may have run"). The parts must add up to `count` exactly, or
   * the card shows no split at all (`laneBreakdown`). Optional: an older host
   * sends none and the card is as it was.
   */
  breakdown?: { key: string; count: number; label: string }[];
  /**
   * RFC 3339: the host's record starts inside `window`, at this time, so the
   * count covers "since" then. Sent only when it is inside the window.
   */
  since?: string;
  /** `false` when `waiting` was counted from a capped read (a floor). */
  waiting_complete?: boolean;
};
export type Node = { id: string; kind: string; label: string; attrs?: Record<string, string> };
export type Edge = { from: string; to: string; kind: string };
export type Graph = { nodes: Node[]; edges: Edge[] };

/// One agent's guardrail, in two halves that must never be collapsed.
///
/// INTENT is what a policy row records. LIVE is whether anything has been seen
/// going through it. They have different lifetimes: a row written by one
/// `connect` stays until something removes it, so "there is a row" and "the
/// guardrail is working" can diverge for weeks.
///
/// The first three fields are the original contract and are always present. The
/// live half below is OPTIONAL because ONE bundle is served by two products and
/// the free CLI sends only the original three. Every reader treats an absent
/// field as "not told", never as a value, so a leaner producer degrades to the
/// old card instead of blanking the panel.
export type AgentGuardrail = {
  /// The mode the card RENDERS. Only ever a positive mode when the evidence
  /// supports it.
  mode: AgentGuardrailMode | string;
  mechanism: string | null;
  setup_support: string;
  /// What the policy row records, unmodified, so the intent stays visible.
  configured_mode?: AgentGuardrailMode | string;
  observation?: GuardrailObservation | string;
  /// The row's own activity counters, summed. `null` when it keeps none.
  recorded_activity?: number | null;
  /// RFC 3339: when the row was written (intent).
  configured_at?: string | null;
  /// RFC 3339: the last time the guardrail was seen running for this agent.
  last_observed_at?: string | null;
  /// Seconds since the last observation, or since configuration when there has
  /// never been one.
  unobserved_for_seconds?: number | null;
  /// One sentence naming the state in words.
  summary?: string;
};

export type LocalAgent = {
  id: string;
  display_name: string;
  installed: boolean;
  running: boolean | null;
  detected_by: string[];
  guardrail: AgentGuardrail;
  auto_connect_eligible: boolean | null;
};

export type AgentsResponse = {
  schema_version: 2;
  generated_at_ms: number;
  // A STRING, not a closed union, and that is the third fix to this one field.
  //
  // "unavailable" is a real answer, not a failure: the endpoint looked and
  // could not enumerate. Leaving it out of the union made a valid payload fail
  // validation, so the panel rendered "did not respond" about an endpoint that
  // had answered. It was added. Then the host learned to distinguish a readable
  // but EMPTY registry and sent "not_configured", which the union rejected, and
  // the panel said "did not respond" again about an endpoint that had answered
  // again.
  //
  // A closed union here fails the whole payload over one word, and the failure
  // mode is always the same lie. The host owns this vocabulary and will keep
  // growing it; the readers below already branch on the values they care about
  // and humanise the rest, so an unrecognised state renders as itself instead
  // of as a dead endpoint.
  availability: string;
  discovery_limited: boolean;
  auto_connect: {
    status?: "available" | "unavailable";
    enabled: boolean | null;
    mode: string | null;
    refresh_interval_secs: number;
  };
  agents: LocalAgent[];
};

export type TokenAgent = {
  agent_id: string;
  display_name: string;
  availability: string;
  total_tokens: string | null;
  input_tokens: string | null;
  output_tokens: string | null;
  cache_read_input_tokens: string | null;
  cached_input_tokens: string | null;
  cache_creation_input_tokens: string | null;
  reasoning_output_tokens: string | null;
  sessions: number | null;
  last_observed_at_ms: number | null;
  /** How much of the retained history the figures cover; absent for a row without counters. */
  coverage?: { complete: boolean; files_read: number; files_found: number };
  provenance: {
    source: string;
    quality: string;
    note: string;
  };
};

export type TokenIntelligenceResponse = {
  schema_version: number;
  generated_at_ms: number;
  scope: "available_local_history";
  availability: string;
  agents: TokenAgent[];
};

// The Activity screen: server-side filtered + paginated, so the browser never loads
// the whole graph. Mirrors crates/graph's CasesPage / SessionView / CmdView.
export type ActionView = {
  id?: string;
  seq: number;
  command: string;
  recommendation?: string;
  risk: number | null;
  decided_by: string;
  categories: string[];
  asi: string[];
  explanation: string;
  outcome?: DecisionOutcome | string;
  mode_at_decision?: DecisionMode | string;
  recorded_at_ms?: number;
};
// Backwards-compatible source name for code that still mirrors Rust's `CmdView`.
export type CmdView = ActionView;
export type SessionView = {
  id: string;
  label: string;
  commands: number;
  blocked: number; // Legacy alias for deny_verdicts.
  review: number;
  allowed: number;
  items: ActionView[];
  truncated: boolean;
  deny_verdicts?: number;
  review_verdicts?: number;
  allow_verdicts?: number;
  unknown_verdicts?: number;
  actual_blocks?: number;
  would_block?: number;
  screened?: number;
  outcomes_unknown?: number;
  /** Denies whose outcome was not a block. A cross of two partitions, counted
   * by the producer; never derive it from the marginals beside it. */
  denies_without_block?: number;
};
export type CasesPage = {
  sessions: SessionView[]; total_sessions: number; total_commands: number;
  offset: number; limit: number;
};
export type CasesQuery = {
  verdict?: string; q?: string; session?: string; offset?: number; limit?: number;
};

async function get<T>(path: string): Promise<T> {
  // Bounded like every dashboard request (`DASHBOARD_FETCH_TIMEOUT_MS`): the
  // Overview polls with an in-flight guard, and one request that never
  // answered held every later poll back while the page kept its last answer.
  const deadline = requestDeadline(undefined, DASHBOARD_FETCH_TIMEOUT_MS);
  try {
    const r = await fetch(path, { cache: "no-store", signal: deadline.signal });
    if (!r.ok) {
      const payload = await r.json().catch(() => undefined) as { error?: string } | undefined;
      throw new Error(payload?.error ?? `${path}: ${r.status}`);
    }
    return await r.json();
  } catch (error) {
    if (deadline.timedOut()) throw new Error(`${path}: no answer in time`);
    throw error;
  } finally {
    deadline.done();
  }
}

/**
 * One bounded GET under `api/`, for a screen that validates the answer with
 * its own strict reader. A non-2xx answer throws with the server's `error`
 * code as the message (`graph_unreadable`, `decision_not_in_record`).
 */
export function getJson<T = unknown>(path: string): Promise<T> {
  return get<T>(path);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

function isNullableDecimalString(value: unknown): boolean {
  return value === null || (typeof value === "string" && /^(0|[1-9]\d*)$/.test(value));
}

function isAgentsResponse(value: unknown): value is AgentsResponse {
  if (!isRecord(value) || !Array.isArray(value.agents) || !isRecord(value.auto_connect)) return false;
  return value.schema_version === 2
    && typeof value.generated_at_ms === "number"
    && typeof value.availability === "string"
    && typeof value.discovery_limited === "boolean"
    && (typeof value.auto_connect.enabled === "boolean" || value.auto_connect.enabled === null)
    && (typeof value.auto_connect.mode === "string" || value.auto_connect.mode === null)
    && (value.auto_connect.status == null || value.auto_connect.status === "available" || value.auto_connect.status === "unavailable")
    && typeof value.auto_connect.refresh_interval_secs === "number"
    && value.agents.every((agent) => isRecord(agent)
      && typeof agent.id === "string"
      && typeof agent.display_name === "string"
      && typeof agent.installed === "boolean"
      && (typeof agent.running === "boolean" || agent.running === null)
      && Array.isArray(agent.detected_by)
      && agent.detected_by.every((method) => typeof method === "string")
      && isRecord(agent.guardrail)
      && typeof agent.guardrail.mode === "string"
      && typeof agent.guardrail.setup_support === "string"
      // The guardrail's LIVE half is deliberately not checked here. Rejecting a
      // whole payload over one optional prose field would empty the panel, and
      // this file has already paid for that once: leaving `unavailable` out of
      // the availability union made a valid body fail validation and the card
      // reported "did not respond" about an endpoint that had answered. The
      // readers in MachineIntelligence.tsx `typeof`-check each field instead, so
      // a malformed one is dropped and the rest of the card still renders.
      && (typeof agent.guardrail.mechanism === "string" || agent.guardrail.mechanism === null)
      && (typeof agent.auto_connect_eligible === "boolean" || agent.auto_connect_eligible === null));
}

function isTokenIntelligenceResponse(value: unknown): value is TokenIntelligenceResponse {
  if (!isRecord(value) || !Array.isArray(value.agents)) return false;
  return typeof value.schema_version === "number"
    && typeof value.generated_at_ms === "number"
    && value.scope === "available_local_history"
    && typeof value.availability === "string"
    && value.agents.every((agent) => isRecord(agent)
      && typeof agent.agent_id === "string"
      && typeof agent.display_name === "string"
      && typeof agent.availability === "string"
      && isNullableDecimalString(agent.total_tokens)
      && isNullableDecimalString(agent.input_tokens)
      && isNullableDecimalString(agent.output_tokens)
      && isNullableDecimalString(agent.cache_read_input_tokens)
      && isNullableDecimalString(agent.cached_input_tokens)
      && isNullableDecimalString(agent.cache_creation_input_tokens)
      && isNullableDecimalString(agent.reasoning_output_tokens)
      && (typeof agent.sessions === "number" || agent.sessions === null)
      && (typeof agent.last_observed_at_ms === "number" || agent.last_observed_at_ms === null)
      && isRecord(agent.provenance)
      && typeof agent.provenance.source === "string"
      && typeof agent.provenance.quality === "string"
      && typeof agent.provenance.note === "string");
}

async function getValidated<T>(path: string, validate: (value: unknown) => value is T): Promise<T> {
  const value: unknown = await get(path);
  if (!validate(value)) throw new Error(`${path}: invalid response shape`);
  return value;
}

// The guard-decision contract has its own path because ONE bundle is served by
// two products, and `api/overview` already meant something else on the paid side:
// there it is the host overview (events, incidents, AI), with no `top_categories`.
// The Overview screen asked for guard decisions, got a host report, sliced a field
// that was not there, and the whole dashboard rendered WHITE in production.
//
// `api/guard/*` is served by both. The free CLI aliases it onto the handlers
// below; the paid agent answers from the same shared `Graph::overview`.
export const fetchMeta = () => get<DashboardMeta>("api/guard/meta");
export const fetchOverview = () => get<Overview>("api/guard/overview");
export const fetchGraph = () => get<Graph>("api/graph");
// Same reason as `guard/meta` and `guard/overview` above, found the same way:
// these two still asked for the FREE CLI's paths, so on the paid side they 404ed
// and the Overview screen showed "unavailable" panels that retried forever.
// `api/guard/*` is the path both products answer.
export const fetchAgents = () => getValidated("api/guard/agents", isAgentsResponse);
export const fetchTokenIntelligence = () => getValidated("api/guard/token-intelligence", isTokenIntelligenceResponse);
export function fetchCases(p: CasesQuery): Promise<CasesPage> {
  const qs = new URLSearchParams();
  if (p.verdict) qs.set("verdict", p.verdict);
  if (p.q) qs.set("q", p.q);
  if (p.session) qs.set("session", p.session);
  if (p.offset) qs.set("offset", String(p.offset));
  qs.set("limit", String(p.limit ?? 20));
  return get<CasesPage>(`api/cases?${qs.toString()}`);
}
