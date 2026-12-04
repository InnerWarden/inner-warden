import type { AgentCommands } from "../lanes";

export const DASHBOARD_SCHEMA_VERSION = "innerwarden.dashboard.v1" as const;

export type Availability =
  | "available"
  | "unavailable"
  | "unsupported"
  | "not_configured"
  | "loading"
  | "degraded"
  | "failed"
  | "stale"
  | "unknown";

export type EffectiveMode = "disabled" | "learning" | "observe" | "rehearse" | "enforce" | "mixed" | "unknown";
export type StageAnswer = "yes" | "no" | "unknown" | "not_applicable";
export type FreshnessState = "fresh" | "stale" | "missing" | "unknown";
export type ClaimState = "active" | "visibility_only" | "readiness_only" | "degraded" | "not_covered" | "unavailable" | "unknown";
/**
 * Does this control need the reader, and if not, why not?
 *
 * Five values because each maps to a DIFFERENT thing the reader should do; two
 * that shared an action would be one value wearing two names.
 *
 *  - proven               : verified enforcing. Nothing to do. The only
 *                            positive colour, because it is the only PROOF.
 *  - working_as_configured: doing exactly what it was set to do. Nothing to
 *                            do. The distance from proven is by design.
 *  - not_enabled          : never turned on, or unsupported here. Nothing is
 *                            broken. Kept separate from working_as_configured
 *                            because "you never switched this on" is the most
 *                            useful thing a new operator can read.
 *  - cannot_verify        : the check did not run or cannot be trusted. This
 *                            is the product's problem, never an accusation.
 *  - needs_operator       : a real shortfall with something to do. The ONLY
 *                            value that earns an amber card.
 */
export type LayerDisposition =
  | "proven"
  | "working_as_configured"
  | "not_enabled"
  | "cannot_verify"
  | "needs_operator";
export type SecurityOutcome =
  | "observed_only"
  | "allowed"
  | "blocked_before_execution"
  | "would_block"
  | "contained"
  | "failed"
  | "reverted"
  | "not_observed"
  | "unknown";
export type IdentityConfidence = "host_verified" | "observed" | "configured" | "declared" | "conflicting" | "unattributed";
export type SourceKind =
  | "runtime_probe"
  | "sqlite"
  | "response_lifecycle"
  | "kernel_state"
  | "local_history"
  | "local_graph"
  | "configuration"
  | "licence"
  | "telemetry"
  | "knowledge_graph"
  | "operator"
  | "unknown";

export type Canonicalization = "RFC8785-JCS" | "YAML-TO-RFC8785-JCS" | "RAW-UTF8-BYTES-SHA256";
export type VersionRef = { id: string; version: string; canonicalization: Canonicalization; digest: string };
export type EvidenceFreshness = {
  observed_at: string | null;
  budget_seconds: number;
  state: FreshnessState;
  age_seconds: number | null;
};
export type EvidenceRef = {
  id: string;
  kind: string;
  source: SourceRef;
  observed_at: string;
  integrity: "verified" | "local_chain" | "unverified" | "unknown";
  redaction: string[];
  freshness: EvidenceFreshness;
};
export type SourceRef = {
  id: string;
  kind: SourceKind;
  authority: "canonical" | "corroborating" | "inferred" | "fallback" | "unknown";
  version: string | null;
  completeness: "complete" | "partial" | "lossy" | "unknown";
  limitations: string[];
};
export type ScopeRef = {
  id: string;
  kind: "agent" | "session" | "process_tree" | "workload" | "cgroup" | "container" | "pod" | "host" | "tenant" | "resource";
  display_name: string | null;
  verification: IdentityConfidence;
  evidence: EvidenceRef[];
};
export type StageState = { state: StageAnswer; evidence: EvidenceRef[]; reason_code: string | null };
export type RuntimeConvergence = {
  configured: StageState;
  loaded: StageState;
  running: StageState;
  enforcing: StageState;
  verified_effective: StageState;
};
export type ClaimRecord = {
  id: string;
  statement: string | null;
  semantic_key: string | null;
  status: "verified" | "stale" | "contradicted" | "unverified" | "not_applicable";
  versions: VersionRef[];
  population: string;
  environment: string;
  observed_at: string | null;
  reviewed_at: string | null;
  expires_at: string | null;
  scope: ScopeRef[];
  action_classes: string[];
  evidence: EvidenceRef[];
  limitations: string[];
};
export type CapabilityStatus = {
  id: string;
  tier: "community" | "enterprise_core" | "compliance_extension" | "fleet_extension" | "advanced_intelligence_extension";
  availability: Availability;
  entitlement: "not_required" | "valid" | "grace" | "expired" | "invalid" | "unknown";
  support: "supported" | "partial" | "experimental" | "unsupported" | "unknown";
  desired_mode: EffectiveMode;
  effective_mode: EffectiveMode;
  convergence: RuntimeConvergence;
  rollout_state: "ineligible" | "eligible" | "installed" | "observing" | "rehearsing" | "ready" | "canary" | "enforcing" | "degraded" | "disarmed" | "unknown";
  health: "healthy" | "degraded" | "failed" | "unknown";
  scope: ScopeRef[];
  covered_action_classes: string[];
  bypass_classes: string[];
  known_uncovered_paths: string[];
  freshness: EvidenceFreshness;
  last_evidence: EvidenceRef | null;
  sources: SourceRef[];
  claims: ClaimRecord[];
  reason_code: string | null;
  summary: string;
};
export type CoverageGap = {
  id: string;
  capability_id: string;
  affected_scope: ScopeRef[];
  action_classes: string[];
  state: "not_covered" | "degraded" | "stale" | "unknown" | "unsupported";
  evidence: EvidenceRef[];
  next_step: string;
};
export type DashboardBootstrap = {
  schema_version: typeof DASHBOARD_SCHEMA_VERSION;
  generated_at: string;
  edition: "community" | "enterprise";
  /** The plan this host runs (one layout for both); absent from a Pro host older than the field. */
  plan?: "community" | "pro";
  product_version: string;
  community_contract: VersionRef;
  assurance_matrix: VersionRef | null;
  authorization_matrix: VersionRef | null;
  platform: { os: string; architecture: string; enterprise_candidate: boolean; reason_code: string | null };
  session: { authenticated: boolean; actor_id: string | null; role: string | null; scopes: ScopeRef[] };
  capabilities: CapabilityStatus[];
  highest_priority_gap: CoverageGap | null;
  privacy: PrivacyBoundary;
  /**
   * What this dashboard can do to the host, as the server says it.
   *
   *  - `read_only`: it reads and changes nothing.
   *  - `confirmed_changes`: it reads by default, and each change it offers
   *    (a block, an exclusion, a verdict on a case) asks the reader to
   *    confirm it and is recorded under their name in the audit trail.
   *
   * Optional and read leniently (`dashboardAccessOf`): a server older than
   * the field sends nothing, and a value this bundle does not know is read as
   * not sent. The Overview then decides by edition, see `dashboardAccessClaim`.
   */
  dashboard_access?: DashboardAccess;
  /**
   * The `?view=` route of the screen that lists the admin audit trail, when
   * the server has one: the trail the `confirmed_changes` claim says every
   * change lands in. The Overview links the claim to it when the shell
   * offers that screen, and says the claim alone otherwise.
   *
   * Optional and read leniently (`auditTrailViewOf`): a lower-case route
   * name or nothing. A server older than the field sends nothing and the
   * claim reads as it did.
   */
  audit_trail_view?: string;
  /**
   * What the host says about its licence, when it has one: the shell draws a
   * notice from it above the screen (`plan.ts`, `components/PlanNotice.tsx`).
   *
   * Optional and read leniently (`planNoticeOf`): a notice with no state the
   * reader can use is read as not sent and never costs the reader the
   * bootstrap; a known state is kept even when its line is not usable.
   * Absent and `active` draw nothing about the plan; `unknown` says the
   * licence state was not read, and is never read as `active`. Community
   * never sends it, and a Community shell ignores one if it is sent.
   */
  plan_notice?: PlanNotice;
};
export const DASHBOARD_ACCESS = ["read_only", "confirmed_changes"] as const;
export type DashboardAccess = (typeof DASHBOARD_ACCESS)[number];
/**
 * `free_mode`: the licence is not in effect, and the host runs every paid
 * function in free mode. `partly_covered`: the licence is valid and does not
 * cover some paid functions, which are off. `unknown`: the host could not
 * read its licence state.
 */
export const PLAN_STATES = ["active", "ending_soon", "partly_covered", "free_mode", "unknown"] as const;
export type PlanState = (typeof PLAN_STATES)[number];
/** The longest host sentence the notice prints, and the longest step. */
export const PLAN_LINE_MAX = 1_000;
export const PLAN_STEP_MAX = 200;
/**
 * The host's licence word. `line` is the host's own sentence, printed as
 * sent (absent here when it was not usable: the state is kept); `step` is
 * one command that changes it; `since` is when the current state began and
 * `until` when the licence ends (RFC 3339).
 */
export type PlanNotice = { state: PlanState; line?: string; step?: string; since?: string; until?: string };
export type EgressPath = {
  id: string;
  destination_class: "none" | "local_process" | "customer_managed" | "vendor_managed" | "third_party" | "unknown";
  purpose: string;
  data_classes: string[];
  state: "disabled" | "configured" | "active" | "unavailable" | "unknown";
  consent: "not_required" | "explicit" | "configured_by_admin" | "denied" | "unknown";
  retention: {
    mode: "none" | "request_lifetime" | "customer_policy" | "vendor_policy" | "unknown";
    maximum_seconds: number | null;
  };
  redaction: string[];
  local_fallback: "not_required" | "available" | "unavailable" | "unknown";
  evidence: EvidenceRef[];
};
export type PrivacyBoundary = { storage: string[]; redactions: string[]; egress: EgressPath[] };
export type ProtectionLayer = {
  id: string;
  label: string;
  capability_ids: string[];
  claim_state: ClaimState;
  // Whether this needs the reader, and why not when it does not.
  //
  // claim_state answers "what is the coverage". It does not answer "should the
  // person reading this do something", and the surface used to infer the second
  // from the first. It could not: "not_covered" is the CORRECT state of a
  // control on a fresh install, because installing deliberately arms nothing,
  // so a correct install rendered the whole page amber.
  //
  // Optional because a host running an older agent will not send it; callers
  // fall back to the claim_state reading. See dispositionOf in Posture.
  disposition?: LayerDisposition;
  disposition_reason?: string;
  // The command this control waits on: set only when it does nothing at all
  // until the reader runs it (a guard not turned on). The onward offer a
  // control that watches on purpose makes ("when you are ready for it to
  // block") is null: it is doing what it was told, so it waits on nobody.
  // The host counts its verdict's `waiting` off this field, so the screen
  // puts its "Your step" badge where this is set, never where it guesses.
  // Absent from an older agent; null when the host requires nothing.
  required_next_step?: string | null;
  effective_mode: EffectiveMode;
  // The configured/armed intent, independent of runtime verification. When
  // effective_mode is "unknown" because active containment is not fully
  // verified, this still carries the known armed mode (e.g. "enforce") so the
  // surface never shows a bare Unknown for a control that is demonstrably armed.
  desired_mode: EffectiveMode;
  effective_scope: ScopeRef[];
  covered_action_classes: string[];
  known_gaps: CoverageGap[];
  freshness: EvidenceFreshness;
  convergence: RuntimeConvergence;
  evidence: EvidenceRef[];
};
/**
 * One number the host actually measured, with what it is a number OVER.
 *
 * `covers` is not decoration. A count with no stated population is how a
 * decision total gets read as a claim about enforcement, so the population
 * travels with the number and the screen prints both or neither.
 */
export type MeasuredValue = {
  id: string;
  label: string;
  /** Already formatted by the host, so the screen never re-units a number. */
  value: string;
  covers: string;
};

/** Whether an on-device model decides on this host. */
export type LocalModelState = "loaded" | "other_provider_decides" | "not_configured";

/**
 * What the host says about the on-device model that runs inside the agent.
 *
 * NOT a host control, and it must never be rendered as one: the model runs in
 * the agent's own process, so the page footer's rule (host controls are
 * evaluated from host evidence only) holds by keeping this in its own section.
 */
export type LocalModelReport = {
  state: LocalModelState;
  /** The name on the site. Present in every state, so a host with no model
   *  still tells the reader what the thing they bought is called. */
  display_name: string;
  provider: string | null;
  model_id: string | null;
  roles: string[];
  measured: MeasuredValue[];
  /** Named gaps. Never a zero, never an estimate, never an accuracy figure. */
  not_measured: string[];
  summary: string;
};

/**
 * Whether the guardrail's own record could be read, and what it held.
 *
 * Three values because they are three different hosts, and collapsing any two
 * of them into one empty state is the defect this field exists to prevent:
 *
 *  - screening        : the record was READ. Every figure is counted from it,
 *                       including a zero, which here means "read, and it holds
 *                       none".
 *  - no_decisions_yet : the record is in place and nothing has been written to
 *                       it. A fresh install is this, and it is not a fault.
 *  - record_unreadable: the record could not be read. The figures are ABSENT
 *                       rather than zero, because a zero here would report a
 *                       quiet host to somebody whose records merely could not
 *                       be opened.
 */
export type AgentLayerState = "screening" | "no_decisions_yet" | "record_unreadable";

/**
 * What the guardrail did, by the guardrail's own account.
 *
 * `evidence_basis` is the sentence the HOST ships saying whose word these
 * figures are. It travels in the payload so the section cannot be rendered
 * without it, and the screen prints it verbatim rather than writing its own.
 */
export type AgentLayerReport = {
  state: AgentLayerState;
  /** The CAUSE, not the state. An unreadable record reports which way it was
   *  unreadable, so no two causes send the operator to check one thing. */
  reason: string;
  display_name: string;
  evidence_basis: string;
  /** The file the figures were counted from, so the claim is checkable. */
  evidence_source: string | null;
  sessions: string[];
  measured: MeasuredValue[];
  not_measured: string[];
  summary: string;
};

/** `posture.verdict` on the wire. `summary` carries the same sentence. */
export type PostureVerdict = {
  total: number;
  protecting: number;
  /** Reported proven, but the host's own claim does not carry it now. */
  containing_unproven: number;
  working: number;
  not_enabled: number;
  cannot_verify: number;
  needs_operator: number;
  /** Protecting, containing and working: what a ring may light. Never called "working". */
  on: number;
  /** Controls waiting on a person or carrying their command, each counted once. */
  waiting: number;
  /** The layer ids counted in `containing_unproven`. */
  softened: string[];
  sentence: string;
  /** The sentence says "Nothing needs you.": the only verdict a screen may call calm. */
  calm: boolean;
};

export type DashboardPosture = {
  schema_version: typeof DASHBOARD_SCHEMA_VERSION;
  generated_at: string;
  layers: ProtectionLayer[];
  gaps: CoverageGap[];
  /**
   * The one-line verdict, computed by the host from the SAME layers this
   * response carries, including the commands those layers print.
   *
   * Optional because a producer written before this field existed sends none,
   * and dropping its whole posture over a missing sentence would be a worse
   * failure than falling back to a local count.
   */
  summary?: string;
  /**
   * Controls actively containing, counted by the host off the SAME capabilities
   * the rows render, so a reader can check the count against the list by
   * looking. Optional for the same reason `summary` is.
   */
  enforcing_count?: number;
  /** Total controls the host counted, the denominator of `enforcing_count`. */
  control_count?: number;
  /**
   * The one verdict about the host's guards, counted by the host off the
   * layers it serves after the same softening the page's assurance veto
   * applies. The ring, the Host guards card and the last-step panel read it,
   * so the same guards never get two verdicts on one page. Absent from a
   * Community or older host, and dropped whole when its parts do not add up:
   * the page then counts the layers itself, as it did before.
   */
  verdict?: PostureVerdict;
  /**
   * The on-device model, in its own section rather than in `layers`.
   *
   * Optional: a producer that predates it sends nothing, and the page renders
   * exactly as it did before.
   */
  local_model?: LocalModelReport;
  /**
   * What the guardrail reports about itself, in its own section rather than in
   * `layers`.
   *
   * Deliberately NOT an input to `enforcing_count`, `control_count`, `gaps` or
   * `summary`: all four are the host's reading of host evidence, and a figure
   * the guardrail reports about itself is not host evidence.
   */
  agent_layer?: AgentLayerReport;
  /**
   * The AI agent's commands over one window, split by what happened to each:
   * the Overview's agent card counts the same tally. Dropped whole, never in
   * part, when it does not add up (`parseAgentCommands`).
   */
  agent_commands?: AgentCommands;
};

export type Metric = {
  metric_id: string;
  definition: string;
  source: SourceRef | null;
  scope: ScopeRef[];
  window: { started_at: string | null; ended_at: string | null };
  generated_at: string;
  freshness: EvidenceFreshness;
  availability: Availability;
  value: string | number | boolean | null;
  unit: string | null;
  denominator: string | null;
  reconciliation: "reconciled" | "explained" | "unreconciled" | "not_applicable" | "unknown";
  evidence: EvidenceRef[];
  claim_ref: string | null;
};

export type AgentCapabilityName =
  | "discovery"
  | "identity"
  | "action_interception"
  | "mcp_protection"
  | "automatic_setup"
  | "token_intelligence"
  | "session_attribution"
  | "community_enforcement"
  | "host_correlation"
  | "enterprise_scope_coverage";

export type AgentCapabilityState = {
  capability: AgentCapabilityName;
  availability: Availability;
  support: "supported" | "partial" | "experimental" | "unsupported" | "unknown";
  evidence: EvidenceRef[];
  limitations: string[];
  observed_at: string | null;
};

export type AgentSessionRef = {
  session_id: string;
  started_at?: string | null;
  ended_at?: string | null;
  identity_confidence: IdentityConfidence;
  evidence: EvidenceRef[];
};

/** A position of the kernel protection of a type of agent, or of one part of it. */
export type AgentKernelMode = "off" | "observe" | "enforce";

/** One part of the kernel protection, by a key this kit does not interpret. */
export type AgentKernelPart = {
  key: string;
  /** The mode the part is in, after everything that lowers it. */
  effective: AgentKernelMode;
  /** Why it is lower than the type's mode, in the host's words. */
  why?: string;
};

/** What watching the type has seen so far. */
export type AgentKernelWatch = {
  since: string | null;
  sessions: number;
  agent_starts: number;
  /** What `enforce` would refuse, counted by a part's key. */
  would_refuse: { key: string; n: number }[];
};

/**
 * The kernel protection the host keeps over one type of agent. Produced
 * only by InnerWarden Active Defence: Community never produces it and never
 * shows it. Opaque to this kit: the parts are keys it does not know, and it
 * checks only that the shape holds, dropping the whole field when it does
 * not (`parseAgentInventory`), never the subject.
 */
export type AgentKernel = {
  mode: AgentKernelMode;
  strict: boolean;
  parts: AgentKernelPart[];
  watch: AgentKernelWatch;
  ready: boolean;
  blockers: string[];
  checked_at?: string | null;
};

export type AgentSubject = {
  agent_id: string;
  principal: string | null;
  product: string | null;
  provider: string | null;
  agent_class: "coding" | "autonomous" | "mcp_based" | "custom" | "unknown";
  runtime: string | null;
  model: string | null;
  identity_confidence: IdentityConfidence;
  identity_evidence: EvidenceRef[];
  sessions: AgentSessionRef[];
  capabilities: AgentCapabilityState[];
  // Guardrail liveness, straight from the durable registry row the producer
  // reads. All four are optional on the wire (an older producer omits them);
  // the validator normalizes absence to null. `guardrail_recorded_activity`
  // distinguishes "the row itself says zero activity" (0) from "the row keeps
  // no counters" (null), which are different answers and must stay different.
  guardrail_mode?: string | null;
  guardrail_configured_at?: string | null;
  guardrail_recorded_activity?: number | null;
  guardrail_last_observed_at?: string | null;
  /**
   * The host's kernel protection over this type of agent. Optional and
   * absent from every producer but Active Defence (see `AgentKernel`).
   */
  kernel?: AgentKernel;
  /**
   * A person's stop holds the agent (`held`), or nothing of its systemd unit
   * runs (`stopped`), as the host read it. Absent when the agent runs, has no
   * unit, or was not read: absence is never read as running or stopped. Only
   * Active Defence sends it.
   */
  hold?: AgentHold;
};

/** A step the host writes for a person: what it does, the command, one line on it. */
export type AgentStep = { label: string; command: string; line: string };

/**
 * `frozen` is the unit's freezer as read (`null`: not read). `words` is the
 * host's own sentence for the row. Only a held agent carries `resume_step`,
 * the person's way to let it run again; InnerWarden did not stop a
 * `stopped` one, so it has none.
 */
export type AgentHold = {
  state: "held" | "stopped";
  unit: string;
  frozen: boolean | null;
  words: string;
  resume_step?: AgentStep;
};

export type AgentInventory = {
  schema_version: typeof DASHBOARD_SCHEMA_VERSION;
  generated_at: string;
  availability: Availability;
  discovery_limited: boolean;
  subjects: AgentSubject[];
};

export type TokenCounterSet = {
  total: string | null;
  input: string | null;
  output: string | null;
  cache_read_input: string | null;
  cached_input: string | null;
  cache_creation_input: string | null;
  reasoning_output: string | null;
};

export type TokenProviderUsage = {
  agent_id: string;
  display_name: string;
  availability: Availability;
  counters: TokenCounterSet;
  sessions: string | null;
  last_observed_at: string | null;
  provenance: SourceRef;
  note: string;
};

export type TokenIntelligence = {
  schema_version: typeof DASHBOARD_SCHEMA_VERSION;
  generated_at: string;
  availability: Availability;
  scope: "available_local_history" | "no_supported_history" | "unknown";
  totals: TokenCounterSet | null;
  providers: TokenProviderUsage[];
};
