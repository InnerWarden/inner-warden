import {
  DASHBOARD_ACCESS,
  DASHBOARD_SCHEMA_VERSION,
  PLAN_STATES,
  type AgentCapabilityState,
  type AgentHold,
  type AgentInventory,
  type AgentKernel,
  type AgentLayerReport,
  type AgentSessionRef,
  type AgentSubject,
  type CapabilityStatus,
  type ClaimRecord,
  type CoverageGap,
  type DashboardAccess,
  type DashboardBootstrap,
  type DashboardPosture,
  type EgressPath,
  type EvidenceFreshness,
  type EvidenceRef,
  type LocalModelReport,
  type MeasuredValue,
  type Metric,
  type PlanNotice,
  PLAN_LINE_MAX,
  PLAN_STEP_MAX,
  type ProtectionLayer,
  type ScopeRef,
  type SourceRef,
  type StageState,
  type TokenCounterSet,
  type TokenIntelligence,
  type TokenProviderUsage,
  type VersionRef,
} from "./v1";
import { parseAgentCommands } from "../lanes";

function record(value: unknown, path: string): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw new Error(`${path}: expected object`);
  return value as Record<string, unknown>;
}

function text(value: unknown, path: string): string {
  if (typeof value !== "string") throw new Error(`${path}: expected string`);
  return value;
}

function nullableText(value: unknown, path: string): string | null {
  return value === null ? null : text(value, path);
}

function bool(value: unknown, path: string): boolean {
  if (typeof value !== "boolean") throw new Error(`${path}: expected boolean`);
  return value;
}

function finiteNumber(value: unknown, path: string): number {
  if (typeof value !== "number" || !Number.isFinite(value) || Math.abs(value) > Number.MAX_SAFE_INTEGER) {
    throw new Error(`${path}: expected finite I-JSON number`);
  }
  return value;
}

function integer(value: unknown, path: string): number {
  if (!Number.isSafeInteger(value) || Number(value) < 0) throw new Error(`${path}: expected non-negative safe integer`);
  return Number(value);
}

function positiveInteger(value: unknown, path: string): number {
  const parsed = integer(value, path);
  if (parsed === 0) throw new Error(`${path}: expected positive safe integer`);
  return parsed;
}

function nullableInteger(value: unknown, path: string): number | null {
  return value === null ? null : integer(value, path);
}

function oneOf<const T extends readonly string[]>(value: unknown, options: T, path: string): T[number] {
  const candidate = text(value, path);
  if (!options.includes(candidate)) throw new Error(`${path}: unsupported value ${candidate}`);
  return candidate as T[number];
}

function array<T>(value: unknown, path: string, parse: (item: unknown, path: string) => T): T[] {
  if (!Array.isArray(value)) throw new Error(`${path}: expected array`);
  return value.map((item, index) => parse(item, `${path}[${index}]`));
}

const stringArray = (value: unknown, path: string) => array(value, path, text);

function versionRef(value: unknown, path: string): VersionRef {
  const item = record(value, path);
  const digest = text(item.digest, `${path}.digest`);
  if (!/^sha256:[a-f0-9]{64}$/.test(digest)) throw new Error(`${path}.digest: invalid sha256 digest`);
  return {
    id: text(item.id, `${path}.id`),
    version: text(item.version, `${path}.version`),
    canonicalization: oneOf(item.canonicalization, ["RFC8785-JCS", "YAML-TO-RFC8785-JCS", "RAW-UTF8-BYTES-SHA256"] as const, `${path}.canonicalization`),
    digest,
  };
}

export function parseVersionRef(value: unknown, path = "version_ref"): VersionRef {
  return versionRef(value, path);
}

function evidence(value: unknown, path: string): EvidenceRef {
  const item = record(value, path);
  return {
    id: text(item.id, `${path}.id`),
    kind: text(item.kind, `${path}.kind`),
    source: source(item.source, `${path}.source`),
    observed_at: text(item.observed_at, `${path}.observed_at`),
    integrity: oneOf(item.integrity, ["verified", "local_chain", "unverified", "unknown"] as const, `${path}.integrity`),
    redaction: stringArray(item.redaction, `${path}.redaction`),
    freshness: freshness(item.freshness, `${path}.freshness`),
  };
}

export function parseEvidenceRef(value: unknown, path = "evidence"): EvidenceRef {
  return evidence(value, path);
}

function freshness(value: unknown, path: string): EvidenceFreshness {
  const item = record(value, path);
  return {
    observed_at: nullableText(item.observed_at, `${path}.observed_at`),
    budget_seconds: positiveInteger(item.budget_seconds, `${path}.budget_seconds`),
    state: oneOf(item.state, ["fresh", "stale", "missing", "unknown"] as const, `${path}.state`),
    age_seconds: nullableInteger(item.age_seconds, `${path}.age_seconds`),
  };
}

function scope(value: unknown, path: string): ScopeRef {
  const item = record(value, path);
  return {
    id: text(item.id, `${path}.id`),
    kind: oneOf(item.kind, ["agent", "session", "process_tree", "workload", "cgroup", "container", "pod", "host", "tenant", "resource"] as const, `${path}.kind`),
    display_name: nullableText(item.display_name, `${path}.display_name`),
    verification: oneOf(item.verification, ["host_verified", "configured", "declared", "conflicting", "unattributed"] as const, `${path}.verification`),
    evidence: array(item.evidence, `${path}.evidence`, evidence),
  };
}

export function parseScopeRef(value: unknown, path = "scope"): ScopeRef {
  return scope(value, path);
}

function source(value: unknown, path: string): SourceRef {
  const item = record(value, path);
  return {
    id: text(item.id, `${path}.id`),
    kind: oneOf(item.kind, [
      "runtime_probe", "sqlite", "response_lifecycle", "kernel_state",
      "local_history", "local_graph", "configuration", "licence",
      "telemetry", "knowledge_graph", "operator", "unknown",
    ] as const, `${path}.kind`),
    authority: oneOf(item.authority, ["canonical", "corroborating", "inferred", "fallback", "unknown"] as const, `${path}.authority`),
    version: nullableText(item.version, `${path}.version`),
    completeness: oneOf(item.completeness, ["complete", "partial", "lossy", "unknown"] as const, `${path}.completeness`),
    limitations: stringArray(item.limitations, `${path}.limitations`),
  };
}

function claimRecord(value: unknown, path: string): ClaimRecord {
  const claim = record(value, path);
  return {
    id: text(claim.id, `${path}.id`),
    statement: nullableText(claim.statement, `${path}.statement`),
    semantic_key: nullableText(claim.semantic_key, `${path}.semantic_key`),
    status: oneOf(claim.status, ["verified", "stale", "contradicted", "unverified", "not_applicable"] as const, `${path}.status`),
    versions: array(claim.versions, `${path}.versions`, versionRef),
    population: text(claim.population, `${path}.population`),
    environment: text(claim.environment, `${path}.environment`),
    observed_at: nullableText(claim.observed_at, `${path}.observed_at`),
    reviewed_at: nullableText(claim.reviewed_at, `${path}.reviewed_at`),
    expires_at: nullableText(claim.expires_at, `${path}.expires_at`),
    scope: array(claim.scope, `${path}.scope`, scope),
    action_classes: stringArray(claim.action_classes, `${path}.action_classes`),
    evidence: array(claim.evidence, `${path}.evidence`, evidence),
    limitations: stringArray(claim.limitations, `${path}.limitations`),
  };
}

function stage(value: unknown, path: string): StageState {
  const item = record(value, path);
  return {
    state: oneOf(item.state, ["yes", "no", "unknown", "not_applicable"] as const, `${path}.state`),
    evidence: array(item.evidence, `${path}.evidence`, evidence),
    reason_code: nullableText(item.reason_code, `${path}.reason_code`),
  };
}

function gap(value: unknown, path: string): CoverageGap {
  const item = record(value, path);
  return {
    id: text(item.id, `${path}.id`),
    capability_id: text(item.capability_id, `${path}.capability_id`),
    affected_scope: array(item.affected_scope, `${path}.affected_scope`, scope),
    action_classes: stringArray(item.action_classes, `${path}.action_classes`),
    state: oneOf(item.state, ["not_covered", "degraded", "stale", "unknown", "unsupported"] as const, `${path}.state`),
    evidence: array(item.evidence, `${path}.evidence`, evidence),
    next_step: text(item.next_step, `${path}.next_step`),
  };
}

function capability(value: unknown, path: string): CapabilityStatus {
  const item = record(value, path);
  const convergence = record(item.convergence, `${path}.convergence`);
  const lastEvidence = item.last_evidence;
  return {
    id: text(item.id, `${path}.id`),
    tier: oneOf(item.tier, ["community", "enterprise_core", "compliance_extension", "fleet_extension", "advanced_intelligence_extension"] as const, `${path}.tier`),
    availability: oneOf(item.availability, ["available", "unavailable", "unsupported", "not_configured", "loading", "degraded", "failed", "stale", "unknown"] as const, `${path}.availability`),
    entitlement: oneOf(item.entitlement, ["not_required", "valid", "grace", "expired", "invalid", "unknown"] as const, `${path}.entitlement`),
    support: oneOf(item.support, ["supported", "partial", "experimental", "unsupported", "unknown"] as const, `${path}.support`),
    desired_mode: oneOf(item.desired_mode, ["disabled", "learning", "observe", "rehearse", "enforce", "mixed", "unknown"] as const, `${path}.desired_mode`),
    effective_mode: oneOf(item.effective_mode, ["disabled", "learning", "observe", "rehearse", "enforce", "mixed", "unknown"] as const, `${path}.effective_mode`),
    convergence: {
      configured: stage(convergence.configured, `${path}.convergence.configured`),
      loaded: stage(convergence.loaded, `${path}.convergence.loaded`),
      running: stage(convergence.running, `${path}.convergence.running`),
      enforcing: stage(convergence.enforcing, `${path}.convergence.enforcing`),
      verified_effective: stage(convergence.verified_effective, `${path}.convergence.verified_effective`),
    },
    rollout_state: oneOf(item.rollout_state, ["ineligible", "eligible", "installed", "observing", "rehearsing", "ready", "canary", "enforcing", "degraded", "disarmed", "unknown"] as const, `${path}.rollout_state`),
    health: oneOf(item.health, ["healthy", "degraded", "failed", "unknown"] as const, `${path}.health`),
    scope: array(item.scope, `${path}.scope`, scope),
    covered_action_classes: stringArray(item.covered_action_classes, `${path}.covered_action_classes`),
    bypass_classes: stringArray(item.bypass_classes, `${path}.bypass_classes`),
    known_uncovered_paths: stringArray(item.known_uncovered_paths, `${path}.known_uncovered_paths`),
    freshness: freshness(item.freshness, `${path}.freshness`),
    last_evidence: lastEvidence === null ? null : evidence(lastEvidence, `${path}.last_evidence`),
    sources: array(item.sources, `${path}.sources`, source),
    claims: array(item.claims, `${path}.claims`, claimRecord),
    reason_code: nullableText(item.reason_code, `${path}.reason_code`),
    summary: text(item.summary, `${path}.summary`),
  };
}

function layer(value: unknown, path: string): ProtectionLayer {
  const item = record(value, path);
  const convergence = record(item.convergence, `${path}.convergence`);
  return {
    id: text(item.id, `${path}.id`), label: text(item.label, `${path}.label`), capability_ids: stringArray(item.capability_ids, `${path}.capability_ids`),
    claim_state: oneOf(item.claim_state, ["active", "visibility_only", "readiness_only", "degraded", "not_covered", "unavailable", "unknown"] as const, `${path}.claim_state`),
    effective_mode: oneOf(item.effective_mode, ["disabled", "learning", "observe", "rehearse", "enforce", "mixed", "unknown"] as const, `${path}.effective_mode`),
    // Tolerate an older agent that predates the layer-level desired_mode: default
    // to "unknown" so a mixed-version fleet still parses (the UI then shows the
    // same bare Unknown as before; a current agent supplies the armed intent).
    desired_mode: item.desired_mode === undefined
      ? "unknown"
      : oneOf(item.desired_mode, ["disabled", "learning", "observe", "rehearse", "enforce", "mixed", "unknown"] as const, `${path}.desired_mode`),
    // Same tolerance as desired_mode above, and for the same reason: an older
    // agent sends neither field, and the screen reconstructs a conservative
    // disposition from what it did send.
    //
    // This validator REBUILDS the object field by field, so anything it does
    // not name is silently dropped: the host can compute a disposition, ship
    // it, and the surface will never see it. Measured on a pilot box
    // 2026-08-20: the payload carried `disposition: "not_enabled"` for the DNS
    // guard and the page rendered "Can't confirm", because the field died here.
    ...(item.disposition === undefined
      ? {}
      : {
          disposition: oneOf(
            item.disposition,
            ["proven", "working_as_configured", "not_enabled", "cannot_verify", "needs_operator"] as const,
            `${path}.disposition`,
          ),
        }),
    ...(item.disposition_reason === undefined
      ? {}
      : { disposition_reason: text(item.disposition_reason, `${path}.disposition_reason`) }),
    // Kept for the same reason: rebuilt field by field, a required command the
    // host sent would die here and the badge would go back to a guess.
    ...(item.required_next_step === undefined
      ? {}
      : { required_next_step: nullableText(item.required_next_step, `${path}.required_next_step`) }),
    effective_scope: array(item.effective_scope, `${path}.effective_scope`, scope), covered_action_classes: stringArray(item.covered_action_classes, `${path}.covered_action_classes`),
    known_gaps: array(item.known_gaps, `${path}.known_gaps`, gap),
    freshness: freshness(item.freshness, `${path}.freshness`),
    convergence: {
      configured: stage(convergence.configured, `${path}.convergence.configured`),
      loaded: stage(convergence.loaded, `${path}.convergence.loaded`),
      running: stage(convergence.running, `${path}.convergence.running`),
      enforcing: stage(convergence.enforcing, `${path}.convergence.enforcing`),
      verified_effective: stage(convergence.verified_effective, `${path}.convergence.verified_effective`),
    },
    evidence: array(item.evidence, `${path}.evidence`, evidence),
  };
}

function egressPath(value: unknown, path: string): EgressPath {
  const item = record(value, path);
  const retention = record(item.retention, `${path}.retention`);
  return {
    id: text(item.id, `${path}.id`),
    destination_class: oneOf(item.destination_class, ["none", "local_process", "customer_managed", "vendor_managed", "third_party", "unknown"] as const, `${path}.destination_class`),
    purpose: text(item.purpose, `${path}.purpose`),
    data_classes: stringArray(item.data_classes, `${path}.data_classes`),
    state: oneOf(item.state, ["disabled", "configured", "active", "unavailable", "unknown"] as const, `${path}.state`),
    consent: oneOf(item.consent, ["not_required", "explicit", "configured_by_admin", "denied", "unknown"] as const, `${path}.consent`),
    retention: {
      mode: oneOf(retention.mode, ["none", "request_lifetime", "customer_policy", "vendor_policy", "unknown"] as const, `${path}.retention.mode`),
      maximum_seconds: nullableInteger(retention.maximum_seconds, `${path}.retention.maximum_seconds`),
    },
    redaction: stringArray(item.redaction, `${path}.redaction`),
    local_fallback: oneOf(item.local_fallback, ["not_required", "available", "unavailable", "unknown"] as const, `${path}.local_fallback`),
    evidence: array(item.evidence, `${path}.evidence`, evidence),
  };
}

/**
 * `dashboard_access`, read leniently: a value this bundle does not know is
 * read as not sent, never as a reason to refuse the whole bootstrap. The
 * bootstrap decides whether the dashboard renders at all, and one optional
 * word must not cost the reader every screen.
 */
export function dashboardAccessOf(value: unknown): DashboardAccess | undefined {
  return DASHBOARD_ACCESS.find((candidate) => candidate === value);
}

/**
 * `audit_trail_view`, read leniently like `dashboard_access`: a route name
 * (lower case, digits, `_` or `-`, at most 64 characters) or not sent.
 */
export function auditTrailViewOf(value: unknown): string | undefined {
  return typeof value === "string" && /^[a-z][a-z0-9_-]{0,63}$/.test(value) ? value : undefined;
}

/**
 * One line of the host's words: trimmed, 1 to `maximum` characters, and no
 * line break, control or format character (the bidi overrides among them,
 * as `hasControlCharacters` refuses them).
 */
function planLine(value: unknown, maximum: number): string | undefined {
  const line = typeof value === "string" ? value.trim() : "";
  return line !== "" && line.length <= maximum && !/[\p{Cc}\p{Cf}\u2028\u2029]/u.test(line) ? line : undefined;
}

/** An RFC 3339 date-time, or `undefined`. */
function planTime(value: unknown): string | undefined {
  return typeof value === "string" && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)$/.test(value) && !isNaN(Date.parse(value))
    ? value
    : undefined;
}

/**
 * `plan_notice`, read leniently like `dashboard_access`: it never refuses the
 * bootstrap. A known state is kept whatever its line: a line that is not
 * usable is dropped alone, so free mode is never lost because of its words.
 * A state this bundle does not know is `unknown` when there is a line to
 * print, and is never read as `active`; no object, or neither a known state
 * nor a line, is read as not sent. A step or time that is not well formed is
 * dropped alone.
 */
export function planNoticeOf(value: unknown): PlanNotice | undefined {
  const item = (typeof value === "object" && value !== null ? value : {}) as Record<string, unknown>;
  const line = planLine(item.line, PLAN_LINE_MAX);
  const state = PLAN_STATES.find((candidate) => candidate === item.state) ?? (line === undefined ? undefined : "unknown");
  if (state === undefined) return undefined;
  const notice: PlanNotice = { state };
  if (line !== undefined) notice.line = line;
  const step = planLine(item.step, PLAN_STEP_MAX);
  const since = planTime(item.since);
  const until = planTime(item.until);
  if (step !== undefined) notice.step = step;
  if (since !== undefined) notice.since = since;
  if (until !== undefined) notice.until = until;
  return notice;
}

export function parseDashboardBootstrap(value: unknown): DashboardBootstrap {
  const item = record(value, "bootstrap");
  if (item.schema_version !== DASHBOARD_SCHEMA_VERSION) throw new Error("bootstrap.schema_version: unsupported contract version");
  const platform = record(item.platform, "bootstrap.platform");
  const session = record(item.session, "bootstrap.session");
  const privacy = record(item.privacy, "bootstrap.privacy");
  const access = dashboardAccessOf(item.dashboard_access);
  const auditTrail = auditTrailViewOf(item.audit_trail_view);
  const plan = planNoticeOf(item.plan_notice);
  return {
    // Only when sent and known: an older server's bootstrap has no such key,
    // and the parsed value must not grow one either.
    ...(access === undefined ? {} : { dashboard_access: access }),
    ...(auditTrail === undefined ? {} : { audit_trail_view: auditTrail }),
    ...(plan === undefined ? {} : { plan_notice: plan }),
    ...(item.plan === "community" || item.plan === "pro" ? { plan: item.plan } : {}),
    schema_version: DASHBOARD_SCHEMA_VERSION, generated_at: text(item.generated_at, "bootstrap.generated_at"),
    edition: oneOf(item.edition, ["community", "enterprise"] as const, "bootstrap.edition"), product_version: text(item.product_version, "bootstrap.product_version"),
    community_contract: versionRef(item.community_contract, "bootstrap.community_contract"),
    assurance_matrix: item.assurance_matrix === null ? null : versionRef(item.assurance_matrix, "bootstrap.assurance_matrix"),
    authorization_matrix: item.authorization_matrix === null ? null : versionRef(item.authorization_matrix, "bootstrap.authorization_matrix"),
    platform: { os: text(platform.os, "bootstrap.platform.os"), architecture: text(platform.architecture, "bootstrap.platform.architecture"), enterprise_candidate: bool(platform.enterprise_candidate, "bootstrap.platform.enterprise_candidate"), reason_code: nullableText(platform.reason_code, "bootstrap.platform.reason_code") },
    session: { authenticated: bool(session.authenticated, "bootstrap.session.authenticated"), actor_id: nullableText(session.actor_id, "bootstrap.session.actor_id"), role: nullableText(session.role, "bootstrap.session.role"), scopes: array(session.scopes, "bootstrap.session.scopes", scope) },
    capabilities: array(item.capabilities, "bootstrap.capabilities", capability),
    highest_priority_gap: item.highest_priority_gap === null ? null : gap(item.highest_priority_gap, "bootstrap.highest_priority_gap"),
    privacy: {
      storage: stringArray(privacy.storage, "bootstrap.privacy.storage"),
      redactions: stringArray(privacy.redactions, "bootstrap.privacy.redactions"),
      egress: array(privacy.egress, "bootstrap.privacy.egress", egressPath),
    },
  };
}

function measuredValue(value: unknown, path: string): MeasuredValue {
  const item = record(value, path);
  return {
    id: text(item.id, `${path}.id`),
    label: text(item.label, `${path}.label`),
    // Already formatted by the host, so it stays a string: a screen that parsed
    // it back into a number would have to re-unit it, and "602" and "45 ms" do
    // not share a unit.
    value: text(item.value, `${path}.value`),
    // Never optional. A number with no stated population is the whole defect
    // these sections exist to avoid.
    covers: text(item.covers, `${path}.covers`),
  };
}

/**
 * The on-device model section, as the host built it.
 *
 * Strict on every field it names, and it names them all. This block is only
 * present on a producer that ships it, and a producer that ships it half-formed
 * is a bug that must fail here rather than render as a model that is missing.
 */
function localModel(value: unknown, path: string): LocalModelReport {
  const item = record(value, path);
  return {
    state: oneOf(item.state, ["loaded", "other_provider_decides", "not_configured"] as const, `${path}.state`),
    display_name: text(item.display_name, `${path}.display_name`),
    provider: nullableText(item.provider, `${path}.provider`),
    model_id: nullableText(item.model_id, `${path}.model_id`),
    roles: stringArray(item.roles, `${path}.roles`),
    measured: array(item.measured, `${path}.measured`, measuredValue),
    not_measured: stringArray(item.not_measured, `${path}.not_measured`),
    summary: text(item.summary, `${path}.summary`),
  };
}

/**
 * The guardrail's own account of itself, as the host built it.
 *
 * `evidence_basis` is required and is not defaulted here. It is the sentence
 * that stops these figures being read as host-proved, and a screen that could
 * render the numbers without it is the one thing this section must not be.
 */
function agentLayer(value: unknown, path: string): AgentLayerReport {
  const item = record(value, path);
  return {
    state: oneOf(item.state, ["screening", "no_decisions_yet", "record_unreadable"] as const, `${path}.state`),
    reason: text(item.reason, `${path}.reason`),
    display_name: text(item.display_name, `${path}.display_name`),
    evidence_basis: text(item.evidence_basis, `${path}.evidence_basis`),
    evidence_source: nullableText(item.evidence_source, `${path}.evidence_source`),
    sessions: stringArray(item.sessions, `${path}.sessions`),
    measured: array(item.measured, `${path}.measured`, measuredValue),
    not_measured: stringArray(item.not_measured, `${path}.not_measured`),
    summary: text(item.summary, `${path}.summary`),
  };
}

function agentCommandsOf(value: unknown): Pick<DashboardPosture, "agent_commands"> {
  const parsed = value === undefined ? undefined : parseAgentCommands(value);
  return parsed === undefined ? {} : { agent_commands: parsed };
}

export function parseDashboardPosture(value: unknown): DashboardPosture {
  const item = record(value, "posture");
  if (item.schema_version !== DASHBOARD_SCHEMA_VERSION) throw new Error("posture.schema_version: unsupported contract version");
  // Everything below the required four is ADDITIVE and OPTIONAL, and each entry
  // follows the same rule: absent is a producer that predates the field and the
  // page renders as it did before; present-but-malformed is a producer bug and
  // fails loudly here, the way the case connections block already does.
  //
  // This function REBUILDS the response field by field, so a field it does not
  // name is silently discarded. That is not a hypothetical: it ate `disposition`
  // on a pilot box, and it was measured eating all four fields below, on a paid
  // host that sends every one of them, before they were named here.
  return {
    schema_version: DASHBOARD_SCHEMA_VERSION,
    generated_at: text(item.generated_at, "posture.generated_at"),
    layers: array(item.layers, "posture.layers", layer),
    gaps: array(item.gaps, "posture.gaps", gap),
    // Absent is allowed and means "compute it locally". A present-but-not-a-
    // string summary is a producer bug and is rejected, because silently
    // falling back would hide it.
    ...(item.summary === undefined ? {} : { summary: text(item.summary, "posture.summary") }),
    ...(item.enforcing_count === undefined ? {} : { enforcing_count: integer(item.enforcing_count, "posture.enforcing_count") }),
    ...(item.control_count === undefined ? {} : { control_count: integer(item.control_count, "posture.control_count") }),
    ...(item.local_model === undefined ? {} : { local_model: localModel(item.local_model, "posture.local_model") }),
    ...(item.agent_layer === undefined ? {} : { agent_layer: agentLayer(item.agent_layer, "posture.agent_layer") }),
    // The agent's commands are the one addition that is dropped rather than
    // failed when malformed: the tally is a split that must add up, and one
    // that does not is no reason to lose every host control above it.
    ...agentCommandsOf(item.agent_commands),
    ...postureVerdictOf(item.verdict),
  };
}

const VERDICT_LAYER = /^[a-z0-9][a-z0-9_.-]{0,127}$/;
// Control and format characters, including the invisible ones that can hide
// words inside a sentence that looks short.
const VERDICT_HIDDEN = /[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\ufff9-\ufffb]/u;

function verdictCount(value: unknown): number | undefined {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0 ? value : undefined;
}

/**
 * PURE. The host's verdict, or nothing. Dropped whole, never repaired: when
 * its parts do not add up to its total, `on` is not what it lights,
 * `softened` does not name each softened control, or it calls itself calm
 * over a control that waits, a screen saying it would be the contradiction it
 * exists to end. The page then counts the layers as it did before.
 */
export function postureVerdictOf(value: unknown): Pick<DashboardPosture, "verdict"> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return {};
  const v = value as Record<string, unknown>;
  const keys = ["total", "protecting", "containing_unproven", "working", "not_enabled", "cannot_verify", "needs_operator", "on", "waiting"] as const;
  const n = {} as Record<(typeof keys)[number], number>;
  for (const key of keys) {
    const count = verdictCount(v[key]);
    if (count === undefined) return {};
    n[key] = count;
  }
  const parts = n.protecting + n.containing_unproven + n.working + n.not_enabled + n.cannot_verify + n.needs_operator;
  if (parts !== n.total || n.on !== n.protecting + n.containing_unproven + n.working || n.waiting > n.total) return {};
  if (!Array.isArray(v.softened) || v.softened.length !== n.containing_unproven) return {};
  if (!v.softened.every((id) => typeof id === "string" && VERDICT_LAYER.test(id))) return {};
  if (typeof v.sentence !== "string" || typeof v.calm !== "boolean") return {};
  const sentence = v.sentence.trim();
  if (sentence.length === 0 || sentence.length > 300 || VERDICT_HIDDEN.test(sentence)) return {};
  if (v.calm !== sentence.endsWith("Nothing needs you.") || (v.calm && (n.waiting > 0 || n.needs_operator > 0))) return {};
  return { verdict: { ...n, softened: v.softened as string[], sentence, calm: v.calm } };
}

function metricValue(value: unknown, path: string): Metric["value"] {
  if (value === null || typeof value === "string" || typeof value === "boolean") return value;
  return finiteNumber(value, path);
}

export function parseMetric(value: unknown, path = "metric"): Metric {
  const item = record(value, path);
  const window = record(item.window, `${path}.window`);
  const parsed: Metric = {
    metric_id: text(item.metric_id, `${path}.metric_id`),
    definition: text(item.definition, `${path}.definition`),
    source: item.source === null ? null : source(item.source, `${path}.source`),
    scope: array(item.scope, `${path}.scope`, scope),
    window: {
      started_at: nullableText(window.started_at, `${path}.window.started_at`),
      ended_at: nullableText(window.ended_at, `${path}.window.ended_at`),
    },
    generated_at: text(item.generated_at, `${path}.generated_at`),
    freshness: freshness(item.freshness, `${path}.freshness`),
    availability: oneOf(item.availability, ["available", "unavailable", "unsupported", "not_configured", "loading", "degraded", "failed", "stale", "unknown"] as const, `${path}.availability`),
    value: metricValue(item.value, `${path}.value`),
    unit: nullableText(item.unit, `${path}.unit`),
    denominator: nullableText(item.denominator, `${path}.denominator`),
    reconciliation: oneOf(item.reconciliation, ["reconciled", "explained", "unreconciled", "not_applicable", "unknown"] as const, `${path}.reconciliation`),
    evidence: array(item.evidence, `${path}.evidence`, evidence),
    claim_ref: nullableText(item.claim_ref, `${path}.claim_ref`),
  };

  if (parsed.availability === "available") {
    if (parsed.source === null) throw new Error(`${path}.source: required when available`);
    if (parsed.freshness.state !== "fresh") throw new Error(`${path}.freshness: available metric must be fresh`);
    if (parsed.value === null) throw new Error(`${path}.value: required when available`);
    if (parsed.unit === null || parsed.unit.length === 0) throw new Error(`${path}.unit: required when available`);
    if (parsed.evidence.length === 0) throw new Error(`${path}.evidence: required when available`);
  }
  if (["unavailable", "unsupported", "not_configured", "loading", "failed", "unknown"].includes(parsed.availability) && parsed.value !== null) {
    throw new Error(`${path}.value: must be null when unavailable`);
  }
  return parsed;
}

function agentSession(value: unknown, path: string): AgentSessionRef {
  const item = record(value, path);
  return {
    session_id: text(item.session_id, `${path}.session_id`),
    started_at: item.started_at === undefined ? undefined : nullableText(item.started_at, `${path}.started_at`),
    ended_at: item.ended_at === undefined ? undefined : nullableText(item.ended_at, `${path}.ended_at`),
    identity_confidence: oneOf(item.identity_confidence, ["host_verified", "observed", "configured", "declared", "conflicting", "unattributed"] as const, `${path}.identity_confidence`),
    evidence: array(item.evidence, `${path}.evidence`, evidence),
  };
}

function agentCapability(value: unknown, path: string): AgentCapabilityState {
  const item = record(value, path);
  const parsed: AgentCapabilityState = {
    capability: oneOf(item.capability, [
      "discovery", "identity", "action_interception", "mcp_protection", "automatic_setup",
      "token_intelligence", "session_attribution", "community_enforcement", "host_correlation",
      "enterprise_scope_coverage",
    ] as const, `${path}.capability`),
    availability: oneOf(item.availability, ["available", "unavailable", "unsupported", "not_configured", "loading", "degraded", "failed", "stale", "unknown"] as const, `${path}.availability`),
    support: oneOf(item.support, ["supported", "partial", "experimental", "unsupported", "unknown"] as const, `${path}.support`),
    evidence: array(item.evidence, `${path}.evidence`, evidence),
    limitations: stringArray(item.limitations, `${path}.limitations`),
    observed_at: nullableText(item.observed_at, `${path}.observed_at`),
  };
  if ((parsed.availability === "available" || ["supported", "partial"].includes(parsed.support))
    && (parsed.evidence.length === 0 || parsed.observed_at === null)) {
    throw new Error(`${path}: available or supported capability requires evidence and observation time`);
  }
  return parsed;
}

const KERNEL_MODES = ["off", "observe", "enforce"] as const;
const KERNEL_KEY = /^[a-z][a-z0-9_]{0,31}$/;
const KERNEL_WORDS_MAX = 200;
const KERNEL_LIST_MAX = 16;

function kernelKey(value: unknown, path: string): string {
  const key = text(value, path);
  if (!KERNEL_KEY.test(key)) throw new Error(`${path}: expected a key of [a-z0-9_], at most 32`);
  return key;
}

function kernelWords(value: unknown, path: string): string {
  const words = text(value, path);
  if (words.length === 0 || words.length > KERNEL_WORDS_MAX) throw new Error(`${path}: expected 1 to ${KERNEL_WORDS_MAX} characters`);
  return words;
}

function bounded<T>(value: unknown, path: string, parse: (item: unknown, path: string) => T): T[] {
  const items = array(value, path, parse);
  if (items.length > KERNEL_LIST_MAX) throw new Error(`${path}: more than ${KERNEL_LIST_MAX}`);
  return items;
}

/**
 * The host's kernel protection over one type of agent, checked for its
 * shape only: the part keys are the host's. Throws on anything else; the
 * caller drops the field, never the subject.
 */
function agentKernel(value: unknown, path: string): AgentKernel {
  const item = record(value, path);
  const watch = record(item.watch, `${path}.watch`);
  const parsed: AgentKernel = {
    mode: oneOf(item.mode, KERNEL_MODES, `${path}.mode`),
    strict: bool(item.strict, `${path}.strict`),
    parts: bounded(item.parts, `${path}.parts`, (part, at) => {
      const entry = record(part, at);
      return {
        key: kernelKey(entry.key, `${at}.key`),
        effective: oneOf(entry.effective, KERNEL_MODES, `${at}.effective`),
        ...(entry.why === undefined ? {} : { why: kernelWords(entry.why, `${at}.why`) }),
      };
    }),
    watch: {
      since: nullableText(watch.since, `${path}.watch.since`),
      sessions: integer(watch.sessions, `${path}.watch.sessions`),
      agent_starts: integer(watch.agent_starts, `${path}.watch.agent_starts`),
      would_refuse: bounded(watch.would_refuse, `${path}.watch.would_refuse`, (entry, at) => {
        const refusal = record(entry, at);
        return { key: kernelKey(refusal.key, `${at}.key`), n: integer(refusal.n, `${at}.n`) };
      }),
    },
    ready: bool(item.ready, `${path}.ready`),
    blockers: bounded(item.blockers, `${path}.blockers`, kernelWords),
    ...(item.checked_at === undefined ? {} : { checked_at: nullableText(item.checked_at, `${path}.checked_at`) }),
  };
  return parsed;
}

/** `kernel` when it is there and holds its shape; nothing otherwise. */
function agentKernelOf(value: unknown, path: string): Pick<AgentSubject, "kernel"> {
  if (value === undefined) return {};
  try {
    return { kernel: agentKernel(value, path) };
  } catch {
    return {};
  }
}

const HOLD_UNIT = /^[A-Za-z0-9][A-Za-z0-9._:@-]{0,250}\.service$/;

function holdWords(value: unknown, path: string, max: number): string {
  const words = text(value, path);
  if (words.trim() === "") throw new Error(`${path}: empty`);
  if (words.length > max) throw new Error(`${path}: longer than ${max} characters`);
  return words;
}

function agentHold(value: unknown, path: string): AgentHold {
  const item = record(value, path);
  const state = oneOf(item.state, ["held", "stopped"] as const, `${path}.state`);
  if (typeof item.unit !== "string" || !HOLD_UNIT.test(item.unit)) throw new Error(`${path}.unit: not a systemd service unit`);
  if (item.frozen !== null && typeof item.frozen !== "boolean") throw new Error(`${path}.frozen: expected a boolean or null`);
  const words = holdWords(item.words, `${path}.words`, 300);
  if (item.resume_step === undefined) return { state, unit: item.unit, frozen: item.frozen, words };
  // Only a held agent has a way back to offer; InnerWarden did not stop a stopped one.
  if (state === "stopped") throw new Error(`${path}.resume_step: a stopped agent has no resume step`);
  const step = record(item.resume_step, `${path}.resume_step`);
  return {
    state,
    unit: item.unit,
    frozen: item.frozen,
    words,
    resume_step: {
      label: holdWords(step.label, `${path}.resume_step.label`, 120),
      command: holdWords(step.command, `${path}.resume_step.command`, 400),
      line: holdWords(step.line, `${path}.resume_step.line`, 300),
    },
  };
}

/** `hold` when it is there and holds its shape; nothing otherwise: a malformed one is dropped alone, as if not read. */
function agentHoldOf(value: unknown, path: string): Pick<AgentSubject, "hold"> {
  if (value === undefined || value === null) return {};
  try {
    return { hold: agentHold(value, path) };
  } catch {
    return {};
  }
}

function agentSubject(value: unknown, path: string): AgentSubject {
  const item = record(value, path);
  const parsed: AgentSubject = {
    agent_id: text(item.agent_id, `${path}.agent_id`),
    principal: nullableText(item.principal, `${path}.principal`),
    product: nullableText(item.product, `${path}.product`),
    provider: nullableText(item.provider, `${path}.provider`),
    agent_class: oneOf(item.agent_class, ["coding", "autonomous", "mcp_based", "custom", "unknown"] as const, `${path}.agent_class`),
    runtime: nullableText(item.runtime, `${path}.runtime`),
    model: nullableText(item.model, `${path}.model`),
    identity_confidence: oneOf(item.identity_confidence, ["host_verified", "observed", "configured", "declared", "conflicting", "unattributed"] as const, `${path}.identity_confidence`),
    identity_evidence: array(item.identity_evidence, `${path}.identity_evidence`, evidence),
    sessions: array(item.sessions, `${path}.sessions`, agentSession),
    capabilities: array(item.capabilities, `${path}.capabilities`, agentCapability),
    // Guardrail liveness fields are additive: a producer that predates them
    // omits them entirely, and absence normalizes to null (unknown), never to
    // a value that could read as evidence.
    guardrail_mode: item.guardrail_mode === undefined ? null : nullableText(item.guardrail_mode, `${path}.guardrail_mode`),
    guardrail_configured_at: item.guardrail_configured_at === undefined ? null : nullableText(item.guardrail_configured_at, `${path}.guardrail_configured_at`),
    guardrail_recorded_activity: item.guardrail_recorded_activity === undefined ? null : nullableInteger(item.guardrail_recorded_activity, `${path}.guardrail_recorded_activity`),
    guardrail_last_observed_at: item.guardrail_last_observed_at === undefined ? null : nullableText(item.guardrail_last_observed_at, `${path}.guardrail_last_observed_at`),
    ...agentKernelOf(item.kernel, `${path}.kernel`),
    ...agentHoldOf(item.hold, `${path}.hold`),
  };
  if (parsed.identity_confidence === "host_verified"
    && !parsed.identity_evidence.some((entry) => entry.integrity === "verified")) {
    throw new Error(`${path}.identity_evidence: host-verified identity requires verified evidence`);
  }
  return parsed;
}

export function parseAgentInventory(value: unknown): AgentInventory {
  const item = record(value, "agents");
  if (item.schema_version !== DASHBOARD_SCHEMA_VERSION) throw new Error("agents.schema_version: unsupported contract version");
  return {
    schema_version: DASHBOARD_SCHEMA_VERSION,
    generated_at: text(item.generated_at, "agents.generated_at"),
    availability: oneOf(item.availability, ["available", "unavailable", "unsupported", "not_configured", "loading", "degraded", "failed", "stale", "unknown"] as const, "agents.availability"),
    discovery_limited: bool(item.discovery_limited, "agents.discovery_limited"),
    subjects: array(item.subjects, "agents.subjects", agentSubject),
  };
}

function nullableDecimal(value: unknown, path: string): string | null {
  if (value === null) return null;
  const parsed = text(value, path);
  if (!/^(0|[1-9][0-9]*)$/.test(parsed)) throw new Error(`${path}: expected canonical non-negative decimal string`);
  return parsed;
}

function tokenCounters(value: unknown, path: string): TokenCounterSet {
  const item = record(value, path);
  return {
    total: nullableDecimal(item.total, `${path}.total`),
    input: nullableDecimal(item.input, `${path}.input`),
    output: nullableDecimal(item.output, `${path}.output`),
    cache_read_input: nullableDecimal(item.cache_read_input, `${path}.cache_read_input`),
    cached_input: nullableDecimal(item.cached_input, `${path}.cached_input`),
    cache_creation_input: nullableDecimal(item.cache_creation_input, `${path}.cache_creation_input`),
    reasoning_output: nullableDecimal(item.reasoning_output, `${path}.reasoning_output`),
  };
}

function hasTokenCounter(counters: TokenCounterSet): boolean {
  return Object.values(counters).some((counter) => counter !== null);
}

function tokenProvider(value: unknown, path: string): TokenProviderUsage {
  const item = record(value, path);
  const parsed: TokenProviderUsage = {
    agent_id: text(item.agent_id, `${path}.agent_id`),
    display_name: text(item.display_name, `${path}.display_name`),
    availability: oneOf(item.availability, ["available", "unavailable", "unsupported", "not_configured", "loading", "degraded", "failed", "stale", "unknown"] as const, `${path}.availability`),
    counters: tokenCounters(item.counters, `${path}.counters`),
    sessions: nullableDecimal(item.sessions, `${path}.sessions`),
    last_observed_at: nullableText(item.last_observed_at, `${path}.last_observed_at`),
    provenance: source(item.provenance, `${path}.provenance`),
    note: text(item.note, `${path}.note`),
  };
  if (parsed.availability === "available") {
    if (parsed.last_observed_at === null || !hasTokenCounter(parsed.counters)) {
      throw new Error(`${path}: available token source requires an observation time and at least one counter`);
    }
  } else if (["unavailable", "unsupported", "not_configured", "loading", "failed", "unknown"].includes(parsed.availability)) {
    if (parsed.sessions !== null || parsed.last_observed_at !== null || hasTokenCounter(parsed.counters)) {
      throw new Error(`${path}: unavailable token source must not expose inferred counters or observations`);
    }
  }
  return parsed;
}

export function parseTokenIntelligence(value: unknown): TokenIntelligence {
  const item = record(value, "token_intelligence");
  if (item.schema_version !== DASHBOARD_SCHEMA_VERSION) throw new Error("token_intelligence.schema_version: unsupported contract version");
  const availability = oneOf(item.availability, ["available", "unavailable", "unsupported", "not_configured", "loading", "degraded", "failed", "stale", "unknown"] as const, "token_intelligence.availability");
  const scopeValue = oneOf(item.scope, ["available_local_history", "no_supported_history", "unknown"] as const, "token_intelligence.scope");
  const totals = item.totals === null ? null : tokenCounters(item.totals, "token_intelligence.totals");
  const providers = array(item.providers, "token_intelligence.providers", tokenProvider);
  if (availability === "available") {
    if (scopeValue !== "available_local_history" || totals === null || !hasTokenCounter(totals)
      || !providers.some((provider) => provider.availability === "available")) {
      throw new Error("token_intelligence: available state requires local history, totals and an available provider");
    }
  } else if (scopeValue === "available_local_history" || totals !== null) {
    throw new Error("token_intelligence: unavailable state must not claim available history or totals");
  }
  return {
    schema_version: DASHBOARD_SCHEMA_VERSION,
    generated_at: text(item.generated_at, "token_intelligence.generated_at"),
    availability,
    scope: scopeValue,
    totals,
    providers,
  };
}
