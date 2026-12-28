import { useEffect, useState, type ReactNode } from "react";
import { SetupNudge } from "../components/SetupNudge";
import { AskAgent, CommandCopy, type AgentAsk } from "../components/AskAgent";
import { planLabel, usePlan, type Plan } from "../plan-of";
import { headline, type Headline } from "../components/HeadlineAnswer";
import { TechnicalOnly, useTechnicalDetail } from "../components/TechnicalDetail";
import {
  fetchOverview,
  type DashboardMeta,
  type DecisionSummary,
  type GuardrailMode,
  type Overview,
  type ProvenAgent,
} from "../api";
import type { CaseLane, CaseListWindow } from "../api/cases";
import type { DashboardAccess } from "../api/v1";
import { DecidedBy } from "../components/DecidedBy";
import { LaneCards, outcomeTone, type LaneOpenOptions } from "../components/LaneCards";
import { TONE_HEX } from "../components/viz";
import { MachineIntelligence } from "../components/MachineIntelligence";
import { Outcome } from "../components/Outcome";
import { SensorActivity } from "../components/SensorActivity";
import { Verdict } from "../components/Verdict";
import { LANE_COPY, overviewLaneCards, type LaneCard } from "../lanes";
import { OVERVIEW_AGENTS_TOUR_STEP_KEY, OVERVIEW_SENSOR_TOUR_STEP_KEY, TOUR_ABSENT_ATTRIBUTE } from "../components/tourKeys";
import { hasControlCharacters, humanizeToken, normaliseMode, formatCount } from "../presentation";
import { When } from "../components/When";
import { isCaseListWindow, WINDOW_WORDS } from "../windows";
import { countWords } from "../readCount";
import { EMPTY_BODY, EYEBROW_CYAN, EYEBROW_SLATE, SECTION_HEAD, STAT_VALUE, TITLE_SM, TONE_AMBER, TONE_BLUE } from "../components/classes";

type ActivityLink = { id?: string; session?: string; verdict?: string; action?: string };

/**
 * Where one recorded decision on this screen leads when clicked.
 *
 * - `case`: the server named the unified case this decision belongs to, and the
 *   shell can open the Cases screen, so the entry deep-links to that case.
 * - `activity`: Community's decision record IS its case surface (one place per
 *   product, not two screens over the same graph), so the entry opens Activity
 *   with this decision selected.
 * - `none`: there is nowhere real to go. The entry must then not look
 *   clickable, because a link that bounces back to Overview teaches the
 *   operator that clicking is pointless. This is what every Enterprise entry
 *   did before the server sent `case_id`.
 */
export type DecisionEntryLink =
  | { kind: "case"; caseId: string }
  | { kind: "activity" }
  | { kind: "none" };

export function decisionEntryLink(
  caseId: string | undefined,
  edition: "community" | "enterprise" | undefined,
  canOpenCase: boolean,
): DecisionEntryLink {
  if (caseId && canOpenCase) return { kind: "case", caseId };
  if (edition === "community") return { kind: "activity" };
  return { kind: "none" };
}

/**
 * The "view everything" step out of the Decision record section.
 *
 * Community goes to Activity, its decision record. Enterprise goes to Cases
 * when the shell offers it; when it does not, the button is hidden rather than
 * rendered as a link that silently lands back on Overview.
 *
 * On a host that files cases into lanes it goes to the agent's lane (`lane`),
 * where these decisions are, instead of the whole case list: the button used
 * to open every case on the host, thousands of them, beside a record counting
 * a handful of agent decisions, and told the reader to find them with a
 * filter. A host that does not serve lanes keeps the old destination, because
 * its Cases screen cannot open a lane.
 */
export function decisionRecordCta(
  edition: "community" | "enterprise" | undefined,
  canOpenCase: boolean,
  lanesServed = false,
): { kind: "cases" | "lane" | "activity" | "hidden"; label: string } {
  if (edition === "community") return { kind: "activity", label: "View all activity" };
  if (canOpenCase && lanesServed) return { kind: "lane", label: "View all in Cases" };
  if (canOpenCase) return { kind: "cases", label: "View all in Cases" };
  return { kind: "hidden", label: "" };
}

/**
 * What the Decision record section says: its "view everything" button, the
 * headline above the tiles, and the three verdict counts the tiles show.
 *
 * One function decides all of it from what the host sent, so the headline's
 * remedy and the button beside it read ONE decision about where "everything"
 * lives and can never name different screens. This was once two calls in the
 * render, and nothing checked that the remedy followed the button: hardcoding
 * the remedy back to "activity" sent every paid reader to an Activity tab their
 * shell does not have, and every test stayed green. Being a pure function of
 * its inputs is what lets a test hand it a paid shell and read the answer.
 */
export function decisionRecord(
  overview: Overview,
  edition: "community" | "enterprise" | undefined,
  canOpenCase: boolean,
  mode: GuardrailMode,
  lanesServed = false,
): {
  cta: ReturnType<typeof decisionRecordCta>;
  summary: Headline;
  denyVerdicts: number;
  reviewVerdicts: number;
  allowVerdicts: number;
} {
  const denyVerdicts = overview.deny_verdicts ?? overview.blocked;
  const reviewVerdicts = overview.review_verdicts ?? overview.review;
  const allowVerdicts = overview.allow_verdicts ?? overview.allowed;
  const cta = decisionRecordCta(edition, canOpenCase, lanesServed);
  // Computed from what the host already sent: no new field, no extra request.
  const summary = headline({
    needsReview: reviewVerdicts,
    reviewListedIn: cta.kind,
    // Recent activity lists verdicts only from `recent_decisions`; the older
    // `recent_blocks` fallback holds denies alone. See `recentShowsDecisions`.
    recentShowsDecisions: (overview.recent_decisions?.length ?? 0) > 0,
    denyVerdicts,
    // `?? null`, never `?? 0`: a host that sends no outcome figures has not
    // said it stopped nothing, and the headline must not read it as if it had.
    blockedBeforeExecution: overview.actual_blocks ?? null,
    wouldBlock: overview.would_block ?? null,
    screened: overview.screened ?? null,
    outcomesUnknown: overview.outcomes_unknown ?? null,
    deniesWithoutBlock: overview.denies_without_block ?? null,
    monitorOnly: mode === "monitor",
    unprovenAgents: 0,
  });
  return { cta, summary, denyVerdicts, reviewVerdicts, allowVerdicts };
}

/**
 * What the "Recorded decisions" tile is a count OF, and over what span.
 *
 * The number is `Overview.commands`: every decision node in the guard graph, for
 * the whole life of that file, ungrouped and unwindowed. The screen its CTA
 * opens counts CASES, and counts them inside a window that defaults to the last
 * 24 hours. An operator read 17 here and 1 there and reasonably took it for
 * data loss, because neither screen said what it was counting or over how long.
 *
 * Stating the span is the fix. Making the two numbers equal is not available:
 * they are different units, and the honest move when a screen cannot compare is
 * to say what each figure means rather than to bend one into the other.
 */
export function recordedDecisionsDetail(sessions: number): string {
  // NOT "all time". `Graph::prune` drops the oldest nodes past MAX_NODES and
  // sheds another tenth on top, so the store is bounded and the oldest
  // decisions are gone. Saying "all time" over a pruned record is the same
  // class of claim this whole pass is removing.
  return `No time window, across ${sessions} session${sessions === 1 ? "" : "s"}`;
}

/**
 * The footnote under Risk signals, which says what those bars count.
 *
 * They count rule CATEGORIES matched, never decisions. One decision can match
 * several categories at once, and a decision whose rule carries no category
 * matches none at all (every built-in MCP rule is in that state today), so the
 * column does not and cannot add up to the deny count printed beside it. An
 * operator compared "3" here with "11 deny verdicts" there and read the gap as
 * missing signal.
 *
 * The card also shows only the most frequent few of what the host sent, so it
 * says when it is not showing everything. Neither half may be fixed by making
 * the numbers match: they are different units, and forcing them together would
 * print a figure no rule match supports.
 */
export function riskSignalsFootnote(shown: number, sent: number): string {
  const unit = "These count rule categories matched, not decisions: one decision can match several, "
    + "and a decision whose rule carries no category matches none, so they do not add up to the "
    + "verdict counts above.";
  const truncated = sent > shown ? ` Showing the ${shown} most frequent.` : "";
  return `${unit}${truncated} A match is not a confirmed attack; a user or model decision may still `
    + "allow a matched action.";
}

export function Home({
  meta,
  onOpenActivity,
  onOpenCase,
  onOpenQueue,
  onOpenLane,
  machinePanels,
  edition,
  dashboardAccess,
  onOpenAuditTrail,
}: {
  meta?: DashboardMeta;
  /** What this dashboard can change, as the server said it; see `dashboardAccessClaim`. */
  dashboardAccess?: DashboardAccess;
  /**
   * Opens the screen that lists the admin audit trail, when the server named
   * one and the shell offers it (`audit_trail_view`). The claim that every
   * change "lands in the admin audit trail" then links to it.
   */
  onOpenAuditTrail?: () => void;
  onOpenActivity: (target?: ActivityLink) => void;
  /**
   * Opens the Cases screen, optionally with one case selected, and with the
   * lane it belongs to when the link came from a lane card. Provided only
   * when the shell actually has a Cases screen to open; its absence makes
   * every case link degrade per `decisionEntryLink`.
   */
  onOpenCase?: (caseId?: string, lane?: CaseLane, window?: CaseListWindow) => void;
  /**
   * Opens the Cases screen on one lane. Provided only when the shell has a
   * Cases screen; a lane card without it links nowhere (`laneLink`).
   */
  onOpenLane?: (lane: CaseLane, options: LaneOpenOptions) => void;
  /** Which of the agent and token panels the shell offers; see `LanesOverview`. */
  machinePanels?: MachinePanels;
  /**
   * Opens the Cases screen on the queue of what is waiting for a decision.
   * The "waiting on you" line is a dead end without it: a number, and no way
   * to get to the cases it counts.
   */
  onOpenQueue?: (options?: QueueOpenOptions) => void;
  /**
   * Drives whether the Active Defence card is an offer or noise. Absent means
   * the edition has not resolved yet, which is treated as "do not offer" --
   * an upsell is the wrong thing to guess about.
   */
  edition?: "community" | "enterprise";
}) {
  const [overview, setOverview] = useState<Overview>();
  const [error, setError] = useState<string>();
  const [fetching, setFetching] = useState(true);

  useEffect(() => {
    let active = true;
    let inFlight = false;
    const load = () => {
      if (inFlight) return;
      inFlight = true;
      setFetching(true);
      fetchOverview()
        .then((data) => {
          if (!active) return;
          setOverview(data);
          setError(undefined);
        })
        .catch((reason) => {
          if (active) setError(String(reason));
        })
        .finally(() => {
          inFlight = false;
          if (active) setFetching(false);
        });
    };
    load();
    const timer = setInterval(load, 4_000);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, []);

  if (!overview && error) return <FullError message={error} />;
  if (!overview) return <OverviewSkeleton />;

  // A producer that omits a required field is a stated fault, not a blank page.
  //
  // `top_categories` and `recent_blocks` are non-optional in the Overview
  // contract, so the code below indexed and sliced them directly. When a server
  // answered without them the screen threw
  // `Cannot read properties of undefined (reading 'slice')` during render and the
  // whole dashboard went WHITE -- no message, no partial render, nothing in the
  // UI to say which side was at fault. Defaulting to `[]` would be worse: it
  // would report "no recent activity" for a host whose activity was simply never
  // sent.
  const missing = missingOverviewFields(overview);
  if (missing.length > 0) {
    return (
      <FullError
        message={`This dashboard asked the local InnerWarden process for the overview and got a \
reply with no ${missing.join(" and no ")} in it, so the figures below cannot be shown. The reply \
was incomplete; it does not mean this host is idle.`}
      />
    );
  }

  return (
    <OverviewScreen
      overview={overview}
      meta={meta}
      edition={edition}
      fetching={fetching}
      reconnecting={error !== undefined}
      onOpenActivity={onOpenActivity}
      onOpenCase={onOpenCase}
      onOpenQueue={onOpenQueue}
      onOpenLane={onOpenLane}
      machinePanels={machinePanels}
      dashboardAccess={dashboardAccess}
      onOpenAuditTrail={onOpenAuditTrail}
    />
  );
}

/**
 * The Overview once the host has answered, with nothing fetched here, so a
 * test can render every branch from a payload it hands in.
 *
 * Two layouts, chosen by what the HOST sent, never by the edition:
 *
 *  - No `lanes` (every Community host, and every paid host older than the
 *    field): exactly the page this was before lanes existed, element for
 *    element. `Home.lanes.render.test.tsx` pins that markup.
 *  - `lanes`: the three questions lead, one card each. What the page used to
 *    lead with (the posture hero, the agent and token panels, the sensor
 *    chart, the decision tiles, "What the guardrail actually did" and the
 *    risk signals) is still here, whole, behind the technical switch for
 *    whoever wants the numbers behind the cards. What changes what a reader
 *    should DO stays visible in both views: the host's waiting line, a
 *    decision record that is flagging something, and the recent decisions.
 */
export function OverviewScreen({
  overview,
  meta,
  edition,
  fetching = false,
  reconnecting = false,
  onOpenActivity,
  onOpenCase,
  onOpenQueue,
  onOpenLane,
  machinePanels,
  dashboardAccess,
  onOpenAuditTrail,
}: {
  overview: Overview;
  meta?: DashboardMeta;
  edition?: "community" | "enterprise";
  dashboardAccess?: DashboardAccess;
  /** See `Home`'s `onOpenAuditTrail`. */
  onOpenAuditTrail?: () => void;
  fetching?: boolean;
  reconnecting?: boolean;
  onOpenActivity: (target?: ActivityLink) => void;
  onOpenCase?: (caseId?: string, lane?: CaseLane, window?: CaseListWindow) => void;
  onOpenQueue?: (options?: QueueOpenOptions) => void;
  onOpenLane?: (lane: CaseLane, options: LaneOpenOptions) => void;
  machinePanels?: MachinePanels;
}) {
  const [technical] = useTechnicalDetail();
  const mode = normaliseMode(meta);
  const guardedAgents = meta?.guardrail?.guarded_agents;
  const laneCards = overviewLaneCards(overview.lanes);
  const accessClaim = dashboardAccessClaim(edition, dashboardAccess);

  if (laneCards !== undefined) {
    return (
      <LanesOverview
        overview={overview}
        laneCards={laneCards}
        technical={technical}
        mode={mode}
        edition={edition}
        guardedAgents={guardedAgents}
        fetching={fetching}
        reconnecting={reconnecting}
        onOpenActivity={onOpenActivity}
        onOpenCase={onOpenCase}
        onOpenQueue={onOpenQueue}
        onOpenLane={onOpenLane}
        machinePanels={machinePanels}
        accessClaim={accessClaim}
        onOpenAuditTrail={onOpenAuditTrail}
        // `?? false` reads an older server the way the layout without lanes
        // reads it: as an offer.
        activeDefenceInstalled={meta?.active_defence_installed ?? false}
      />
    );
  }

  return (
    <div className="min-w-0 space-y-6 sm:space-y-8" aria-busy={fetching}>
      {reconnecting && <ReconnectingNotice />}

      <PostureHero mode={mode} edition={edition} decisions={overview.commands} sessions={overview.sessions} guardedAgents={guardedAgents} hostHeadline={overview.headline} accessClaim={accessClaim} onOpenAuditTrail={onOpenAuditTrail} />

      <MachineIntelligence edition={edition} />

      {/* Renders nothing at all where `/api/sensors` is not served, which is
          every Community host. It is mounted unconditionally rather than gated
          on `edition` so the panel appears from the endpoint that actually has
          the data, not from a label the shell resolved separately. */}
      <SensorActivity />

      <OverviewRecord
        overview={overview}
        mode={mode}
        edition={edition}
        guardedAgents={guardedAgents}
        onOpenActivity={onOpenActivity}
        onOpenCase={onOpenCase}
        onOpenQueue={onOpenQueue}
      />

      {edition === "enterprise" ? null : <CommunityIncluded />}
      {/* `?? false` reads an older server, which does not send the field, the
          way it always read it: as an offer. Being wrong toward offering is
          recoverable; being wrong toward silence hides the product. */}
      {edition === "community" ? (
        <ActiveDefenceCard installed={meta?.active_defence_installed ?? false} />
      ) : null}
    </div>
  );
}

/** Which of the agent and token panels this shell may show; see `LanesOverview`. */
export type MachinePanels = { agents: boolean; tokens: boolean };

function ReconnectingNotice() {
  return (
    <div role="status" className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-900">
      <span>Reconnecting to the local dashboard. The figures below may be slightly out of date.</span>
      <span className="text-xs font-medium text-amber-700">Last good response retained</span>
    </div>
  );
}

/**
 * The Overview on a host that answers the three questions.
 *
 * The decision record keeps its place in the plain view only while it is
 * flagging something (`tone === "attention"`): agent actions flagged for a
 * person, or verdicts whose outcome was never recorded. A calm record is the
 * agent card's evidence, and moves behind the switch with its tiles.
 *
 * The agent and token panels follow the shell: on a paid host whose bootstrap
 * says the source is `not_configured`, the nav already offers no tab for it,
 * and the panel here said "none wired to a guardrail" about an agent the host
 * was screening through another path. On this layout they render only where
 * the source is configured, and only in the technical view. The layout
 * without lanes keeps them as they were.
 */
function LanesOverview({
  overview,
  laneCards,
  technical,
  mode,
  edition,
  guardedAgents,
  fetching,
  reconnecting,
  onOpenActivity,
  onOpenCase,
  onOpenQueue,
  onOpenLane,
  machinePanels,
  activeDefenceInstalled,
  accessClaim,
  onOpenAuditTrail,
}: {
  overview: Overview;
  laneCards: LaneCard[];
  technical: boolean;
  activeDefenceInstalled: boolean;
  accessClaim?: string;
  onOpenAuditTrail?: () => void;
  mode: GuardrailMode;
  edition?: "community" | "enterprise";
  guardedAgents?: number;
  fetching: boolean;
  reconnecting: boolean;
  onOpenActivity: (target?: ActivityLink) => void;
  onOpenCase?: (caseId?: string, lane?: CaseLane, window?: CaseListWindow) => void;
  onOpenQueue?: (options?: QueueOpenOptions) => void;
  onOpenLane?: (lane: CaseLane, options: LaneOpenOptions) => void;
  machinePanels?: MachinePanels;
}) {
  const hasDecisions = overview.commands > 0;
  const record = hasDecisions
    ? decisionRecord(overview, edition, onOpenCase !== undefined, mode, onOpenLane !== undefined)
    : undefined;
  const showRecord = record !== undefined && (technical || record.summary.tone === "attention");
  const recent = (overview.recent_decisions ?? overview.recent_blocks).slice(0, 5);
  const agents = machinePanels?.agents ?? true;
  const tokens = machinePanels?.tokens ?? true;
  const absentFromTour = lanesTourAbsent(technical, agents);
  return (
    <div className="min-w-0 space-y-6 sm:space-y-8" aria-busy={fetching}>
      {reconnecting && <ReconnectingNotice />}
      {absentFromTour.length > 0 ? <span hidden {...{ [TOUR_ABSENT_ATTRIBUTE]: absentFromTour.join(" ") }} /> : null}

      <SetupNudge />

      <LaneCards
        cards={cardsWithWaitingFloor(laneCards, waitingCount(overview.waiting))}
        // What waits on the person comes first, under the page's heading and
        // before the cards: under them, "51 waiting on you" was the last line
        // of the third card.
        beforeCards={waitingCount(overview.waiting) === undefined && overview.host_attention === undefined ? (
          lanesWaiting(laneCards).length === 0 ? undefined : <LanesWaiting cards={laneCards} onOpenLane={onOpenLane} />
        ) : (
          <WaitingLine overview={overview} onOpenQueue={onOpenQueue} cards={laneCards} />
        )}
        edition={edition}
        onOpenLane={onOpenLane}
        onOpenCase={onOpenCase === undefined ? undefined : (caseId, lane, window) => onOpenCase(caseId, lane, window)}
        onOpenActivity={() => onOpenActivity()}
      />

      {showRecord && record !== undefined ? (
        <DecisionRecordSection
          record={record}
          overview={overview}
          tiles={technical}
          onOpenActivity={onOpenActivity}
          onOpenCase={onOpenCase}
          onOpenLane={onOpenLane}
        />
      ) : null}

      {recent.length > 0 || technical ? (
        <div className={technical ? "grid gap-6 lg:grid-cols-[minmax(0,1.35fr)_minmax(280px,.65fr)]" : ""}>
          <RecentActivity items={recent} edition={edition} onOpen={onOpenActivity} onOpenCase={onOpenCase} />
          {technical ? (
            <RiskSignals items={overview.top_categories.slice(0, 6)} sent={overview.top_categories.length} max={overview.top_categories[0]?.count ?? 0} />
          ) : null}
        </div>
      ) : null}

      <TechnicalOnly>
        <section aria-labelledby="overview-technical-title" className="space-y-6 border-t border-slate-200 pt-6 sm:space-y-8">
          <div>
            <p className={EYEBROW_CYAN}>Technical detail</p>
            <h2 id="overview-technical-title" className={STAT_VALUE}>The records behind these cards</h2>
          </div>
          <PostureHero
            mode={mode}
            edition={edition}
            decisions={overview.commands}
            sessions={overview.sessions}
            guardedAgents={guardedAgents}
            hostHeadline={overview.headline}
            headingLevel="h2"
            accessClaim={accessClaim}
            onOpenAuditTrail={onOpenAuditTrail}
          />
          {agents || tokens ? <MachineIntelligence edition={edition} showAgents={agents} showTokens={tokens} /> : null}
          <SensorActivity />
          {hasDecisions ? null : <ZeroState guardedAgents={guardedAgents} edition={edition} />}
        </section>
      </TechnicalOnly>

      {edition === "enterprise" ? null : <CommunityIncluded />}
      {edition === "community" ? (
        <ActiveDefenceCard installed={activeDefenceInstalled} />
      ) : null}
    </div>
  );
}

/**
 * The tour steps whose panels this layout does not draw in the view on
 * screen: the agent and sensor panels are in the technical section, and the
 * agent panel only where the shell offers it. The tour drops those steps
 * instead of floating a card over the page about a panel that is not there
 * (`declaredAbsent`). The sensor panel can still be absent in the technical
 * view (a host with no sensor endpoint draws none), which only the fetch can
 * tell, and the tour's own wait covers that.
 */
export function lanesTourAbsent(technical: boolean, agentsOffered: boolean): string[] {
  if (!technical) return [OVERVIEW_AGENTS_TOUR_STEP_KEY, OVERVIEW_SENSOR_TOUR_STEP_KEY];
  return agentsOffered ? [] : [OVERVIEW_AGENTS_TOUR_STEP_KEY];
}

/**
 * The guardrail's decision record, or its onboarding when it has none, and
 * the host's waiting line beside either.
 *
 * The host line used to render only in the branch for a guardrail that had
 * recorded decisions. A paid host whose agent guardrail had recorded none took
 * the onboarding branch and never said "8 addresses are waiting on you", the
 * first thing a reader who does not know the product needs from this screen.
 * That line reads the HOST layer (`host_attention`), not the guardrail, so it
 * now renders whenever the host sent it, whatever the guardrail recorded.
 * Absent, which is every Community host, it still renders nothing.
 *
 * With no decisions it sits above the onboarding steps: something waiting on
 * the host now matters more than connecting an agent later. With decisions it
 * keeps its place under the decision record.
 */
export function OverviewRecord({
  overview,
  mode,
  edition,
  guardedAgents,
  onOpenActivity,
  onOpenCase,
  onOpenQueue,
}: {
  overview: Overview;
  mode: GuardrailMode;
  edition?: "community" | "enterprise";
  guardedAgents?: number;
  onOpenActivity: (target?: ActivityLink) => void;
  onOpenCase?: (caseId?: string) => void;
  onOpenQueue?: (options?: QueueOpenOptions) => void;
}) {
  const hostAttention = <WaitingLine overview={overview} onOpenQueue={onOpenQueue} />;
  if (overview.commands === 0) {
    return (
      <>
        {hostAttention}
        <ZeroState guardedAgents={guardedAgents} edition={edition} />
      </>
    );
  }

  // One decision about where "everything" lives, read by both the button and
  // the headline's remedy, so the sentence never names a screen the button
  // beside it does not open.
  const record = decisionRecord(overview, edition, onOpenCase !== undefined, mode);
  const recent = (overview.recent_decisions ?? overview.recent_blocks).slice(0, 5);
  const maxSignal = overview.top_categories[0]?.count ?? 0;

  return (
    <>
      <DecisionRecordSection
        record={record}
        overview={overview}
        tiles
        onOpenActivity={onOpenActivity}
        onOpenCase={onOpenCase}
      />

      {hostAttention}

      <div className="grid gap-6 lg:grid-cols-[minmax(0,1.35fr)_minmax(280px,.65fr)]">
        <RecentActivity items={recent} edition={edition} onOpen={onOpenActivity} onOpenCase={onOpenCase} />
        <RiskSignals items={overview.top_categories.slice(0, 6)} sent={overview.top_categories.length} max={maxSignal} />
      </div>
    </>
  );
}

/**
 * Where the Decision record's "view everything" button goes. The record
 * counts the agent's screened commands, so on a host that files cases into
 * lanes it opens the agent's lane, spelled as the server spells it, over all
 * time: the record's counters are not windowed.
 */
export function openDecisionRecord(
  cta: ReturnType<typeof decisionRecordCta>,
  open: {
    onOpenActivity: (target?: ActivityLink) => void;
    onOpenCase?: (caseId?: string, lane?: CaseLane, window?: CaseListWindow) => void;
    onOpenLane?: (lane: CaseLane, options: LaneOpenOptions) => void;
  },
): void {
  if (cta.kind === "cases") open.onOpenCase?.();
  else if (cta.kind === "lane") open.onOpenLane?.("agent_actions", { window: "all" });
  else if (cta.kind === "activity") open.onOpenActivity();
}

/**
 * The Decision record's headline, its "view everything" button and, with
 * `tiles`, the counters under it and what the guardrail actually did. The
 * layout without lanes always shows the tiles; the lanes layout shows them in
 * the technical view only (see `LanesOverview`).
 */
function DecisionRecordSection({
  record,
  overview,
  tiles,
  onOpenActivity,
  onOpenCase,
  onOpenLane,
}: {
  record: ReturnType<typeof decisionRecord>;
  overview: Overview;
  tiles: boolean;
  onOpenActivity: (target?: ActivityLink) => void;
  onOpenCase?: (caseId?: string, lane?: CaseLane, window?: CaseListWindow) => void;
  onOpenLane?: (lane: CaseLane, options: LaneOpenOptions) => void;
}) {
  const { cta, summary, denyVerdicts, reviewVerdicts, allowVerdicts } = record;
  const openAll = () => openDecisionRecord(cta, { onOpenActivity, onOpenCase, onOpenLane });
  return (
    <>
      <section aria-labelledby="decision-summary-title">
        <div className={SECTION_HEAD}>
          <div>
            <p className={EYEBROW_CYAN}>Decision record</p>
            {/* THE ANSWER FIRST, the counters underneath as its evidence.
              * Five numbers and no conclusion left the reader to work out
              * whether they were safe, and the pairing of "252 classified
              * as unsafe" with "3 blocked before execution" reads as a
              * confession unless something explains monitor mode. */}
            <h2 id="decision-summary-title" className={STAT_VALUE}>{summary.answer}</h2>
            {summary.next ? (
              <p className="mt-1 text-sm text-slate-600">{summary.next}</p>
            ) : null}
            <TechnicalOnly>
              <p className="mt-1 text-xs uppercase tracking-wide text-slate-500">What the guardrail saw</p>
            </TechnicalOnly>
          </div>
          {cta.kind === "hidden" ? null : (
            <button
              type="button"
              onClick={openAll}
              className="text-sm font-semibold text-cyan-700 hover:text-cyan-900"
            >
              {cta.label} <span aria-hidden="true">→</span>
            </button>
          )}
        </div>
        {tiles ? (
          <DecisionCounts
            commands={overview.commands}
            sessions={overview.sessions}
            denyVerdicts={denyVerdicts}
            reviewVerdicts={reviewVerdicts}
            allowVerdicts={allowVerdicts}
            unknownVerdicts={overview.unknown_verdicts}
          />
        ) : null}
      </section>

      {tiles && (overview.actual_blocks != null || overview.would_block != null || overview.screened != null || overview.outcomes_unknown != null) && (
        <OperationalEvidence overview={overview} />
      )}
    </>
  );
}

/** The data-handling line for a dashboard that changes nothing. */
export const READ_ONLY_CLAIM = "This dashboard only reads; it changes nothing";

/** The data-handling line for a dashboard that can change the host. */
export const CONFIRMED_CHANGES_CLAIM =
  "Reads by default. Every change asks you to confirm it (and for a code where one is set), is recorded under your name and lands in the admin audit trail";

/**
 * What the Overview may say about what this dashboard changes.
 *
 * The hero ticked "This dashboard only reads; it changes nothing" on every
 * host. That is true of Community, whose dashboard API answers GET and
 * nothing else, and false of the paid dashboard, which offers block,
 * unblock, exclusions and a verdict on each case. A ticked claim that is
 * false on the edition a reviewer is looking at costs every other tick on
 * the page.
 *
 * The server's word decides when it gave one (`dashboard_access`). A server
 * older than the field has said which edition it is, and the edition is what
 * it says about this: Community reads only, the paid dashboard asks before
 * each change. With no edition resolved nothing is claimed either way.
 */
export function dashboardAccessClaim(
  edition: "community" | "enterprise" | undefined,
  declared: DashboardAccess | undefined,
): string | undefined {
  if (declared === "read_only") return READ_ONLY_CLAIM;
  if (declared === "confirmed_changes") return CONFIRMED_CHANGES_CLAIM;
  if (edition === "community") return READ_ONLY_CLAIM;
  if (edition === "enterprise") return CONFIRMED_CHANGES_CLAIM;
  return undefined;
}

/// What the `unknown` posture means on a paid host: the guardrail hook reports
/// nothing because it is not the mechanism here, and enforcement posture has a
/// screen of its own. It does NOT mean nothing is being protected.
/// Which posture copy the hero shows.
///
/// Pure so the CHOICE is testable: this package has no jsdom, and a test that
/// only compares the two constants passes even when the component picks the
/// wrong one -- which is exactly what a first attempt at this test did.
/// The product name the operator is actually looking at.
///
/// Hardcoded as "InnerWarden Community" until now, on every host. A paid box
/// therefore announced itself as the free product -- and an operator who
/// upgraded saw no change at all, which reads as the upgrade not having taken.
/// `edition` already reaches this screen; it just was not used here.
///
/// Unknown edition keeps the neutral brand rather than guessing: claiming
/// either tier before the bootstrap resolves would be a claim we cannot back.
export function editionLabel(edition?: "community" | "enterprise", plan: Plan = "pro"): string {
  // The paid shell draws both plans on one layout, so its name is the plan's
  // (the header's own word), never "Enterprise": a Community host served by
  // that shell read "InnerWarden Enterprise" under a header saying Community.
  if (edition === "enterprise") return `InnerWarden ${planLabel(plan)}`;
  if (edition === "community") return "InnerWarden Community";
  return "InnerWarden";
}

export function postureFor(mode: GuardrailMode, edition?: "community" | "enterprise") {
  return mode === "unknown" && edition === "enterprise"
    ? ENTERPRISE_UNKNOWN_POSTURE
    : POSTURES[mode];
}

export const ENTERPRISE_UNKNOWN_POSTURE = {
  label: "Guardrail decisions not recorded here",
  title: "Enforcement is reported on Protection, not by decision count.",
  body: "The agent-guard hook that records per-action decisions is not running on this host, so that counter reads zero. It is not a measure of what the host is protected by. See Protection for the enforcement layers actually in effect.",
  badge: "border-slate-300 bg-white text-slate-700",
  panel: "border-slate-200 from-white to-slate-100",
};

export const POSTURES: Record<GuardrailMode, { label: string; title: string; body: string; badge: string; panel: string }> = {
  not_configured: {
    label: "Setup needed",
    title: "Connect an agent to start screening its actions.",
    body: "Guided setup starts in monitor mode. Captured shell actions, MCP tool calls and one-off checks build the local decision record.",
    badge: "border-slate-300 bg-white text-slate-700",
    panel: "border-slate-200 from-white to-slate-100",
  },
  monitor: {
    label: "Monitor configured",
    title: "Build confidence before you turn on blocking.",
    body: "Once an agent reloads this wiring, the integrations you configured screen its activity without blocking any of it. Review the local evidence before enforcing.",
    badge: TONE_BLUE,
    panel: "border-blue-200 from-blue-50 to-white",
  },
  enforce: {
    label: "Enforce configured",
    title: "Blocking is configured for screened agent actions.",
    body: "After agents reload this wiring, enforce-capable hooks and request/response MCP calls refuse deny decisions before execution. Outcomes show what actually happened.",
    badge: TONE_BLUE,
    panel: "border-blue-200 from-blue-50 to-white",
  },
  mixed: {
    label: "Mixed configuration",
    title: "Some integrations monitor; others are configured to enforce.",
    body: "Restart changed agents, then use per-decision outcomes to distinguish observed risk from actions actually blocked.",
    badge: TONE_AMBER,
    panel: "border-amber-200 from-amber-50 to-white",
  },
  partial: {
    label: "Partial coverage",
    title: "Some local MCP servers are not wired through the guardrail.",
    body: "Reconnect that agent to apply one mode to every configured local server. The cards below report saved configuration separately from confirmed runtime state.",
    badge: "border-orange-200 bg-orange-50 text-orange-800",
    panel: "border-orange-200 from-orange-50 to-white",
  },
  unknown: {
    label: "Status unavailable",
    title: "Agent action security, with evidence.",
    body: "This version records guardrail decisions but does not report a reliable global enforcement posture.",
    badge: "border-slate-300 bg-white text-slate-700",
    panel: "border-slate-200 from-white to-slate-100",
  },
};

// Exported so a test can RENDER it and read the words it actually prints.
// The first version of this test rebuilt the merge expression inline and
// asserted on its own object, so it passed with the fix reverted: it proved
// that spreading two objects works, not that this screen honours the host.
export function PostureHero({ mode, edition, decisions, sessions, guardedAgents, hostHeadline, headingLevel = "h1", accessClaim, onOpenAuditTrail }: { mode: GuardrailMode; edition?: "community" | "enterprise"; decisions: number; sessions: number; guardedAgents?: number; hostHeadline?: { label: string; title: string; body: string }; /** `h2` where the page already has its `h1` (the lanes layout). */ headingLevel?: "h1" | "h2"; /** What this dashboard can change, from `dashboardAccessClaim`; no line when absent. */ accessClaim?: string; /** Opens the admin audit trail the claim names, when the shell has it. */ onOpenAuditTrail?: () => void }) {
  const Heading = headingLevel;
  const plan = usePlan();
  // The `unknown` copy is written for Community: "this version records guardrail
  // decisions" describes the free hook, and the decision count is the free
  // product's headline. On an Enterprise host that hook is often not installed
  // at all -- the paid stack is what protects it -- so the same words turn a
  // correct zero into a claim that the product is idle. Observed on the
  // production box: 0 decisions on screen while 6,047 incidents sat in its
  // graph. The number was right; the sentence around it was not.
  // The HOST decides the sentence when it offers one.
  //
  // `postureFor` picks from a table keyed on the guardrail mode, and on a paid
  // host that mode is `unknown`, which selected a constant stating the decision
  // counter reads zero. The host computes the real sentence from the same
  // counters it just sent (`agent/src/dashboard/guard_headline.rs`), and the
  // screen ignored it. Measured on live.innerwarden.com 2026-08-31: the page
  // said the counter reads zero beside a payload carrying 8 screened commands
  // and 5 deny verdicts.
  //
  // Colours stay local because they are presentation; only the words come from
  // the host, and only when it sent them.
  const posture = { ...postureFor(mode, edition), ...(hostHeadline ?? {}) };
  return (
    <section className={`overflow-hidden rounded-2xl border bg-gradient-to-br ${posture.panel}`} aria-labelledby="posture-title">
      <div className="grid gap-6 px-5 py-6 sm:px-7 sm:py-8 lg:grid-cols-[minmax(0,1fr)_280px] lg:items-center">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <span className={`inline-flex items-center gap-2 rounded-full border px-3 py-1 text-xs font-semibold ${posture.badge}`}>
              <span className="h-1.5 w-1.5 rounded-full bg-current opacity-70" aria-hidden="true" />
              {posture.label}
            </span>
            {guardedAgents != null && (
              <span className="text-xs font-medium text-slate-600">
                {guardedAgents} agent integration{guardedAgents === 1 ? "" : "s"} configured
              </span>
            )}
          </div>
          <p className="mt-5 text-xs font-semibold uppercase tracking-[0.16em] text-cyan-700">{editionLabel(edition, plan)}</p>
          <Heading id="posture-title" className="mt-2 max-w-3xl text-2xl font-semibold tracking-tight text-slate-950 sm:text-3xl">
            {posture.title}
          </Heading>
          <p className="mt-3 max-w-2xl text-sm leading-6 text-slate-600 sm:text-base">{posture.body}</p>
          {/* These three lines were a permanent strip across the hero. They are
              true, and they are the same three sentences on every load of every
              host forever, which is the definition of copy an operator stops
              reading. The facts stay, one click down, where somebody who wants
              them can find them. */}
          <details className="mt-5 max-w-2xl">
            <summary className="cursor-pointer text-xs font-medium text-slate-500 hover:text-slate-700">
              How this dashboard handles your data
            </summary>
            <ul className="mt-2 flex flex-wrap gap-x-5 gap-y-2 text-xs font-medium text-slate-600">
              <TrustItem>Rules are evaluated on this machine</TrustItem>
              {accessClaim === undefined ? null : (
                <TrustItem>
                  {accessClaim}
                  {/* The claim names a trail; where the server named the
                      screen that lists it, the claim leads there. Without
                      one the line is exactly what it was. */}
                  {accessClaim === CONFIRMED_CHANGES_CLAIM && onOpenAuditTrail !== undefined ? (
                    <button type="button" onClick={onOpenAuditTrail} className="font-semibold text-cyan-700 underline decoration-cyan-300 underline-offset-2 hover:text-cyan-900">
                      See the audit trail
                    </button>
                  ) : null}
                </TrustItem>
              )}
              <TrustItem>Common secret patterns are redacted before storage</TrustItem>
            </ul>
          </details>
        </div>
        <div className="grid grid-cols-2 gap-3 rounded-xl border border-white/80 bg-white/75 p-4 shadow-sm backdrop-blur">
          <HeroNumber label="Decisions recorded" value={decisions} />
          <HeroNumber label="Sessions" value={sessions} />
        </div>
      </div>
    </section>
  );
}

function TrustItem({ children }: { children: ReactNode }) {
  return (
    <li className="flex items-center gap-2">
      <span className="flex h-4 w-4 items-center justify-center rounded-full bg-cyan-100 text-[10px] font-bold text-cyan-800" aria-hidden="true">✓</span>
      {children}
    </li>
  );
}

function HeroNumber({ label, value }: { label: string; value: number }) {
  return (
    <div>
      <div className="text-2xl font-semibold tabular-nums text-slate-950">{formatCount(value)}</div>
      <div className="mt-0.5 text-xs font-medium text-slate-500">{label}</div>
    </div>
  );
}

/**
 * The tile that counts the agent guardrail's `review` verdicts.
 *
 * It was labelled "Needs review" / "Requires human judgement". The number is
 * graph decisions the agent guardrail answered `review` on. A paid host's
 * Cases screen offers a "Needs review" status too, and that is a case status,
 * not a guardrail verdict: a different count, so one paid Overview read 0 here
 * while Cases listed hundreds of rows under the same two words. A reader with
 * no way to know the two are different took it for a contradiction,
 * reasonably.
 *
 * The label says whose verdict this is and about what, in words that are true
 * on Community (no host layer, no Cases screen) and on Enterprise alike.
 * "flagged", not "held": a `review` verdict only stops the action where the
 * hook runs in block-review mode, and this count does not know which ran.
 */
export const REVIEW_VERDICTS_TILE = {
  label: "Agent actions flagged for review",
  detail: "The agent guardrail asked for a person's judgement",
} as const;

/**
 * The chip a `review` verdict wears in this page's Recent activity.
 *
 * Everywhere else the chip reads "Needs review" (`verdictLabel`), which is
 * also the name of Activity's verdict filter, and the Community remedy tells
 * its reader to press that filter, so the shared label stays. On THIS page it
 * cannot: a paid Overview sits one click from a Cases status of the same two
 * words, and the tile above says "flagged for review". The chip here uses the
 * tile's word, so the page does not name one verdict two ways.
 */
export const REVIEW_VERDICT_CHIP = "Flagged for review";

/**
 * The Decision record's tiles. Exported so a test can RENDER them and read
 * the words the screen prints, not a copy of them.
 */
export function DecisionCounts({ commands, sessions, denyVerdicts, reviewVerdicts, allowVerdicts, unknownVerdicts }: {
  commands: number;
  sessions: number;
  denyVerdicts: number;
  reviewVerdicts: number;
  allowVerdicts: number;
  /** Absent on an older host, which then gets no tile rather than a zero. */
  unknownVerdicts?: number;
}) {
  const hasUnknownVerdicts = unknownVerdicts != null;
  return (
    <div className={hasUnknownVerdicts ? "grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-5" : "grid grid-cols-2 gap-3 lg:grid-cols-4"}>
      <Stat label="Recorded decisions" value={commands} detail={recordedDecisionsDetail(sessions)} />
      <Stat label="Deny verdicts" value={denyVerdicts} detail="Classified as unsafe" tone={denyVerdicts > 0 ? "danger" : undefined} />
      <Stat label={REVIEW_VERDICTS_TILE.label} value={reviewVerdicts} detail={REVIEW_VERDICTS_TILE.detail} tone={reviewVerdicts > 0 ? "attention" : undefined} />
      <Stat label="Allowed" value={allowVerdicts} detail="No blocking verdict" tone="positive" />
      {hasUnknownVerdicts && <Stat label="Unknown verdicts" value={unknownVerdicts ?? 0} detail="Could not be classified" tone={(unknownVerdicts ?? 0) > 0 ? "attention" : undefined} />}
    </div>
  );
}

function Stat({ label, value, detail, tone }: { label: string; value: number; detail: string; tone?: "danger" | "attention" | "positive" }) {
  const number = tone === "danger" ? "text-red-700" : tone === "attention" ? "text-amber-700" : tone === "positive" ? "text-emerald-700" : "text-slate-950";
  return (
    <article className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
      <div className={`text-2xl font-semibold tabular-nums ${number}`}>{formatCount(value)}</div>
      <div className="mt-1 text-sm font-semibold text-slate-800">{label}</div>
      <p className="mt-1 text-xs text-slate-500">{detail}</p>
    </article>
  );
}

function OperationalEvidence({ overview }: { overview: Overview }) {
  const items = [
    { label: "Blocked before execution", value: overview.actual_blocks, cls: "text-red-700" },
    { label: "Would block in monitor mode", value: overview.would_block, cls: "text-blue-700" },
    // The chip on each recent decision says "Checked only" for the same
    // outcome: one word for it on one page, with what it means beside it.
    { label: "Checked only (one-off check)", value: overview.screened, cls: "text-cyan-700" },
    { label: "Outcome not recorded", value: overview.outcomes_unknown, cls: "text-slate-700" },
  ].filter((item) => item.value != null);
  return (
    <section className="rounded-xl border border-slate-200 bg-white px-4 py-3" aria-labelledby="outcome-evidence-title">
      <div className="flex flex-wrap items-center gap-x-6 gap-y-3">
        <div className="mr-auto">
          {/* "Outcomes reported by newer guardrail integrations" sat under this
              heading on every load. Which integrations are new is our
              bookkeeping; the four labels beside it already say what each
              number counts. */}
          <h2 id="outcome-evidence-title" className={TITLE_SM}>What the guardrail actually did</h2>
        </div>
        {items.map((item) => (
          <div key={item.label} className="min-w-28">
            <div className={`text-lg font-semibold tabular-nums ${item.cls}`}>{(item.value == null ? undefined : formatCount(item.value))}</div>
            <div className="text-[11px] text-slate-500">{item.label}</div>
          </div>
        ))}
      </div>
    </section>
  );
}

/** Exported so a test can RENDER the entries and read the words they print. */
export function RecentActivity({ items, edition, onOpen, onOpenCase }: {
  items: DecisionSummary[];
  edition?: "community" | "enterprise";
  onOpen: (target?: ActivityLink) => void;
  onOpenCase?: (caseId?: string) => void;
}) {
  return (
    <section className="min-w-0" aria-labelledby="recent-activity-title">
      <div className="mb-3">
        <p className={EYEBROW_CYAN}>Evidence</p>
        <h2 id="recent-activity-title" className={STAT_VALUE}>Recent activity</h2>
      </div>
      {items.length === 0 ? (
        <div className="rounded-xl border border-slate-200 bg-white p-5 text-sm text-slate-600">No recent decisions are available yet.</div>
      ) : (
        // A table from `sm` up: ONE grid whose rows borrow its columns
        // (subgrid), under a header that names each column, so the verdicts,
        // the commands, how each was decided and when all line up down the
        // list, in whatever font the reader's system has. The first and third
        // columns are as wide as their widest chip; a fixed width could only
        // be right for the font it was measured in. On a phone each row is a
        // small card: the verdict and when on top, the command, then how.
        <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm">
        <ul data-activity-table="" className="sm:grid sm:grid-cols-[max-content_minmax(0,1fr)_max-content_minmax(5.5rem,auto)]">
          <li aria-hidden="true" className="hidden border-b border-slate-200 bg-slate-50 text-[11px] font-semibold uppercase tracking-wide text-slate-500 sm:col-span-4 sm:grid sm:grid-cols-subgrid sm:gap-x-4 sm:px-4 sm:py-3">
            <span>Verdict</span>
            <span>What the agent tried</span>
            <span>How it was decided</span>
            <span className="text-right">When</span>
          </li>
          {items.map((item, index) => {
            const recommendation = item.recommendation ?? "unknown";
            const link = decisionEntryLink(item.case_id, edition, onOpenCase !== undefined);
            const body = <RecentActivityEntry item={item} clickable={link.kind !== "none"} />;
            return (
              <li key={item.id ?? `${item.session}-${item.command}-${index}`} className="border-b border-slate-100 last:border-0 sm:col-span-4 sm:grid sm:grid-cols-subgrid">
                {link.kind === "none" ? (
                  // No case to open: plain text, no hover, no affordance. A row
                  // that looks clickable and lands nowhere is worse than one
                  // that says it is a record.
                  <div className={ACTIVITY_ROW}>
                    {body}
                  </div>
                ) : (
                  <button
                    type="button"
                    onClick={() =>
                      link.kind === "case"
                        ? onOpenCase?.(link.caseId)
                        : onOpen({ id: item.id, session: item.session, verdict: recommendation, action: item.command })
                    }
                    className={`group ${ACTIVITY_ROW} transition-colors hover:bg-slate-50 focus-visible:-outline-offset-2`}
                    aria-label={
                      link.kind === "case"
                        ? `Open the case for ${item.command}`
                        : `Open ${recommendation} decision for ${item.command}`
                    }
                  >
                    {body}
                  </button>
                )}
              </li>
            );
          })}
        </ul>
        </div>
      )}
    </section>
  );
}

/**
 * One row of Recent activity: on a phone a small card (verdict and when on
 * the first line, the command under them, how it was decided last); from
 * `sm` up the four cells of the table's row, centred on the row's line.
 */
const ACTIVITY_ROW =
  "grid w-full min-w-0 grid-cols-[minmax(0,1fr)_auto] items-start gap-x-3 gap-y-1 px-3 py-3 text-left sm:col-span-4 sm:grid-cols-subgrid sm:items-center sm:gap-x-4 sm:px-4 sm:py-3";

/**
 * The program the kernel refused to start during this decision, when the host
 * sent one (`kernel_stopped`). Anything that is not a short printable path or
 * name is read as not sent: the chip must not print a value it cannot vouch
 * for.
 */
export function kernelStopped(item: Pick<DecisionSummary, "kernel_stopped">): string | undefined {
  const value = item.kernel_stopped;
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  if (trimmed.length === 0 || trimmed.length > 512 || hasControlCharacters(trimmed)) return undefined;
  return trimmed;
}

/** "The kernel stopped sudo": the program's own name, not its path. */
export function kernelStoppedLabel(program: string): string {
  const name = program.split("/").filter((part) => part.length > 0).pop() ?? program;
  return `The kernel stopped ${name}`;
}

/** The final outcome of a decision the kernel stopped, as its one pill says it. */
export const KERNEL_STOPPED_OUTCOME = "Stopped by the kernel";

/** Who gave the verdict, as a sentence names them; see `kernelStoppedDetail`. */
const VERDICT_BY: Record<string, string> = {
  rules: "the rule engine",
  graph: "the session graph",
  warden: "the on-device Warden",
  llm: "your model",
  human: "a person",
  user: "the user",
  "host-edr": "host defence",
};

/**
 * What happened, in order, under a decision the kernel stopped: "The kernel
 * stopped sudo at exec; the rule engine had allowed it."
 *
 * The row read a green "Allowed", "Allowed to run" and "The kernel stopped
 * nc" side by side: the rule engine's verdict as the outcome, and the
 * kernel's refusal as a footnote to it. The kernel's refusal is what finally
 * happened, so it is the row's one outcome, and the verdict before it is
 * said here as what came first.
 */
export function kernelStoppedDetail(item: Pick<DecisionSummary, "recommendation" | "decided_by">, program: string): string {
  const stopped = `${kernelStoppedLabel(program)} at exec`;
  const who = VERDICT_BY[item.decided_by ?? ""] ?? "the guardrail";
  const verdict = item.recommendation === "allow"
    ? "had allowed it"
    : item.recommendation === "deny"
      ? "had judged it unsafe"
      : item.recommendation === "review"
        ? "had flagged it for review"
        : undefined;
  return verdict === undefined ? `${stopped}.` : `${stopped}; ${who} ${verdict}.`;
}

/**
 * A command that feeds a script to a program inline (`python3 - <<'PY'`), in
 * the few words a row has room for: the script's first line that tells it
 * apart (not an import, a comment or a blank), which program runs it, and how
 * long it is. Four rows of a week read `python3 - <<'PY' import os imp...`,
 * the same words cut at the same place; what each script did was past the cut.
 */
export type HeredocGist = { program: string; lines: number; telling: string };

const HEREDOC = /<<-?\s*(['"]?)([A-Za-z_][A-Za-z0-9_]*)\1/;
const UNTELLING = /^\s*(?:$|#|\/\/|import\s|from\s+\S+\s+import\s|set\s+-|use\s+strict|require\s*\(|"use strict")/;

/** PURE. The gist of an inline script, or `undefined` for any other command. */
export function heredocGist(command: string): HeredocGist | undefined {
  const match = HEREDOC.exec(command);
  if (match === null) return undefined;
  const head = command.slice(0, match.index);
  const firstNewline = command.indexOf("\n", match.index);
  if (firstNewline === -1) return undefined;
  const body = command.slice(firstNewline + 1).split("\n");
  const end = body.findIndex((line) => line.trim() === match[2]);
  const script = (end === -1 ? body : body.slice(0, end)).filter((line) => line.trim() !== "");
  if (script.length === 0) return undefined;
  const program = head.trim().split(/\s+/)[0]?.replace(/^.*\//, "") || "shell";
  const telling = (script.find((line) => !UNTELLING.test(line)) ?? script[0]).trim();
  return { program, lines: script.length, telling };
}

/**
 * The place on a Recent activity line that says which agent the line is
 * about. It names the line's case (`data-case-id`), so anything matching a
 * line to its case does so by the case, never by the line's place in the
 * list. A line with no case has no slot. The slot holds the agent only when
 * the host proved the instance (`agent_instance`); otherwise it is empty, and
 * on Community it is always empty.
 */
export const RECENT_AGENT_SLOT = "data-recent-agent-slot";

const INSTANCE_ID = /^[0-9a-f]{32}$/;
const AGENT_TYPE = /^[a-z0-9_-]{1,64}$/;
const LINE_BREAKS = /[\p{Zl}\p{Zp}]/u;

/**
 * PURE. The agent instance the host proved for this line, or nothing.
 *
 * Every field must hold its shape or the whole agent is dropped: a name the
 * page cannot vouch for is worse than no name, because a line naming the
 * wrong agent sends the reader after the wrong one. Only the instance id
 * tells two agents of one product apart, so a malformed id names nobody.
 */
export function provenAgent(item: Pick<DecisionSummary, "agent_instance">): ProvenAgent | undefined {
  const raw: unknown = item.agent_instance;
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) return undefined;
  const value = raw as Record<string, unknown>;
  if (typeof value.instance_id !== "string" || !INSTANCE_ID.test(value.instance_id)) return undefined;
  const type = value.agent_type === null || value.agent_type === undefined ? null : value.agent_type;
  if (type !== null && (typeof type !== "string" || !AGENT_TYPE.test(type))) return undefined;
  const name = typeof value.agent_name === "string" ? value.agent_name.trim() : "";
  if (name.length === 0 || name.length > 60 || hasControlCharacters(name) || LINE_BREAKS.test(name)) return undefined;
  if (value.trust !== "host_verified" && value.trust !== "observed") return undefined;
  return { instance_id: value.instance_id, agent_type: type, agent_name: name, trust: value.trust };
}

/**
 * The slot of one line: empty, or the proven agent's name with the start of
 * its instance id, which is what tells two agents of one product apart.
 */
function RecentAgentSlot({ item }: { item: DecisionSummary }) {
  if (!item.case_id) return null;
  const agent = provenAgent(item);
  if (agent === undefined) return <span {...{ [RECENT_AGENT_SLOT]: "" }} data-case-id={item.case_id} />;
  const short = agent.instance_id.slice(0, 8);
  return (
    <span
      {...{ [RECENT_AGENT_SLOT]: "" }}
      data-case-id={item.case_id}
      data-agent-instance={agent.instance_id}
      title={`${agent.agent_name}, instance ${agent.instance_id}`}
      className="mt-0.5 block truncate text-xs text-slate-600"
    >
      {agent.agent_name} <span className="font-mono text-slate-500">{short}</span>
    </span>
  );
}

function RecentActivityEntry({ item, clickable }: { item: DecisionSummary; clickable: boolean }) {
  const recommendation = item.recommendation ?? "unknown";
  const when = item.recorded_at_ms == null || !Number.isFinite(item.recorded_at_ms) ? undefined : item.recorded_at_ms;
  const sessionLabel = item.session === "local" ? "Local session" : item.session;
  const stopped = kernelStopped(item);
  const categories = item.categories.slice(0, 2).map(humanizeToken);
  const gist = heredocGist(item.command);
  return (
    <>
      <div className="col-start-1 row-start-1 min-w-0 sm:col-start-auto sm:row-start-auto">
        {stopped === undefined ? (
          <Verdict rec={recommendation} reviewLabel={REVIEW_VERDICT_CHIP} contained />
        ) : (
          // One final outcome for the row. The verdict before it is in the
          // line under the command, never a green pill beside a refusal.
          // The kernel stopping it is the outcome palette's light accent, the
          // colour its lane bar and its case draw it in: never rose, which is a
          // bad thing that happened.
          <span
            data-final-outcome="kernel_stopped"
            className="inline-flex max-w-full shrink-0 self-start justify-self-start items-center gap-1.5 whitespace-normal rounded-lg border border-cyan-200 bg-cyan-50 px-2.5 py-0.5 text-xs font-semibold leading-5 text-cyan-900 sm:whitespace-nowrap"
          >
            <span className="h-1.5 w-1.5 shrink-0 rounded-full" style={{ background: TONE_HEX[outcomeTone("kernel_stopped").tone] }} aria-hidden="true" />
            {KERNEL_STOPPED_OUTCOME}
          </span>
        )}
      </div>
      <div className="col-span-2 min-w-0 sm:col-span-1">
        <code className="block truncate text-sm font-medium text-slate-900" title={item.command}>{gist === undefined ? item.command : gist.telling}</code>
        {gist === undefined ? null : (
          <p data-inline-script="" className="mt-0.5 truncate text-xs text-slate-500">{`${gist.program} script, ${gist.lines} ${gist.lines === 1 ? "line" : "lines"}`}</p>
        )}
        {categories.length === 0 ? null : <p className="mt-0.5 truncate text-xs text-slate-500">{categories.join(" · ")}</p>}
        <RecentAgentSlot item={item} />
        {stopped === undefined ? null : (
          <p className="mt-1 break-words text-xs leading-5 text-slate-700 [overflow-wrap:anywhere]">{kernelStoppedDetail(item, stopped)}</p>
        )}
      </div>
      <div className="col-span-2 flex min-w-0 flex-wrap items-center gap-1.5 sm:col-span-1">
        <DecidedBy by={item.decided_by} />
        {stopped === undefined ? <Outcome value={item.outcome ?? "unknown"} /> : null}
      </div>
      <div className="col-start-2 row-start-1 min-w-0 text-right text-xs text-slate-500 sm:col-start-auto sm:row-start-auto">
        {when !== undefined && <div className="whitespace-nowrap font-medium text-slate-600"><When at={when} relative /></div>}
        <div className="truncate sm:max-w-28" title={sessionLabel}>{sessionLabel}</div>
        {clickable && (
          <span className="hidden font-semibold text-cyan-700 opacity-0 transition-opacity group-hover:opacity-100 group-focus-visible:opacity-100 sm:inline-block">Open →</span>
        )}
      </div>
    </>
  );
}

/** Where the waiting line's link goes: the queue, in the span it counted. */
export type QueueOpenOptions = { window?: CaseListWindow };

/** The server's one waiting count, read from `overview.waiting`. */
export type WaitingCount = {
  count: number;
  window: CaseListWindow;
  /** How many of `count` arrived today, when the server said and it is not more than `count`. */
  today?: number;
  /**
   * `false` when the server counted from a capped read of its newest records:
   * the count is then a FLOOR ("At least 202", `readCount.ts`). Absent or
   * `true`: the count is whole.
   */
  complete?: boolean;
};

/**
 * The server's one count of what waits on a person, or nothing.
 *
 * "Waiting on you" read 1 on the Overview's banner, 2 on the agent's card,
 * 145 on Cases and 257 on the list the card opened: five counts of five
 * things under one phrase. The paid host now owns one definition and one
 * count, the one its Cases filter `status=waiting` lists, and sends it with
 * the span it counted. A count that is not a whole number, or a span this
 * bundle does not know, is read as not sent, and the Overview reads the
 * host's older address line instead, exactly as before. A "today" that is
 * not a whole number no larger than the count is dropped on its own.
 */
export function waitingCount(value: unknown): WaitingCount | undefined {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return undefined;
  const item = value as Record<string, unknown>;
  const count = wholeCount(item.count);
  const window = isCaseListWindow(item.window) ? item.window : undefined;
  if (count === undefined || window === undefined) return undefined;
  const today = wholeCount(item.today);
  const waiting: WaitingCount = today !== undefined && today <= count ? { count, window, today } : { count, window };
  if (typeof item.complete === "boolean") waiting.complete = item.complete;
  return waiting;
}

/**
 * The waiting line, from the server's one count: the number, the span it was
 * counted over, the part of it that is today's when the server said, and a
 * link to exactly the list it counted. It replaces the address line and its
 * long "What this number counts": the count is the list, so there is nothing
 * to reconcile.
 *
 * The span is always said, "all time" included. A count over all time read
 * "145 cases are waiting on you" with no span, directly under cards that each
 * say "in the last 7 days" and whose chips count that week only, so the page
 * showed two numbers that seemed to disagree and did not say why.
 */
export function waitingLine(waiting: WaitingCount): {
  tone: "quiet" | "waiting";
  title: string;
  /** The span the count covers: "Counted over the last 7 days." */
  span: string;
  body?: string;
  through?: { label: string; window: CaseListWindow };
} {
  const span = `Counted over ${WINDOW_WORDS[waiting.window].span}.`;
  if (waiting.count === 0) {
    return {
      tone: "quiet",
      title: "Nothing is waiting on you",
      span,
      body: "No case on this host needs a person.",
    };
  }
  const one = waiting.count === 1;
  const n = formatCount(waiting.count);
  if (waiting.complete === false) {
    // A FLOOR (`readCount.ts`): every case counted is waiting, and older ones
    // the capped read did not reach can only add more. "At least" is true of
    // it; a split of a floor into today and earlier is not a fact, so none is
    // printed, and the link names no number (the list prints its own).
    return {
      tone: "waiting",
      title: `${countWords(waiting.count, false, "floor", "sentence")} ${one ? "case is" : "cases are"} waiting on you`,
      span,
      body: "InnerWarden read only its newest records, so older cases may be waiting too.",
      through: { label: "See the waiting cases", window: waiting.window },
    };
  }
  return {
    tone: "waiting",
    title: `${n} ${one ? "case is" : "cases are"} waiting on you`,
    span,
    ...(waiting.today === undefined ? {} : { body: todaySubset(waiting.count, waiting.today) }),
    through: { label: one ? "See the waiting case" : `See the ${n} waiting cases`, window: waiting.window },
  };
}

/**
 * How the waiting count sits beside the lane cards' "waiting on you" chips,
 * when that can be said, or nothing.
 *
 * The line counts every lane; each chip counts its own lane in its card's
 * span. A new server read "3 cases from the last 7 days are waiting on you"
 * over a single "2 waiting on you" chip, and nothing said where the third
 * one was. So:
 *
 *  - Cards that all count one span other than the count's: the line says
 *    which span the cards count, since the two numbers cover different
 *    spans ("The cards above count the last 7 days.").
 *  - The same span, every card with a waiting count, and the chips adding
 *    up to less than the total: the rest are cases no lane lists ("1 more
 *    is outside the lanes above.").
 *  - Anything else (cards over mixed spans, which the intro already says; a
 *    card with no waiting count; chips adding up to the total, or beyond it,
 *    which this page cannot explain): nothing.
 */
export function waitingAcrossLanes(waiting: WaitingCount, cards: readonly LaneCard[] | undefined): string | undefined {
  // A floor minus the chips proves nothing about what is outside the lanes.
  if (cards === undefined || waiting.count === 0 || waiting.complete === false) return undefined;
  const counted = cards.flatMap((card) => (card.state === "available" ? [card] : []));
  if (counted.length === 0) return undefined;
  const spans = new Set(counted.map((card) => card.window));
  if (spans.size !== 1) return undefined;
  const [span] = spans;
  if (span !== waiting.window) return `The cards below count ${WINDOW_WORDS[span].span}.`;
  if (counted.some((card) => card.waiting === undefined)) return undefined;
  const inLanes = counted.reduce((sum, card) => sum + (card.waiting ?? 0), 0);
  const rest = waiting.count - inLanes;
  if (rest <= 0) return undefined;
  return `${formatCount(rest)} more ${rest === 1 ? "is" : "are"} outside the lanes below.`;
}

/**
 * The lane cards with each chip's promise made explicit: a card counted over
 * the same window as a waiting count the server read from a capped read
 * inherits that count's `complete: false`, until the server says per lane
 * (`waiting_complete`). It is the same read, and "at least" is true of a floor
 * even when the count happened to be whole, so the inheritance can only
 * understate.
 */
export function cardsWithWaitingFloor(cards: LaneCard[], waiting: WaitingCount | undefined): LaneCard[] {
  if (waiting?.complete !== false) return cards;
  return cards.map((card) =>
    card.state === "available" && card.waitingComplete === undefined && card.window === waiting.window
      ? { ...card, waitingComplete: false }
      : card,
  );
}

/** Which part of the waiting count is today's, and which is older, named honestly. */
function todaySubset(count: number, today: number): string {
  if (count === 1) return today === 1 ? "It arrived today." : "It is from an earlier day.";
  if (today === count) return "All of them arrived today.";
  if (today === 0) return "None of them arrived today; they are from earlier days.";
  const rest = count - today;
  return `${formatCount(today)} arrived today; ${formatCount(rest)} more ${rest === 1 ? "is" : "are"} from earlier days.`;
}

/**
 * The line over the lane cards: the server's one waiting count when it sent
 * one, and the host's address line otherwise (`HostAttention`), which is
 * every host older than the count.
 */
/** One lane that has cases waiting on the person, for the line at the top. */
export type LaneWaiting = { lane: CaseLane; name: string; waiting: number; complete: boolean; window: CaseListWindow };

/**
 * PURE. The lanes with something waiting on the person, from the cards' own
 * counts, for a host that sends no single waiting count. Nothing when none
 * waits: a calm line here would only repeat the cards.
 */
export function lanesWaiting(cards: readonly LaneCard[]): LaneWaiting[] {
  return cards.flatMap((card): LaneWaiting[] =>
    card.state === "available" && (card.waiting ?? 0) > 0
      ? [{ lane: card.lane, name: LANE_COPY[card.lane].name, waiting: card.waiting ?? 0, complete: card.waitingComplete !== false, window: card.window }]
      : [],
  );
}

/**
 * What waits on the person, at the top of the Overview, from the lane cards
 * when the host sends no single count: one line, and a way into each lane's
 * waiting cases. Amber, because a person is waited on.
 */
export function LanesWaiting({ cards, onOpenLane }: { cards: readonly LaneCard[]; onOpenLane?: (lane: CaseLane, options: LaneOpenOptions) => void }) {
  const lanes = lanesWaiting(cards);
  if (lanes.length === 0) return null;
  const total = lanes.reduce((sum, lane) => sum + lane.waiting, 0);
  const complete = lanes.every((lane) => lane.complete);
  return (
    <section data-needs-you="" aria-labelledby="needs-you-title" className="rounded-xl border border-amber-200 bg-amber-50 p-4 shadow-sm">
      <h2 id="needs-you-title" className="text-sm font-semibold text-amber-900">
        {`${countWords(total, complete, "floor", "sentence")} ${total === 1 && complete ? "case is" : "cases are"} waiting on you`}
      </h2>
      <ul className="mt-2 flex flex-wrap gap-x-5 gap-y-1">
        {lanes.map((lane) => (
          <li key={lane.lane} data-needs-you-lane={lane.lane} className="min-w-0 text-sm text-amber-900">
            {onOpenLane === undefined ? (
              `${countWords(lane.waiting, lane.complete, "floor", "inline")} in ${lane.name}`
            ) : (
              <button
                type="button"
                onClick={() => onOpenLane(lane.lane, { window: lane.window, status: "waiting" })}
                className="text-left font-semibold underline decoration-amber-400 underline-offset-4 hover:text-amber-950"
              >
                {`${countWords(lane.waiting, lane.complete, "floor", "inline")} in ${lane.name}`} <span aria-hidden="true">→</span>
              </button>
            )}
          </li>
        ))}
      </ul>
    </section>
  );
}

export function WaitingLine({ overview, onOpenQueue, cards }: {
  overview: Overview;
  onOpenQueue?: (options?: QueueOpenOptions) => void;
  /** The lane cards drawn above, so the line can say how its count sits beside theirs. */
  cards?: readonly LaneCard[];
}) {
  const waiting = waitingCount(overview.waiting);
  if (waiting === undefined) return <HostAttention waiting={overview.host_attention} onOpen={onOpenQueue === undefined ? undefined : () => onOpenQueue()} />;
  const line = waitingLine(waiting);
  const quiet = line.tone === "quiet";
  const through = onOpenQueue !== undefined ? line.through : undefined;
  const across = waitingAcrossLanes(waiting, cards);
  return (
    <section
      aria-labelledby="host-attention-title"
      data-waiting-count={waiting.count}
      className={`rounded-xl border p-4 shadow-sm ${quiet ? "border-slate-200 bg-white" : "border-amber-200 bg-amber-50"}`}
    >
      <h2 id="host-attention-title" className={`text-sm font-semibold ${quiet ? "text-slate-950" : "text-amber-900"}`}>
        {line.title}
      </h2>
      <p data-waiting-span className={`mt-0.5 text-xs ${quiet ? "text-slate-500" : "text-amber-800"}`}>{line.span}</p>
      {line.body !== undefined && (
        <p className={`mt-1 text-sm leading-6 ${quiet ? "text-slate-600" : "text-amber-900"}`}>{line.body}</p>
      )}
      {across !== undefined && (
        <p data-waiting-across className="mt-1 text-sm leading-6 text-amber-900">{across}</p>
      )}
      {through !== undefined && (
        <div className="mt-3">
          <button
            type="button"
            onClick={() => onOpenQueue?.({ window: through.window })}
            className="text-sm font-semibold text-amber-900 underline decoration-amber-400 underline-offset-4 hover:text-amber-950"
          >
            {through.label} <span aria-hidden="true">→</span>
          </button>
        </div>
      )}
    </section>
  );
}

/**
 * What the HOST has waiting, or nothing at all.
 *
 * This page is the agent layer's and said nothing about the host, so an
 * operator reading a healthy agent picture had no way to know the host side
 * was holding anything.
 *
 * Three rules, and each of them is the operator's standing instruction that
 * this dashboard must not fill with warnings that mean nothing:
 *
 *  * ABSENT is not zero. A build with no host layer omits the field and this
 *    renders nothing, rather than a zero that would claim knowledge of
 *    something it cannot see.
 *  * Zero waiting is GOOD news and is said in one calm line, not as a tile
 *    competing for attention.
 *  * The number counts distinct ADDRESSES, not rows, and says so on the
 *    screen. Measured on a production host: 851 incidents in a day, 42
 *    undecided, behind eight addresses. Eight is actionable; 851 is a wall.
 *
 * The addresses are not everything the host has waiting. A finding that
 * names no outside address (a privilege escalation, a lateral movement to an
 * internal one) has nothing for an address count to count, and a high one
 * nothing has decided on is in the waiting queue all the same. The line read
 * "Nothing on the host is waiting for you" over a queue holding it, and hid
 * the way to that queue. The paid host now serves those beside the addresses
 * (`findings_waiting_off_the_line`, by the queue's own rule), and the title
 * counts both: "8 addresses, and 3 findings the address count leaves out, are
 * waiting on you". The findings are named as the ones the address count
 * leaves out, not as "other findings": an address is not a finding, and a
 * finding counted here can stand behind one of the eight addresses (a
 * critical the product only watched, on an address that also has an
 * undecided finding). An older host does not send the findings, and the line
 * then reads the addresses alone, as it did.
 *
 * Both numbers are TODAY's; the queue is every day's. So zero today is not
 * zero in the queue: a finding from yesterday that is still waiting on a
 * person (an undecided privilege escalation that arrived at 23:30 and was
 * parked for review at 00:30) is in the queue while both of today's counts
 * read 0. The calm line therefore says TODAY, "Nothing new on the host today
 * is waiting for you", and the way to the queue stays offered under it, in
 * calmer words, because the queue can still hold something. Saying "nothing
 * is waiting" and hiding the link there was the defect one day later.
 *
 * What each number counts is the producer's own sentence, and it is long and
 * exact because it is the definition a reader checks the number against. It is
 * not the answer, and it is written in the producer's terms. So it sits behind
 * "What these numbers count", closed: the title and the link are the plain
 * answer, and the definition is one click away for whoever wants to check it.
 *
 * `through` is the way to the list, and it must not promise the list is the
 * number. The line counts ADDRESSES and findings seen TODAY; the link opens
 * CASES of ALL time with status `waiting` (the contract with the paid server,
 * which this wording does not change). The list will not match an address
 * count in either direction: one address can own several cases, and one case
 * (a distributed SSH attack) can name several addresses. A finding is one
 * case, so the note speaks of addresses only when the title counted them.
 *
 * The note also says the list is not only the host's, because on the paid
 * server it is not: an agent session a person must look at (a deny the guard
 * did not stop, a verdict it cannot read) waits there too, and so does a
 * response that failed on any day. The link is deliberately NOT narrowed to
 * the host with `capability=host_visibility`: that filter keeps only cases
 * with host SQLite evidence, and would drop a standalone response case whose
 * reversal failed (`NeedsReview`, response-lifecycle evidence only), which is
 * a host problem a person must act on. The filter takes one value, so "host
 * OR response" cannot be asked for. Saying what the list holds hides nothing;
 * a narrower list would.
 */
export function hostAttentionLine(
  waiting: Overview["host_attention"],
): {
  tone: "quiet" | "waiting";
  title: string;
  /** One plain sentence under the calm title. The waiting title needs none. */
  body?: string;
  /** What each number the title names counts, in the producer's words, in
   * the order the title names them. Shown behind a disclosure, not as the
   * answer. Empty under the calm line. */
  definitions: { label: string; text: string }[];
  /** The link to the waiting queue, and what it opens. */
  through: { label: string; note: string };
} | undefined {
  if (waiting === undefined) return undefined;
  const addresses = wholeCount(waiting.addresses_waiting);
  // The line's own number is not a count: say nothing rather than a guess.
  if (addresses === undefined) return undefined;
  // Not sent by an older host, and not trusted when it is not a count: either
  // way the line reads the addresses alone, as it always did.
  const sentFindings = wholeCount(waiting.findings_waiting_off_the_line);
  const findings = sentFindings ?? 0;
  if (addresses === 0 && findings === 0) {
    return {
      tone: "quiet",
      title: "Nothing new on the host today is waiting for you",
      // A host that counts findings too can say that nothing it found today
      // asks for a person. An older one counted addresses only, and its zero
      // says no more than that.
      body: sentFindings === undefined
        ? "Every address this host saw today has been decided on."
        : "Nothing the host found today is asking for a person.",
      definitions: [],
      through: {
        label: "See the waiting queue, from any day",
        note: "This line counts today only. The queue also keeps what earlier days left waiting, and the agent's cases as well as the host's, so it may not be empty.",
      },
    };
  }
  const definitions: { label: string; text: string }[] = [];
  if (addresses > 0) definitions.push({ label: "Addresses", text: asSentence(waiting.counts) });
  if (findings > 0) {
    const counts = waiting.findings_waiting_off_the_line_counts;
    definitions.push({
      label: "Findings",
      text: asSentence(typeof counts === "string" && counts.trim() !== "" ? counts : FINDINGS_OFF_THE_LINE_FALLBACK),
    });
  }
  return {
    tone: "waiting",
    title: waitingTitle(addresses, findings),
    definitions,
    through: {
      label: "See all waiting cases, from any day",
      note: throughNote(addresses, findings),
    },
  };
}

/** A count this line can print: a non-negative whole number, nothing else. */
function wholeCount(value: unknown): number | undefined {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0 ? value : undefined;
}

/** The producer writes its definitions as clauses ("distinct outside
 * addresses, today, ..."). Under a label they read as sentences: capital
 * first, full stop last. The words are the producer's, unchanged. */
function asSentence(text: string): string {
  const trimmed = text.trim();
  if (trimmed === "") return trimmed;
  const capital = trimmed.charAt(0).toUpperCase() + trimmed.slice(1);
  return /[.!?]$/.test(capital) ? capital : `${capital}.`;
}

/** Said when a host sends the findings count without its definition. */
const FINDINGS_OFF_THE_LINE_FALLBACK =
  "host findings from today that wait in Cases and that a count of addresses cannot include, one per finding";

function waitingTitle(addresses: number, findings: number): string {
  const addressPart = `${formatCount(addresses)} ${addresses === 1 ? "address" : "addresses"}`;
  if (findings === 0) return `${addressPart} ${addresses === 1 ? "is" : "are"} waiting on you`;
  const findingPart = `${formatCount(findings)} ${findings === 1 ? "finding" : "findings"}`;
  if (addresses === 0) return `${findingPart} ${findings === 1 ? "is" : "are"} waiting on you`;
  // Not "other findings": an address is not a finding, and these are the
  // findings the address count left out, never the same waiting twice.
  return `${addressPart}, and ${findingPart} the address count leaves out, are waiting on you`;
}

function throughNote(addresses: number, findings: number): string {
  const span = "every day rather than only today, and the agent's cases as well as the host's";
  if (addresses === 0) {
    return `That list holds ${span}, so it can be longer than this number.`;
  }
  const these = findings === 0 ? "this number" : "these numbers";
  return `That list shows cases rather than addresses, so it will not match ${these}: one address can have several cases, and one case can name several addresses. It also holds ${span}.`;
}

export function HostAttention({ waiting, onOpen }: { waiting: Overview["host_attention"]; onOpen?: () => void }) {
  const line = hostAttentionLine(waiting);
  if (line === undefined) return null;
  const quiet = line.tone === "quiet";
  // The way through is offered whenever there is somewhere to go: under the
  // calm line too, because today's zero does not empty a queue that keeps
  // every day. Without a Cases screen there is nothing to open, and the note,
  // which explains the link, goes with it.
  const through = onOpen !== undefined ? line.through : undefined;
  return (
    <section
      aria-labelledby="host-attention-title"
      className={`rounded-xl border p-4 shadow-sm ${quiet ? "border-slate-200 bg-white" : "border-amber-200 bg-amber-50"}`}
    >
      <h2
        id="host-attention-title"
        className={`text-sm font-semibold ${quiet ? "text-slate-950" : "text-amber-900"}`}
      >
        {line.title}
      </h2>
      {line.body !== undefined && (
        <p className={`mt-1 text-sm leading-6 ${quiet ? "text-slate-600" : "text-amber-900"}`}>{line.body}</p>
      )}
      {through && (
        <div className="mt-3">
          <button
            type="button"
            onClick={onOpen}
            className={quiet
              ? "text-sm font-semibold text-slate-700 underline decoration-slate-300 underline-offset-4 hover:text-slate-950"
              : "text-sm font-semibold text-amber-900 underline decoration-amber-400 underline-offset-4 hover:text-amber-950"}
          >
            {through.label} <span aria-hidden="true">→</span>
          </button>
          {/* Under a count, why the list will not match it is part of what the
              count means, so it opens with the definitions; under the calm
              line it is the only thing said about the list, and stays. */}
          {line.definitions.length === 0 ? (
            <p className={`mt-1 text-xs leading-5 ${quiet ? "text-slate-500" : "text-amber-800"}`}>{through.note}</p>
          ) : null}
        </div>
      )}
      {line.definitions.length > 0 && (
        <details className="mt-3">
          <summary className="cursor-pointer text-xs font-semibold text-amber-800 hover:text-amber-950">
            {line.definitions.length === 1 ? "What this number counts" : "What these numbers count"}
          </summary>
          <dl className="mt-2 space-y-2 text-xs leading-5 text-amber-900">
            {line.definitions.map((definition) => (
              <div key={definition.label}>
                <dt className="font-semibold">{definition.label}</dt>
                <dd>{definition.text}</dd>
              </div>
            ))}
          </dl>
          {through ? <p className="mt-2 text-xs leading-5 text-amber-800">{through.note}</p> : null}
        </details>
      )}
    </section>
  );
}

function RiskSignals({ items, sent, max }: { items: Overview["top_categories"]; sent: number; max: number }) {
  return (
    <section className="min-w-0" aria-labelledby="risk-signals-title">
      <div className="mb-3">
        <p className={EYEBROW_CYAN}>Patterns</p>
        <h2 id="risk-signals-title" className={STAT_VALUE}>Risk signals</h2>
      </div>
      <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
        {items.length === 0 ? (
          <p className="text-sm text-slate-600">No rule categories have been triggered.</p>
        ) : (
          <ul className="space-y-4">
            {items.map((item) => (
              <li key={item.name}>
                <div className="mb-1.5 flex items-center justify-between gap-3 text-xs">
                  <span className="truncate font-medium text-slate-700" title={item.name}>{humanizeToken(item.name)}</span>
                  <span className="tabular-nums text-slate-500">{formatCount(item.count)}</span>
                </div>
                <div className="h-1.5 overflow-hidden rounded-full bg-slate-100" aria-hidden="true">
                  <div
                    className="h-full rounded-full bg-cyan-600"
                    style={{ width: `${max > 0 ? Math.min(100, Math.max(0, (item.count / max) * 100)) : 0}%` }}
                  />
                </div>
              </li>
            ))}
          </ul>
        )}
        <p className="mt-4 border-t border-slate-100 pt-3 text-xs leading-5 text-slate-500">
          {riskSignalsFootnote(items.length, sent)}
        </p>
      </div>
    </section>
  );
}

/**
 * The command that actually flips enforcement on, for the product being shown.
 *
 * REGRESSION ANCHOR. Step 3 hardcoded `innerwarden enforce`. That command is
 * real in Community and DOES NOT EXIST in Enterprise, where enforcement is the
 * kernel exec-gate -- so the final step of the paid onboarding told the
 * operator to run a command that exits with an error. This file is shared by
 * both products, which is exactly why the string cannot be a constant.
 *
 * Both were verified against the shipped CLIs rather than assumed.
 */
export function enforceCommand(edition?: "community" | "enterprise", plan: Plan = "pro"): string {
  // The plan, not the shell: the paid shell draws Community hosts too, and
  // its commands are not theirs. The paid one is the ctl's own spelling (the
  // Execution Gate needs the agent's process and a clean rehearsal first);
  // `innerwarden exec-gate` is a command no CLI has.
  return onPaidPlan(edition, plan) ? "sudo innerwarden-ctl exec-gate enforce --pid <agent pid>" : "innerwarden enforce";
}

export function enforceHint(edition?: "community" | "enterprise", plan: Plan = "pro"): string {
  return onPaidPlan(edition, plan)
    // The paid gate refuses a blind flip: it enforces only after an
    // observe-armed, scoped, zero-would-block rehearsal.
    ? "Flip the kernel gate to deny, after a clean rehearsal."
    : "Block deny decisions on supported integrations.";
}

/** PURE. Whether this page speaks for a Pro host: the paid shell on the Pro plan. */
export function onPaidPlan(edition: "community" | "enterprise" | undefined, plan: Plan): boolean {
  return edition === "enterprise" && plan === "pro";
}

export type OnboardingStepCopy = { number: string; title: string; command?: string; body: string };

/**
 * PURE. The three steps for a guardrail with nothing recorded, in the
 * commands of the plan this host runs (read from the public skill, never
 * invented). On Pro the second step has no command: its decisions are on this
 * page, and `innerwarden dashboard` there opens the free one.
 */
export function onboardingSteps(edition: "community" | "enterprise" | undefined, plan: Plan): OnboardingStepCopy[] {
  const paid = onPaidPlan(edition, plan);
  return [
    paid
      ? { number: "1", title: "Connect safely", command: "sudo innerwarden-ctl agent connect --unit <systemd unit>", body: "Pair the agent's service with this server, so the guards follow it." }
      : { number: "1", title: "Connect safely", command: "innerwarden setup", body: "Detect agents and begin in monitor mode." },
    paid
      ? { number: "2", title: "Review evidence", body: "Its shell, MCP and one-off decisions appear on this page." }
      : { number: "2", title: "Review evidence", command: "innerwarden dashboard", body: "Inspect captured shell, MCP and one-off decisions here." },
    { number: "3", title: "Enforce when ready", command: enforceCommand(edition, plan), body: enforceHint(edition, plan) },
  ];
}

/**
 * PURE. What the onboarding panel asks the reader's own agent to do: find the
 * agents and say how to connect each one, never the choice of watching or
 * blocking, which is the person's.
 */
export function onboardingAsk(edition: "community" | "enterprise" | undefined, plan: Plan, guardedAgents?: number): AgentAsk {
  const context = [
    "No agent guardrail decision is recorded on this server yet.",
    ...(guardedAgents == null ? [] : [`Agent integrations configured: ${guardedAgents}.`]),
  ];
  return onPaidPlan(edition, plan)
    ? {
        task: "Help me connect the AI agent that runs as a service on this server to InnerWarden Pro (docs/managing-pro.md in the skill). Tell me which systemd unit runs it before you connect anything.",
        command: "sudo innerwarden-ctl agent connect --unit <systemd unit>",
        context,
      }
    : {
        task: "Find which AI agents are on this machine and which InnerWarden does not guard yet, then tell me the command that connects each one. I choose whether it starts by watching or by blocking.",
        command: "innerwarden agents list",
        context,
      };
}

/**
 * The onboarding panel for an agent guardrail that has recorded nothing.
 *
 * The heading names whose decisions it means. On a paid host the host line
 * ("8 addresses are waiting on you ... latest decision is absent or awaiting
 * confirmation") sits directly above it, and a bare "No decisions recorded
 * yet" under that reads as a statement about the host's decisions, which the
 * line above has just contradicted.
 */
function ZeroState({ guardedAgents, edition }: { guardedAgents?: number; edition?: "community" | "enterprise" }) {
  const plan = usePlan();
  const hasConfiguredAgent = guardedAgents != null && guardedAgents > 0;
  return (
    <section className="rounded-2xl border border-dashed border-slate-300 bg-white p-6 sm:p-8" aria-labelledby="zero-state-title">
      <div className="mx-auto max-w-3xl text-center">
        <div className="mx-auto flex h-11 w-11 items-center justify-center rounded-xl bg-cyan-50 text-lg font-bold text-cyan-800" aria-hidden="true">IW</div>
        <h2 id="zero-state-title" className="mt-4 text-xl font-semibold text-slate-950">No agent guardrail decisions recorded yet</h2>
        <p className={EMPTY_BODY}>
          {hasConfiguredAgent
            ? "The guardrail is configured. Captured shell actions, MCP tool calls and one-off checks appear here as a local activity record."
            : "Connect a detected agent in monitor mode to build a local decision record without blocking its work."}
        </p>
      </div>
      <ol className="mx-auto mt-7 grid max-w-3xl gap-3 sm:grid-cols-3">
        {onboardingSteps(edition, plan).map((step) => (
          <OnboardingStep key={step.number} step={step} />
        ))}
      </ol>
      <div className="mx-auto mt-5 max-w-3xl">
        <AskAgent ask={onboardingAsk(edition, plan, guardedAgents)} />
      </div>
    </section>
  );
}

function OnboardingStep({ step }: { step: OnboardingStepCopy }) {
  return (
    <li className="min-w-0 rounded-xl border border-slate-200 bg-slate-50 p-4 text-left">
      <div className="flex items-center gap-2">
        <span className="flex h-6 w-6 items-center justify-center rounded-full bg-slate-900 text-xs font-semibold text-white">{step.number}</span>
        <span className="font-semibold text-slate-900">{step.title}</span>
      </div>
      <p className="mt-2 text-xs leading-5 text-slate-600">{step.body}</p>
      {/* The one look a command has on every screen: with its Copy button. */}
      {step.command === undefined ? null : <CommandCopy command={step.command} />}
    </li>
  );
}

const COMMUNITY_FEATURES = [
  "Pre-execution screening",
  "Monitor and enforce modes",
  "Agent hooks and MCP guard",
  "Agent and token visibility",
  "Monitor-only automatic setup",
  "Local action decision record",
  "User allow and mute controls",
  "Second opinion with your model",
];

/**
 * The feature list, collapsed.
 *
 * Eight bullets in a coloured panel on every single load of the Overview, and
 * not one of them tells an operator anything about THIS host: it is a brochure
 * printed on the instrument. The list is worth keeping for somebody new, so it
 * stays, closed, at the bottom of the page.
 */
function CommunityIncluded() {
  return (
    <details className="rounded-2xl border border-slate-200 bg-white px-5 py-4 sm:px-6">
      <summary className="cursor-pointer text-sm font-semibold text-slate-700 hover:text-slate-950">
        What Community includes
      </summary>
      <ul className="mt-3 grid gap-x-6 gap-y-2 text-sm text-slate-700 sm:grid-cols-2 lg:grid-cols-3">
        {COMMUNITY_FEATURES.map((feature) => (
          <li key={feature} className="flex items-center gap-2">
            <span className="flex h-4 w-4 shrink-0 items-center justify-center rounded-full bg-cyan-700 text-[10px] font-bold text-white" aria-hidden="true">✓</span>
            {feature}
          </li>
        ))}
      </ul>
    </details>
  );
}

/**
 * The Active Defence slot at the foot of the Community Overview.
 *
 * THE DEFECT. This card rendered unconditionally for the Community edition. On
 * `iw-challenge` -- sensor, watchdog and DNS guard all running, Execution Gate
 * `Armed` with 1387 entries, Secret Read Guard in `ENFORCE` with a canary
 * proving the denial -- it told the operator to go and acquire what was already
 * running underneath the page, beneath a header reading "Setup needed". The
 * honest reading of that screen was "you are not protected", on a host that was.
 *
 * `installed` comes from the server, which looks for the host CLI on disk: the
 * same check the Community binary already uses to decide whether to delegate a
 * host command. One definition, so the dashboard cannot disagree with the CLI
 * about the machine they are both standing on.
 *
 * What the installed variant may NOT say is that anything is armed. This
 * dashboard runs unprivileged and cannot read `LSM_POLICY`. It knows a binary
 * is on disk, it says exactly that, and it points at the command that does
 * know. Understating is recoverable; claiming protection we cannot see is not.
 */
/**
 * The wording for each state, as data rather than as JSX only.
 *
 * There is no DOM in this test suite, so copy that lives solely inside a
 * component can only be asserted by grepping the file that declares it -- a
 * test that matches its own source and passes whatever the component renders.
 * Exporting the sentences lets the test read the same strings the screen does.
 */
export const ACTIVE_DEFENCE_COPY = {
  offer: {
    badge: "Host protection",
    title: "Extend protection from agent intent to the host.",
    body: "Community screens supported agent actions before execution. On supported Linux hosts, InnerWarden Pro adds independent host telemetry, incident triage and evidence-backed response, including eBPF enforcement and the kernel Execution Gate. macOS and Windows host protection is planned, not implied by this dashboard.",
  },
  installed: {
    badge: "Installed on this host",
    title: "InnerWarden Pro is installed on this host.",
    body: "This page covers the agent layer only. Host telemetry, incident triage and the kernel Execution Gate belong to InnerWarden Pro, and this dashboard runs unprivileged, so it cannot read kernel state and does not report here what is running or what is turned on. Ask the host itself:",
    /**
     * Verified against a real installation before being written down: on
     * `iw-challenge`, `innerwarden get status` exits 0 and lists the host
     * services. The Community binary delegates any verb it does not know to
     * `innerwarden-ctl`, which is why the plain `innerwarden` spelling is the
     * right one to print for somebody already reading a Community dashboard.
     */
    command: "innerwarden get status",
  },
} as const;

/**
 * Which state the card is in. Trivial today, and named anyway: it is the seam
 * the tests assert through, and it is where a third state would land if one
 * ever arrives (installed-but-unlicensed, say).
 */
export function activeDefenceCardState(installed: boolean): "installed" | "offer" {
  return installed ? "installed" : "offer";
}

function ActiveDefenceCard({ installed }: { installed: boolean }) {
  if (activeDefenceCardState(installed) === "installed") {
    const copy = ACTIVE_DEFENCE_COPY.installed;
    return (
      <aside
        data-ad-state="installed"
        className="rounded-2xl border border-slate-200 bg-white p-5 sm:p-6"
        aria-labelledby="active-defence-title"
      >
        <div className="flex flex-wrap items-center gap-2">
          <p className={EYEBROW_SLATE}>InnerWarden Pro</p>
          <span className="rounded-full border border-slate-200 bg-slate-50 px-2 py-0.5 text-[10px] font-semibold text-slate-600">{copy.badge}</span>
        </div>
        <h2 id="active-defence-title" className="mt-2 text-lg font-semibold text-slate-950">{copy.title}</h2>
        <p className="mt-1 max-w-3xl text-sm leading-6 text-slate-600">{copy.body}</p>
        <code className="mt-3 inline-block rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 font-mono text-sm text-slate-800">{copy.command}</code>
      </aside>
    );
  }
  return (
    <aside data-tour="upgrade" data-ad-state="offer" className="rounded-2xl border border-slate-200 bg-white p-5 sm:p-6" aria-labelledby="active-defence-title">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-center">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <p className={EYEBROW_SLATE}>InnerWarden Pro</p>
            <span className="rounded-full border border-slate-200 bg-slate-50 px-2 py-0.5 text-[10px] font-semibold text-slate-600">{ACTIVE_DEFENCE_COPY.offer.badge}</span>
          </div>
          <h2 id="active-defence-title" className="mt-2 text-lg font-semibold text-slate-950">{ACTIVE_DEFENCE_COPY.offer.title}</h2>
          <p className="mt-1 max-w-3xl text-sm leading-6 text-slate-600">{ACTIVE_DEFENCE_COPY.offer.body}</p>
        </div>
        <a
          href="https://innerwarden.com/enterprise#enterprise-install"
          target="_blank"
          rel="noreferrer"
          className="inline-flex shrink-0 items-center justify-center rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-semibold text-slate-800 shadow-sm hover:border-slate-400 hover:bg-slate-50"
        >
          Explore InnerWarden Pro <span className="ml-1" aria-hidden="true">↗</span>
        </a>
      </div>
    </aside>
  );
}

/// Required Overview fields the producer did not send.
///
/// Typed as non-optional in `api.ts`, which is a claim about the producer rather
/// than a guarantee about the bytes. Checking at the boundary keeps a contract
/// violation legible instead of turning it into a render crash.
export function missingOverviewFields(overview: Overview): string[] {
  const missing: string[] = [];
  if (!Array.isArray(overview.top_categories)) missing.push("top_categories");
  if (!Array.isArray(overview.recent_decisions) && !Array.isArray(overview.recent_blocks)) {
    missing.push("recent_decisions/recent_blocks");
  }
  return missing;
}

function OverviewSkeleton() {
  return (
    <div role="status" aria-live="polite" aria-label="Loading overview" className="space-y-6">
      <div className="h-64 animate-pulse rounded-2xl border border-slate-200 bg-white" />
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        {[0, 1, 2, 3].map((item) => <div key={item} className="h-28 animate-pulse rounded-xl border border-slate-200 bg-white" />)}
      </div>
      <span className="sr-only">Loading overview…</span>
    </div>
  );
}

function FullError({ message }: { message: string }) {
  return (
    <div role="alert" className="rounded-2xl border border-amber-200 bg-amber-50 p-6 text-amber-950">
      <h1 className="text-lg font-semibold">The local dashboard is unavailable</h1>
      <p className="mt-2 text-sm">Check that the InnerWarden process is still running, then reload this page.</p>
      <details className="mt-4 text-xs text-amber-900"><summary className="cursor-pointer font-semibold">Technical detail</summary><code className="mt-2 block break-all">{message}</code></details>
    </div>
  );
}
