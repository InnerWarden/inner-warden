import { lazy, Suspense, useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { OVERVIEW_AGENTS_TOUR_STEP_KEY, OVERVIEW_SENSOR_TOUR_STEP_KEY, TOUR_ABSENT_ATTRIBUTE } from "./tourKeys";

/**
 * The guided product tour: one engine, one step table per edition.
 *
 * A hand-rolled overlay: the bundle's only runtime dependencies are react and
 * react-dom, deliberately, so no tour library is used. A dimmed backdrop with a
 * spotlight cutout is drawn around each step's anchor, and a small card walks
 * the operator through the views in their own language.
 *
 * The engine holds NO step table. Steps and the storage key are parameters, so
 * this file is shared: Community passes `COMMUNITY_TOUR_STEPS`, and the Active
 * Defence bundle passes those same steps with its own screens appended. The
 * alternative was a second copy of 300 lines of overlay code that would drift
 * the moment one of them was fixed.
 *
 * Anchors are found by CSS selector. Markup we own carries a `data-tour`
 * attribute; the stable ids and aria labels the screens already ship are listed
 * after it as fallbacks. A step whose screen is not mounted first drives
 * navigation there, waits for the screen to render, and if the anchor still
 * never appears the card centers itself instead of pointing at nothing.
 */

/**
 * The overlay itself (`TourOverlay.tsx`) loads only when the tour opens: it is
 * not part of the first screen (`scripts/bundle-budget.mjs`). Opening it waits
 * for that file; the Tour button is here from the start.
 */
const ProductTour = lazy(() => import("./TourOverlay").then((module) => ({ default: module.ProductTour })));

export type TourStep = {
  key: string;
  title: string;
  body: string;
  /** The `?view=` route whose screen holds the anchor; undefined = stay put. */
  route?: string;
  /**
   * The part of a screen with parts (`?section=`, the Protection tabs) that
   * holds the anchor. Without it a step about the Sensors part pointed at a
   * card the open tab hides, and was skipped as absent.
   */
  section?: string;
  /** Selectors tried in order; undefined = a centered card with no spotlight. */
  selectors?: readonly string[];
  /**
   * The step points at something only some hosts show, so it is skipped,
   * in the direction the reader was going, when its anchor has not appeared
   * after the quick burst of retries (`skipsMissingAnchor`). Without this a
   * card about a panel this host does not show floats over the middle of the
   * screen, reading out copy about nothing. The Overview shows either the
   * lane cards or the sensor and agent panels up front, depending on what
   * the host sends, and a tour table is fixed before either is known.
   */
  optional?: boolean;
};

/** Retries the quick burst makes before a missing anchor counts as absent. */
export const OPTIONAL_ANCHOR_ATTEMPTS = 15;

/**
 * A screen says which tour steps point at something it does not render in
 * the view it is showing, with `TOUR_ABSENT_ATTRIBUTE` (see `tourKeys.ts`).
 *
 * The screen is the one side that knows. The Overview on a host that shows
 * the lane cards keeps the agent and sensor panels behind the technical
 * switch, and a tour table is fixed before the host has answered, so those
 * steps waited out a burst of retries with the card floating over the middle
 * of the page, reading copy about panels that were not there, and the
 * counter counted them as steps. A step the screen declares absent is
 * dropped before it is shown, and from the counter.
 */
export { OVERVIEW_AGENTS_TOUR_STEP_KEY, OVERVIEW_SENSOR_TOUR_STEP_KEY, TOUR_ABSENT_ATTRIBUTE };

const STEP_KEY = /^[a-z0-9-]{1,64}$/;

/** Whether the page on screen declares this step's anchor absent. */
export function declaredAbsent(key: string, root: Pick<ParentNode, "querySelector"> = document): boolean {
  // Keys are plain tokens; anything else is never matched, rather than
  // spliced into a selector.
  if (!STEP_KEY.test(key)) return false;
  return root.querySelector(`[${TOUR_ABSENT_ATTRIBUTE}~="${key}"]`) !== null;
}

/**
 * The table without the steps the screen declares absent. The steps with no
 * anchor (the opening and closing cards) are never absent.
 */
export function withoutAbsentSteps(
  steps: readonly TourStep[],
  isAbsent: (key: string) => boolean,
): readonly TourStep[] {
  return steps.filter((step) => step.selectors === undefined || !isAbsent(step.key));
}

/**
 * The table and position after dropping the step at `index`, which the tour
 * found nothing to show for. Going forward, the next step slides into the
 * same position; going back, the one before it is shown. The counter then
 * counts what is left, so it never promises a step the reader will not see.
 */
export function dropStep(
  table: readonly TourStep[],
  index: number,
  direction: 1 | -1,
): { table: readonly TourStep[]; index: number } {
  if (index < 0 || index >= table.length) return { table, index };
  const next = table.filter((_, position) => position !== index);
  const moved = direction < 0 ? index - 1 : index;
  return { table: next, index: Math.min(Math.max(moved, 0), Math.max(next.length - 1, 0)) };
}

/** Whether a step should be passed over because its anchor never appeared. */
export function skipsMissingAnchor(step: Pick<TourStep, "optional">, attempts: number): boolean {
  return step.optional === true && attempts >= OPTIONAL_ANCHOR_ATTEMPTS;
}

/** Community's own gate key. Each edition tracks its own dismissal. */
export const COMMUNITY_TOUR_STORAGE_KEY = "iw-community-tour-v1";

/**
 * The key of the step that offers Active Defence.
 *
 * Exported so the paid bundle can drop it by key when it composes its own
 * table: selling the product to someone who already bought it is noise.
 */
export const COMMUNITY_UPGRADE_STEP_KEY = "upgrade";

/** The key of the closing step, so a composed table can keep it last. */
export const TOUR_FINISH_STEP_KEY = "finish";

/** The key of the opening step, which talks about the tour rather than a screen. */
export const TOUR_WELCOME_STEP_KEY = "welcome";

/**
 * The key of the step that walks to the Activity screen.
 *
 * Named because that screen is Community's and only Community's: the Enterprise
 * shell has no Activity tab (`deriveShellNavigation` in App.tsx), and the Cases
 * screen is its decision record instead. See `stepsForShell`, which drops the
 * step wherever the tab is not offered.
 */
export const ACTIVITY_TOUR_STEP_KEY = "activity";

/**
 * Drop every step whose screen this shell does not offer.
 *
 * A step with a `route` DRIVES the address bar to it. A shell with no such tab
 * bounces the route straight back to Overview (`shouldResetToOverview`), the
 * step's anchor never mounts, and the card centres itself and reads out copy
 * about a screen the operator cannot reach. That is not theoretical: the
 * composed Enterprise table carried the Activity step from the day it was
 * composed, so an Enterprise operator on step 4 read "every command an agent
 * tried, grouped by session" while looking at the Overview's flat Recent
 * activity list of five. The copy was right about Activity; the step was on the
 * wrong screen, because Activity is not one of this shell's tabs.
 *
 * Two routes are always kept: a step with no route stays where it is, and
 * `overview` is the fallback every shell lands on. An EMPTY route list drops
 * nothing, because a nav that has not rendered yet is missing evidence, not
 * evidence that the shell has no screens.
 *
 * A contributed screen the shell renders without offering a tab is dropped too.
 * Such a screen can be addressed directly and answers for itself, but a tour
 * that walks an operator onto it leaves them on a screen with no tab to come
 * back from, which is a worse place to be than one step shorter.
 */
export function stepsForShell(
  steps: readonly TourStep[],
  routes: readonly string[],
): readonly TourStep[] {
  if (routes.length === 0) return steps;
  return steps.filter(
    (step) => step.route === undefined || step.route === "overview" || routes.includes(step.route),
  );
}

/**
 * The routes this shell actually offers, read off the nav the header rendered.
 *
 * The header is the one surface that already knows the answer: it is handed
 * `deriveShellNavigation`'s result, tabs and all. Reading it back from the DOM
 * keeps the tour out of the shell's internals and means the paid bundle needs
 * no change of its own to stop walking operators to a screen it does not have.
 */
function shellRoutes(): string[] {
  const buttons = document.querySelectorAll<HTMLElement>('nav[aria-label="Dashboard views"] [data-route]');
  return Array.from(buttons)
    .map((button) => button.dataset.route ?? "")
    .filter((route) => route.length > 0);
}

/**
 * The Community tour.
 *
 * ONE rule decides what is in here: the Community shell renders Overview and
 * Activity and NOTHING else (`deriveShellNavigation` in App.tsx returns exactly
 * those two for edition "community"; every other route is bounced back to
 * overview). Posture, Agents and Tokens are Enterprise tabs whose screen files
 * merely live in this kit, so a step pointing at them would be dead for every
 * free user. Same for the sensor panel: `SensorActivity` renders null with no
 * host sensor, which the free product does not have. A tour that walks a user
 * to a screen they do not have is worse than no tour.
 */
/**
 * Steps for screens whose files live in this kit but which ONLY the paid shell
 * renders (Posture, Agents, Tokens, and the host sensor panel). They are not in
 * the Community table because the Community shell offers neither the tabs nor
 * the sensor, and a step that walks a user to a screen they do not have is
 * worse than no step. The paid bundle composes these in.
 */
export const PAID_SCREEN_TOUR_STEPS: readonly TourStep[] = [
  {
    key: "overview-lanes",
    title: "Three questions",
    body: "What people sent your AI agent, what your agent tried to do, and what came at this server from the internet. A card with a link opens the cases behind it.",
    route: "overview",
    selectors: ['[data-tour="overview-lanes"]', 'section[aria-labelledby="lanes-title"]'],
    optional: true,
  },
  {
    key: OVERVIEW_SENSOR_TOUR_STEP_KEY,
    title: "Sensor activity",
    body: "What the host sensor saw today, collector by collector, so silence from a collector is visible rather than assumed.",
    route: "overview",
    selectors: ['[data-tour="overview-sensor"]', 'section[aria-labelledby="sensor-activity-title"]'],
    // Behind the technical switch on a host that shows the lane cards.
    optional: true,
  },
  {
    key: "posture",
    // The tab's own name, so the step and the tab it points at agree.
    title: "Protection",
    body: "What protects this host, in parts, one open at a time: each card says what it holds, and the open one is outlined. Pick a card to open its part.",
    route: "posture",
    // The row of parts is the screen's map: a reader who never noticed it
    // saw one part and took it for the whole screen.
    selectors: ['[data-tour="protection-parts"]', '[data-tour="posture"]'],
  },
  {
    key: "agents",
    // "with its runtime, its model" was a promise no producer could keep: the
    // agent inventory hardcodes both fields to null, and the card filters null
    // detail rows out before rendering, so neither has ever appeared on any
    // host. The step now names only what the screen actually shows.
    // The tab's name, as every other step: the screen is one list now, the
    // agents to act on first, each opened for its detail.
    title: "Agents",
    body: "Every AI agent on this machine, one line each with whether its guardrail was seen running, the ones that need you first. Open one for its detail. At the bottom: connect another, or ask your own AI agent to do it.",
    route: "agents",
    selectors: ['[data-tour="agents"]'],
  },
  {
    key: "tokens",
    title: "Token usage",
    body: "How much each agent has spent, read from the history it keeps on this machine. It explains activity, it is not a security score.",
    route: "tokens",
    selectors: ['[data-tour="tokens"]'],
  },
];

export const COMMUNITY_TOUR_STEPS: readonly TourStep[] = [
  {
    key: TOUR_WELCOME_STEP_KEY,
    title: "Welcome to InnerWarden",
    // NO DURATION PROMISE. This copy is shared: the same sentence opens the
    // Community table and the Enterprise one the paid bundle composes, which is
    // twice the length. It promised "under a minute" over twelve steps, written
    // when the only table had six. A fixed number would drift the same way, so
    // the card's own step counter is the thing that states the size, and it
    // counts the table actually being walked.
    body: "A guided walk through what this dashboard shows you, one screen at a time. "
      + "The counter below says how many steps there are, and Skip closes the tour at any point.",
  },
  {
    key: "nav",
    title: "Getting around",
    body: "Every screen lives behind these tabs. Which ones appear depends on what this installation can actually show you.",
    selectors: ['[data-tour="nav"]', 'nav[aria-label="Dashboard views"]'],
  },
  {
    key: OVERVIEW_AGENTS_TOUR_STEP_KEY,
    title: "Agents on this machine",
    // Promises only what a producer fills. The inventory is built from the
    // policy rows `agents connect` writes, so on a host with none the card says
    // so and lists nothing. It used to promise a per-agent runtime, a model and
    // proof that each guardrail was seen working, none of which any producer
    // sets, and the step pointed at a card saying no agent could be listed.
    body: "Whether any agent on this machine has a guardrail policy on file, and what to run if none has.",
    route: "overview",
    selectors: ['[data-tour="overview-agents"]', 'section[aria-labelledby="local-agents-title"]'],
    // Behind the technical switch on a host that shows the lane cards.
    optional: true,
  },
  {
    key: ACTIVITY_TOUR_STEP_KEY,
    title: "What your agents did",
    body: "Every command an agent tried, grouped by session, with the verdict for each one. Open a line to see why it was decided that way.",
    route: "activity",
    selectors: ['[data-tour="activity"]'],
  },
  {
    key: COMMUNITY_UPGRADE_STEP_KEY,
    // Anchored on the upsell card the Overview ALREADY renders for Community,
    // rather than restating the offer in tour copy. The product then makes its
    // pitch once, in one voice, and a change to the card cannot leave a second
    // stale version of it behind in here.
    title: "Going further: InnerWarden Pro",
    body: "Community screens what your agents try to run. InnerWarden Pro is the paid tier that adds host protection: its own telemetry, incident triage, evidence-backed response and, on supported Linux hosts, kernel enforcement. This card links to the details.",
    route: "overview",
    selectors: ['[data-tour="upgrade"]', 'aside[aria-labelledby="active-defence-title"]'],
  },
  {
    key: TOUR_FINISH_STEP_KEY,
    title: "That's the tour",
    body: "Reopen it any time from the Tour button in the header.",
  },
];

/**
 * The Community steps for a host, with the Active Defence pitch dropped when
 * that host already runs Active Defence.
 *
 * The upgrade step is anchored on the upsell card so the pitch is made once, in
 * one voice (see the comment on that step). That cuts both ways: once the card
 * stops offering, this step has to stop too, or the tour becomes the second,
 * stale copy the anchoring was meant to prevent. A missing anchor is not enough
 * on its own -- `findTarget` returning null leaves the step rendered, just
 * unanchored, so the pitch would still be read out to someone who already owns
 * the product.
 *
 * Pure, and takes the answer as an argument, so both outcomes are reachable
 * from a test without a server.
 */
export function communityTourSteps(activeDefenceInstalled: boolean): readonly TourStep[] {
  if (!activeDefenceInstalled) return COMMUNITY_TOUR_STEPS;
  return COMMUNITY_TOUR_STEPS.filter((step) => step.key !== COMMUNITY_UPGRADE_STEP_KEY);
}

/** The storage surface the gate needs; narrowed so tests can hand in a fake. */
export type TourStorage = {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
};

/** Where Back/Next land: always inside [0, total - 1]. */
export function clampStep(current: number, delta: number, total: number): number {
  const next = current + delta;
  if (next < 0) return 0;
  if (next > total - 1) return total - 1;
  return next;
}

/**
 * First visit only. A throwing storage (private mode, disabled cookies) reads
 * as "seen": a tour that pops up on every load because it cannot remember being
 * closed is worse than one that never auto-opens.
 */
export function shouldAutoOpen(storage: TourStorage, storageKey: string): boolean {
  try {
    return storage.getItem(storageKey) === null;
  } catch {
    return false;
  }
}

/** Finish and Skip both call this, so the tour never reappears uninvited. */
export function markTourSeen(storage: TourStorage, storageKey: string): void {
  try {
    storage.setItem(storageKey, new Date().toISOString());
  } catch {
    // Nothing to do: shouldAutoOpen already treats unusable storage as seen.
  }
}

/**
 * The launch layer `main.tsx` mounts beside the App: auto-opens the tour on a
 * first visit, and keeps a small Tour button in the header so it can always be
 * reopened. The button rides in the header's status area via a portal; if that
 * slot cannot be found it falls back to a floating button rather than
 * disappearing.
 */
export function TourLauncher({
  steps,
  storageKey,
}: {
  steps: readonly TourStep[];
  storageKey: string;
}) {
  const [open, setOpen] = useState(false);
  const [slot, setSlot] = useState<Element | "fallback" | null>(null);
  // The table this run walks, fixed at the moment the tour opens. Filtering on
  // every render would let the step count change underneath an operator who is
  // halfway through it, which is how a tour silently ends early.
  const [walking, setWalking] = useState<readonly TourStep[]>(steps);
  // Read through a ref so the auto-open effect does not restart when a caller
  // passes a fresh array literal.
  const stepsRef = useRef(steps);
  stepsRef.current = steps;

  // The steps this shell offers, less the ones the screen on display says it
  // does not render; a step on a screen not yet shown is judged on arrival.
  const tableForNow = () => withoutAbsentSteps(stepsForShell(stepsRef.current, shellRoutes()), (key) => declaredAbsent(key));

  const openTour = () => {
    setWalking(tableForNow());
    setOpen(true);
  };

  useEffect(() => {
    // An automated browser (Playwright and friends set navigator.webdriver)
    // never gets the uninvited tour: a modal overlay that swallows every click
    // would fail each scripted journey before it starts. The Tour button still
    // opens it on demand, there and everywhere else.
    if (window.navigator.webdriver) return;
    if (!shouldAutoOpen(window.localStorage, storageKey)) return;
    // Let the shell paint first so the welcome card appears over a real page.
    const timer = window.setTimeout(() => {
      setWalking(tableForNow());
      setOpen(true);
    }, 600);
    return () => window.clearTimeout(timer);
  }, [storageKey]);

  useEffect(() => {
    // The header's own slot first (inside its small-screen menu), then the
    // header's status area, as before.
    const find = () => document.querySelector("header [data-tour-slot]") ?? document.querySelector("header div.ml-auto");
    const existing = find();
    if (existing !== null) {
      setSlot(existing);
      return;
    }
    let attempts = 0;
    const timer = window.setInterval(() => {
      const found = find();
      if (found !== null) {
        setSlot(found);
        window.clearInterval(timer);
        return;
      }
      attempts += 1;
      if (attempts >= 12) {
        setSlot("fallback");
        window.clearInterval(timer);
      }
    }, 250);
    return () => window.clearInterval(timer);
  }, []);

  const close = () => {
    markTourSeen(window.localStorage, storageKey);
    setOpen(false);
  };

  const button = (
    <button
      type="button"
      onClick={openTour}
      aria-label="Open the product tour"
      className="rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-xs font-semibold text-slate-600 shadow-sm transition-colors hover:bg-slate-100 hover:text-slate-900"
    >
      Tour
    </button>
  );

  return (
    <>
      {slot === null ? null : slot === "fallback" ? (
        <div style={{ position: "fixed", right: 12, bottom: 12, zIndex: 60 }}>{button}</div>
      ) : (
        createPortal(button, slot)
      )}
      {open ? <Suspense fallback={null}><ProductTour steps={walking} onClose={close} /></Suspense> : null}
    </>
  );
}
