import { useEffect, useRef, useState, type CSSProperties, type KeyboardEvent as ReactKeyboardEvent } from "react";
import { clampStep, declaredAbsent, dropStep, OPTIONAL_ANCHOR_ATTEMPTS, skipsMissingAnchor, type TourStep } from "./ProductTour";

/**
 * The tour's overlay: the dimmed backdrop, the spotlight and the card that
 * walks the steps. Split from `ProductTour.tsx`, which holds the step tables
 * and the launcher, so the first screen does not download it: the launcher
 * loads this file when the tour opens.
 */

/**
 * The per-screen query parameters the shell's own navigation clears. Cleared
 * here too so the tour lands each screen on its default view, not on whatever
 * filter or selection the operator left behind.
 */
const SCREEN_PARAMS = [
  "q", "outcome", "severity", "status", "mode", "authority", "capability", "scope_kind",
  "scope", "window", "cursor", "case", "decision", "session", "verdict", "action", "lane",
] as const;

function currentRoute(): string {
  return new URLSearchParams(window.location.search).get("view") ?? "overview";
}

/**
 * Drive the shell to a screen without reaching into its internals: write the
 * address the same way the nav does, then dispatch popstate, which the shell
 * already listens to for restoring its route from the address bar.
 */
function driveNavigation(route: string, section?: string): void {
  const here = new URLSearchParams(window.location.search).get("section") ?? undefined;
  if (currentRoute() === route && (section === undefined || here === section)) return;
  const url = new URL(window.location.href);
  if (currentRoute() !== route) {
    if (route === "overview") url.searchParams.delete("view");
    else url.searchParams.set("view", route);
    for (const name of SCREEN_PARAMS) url.searchParams.delete(name);
    url.searchParams.delete("section");
  }
  if (section !== undefined) url.searchParams.set("section", section);
  window.history.pushState({}, "", url);
  window.dispatchEvent(new PopStateEvent("popstate"));
}

function findTarget(selectors: readonly string[]): HTMLElement | null {
  for (const selector of selectors) {
    const found = document.querySelector<HTMLElement>(selector);
    if (found !== null) return found;
  }
  return null;
}

type SpotRect = { top: number; left: number; width: number; height: number };

const SPOT_PADDING = 6;
const CARD_WIDTH = 352;
const CARD_MARGIN = 12;
/** Rough card height used only to pick above vs below; never to size it. */
const CARD_CLEARANCE = 240;
const NARROW_VIEWPORT = 640;

function cardStyle(rect: SpotRect | null, narrow: boolean): CSSProperties {
  if (narrow) {
    // Phone: dock the card to the bottom edge, full width, above the home
    // indicator. A floating card beside the anchor does not fit at 375px.
    return {
      position: "fixed",
      left: 0,
      right: 0,
      bottom: 0,
      borderRadius: "16px 16px 0 0",
      padding: "16px 16px calc(16px + env(safe-area-inset-bottom, 0px))",
      maxHeight: "50vh",
      overflowY: "auto",
      boxSizing: "border-box",
    };
  }
  if (rect === null) {
    return {
      position: "fixed",
      left: "50%",
      top: "50%",
      transform: "translate(-50%, -50%)",
      width: CARD_WIDTH,
      maxWidth: "92vw",
      borderRadius: 16,
      padding: 20,
      boxSizing: "border-box",
    };
  }
  const vw = window.innerWidth;
  const vh = window.innerHeight;
  const style: CSSProperties = {
    position: "fixed",
    left: Math.min(Math.max(rect.left, CARD_MARGIN), Math.max(vw - CARD_WIDTH - CARD_MARGIN, CARD_MARGIN)),
    width: CARD_WIDTH,
    maxWidth: "92vw",
    borderRadius: 16,
    padding: 20,
    boxSizing: "border-box",
  };
  const spaceBelow = vh - (rect.top + rect.height);
  if (spaceBelow >= CARD_CLEARANCE) {
    style.top = rect.top + rect.height + CARD_MARGIN;
  } else if (rect.top >= CARD_CLEARANCE) {
    // Anchored by its bottom edge so the card grows upward from the target
    // whatever its real height turns out to be.
    style.bottom = vh - rect.top + CARD_MARGIN;
  } else {
    style.bottom = CARD_MARGIN;
  }
  return style;
}

export function ProductTour({ steps, onClose }: { steps: readonly TourStep[]; onClose: () => void }) {
  // The table this run walks. It starts as the caller's and only ever loses
  // a step the tour found nothing to show for (`dropStep`).
  const [walk, setWalk] = useState<{ table: readonly TourStep[]; index: number }>({ table: steps, index: 0 });
  const stepIndex = walk.index;
  const setStepIndex = (update: (current: number) => number) =>
    setWalk((current) => ({ ...current, index: update(current.index) }));
  const [target, setTarget] = useState<HTMLElement | null>(null);
  const [rect, setRect] = useState<SpotRect | null>(null);
  const [narrow, setNarrow] = useState(() => window.innerWidth < NARROW_VIEWPORT);
  const cardRef = useRef<HTMLDivElement | null>(null);
  const primaryRef = useRef<HTMLButtonElement | null>(null);
  // The effect below reads the step for the index it runs on; keeping the table
  // in a ref means a caller passing a fresh array literal cannot restart it.
  const stepsRef = useRef(walk.table);
  stepsRef.current = walk.table;

  const total = walk.table.length;
  const step = walk.table[stepIndex];
  const stepKey = step?.key;
  const lastStep = stepIndex === total - 1;
  // Which way the reader was going, so a step skipped for a missing anchor
  // is passed over forwards on Next and backwards on Back.
  const directionRef = useRef<1 | -1>(1);

  const advance = (delta: number) => {
    if (delta > 0 && lastStep) {
      onClose();
      return;
    }
    directionRef.current = delta < 0 ? -1 : 1;
    setStepIndex((current) => clampStep(current, delta, total));
  };

  // Navigate, then locate the anchor. The screen behind a step may still be
  // fetching when we arrive, so a quick burst of retries is followed by a slow
  // poll for as long as the step is showing; until something is found the card
  // renders centered over a plain dim, which is the graceful floor.
  useEffect(() => {
    setTarget(null);
    const current = stepsRef.current[stepIndex];
    if (current === undefined) return;
    if (current.route !== undefined) driveNavigation(current.route, current.section);
    const selectors = current.selectors;
    if (selectors === undefined) return;
    let cancelled = false;
    let attempts = 0;
    // Nothing to show for this step on this host: drop it from the walk, so
    // the reader goes on to the next one and the counter stops counting it.
    const drop = () => {
      setWalk((walking) =>
        walking.table[walking.index]?.key === current.key
          ? dropStep(walking.table, walking.index, directionRef.current)
          : walking,
      );
    };
    const locate = () => {
      if (cancelled) return;
      // The screen says it does not render this step's anchor in the view it
      // is showing: no point waiting for it.
      if (declaredAbsent(current.key)) {
        drop();
        return;
      }
      const found = findTarget(selectors);
      if (found !== null) {
        found.scrollIntoView({ block: "center" });
        setTarget(found);
        return;
      }
      attempts += 1;
      if (skipsMissingAnchor(current, attempts)) {
        drop();
        return;
      }
      window.setTimeout(locate, attempts < OPTIONAL_ANCHOR_ATTEMPTS ? 120 : 600);
    };
    window.setTimeout(locate, 80);
    return () => {
      cancelled = true;
    };
  }, [stepIndex, stepKey]);

  // Track the anchor while it is on screen: layout shifts, scrolling and
  // rotation all move it, and the spotlight must follow.
  useEffect(() => {
    if (target === null) {
      setRect(null);
      return;
    }
    const measure = () => {
      const measured = target.getBoundingClientRect();
      if (!target.isConnected || (measured.width === 0 && measured.height === 0)) {
        setRect(null);
        return;
      }
      setRect((previous) =>
        previous !== null &&
        previous.top === measured.top &&
        previous.left === measured.left &&
        previous.width === measured.width &&
        previous.height === measured.height
          ? previous
          : { top: measured.top, left: measured.left, width: measured.width, height: measured.height },
      );
    };
    measure();
    const timer = window.setInterval(measure, 200);
    window.addEventListener("resize", measure);
    window.addEventListener("scroll", measure, true);
    return () => {
      window.clearInterval(timer);
      window.removeEventListener("resize", measure);
      window.removeEventListener("scroll", measure, true);
    };
  }, [target]);

  useEffect(() => {
    const onResize = () => setNarrow(window.innerWidth < NARROW_VIEWPORT);
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, []);

  // Keyboard: ArrowRight/Enter forward, ArrowLeft back, Escape closes. Enter
  // is left alone when a button has focus, or it would fire twice: once as the
  // button's own click and once here.
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        onClose();
        return;
      }
      const onButton = event.target instanceof HTMLElement && event.target.closest("button") !== null;
      if (event.key === "ArrowRight" || (event.key === "Enter" && !onButton)) {
        event.preventDefault();
        advance(1);
      } else if (event.key === "ArrowLeft") {
        event.preventDefault();
        advance(-1);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
    // advance closes over lastStep and the table's length, which change with
    // the step and when a step is dropped.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [stepIndex, total]);

  // The card is a dialog: focus lands on the primary control each step, stays
  // trapped inside, and returns to wherever it came from on close.
  useEffect(() => {
    primaryRef.current?.focus();
  }, [stepIndex, stepKey]);

  useEffect(() => {
    const previous = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    return () => previous?.focus();
  }, []);

  const trapFocus = (event: ReactKeyboardEvent<HTMLDivElement>) => {
    if (event.key !== "Tab") return;
    const card = cardRef.current;
    if (card === null) return;
    const controls = Array.from(card.querySelectorAll<HTMLElement>("button:not(:disabled)"));
    if (controls.length === 0) return;
    const first = controls[0];
    const last = controls[controls.length - 1];
    const active = document.activeElement;
    if (event.shiftKey && (active === first || !card.contains(active))) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && (active === last || !card.contains(active))) {
      event.preventDefault();
      first.focus();
    }
  };

  // A table with no steps draws nothing rather than crashing on `step.title`.
  if (step === undefined) return null;

  return (
    <div style={{ position: "fixed", inset: 0, zIndex: 70 }} role="presentation">
      {rect !== null ? (
        // The spotlight: a rounded box over the anchor whose oversized shadow
        // is the dim, so the target stays at full brightness inside a cutout.
        <div
          aria-hidden="true"
          style={{
            position: "fixed",
            top: rect.top - SPOT_PADDING,
            left: rect.left - SPOT_PADDING,
            width: rect.width + SPOT_PADDING * 2,
            height: rect.height + SPOT_PADDING * 2,
            borderRadius: 12,
            boxShadow: "0 0 0 9999px rgba(2, 6, 23, 0.55)",
            border: "2px solid rgba(34, 211, 238, 0.9)",
            pointerEvents: "none",
            transition: "top 160ms ease, left 160ms ease, width 160ms ease, height 160ms ease",
          }}
        />
      ) : (
        <div aria-hidden="true" style={{ position: "fixed", inset: 0, background: "rgba(2, 6, 23, 0.55)" }} />
      )}
      <div
        ref={cardRef}
        role="dialog"
        aria-modal="true"
        aria-label={`Product tour, step ${stepIndex + 1} of ${total}: ${step.title}`}
        onKeyDown={trapFocus}
        className="border border-slate-200 bg-white text-slate-950 shadow-2xl"
        style={cardStyle(rect, narrow)}
      >
        <p className="text-[11px] font-semibold uppercase tracking-[0.14em] text-cyan-700">Product tour</p>
        <h2 className="mt-1 text-base font-semibold text-slate-950">{step.title}</h2>
        <p className="mt-1.5 text-sm leading-6 text-slate-600">{step.body}</p>
        <div className="mt-4 flex items-center gap-2">
          <span className="text-xs tabular-nums text-slate-500">{stepIndex + 1} / {total}</span>
          <div className="ml-auto flex items-center gap-2">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg px-2.5 py-1.5 text-sm font-semibold text-slate-500 hover:bg-slate-100 hover:text-slate-700"
            >
              Skip
            </button>
            <button
              type="button"
              disabled={stepIndex === 0}
              onClick={() => advance(-1)}
              className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm font-semibold text-slate-700 shadow-sm hover:bg-slate-50 disabled:opacity-40"
            >
              Back
            </button>
            <button
              ref={primaryRef}
              type="button"
              onClick={() => advance(1)}
              className="rounded-lg bg-slate-900 px-3.5 py-1.5 text-sm font-semibold text-white shadow-sm hover:bg-slate-800"
            >
              {lastStep ? "Done" : "Next"}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
