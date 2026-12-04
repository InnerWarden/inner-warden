import { useEffect, useState } from "react";
import { pollChain, type PollTimers } from "../hooks/pollChain";
import { openInDashboard } from "./ProOnly";
import { AskAgent, type AgentAsk } from "./AskAgent";

/**
 * One line over the Overview while setting up is not finished: how many of
 * the host's setup steps are done and the next one, opening Setup
 * (`?view=setup`). Read from the same `GET /api/dashboard/v1/setup` that
 * page reads; nothing when the host does not serve it, or when every step is
 * done, so a finished server's Overview carries no nag.
 *
 * Read again every `SETUP_NUDGE_REFRESH_MS` and whenever the page comes back
 * into view: a step done in a terminal, by the person's agent or on the Setup
 * page in another tab moves the line without a reload (it was read once and
 * kept saying the done step was next).
 */
export type SetupProgress = { done: number; total: number; next?: string; nextDetail?: string };

/** PURE. The progress in the host's list, or `undefined` for a shape this line cannot read. */
export function setupProgress(body: unknown): SetupProgress | undefined {
  const items = typeof body === "object" && body !== null && Array.isArray((body as { items?: unknown }).items) ? (body as { items: unknown[] }).items : undefined;
  if (items === undefined) return undefined;
  const read = items.flatMap((raw) => {
    const item = typeof raw === "object" && raw !== null ? (raw as Record<string, unknown>) : undefined;
    const state = item?.state === "done" || item?.state === "todo" ? item.state : undefined;
    const title = typeof item?.title === "string" && item.title.length <= 120 ? item.title : undefined;
    const detail = typeof item?.detail === "string" && item.detail.length > 0 && item.detail.length <= 400 ? item.detail : undefined;
    return state && title ? [{ state, title, ...(detail ? { detail } : {}) }] : [];
  });
  if (read.length === 0) return undefined;
  const next = read.find((item) => item.state === "todo");
  return {
    done: read.filter((item) => item.state === "done").length,
    total: read.length,
    ...(next ? { next: next.title } : {}),
    ...(next?.detail ? { nextDetail: next.detail } : {}),
  };
}

/**
 * PURE. What the person's own agent is asked from the setup line: read what
 * is set up and walk the person through the next step. No command: some
 * steps are the person's alone (a channel's token, a code), and the agent
 * explains those and leaves them, as the Setup page's own ask says.
 */
export function setupNudgeAsk(progress: SetupProgress): AgentAsk {
  return {
    task: "Check what InnerWarden has set up on this machine and walk me through the next unfinished step, in plain words. Steps only I can take, you explain and leave to me.",
    context: [
      `Setup: ${progress.done} of ${progress.total} steps done.`,
      ...(progress.next === undefined ? [] : [`Next step: ${progress.next}.`]),
      ...(progress.nextDetail === undefined ? [] : [`What the dashboard says about it: ${progress.nextDetail}`]),
    ],
  };
}

/** How often the line reads the host's setup list again while the Overview is open. */
export const SETUP_NUDGE_REFRESH_MS = 30_000;

/** What one read of the setup list gave: an answer the line can draw (or `undefined` for one it cannot), or no answer at all. */
export type SetupRead = { answered: true; progress: SetupProgress | undefined } | { answered: false };

/** Where the line hears that the page came back into view (the document, in a browser). */
export type VisibilityTarget = {
  addEventListener: (type: "visibilitychange", listener: () => void) => void;
  removeEventListener: (type: "visibilitychange", listener: () => void) => void;
  readonly visibilityState?: string;
};

/**
 * PURE of React. Reads the setup list now, again every `everyMs` after each
 * read settles, and again when `visibility` says the page is visible; hands
 * each ANSWER to `onProgress`. A read with no answer (network down, an error
 * status) changes nothing: the line keeps what it last knew. Returns the stop.
 */
export function watchSetupProgress({
  read,
  onProgress,
  everyMs = SETUP_NUDGE_REFRESH_MS,
  timers,
  visibility,
}: {
  read: () => Promise<SetupRead>;
  onProgress: (progress: SetupProgress | undefined) => void;
  everyMs?: number;
  timers?: PollTimers;
  visibility?: VisibilityTarget;
}): () => void {
  let stopped = false;
  const once = async () => {
    const result = await read().catch((): SetupRead => ({ answered: false }));
    if (!stopped && result.answered) onProgress(result.progress);
  };
  const stopPoll = pollChain(once, everyMs, timers);
  const onVisible = () => {
    if (visibility?.visibilityState === undefined || visibility.visibilityState === "visible") void once();
  };
  visibility?.addEventListener("visibilitychange", onVisible);
  return () => {
    stopped = true;
    stopPoll();
    visibility?.removeEventListener("visibilitychange", onVisible);
  };
}

export function SetupNudge({ fetchImplementation = globalThis.fetch }: { fetchImplementation?: typeof globalThis.fetch }) {
  const [progress, setProgress] = useState<SetupProgress>();
  useEffect(() => {
    const controller = new AbortController();
    const read = async (): Promise<SetupRead> => {
      const response = await fetchImplementation.call(globalThis, "/api/dashboard/v1/setup", { method: "GET", cache: "no-store", credentials: "same-origin", headers: { accept: "application/json" }, signal: controller.signal });
      return response.ok ? { answered: true, progress: setupProgress(await response.json()) } : { answered: false };
    };
    const stop = watchSetupProgress({
      read,
      onProgress: (next) => {
        if (!controller.signal.aborted) setProgress(next);
      },
      visibility: typeof document === "undefined" ? undefined : document,
    });
    return () => {
      stop();
      controller.abort("setup-nudge-left");
    };
  }, [fetchImplementation]);
  if (progress === undefined || progress.next === undefined) return null;
  // The link and the ask side by side: a button inside a link is not valid,
  // and a click on the ask must not open Setup.
  return (
    <div data-setup-nudge="" className="flex min-w-0 flex-wrap items-center gap-x-4 gap-y-2 rounded-xl border border-amber-200 bg-amber-50/60 px-4 py-3 text-sm">
      <a href="?view=setup" onClick={openInDashboard} className="group flex min-w-0 flex-[1_1_100%] flex-wrap items-center gap-x-4 gap-y-2 sm:flex-1">
        <span className="flex items-center gap-2 font-semibold text-amber-950">
          <span className="h-2 w-12 overflow-hidden rounded-full bg-white" aria-hidden="true">
            <span className="block h-full rounded-full bg-amber-500" style={{ width: `${(progress.done / progress.total) * 100}%` }} />
          </span>
          {`Setup: ${progress.done} of ${progress.total} done`}
        </span>
        {/* Its own line on a phone: beside the bar it was squeezed into a
            column one word wide. */}
        <span className="w-full min-w-0 text-amber-900 sm:w-auto sm:flex-1">
          Next: {progress.next}
        </span>
        <span className="font-semibold text-amber-900 underline decoration-amber-400 underline-offset-4">Open Setup <span aria-hidden="true">→</span></span>
      </a>
      <AskAgent ask={setupNudgeAsk(progress)} />
    </div>
  );
}
