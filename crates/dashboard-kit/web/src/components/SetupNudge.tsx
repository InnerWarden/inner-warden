import { useEffect, useState } from "react";
import { openInDashboard } from "./ProOnly";

/**
 * One line over the Overview while setting up is not finished: how many of
 * the host's setup steps are done and the next one, opening Setup
 * (`?view=setup`). Read from the same `GET /api/dashboard/v1/setup` that
 * page reads; nothing when the host does not serve it, or when every step is
 * done, so a finished server's Overview carries no nag.
 */
export type SetupProgress = { done: number; total: number; next?: string };

/** PURE. The progress in the host's list, or `undefined` for a shape this line cannot read. */
export function setupProgress(body: unknown): SetupProgress | undefined {
  const items = typeof body === "object" && body !== null && Array.isArray((body as { items?: unknown }).items) ? (body as { items: unknown[] }).items : undefined;
  if (items === undefined) return undefined;
  const read = items.flatMap((raw) => {
    const item = typeof raw === "object" && raw !== null ? (raw as Record<string, unknown>) : undefined;
    const state = item?.state === "done" || item?.state === "todo" ? item.state : undefined;
    const title = typeof item?.title === "string" && item.title.length <= 120 ? item.title : undefined;
    return state && title ? [{ state, title }] : [];
  });
  if (read.length === 0) return undefined;
  const next = read.find((item) => item.state === "todo")?.title;
  return { done: read.filter((item) => item.state === "done").length, total: read.length, ...(next ? { next } : {}) };
}

export function SetupNudge({ fetchImplementation = globalThis.fetch }: { fetchImplementation?: typeof globalThis.fetch }) {
  const [progress, setProgress] = useState<SetupProgress>();
  useEffect(() => {
    const controller = new AbortController();
    void fetchImplementation
      .call(globalThis, "/api/dashboard/v1/setup", { method: "GET", cache: "no-store", credentials: "same-origin", headers: { accept: "application/json" }, signal: controller.signal })
      .then(async (response) => (response.ok ? setupProgress(await response.json()) : undefined))
      .catch(() => undefined)
      .then((next) => {
        if (!controller.signal.aborted) setProgress(next);
      });
    return () => controller.abort("setup-nudge-left");
  }, [fetchImplementation]);
  if (progress === undefined || progress.next === undefined) return null;
  return (
    <a
      href="?view=setup"
      onClick={openInDashboard}
      data-setup-nudge=""
      className="group flex min-w-0 flex-wrap items-center gap-x-4 gap-y-2 rounded-xl border border-amber-200 bg-amber-50/70 px-4 py-3 text-sm hover:border-amber-300"
    >
      <span className="flex items-center gap-2 font-semibold text-amber-950">
        <span className="h-2 w-16 overflow-hidden rounded-full bg-amber-100" aria-hidden="true">
          <span className="block h-full rounded-full bg-amber-500" style={{ width: `${(progress.done / progress.total) * 100}%` }} />
        </span>
        {`Setup: ${progress.done} of ${progress.total} done`}
      </span>
      <span className="min-w-0 flex-1 text-amber-900">
        Next: {progress.next}
      </span>
      <span className="font-semibold text-amber-900 group-hover:underline">Open Setup <span aria-hidden="true">→</span></span>
    </a>
  );
}
