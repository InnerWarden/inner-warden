import type { MouseEvent, ReactNode } from "react";
import { useOffersPro, usePlan } from "../plan-of";

/**
 * What Pro adds, by subject. Each Pro line names one, and its link opens the
 * page that says what Pro adds (`?view=pro`) at that subject, so a reader
 * who wondered about one line lands on the answer to it, not on a brochure.
 */
export type ProTopic = "server" | "live" | "host-controls" | "server-rules" | "sensors" | "footprint" | "agent-kernel" | "explain";

/** PURE. The address of the page that says what Pro adds, at one subject. */
export function proHref(about?: ProTopic): string {
  return about === undefined ? "?view=pro" : `?view=pro&about=${about}`;
}

/**
 * A plain click moves inside the dashboard, like its own tabs: the address
 * changes and the shell reads it back (`popstate`). A middle click or a
 * modified click keeps the browser's own behaviour, a new tab.
 */
export function openInDashboard(event: MouseEvent<HTMLAnchorElement>): void {
  if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
  event.preventDefault();
  globalThis.history.pushState(globalThis.history.state, "", event.currentTarget.href);
  globalThis.dispatchEvent(new PopStateEvent("popstate"));
  globalThis.scrollTo?.({ top: 0 });
}

/**
 * The one line a Community host shows where a Pro part would be: what it
 * adds, never a wall. Only where Pro installs (`offersPro`: a Linux host); a
 * Mac or a PC is never offered what it could not run.
 */
export function ProLine({ children, className = "", about, section }: { children: ReactNode; className?: string; about?: ProTopic; /** The Protection part it belongs to (`data-section`), so it shows on that part only. */ section?: string }) {
  const offers = useOffersPro();
  if (!offers) return null;
  return (
    <p data-pro-line={about ?? ""} data-section={section} className={`flex min-w-0 items-start gap-2 rounded-xl border border-dashed border-slate-300 bg-slate-50 px-4 py-3 text-sm leading-6 text-slate-700 ${className}`}>
      <span className="mt-0.5 shrink-0 rounded-full border border-violet-200 bg-violet-50 px-2 py-0 text-[11px] font-semibold text-violet-800">Pro</span>
      <span className="min-w-0 [overflow-wrap:anywhere]">
        {children}{" "}
        <a href={proHref(about)} onClick={openInDashboard} data-pro-link="" className="whitespace-nowrap font-semibold text-violet-800 underline decoration-violet-300 underline-offset-2 hover:decoration-violet-700">
          What Pro adds<span aria-hidden="true"> →</span>
        </a>
      </span>
    </p>
  );
}

/** Its children on Pro; on Community, the line that says what Pro adds there (or nothing, when `what` is absent). */
export function ProOnly({ what, about, children, className }: { what?: ReactNode; about?: ProTopic; children: ReactNode; className?: string }) {
  const plan = usePlan();
  if (plan === "pro") return <>{children}</>;
  return what === undefined ? null : <ProLine className={className} about={about}>{what}</ProLine>;
}
