import type { PostureVerdict, ProtectionLayer } from "../api/v1";
import { lastStep, type LastStepOwner } from "../posture/lastStep";
import { CommandCopy } from "./AskAgent";
import { rowLine } from "./cardGrid";

const OWNER_CHIP: Record<Exclude<LastStepOwner, "done">, { label: string; className: string }> = {
  you: { label: "Your step", className: "border-amber-200 bg-amber-50 text-amber-900" },
  innerwarden: { label: "Ours", className: "border-slate-300 bg-white text-slate-700" },
  watch_only: { label: "Nothing to do", className: "border-cyan-200 bg-cyan-50 text-cyan-800" },
  // Neutral, like the "Not turned on" chip on the guard's own card: a guard
  // that is off asks for nothing, so it never wears amber here.
  optional: { label: "Optional", className: "border-slate-200 bg-slate-50 text-slate-700" },
  // Neutral too: a step the reader may take when ready, that the host does
  // not wait on. Only a step the host waits on is amber.
  offer: { label: "When ready", className: "border-slate-200 bg-slate-50 text-slate-700" },
  unknown: { label: "Not explained", className: "border-dashed border-slate-300 bg-white text-slate-600" },
};

/**
 * Over the host guards: how many are at the last stage of the ladder, and for
 * each one that is not, why and who moves it (`lastStep`). An owner asked why
 * the dots were not all at the end; this is the answer, one line per guard.
 */
/**
 * PURE. The panel's line on what waits on the reader: the host's verdict when
 * it sends one (calm only when the host said so), else this page's count of
 * the steps that are theirs.
 */
export function yoursLine(yours: number, verdict?: PostureVerdict): string | undefined {
  const waiting = verdict === undefined ? yours : verdict.waiting;
  if (waiting > 0) return `${waiting} ${waiting === 1 ? "step is" : "steps are"} yours.`;
  return verdict === undefined || verdict.calm ? "Nothing waits on you here." : undefined;
}

export function LastStepPanel({ layers, labelOf, verdict }: { layers: readonly ProtectionLayer[]; labelOf: (layer: ProtectionLayer) => string; verdict?: PostureVerdict }) {
  // With a verdict the host says which steps wait on the reader, so the
  // badges are the ones it counted in `waiting`, on the controls it named.
  const rows = layers.map((layer) => ({ layer, step: lastStep(layer, verdict !== undefined) }));
  const done = rows.filter((row) => row.step.owner === "done" || row.step.owner === "watch_only").length;
  const open = rows.filter((row) => row.step.owner !== "done");
  const yours = yoursLine(open.filter((row) => row.step.owner === "you").length, verdict);
  return (
    <section data-last-step="" aria-labelledby="last-step-title" className="mb-3 rounded-2xl border border-slate-200 bg-white p-4 shadow-sm sm:p-5">
      <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
        <h3 id="last-step-title" className="text-base font-semibold text-slate-950">
          {done === rows.length ? "Every guard is at its last step." : `${done} of ${rows.length} guards at their last step`}
        </h3>
        {yours === undefined ? null : <p className="text-xs text-slate-500">{yours}</p>}
      </div>
      <p className="mt-1 text-sm leading-6 text-slate-600">
        The last step is Verified: blocking, and proven on this server. A guard that only watches ends at Running.
      </p>
      {open.length === 0 ? null : (
        <ul className="mt-3 rounded-xl border border-slate-100">
          {open.map(({ layer, step }, index) => {
            const chip = OWNER_CHIP[step.owner as Exclude<LastStepOwner, "done">];
            return (
              <li key={layer.id} data-last-step-owner={step.owner} className={`grid gap-x-4 gap-y-1 px-3 py-2.5 sm:grid-cols-[12rem_minmax(0,1fr)] ${rowLine(index)}`}>
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-sm font-semibold text-slate-900">{labelOf(layer)}</span>
                  <span className={`rounded-md border px-1.5 py-0.5 text-[11px] font-semibold ${chip.className}`}>{chip.label}</span>
                </div>
                <div className="min-w-0 text-sm leading-6 text-slate-600">
                  {step.missing === undefined ? null : <span className="font-medium text-slate-800">Missing: {step.missing}. </span>}
                  {step.why}
                  {/* The one look a command has on every screen, with its Copy
                      button; the row below points here instead of repeating it. */}
                  {step.command === undefined ? null : <CommandCopy command={step.command} className="mt-1.5" />}
                </div>
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}
