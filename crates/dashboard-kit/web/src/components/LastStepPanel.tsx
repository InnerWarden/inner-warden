import type { ProtectionLayer } from "../api/v1";
import { lastStep, type LastStepOwner } from "../posture/lastStep";
import { CommandCopy } from "./AskAgent";

const OWNER_CHIP: Record<Exclude<LastStepOwner, "done">, { label: string; className: string }> = {
  you: { label: "Your step", className: "border-amber-200 bg-amber-50 text-amber-900" },
  innerwarden: { label: "Ours", className: "border-slate-300 bg-white text-slate-700" },
  watch_only: { label: "Nothing to do", className: "border-cyan-200 bg-cyan-50 text-cyan-800" },
  unknown: { label: "Not explained", className: "border-dashed border-slate-300 bg-white text-slate-600" },
};

/**
 * Over the host guards: how many are at the last stage of the ladder, and for
 * each one that is not, why and who moves it (`lastStep`). An owner asked why
 * the dots were not all at the end; this is the answer, one line per guard.
 */
export function LastStepPanel({ layers, labelOf }: { layers: readonly ProtectionLayer[]; labelOf: (layer: ProtectionLayer) => string }) {
  const rows = layers.map((layer) => ({ layer, step: lastStep(layer) }));
  const done = rows.filter((row) => row.step.owner === "done" || row.step.owner === "watch_only").length;
  const open = rows.filter((row) => row.step.owner !== "done");
  const yours = open.filter((row) => row.step.owner === "you").length;
  return (
    <section data-last-step="" aria-labelledby="last-step-title" className="mb-4 rounded-2xl border border-slate-200 bg-white p-4 shadow-sm sm:p-5">
      <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
        <h3 id="last-step-title" className="text-base font-semibold text-slate-950">
          {done === rows.length ? "Every guard is at its last step." : `${done} of ${rows.length} guards at their last step`}
        </h3>
        <p className="text-xs text-slate-500">
          {yours === 0 ? "Nothing waits on you here." : `${yours} ${yours === 1 ? "step is" : "steps are"} yours.`}
        </p>
      </div>
      <p className="mt-1 text-sm leading-6 text-slate-600">
        The last step is Verified: blocking, and proven on this server. A guard that only watches ends at Running.
      </p>
      {open.length === 0 ? null : (
        <ul className="mt-3 divide-y divide-slate-100 rounded-xl border border-slate-100">
          {open.map(({ layer, step }) => {
            const chip = OWNER_CHIP[step.owner as Exclude<LastStepOwner, "done">];
            return (
              <li key={layer.id} data-last-step-owner={step.owner} className="grid gap-x-4 gap-y-1 px-3 py-2.5 sm:grid-cols-[12rem_minmax(0,1fr)]">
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
