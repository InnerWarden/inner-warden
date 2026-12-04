import { useEffect, useRef, useState } from "react";
import type { Plan } from "../plan-of";

/**
 * The Protection screen in parts, one shown at a time under the verdict:
 * the host guards, the agent screening, the rules and settings, what the
 * sensor watches, and what InnerWarden costs this server. One long page held
 * five subjects in about forty cards; a reader looking for one had to scroll
 * past the other four. The parts the Pro layers place into the screen
 * (`protectionSlots.ts`) are shown or hidden by the same choice, by their
 * slot, so a layer needs no change.
 */
export type ProtectionSection = "guards" | "agents" | "rules" | "sensors" | "footprint";

type SectionCopy = { label: string; lead: string; card: string };

export const SECTION_COPY: Record<ProtectionSection, SectionCopy> = {
  // "Host controls", the name the verdict, the Overview card and the Pro
  // line already use: the part was "Host guards" over a verdict counting
  // "host controls", two names for one thing.
  guards: { label: "Host controls", card: "What the kernel stops on this server", lead: "What the kernel enforces on this server, each control proven here, and any gap in its coverage." },
  agents: { label: "Agent screening", card: "How your AI agents' commands are judged", lead: "How each command and prompt of your AI agents is judged before it runs, and by which model." },
  rules: { label: "Rules and settings", card: "Rules, exceptions, alerts and checks", lead: "Which rules are on, the exceptions people made, who is told when a case waits, and the checks of this server." },
  sensors: { label: "Sensors", card: "What this server is watching", lead: "Everything this server is watching, live, and what each collector saw today." },
  footprint: { label: "Footprint", card: "What InnerWarden itself uses", lead: "What InnerWarden itself uses on this server: memory, processor and disk, and how long it keeps records." },
};

/**
 * PURE. The parts a plan has, in order. Community has no host guards and no
 * host sensor, and no footprint until its host serves one: the Pro reading
 * names the sensor and the agent daemon, which a Community host does not run.
 */
export function sectionsFor(plan: Plan): ProtectionSection[] {
  return plan === "community" ? ["agents", "rules"] : ["guards", "agents", "rules", "sensors", "footprint"];
}

/** Which slot of a Pro layer belongs to which part. */
const SLOT_SECTION: Record<string, ProtectionSection> = {
  "data-sensors-slot": "sensors",
  "data-control-limits-slot": "guards",
  "data-agent-kernel-slot": "guards",
  "data-footprint-slot": "footprint",
};

/**
 * PURE. The rules that hide every part but the chosen one, inside
 * `[data-protection-tab]`, and the one that says so when the chosen part has
 * nothing in it (`PartEmpty`): an empty or failed part was a bare heading.
 * A Pro line alone does not fill a part: it says what the part would hold.
 */
export function sectionStyle(): string {
  const all: ProtectionSection[] = ["guards", "agents", "rules", "sensors", "footprint"];
  return [
    "[data-part-empty]{display:none}",
    ...all.flatMap((tab) => {
      const slots = Object.entries(SLOT_SECTION).filter(([, section]) => section === tab).map(([slot]) => `> [${slot}]:not(:empty)`);
      const filled = [`> [data-section="${tab}"]:not(:empty):not([data-pro-line])`, ...slots].join(", ");
      return [
        `[data-protection-tab="${tab}"] > [data-section]:not([data-section="${tab}"]){display:none}`,
        ...Object.entries(SLOT_SECTION)
          .filter(([, section]) => section !== tab)
          .map(([slot]) => `[data-protection-tab="${tab}"] > [${slot}]{display:none}`),
        `[data-protection-tab="${tab}"]:not(:has(${filled})) > [data-part-empty]{display:block}`,
      ];
    }),
  ].join("\n");
}

/** PURE. The part a visit opens: the one the address names, else the first that needs the reader, else the first. */
export function openingSection(sections: readonly ProtectionSection[], asked: string | null, needing?: ProtectionSection): ProtectionSection {
  return sections.find((section) => section === asked) ?? sections.find((section) => section === needing) ?? sections[0];
}

/**
 * PURE. The part to show once what needs the reader is known. The part
 * statuses come from reports read after the first render, so the opening
 * choice cannot wait for them: until the reader picks a part (by a click,
 * an address that names one, back or forward), a part that needs them opens
 * when it becomes known. A part they picked stays.
 */
export function followNeeding(picked: boolean, chosen: ProtectionSection, sections: readonly ProtectionSection[], needing?: ProtectionSection): ProtectionSection {
  if (picked || needing === undefined || !sections.includes(needing)) return chosen;
  return needing;
}

function fromLocation(sections: readonly ProtectionSection[], needing?: ProtectionSection): ProtectionSection {
  return openingSection(sections, new URLSearchParams(globalThis.location?.search ?? "").get("section"), needing);
}

/**
 * The chosen part, kept in the address so a link or a reload opens the same
 * one. A visit that names none opens the first part that needs the reader
 * (`needing`), so what waits on them is not behind a card they did not pick.
 */
export function useProtectionSection(plan: Plan, needing?: ProtectionSection): [ProtectionSection, (next: ProtectionSection) => void, ProtectionSection[]] {
  const sections = sectionsFor(plan);
  const [chosen, setChosen] = useState<ProtectionSection>(() => fromLocation(sections, needing));
  // Read once: an address that names a part at the visit is the reader's pick.
  const picked = useRef<boolean | null>(null);
  if (picked.current === null) picked.current = new URLSearchParams(globalThis.location?.search ?? "").get("section") !== null;
  const choose = (next: ProtectionSection) => {
    picked.current = true;
    setChosen(next);
  };
  const current = sections.includes(chosen) ? chosen : sections[0];
  // Back, forward and the guided tour move between parts by the address.
  const key = sections.join(",");
  useEffect(() => {
    setChosen((was) => followNeeding(picked.current === true, was, key.split(",") as ProtectionSection[], needing));
  }, [needing, key]);
  useEffect(() => {
    const restore = () => {
      picked.current = true;
      setChosen(fromLocation(key.split(",") as ProtectionSection[]));
    };
    globalThis.addEventListener?.("popstate", restore);
    return () => globalThis.removeEventListener?.("popstate", restore);
  }, [key]);
  useEffect(() => {
    if (globalThis.location === undefined) return;
    const url = new URL(globalThis.location.href);
    if (url.searchParams.get("section") === current) return;
    url.searchParams.set("section", current);
    globalThis.history.replaceState(globalThis.history.state, "", url);
  }, [current]);
  // The choice belongs to this screen: once another screen is showing, the
  // address stops carrying it, or a link copied from Cases would say which
  // Protection part to open.
  useEffect(
    () => () => {
      if (globalThis.location === undefined) return;
      const url = new URL(globalThis.location.href);
      if (url.searchParams.get("view") === "posture" || !url.searchParams.has("section")) return;
      url.searchParams.delete("section");
      globalThis.history.replaceState(globalThis.history.state, "", url);
    },
    [],
  );
  return [current, choose, sections];
}

/** The glyph of each part, drawn on its card. */
function SectionIcon({ section }: { section: ProtectionSection }) {
  const common = { viewBox: "0 0 16 16", className: "h-4 w-4 shrink-0", fill: "none", stroke: "currentColor", strokeWidth: 1.6, strokeLinecap: "round" as const, strokeLinejoin: "round" as const, "aria-hidden": true };
  switch (section) {
    case "guards":
      return <svg {...common}><path d="M8 1.8l5 1.9v3.8c0 3.2-2.1 5.6-5 6.7-2.9-1.1-5-3.5-5-6.7V3.7z" /><path d="M5.6 8l1.7 1.6 3.1-3.2" /></svg>;
    case "agents":
      return <svg {...common}><rect x="3" y="5" width="10" height="8" rx="2" /><path d="M8 2.5V5" /><path d="M6 9h.01M10 9h.01" /></svg>;
    case "rules":
      return <svg {...common}><path d="M3 3.5h10M3 8h10M3 12.5h6" /><circle cx="12" cy="12.5" r="1.3" /></svg>;
    case "sensors":
      return <svg {...common}><path d="M1.5 8h2.5l1.5-4 3 8 1.5-4h4.5" /></svg>;
    default:
      return <svg {...common}><path d="M2.5 13.5h11" /><path d="M4 13.5V9M8 13.5V4.5M12 13.5V7" /></svg>;
  }
}

/**
 * The screen's parts, as the first thing under its title: one card per
 * part, its name, what it holds in a few words, and its state where the
 * screen knows one. As a row of small buttons under the host controls'
 * verdict they were missed: the verdict read as the page, and the buttons
 * as its footnote.
 */
export function ProtectionTabs({ sections, value, onChange, status = {} }: {
  sections: readonly ProtectionSection[];
  value: ProtectionSection;
  onChange: (next: ProtectionSection) => void;
  /** A part's state in a few words (the host guards' count), when the screen knows it. */
  status?: Partial<Record<ProtectionSection, { words: string; attention?: boolean }>>;
}) {
  const columns = sections.length >= 5 ? "lg:grid-cols-5" : sections.length === 4 ? "lg:grid-cols-4" : "lg:grid-cols-3";
  return (
    <nav data-section-tabs="" data-tour="protection-parts" aria-label="Parts of Protection" className="space-y-2">
      <style>{sectionStyle()}</style>
      <p className="text-xs font-semibold uppercase tracking-[0.16em] text-slate-500">{`${sections.length} parts. Pick one:`}</p>
      <div role="tablist" aria-label="Protection" className={`grid grid-cols-2 gap-2 sm:grid-cols-3 ${columns}`}>
        {sections.map((section) => {
          const selected = value === section;
          const state = status[section];
          return (
            <button
              key={section}
              type="button"
              role="tab"
              id={`protection-tab-${section}`}
              aria-selected={selected}
              aria-controls="protection-part"
              onClick={() => onChange(section)}
              className={`relative flex min-h-[4.5rem] min-w-0 flex-col items-start gap-0.5 rounded-xl border px-3 py-2.5 text-left transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-700 ${
                selected ? "border-cyan-700 bg-cyan-50 shadow-sm ring-1 ring-cyan-700" : "border-slate-200 bg-white hover:border-slate-300 hover:bg-slate-50"
              }`}
            >
              <span className={`flex w-full min-w-0 items-center gap-1.5 text-sm font-semibold ${selected ? "text-cyan-950" : "text-slate-900"}`}>
                <SectionIcon section={section} />
                <span className="truncate">{SECTION_COPY[section].label}</span>
              </span>
              <span className="text-xs leading-4 text-slate-600">{SECTION_COPY[section].card}</span>
              {state === undefined ? null : (
                <span data-part-status={section} className={`mt-0.5 text-xs font-semibold leading-4 ${state.attention ? "text-amber-800" : "text-slate-800"}`}>{state.words}</span>
              )}
            </button>
          );
        })}
      </div>
    </nav>
  );
}

/** The line a part shows when nothing in it was drawn (see `sectionStyle`): never a bare heading. */
export function PartEmpty() {
  return (
    <p data-part-empty="" className="rounded-lg border border-slate-200 bg-slate-50 px-4 py-3 text-sm leading-6 text-slate-600">
      Nothing to show in this part yet: this server has not sent it. This page reads it again on its next check.
    </p>
  );
}

/** The open part's title and what it holds, at the top of the part. */
export function SectionHeading({ section }: { section: ProtectionSection }) {
  return (
    <div data-section-heading={section} className="border-b border-slate-200 pb-3">
      <h2 id="protection-part-title" className="flex items-center gap-2 text-lg font-semibold tracking-tight text-slate-950">
        <SectionIcon section={section} />
        {SECTION_COPY[section].label}
      </h2>
      <p className="mt-0.5 max-w-3xl text-sm leading-6 text-slate-600">{SECTION_COPY[section].lead}</p>
    </div>
  );
}
