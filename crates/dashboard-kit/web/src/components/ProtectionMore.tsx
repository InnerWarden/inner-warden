import { useEffect, useState, type ReactNode } from "react";
import { ProLine } from "./ProOnly";
import { usePlan } from "../plan-of";
import { When } from "./When";
import { AskAgent, CommandCopy, type AgentAsk } from "./AskAgent";
import { rowLine } from "./cardGrid";

/**
 * The rest of what protects this host, below the host controls: which rules
 * are on and how to add one, the exceptions a person made, whether anyone is
 * told when a case waits, and (Pro) the last hardening check and attack
 * drill. Read from `GET /api/dashboard/v1/protection-more`; a host that does
 * not serve it draws nothing here. Every change is a command for a person to
 * run, shown with a Copy button: this screen changes nothing itself.
 */
export const PROTECTION_MORE_URL = "/api/dashboard/v1/protection-more";

export type Step = { label: string; command: string; line: string };
type RuleSet = { id: string; label: string; on: number; off: number; where: string };
/**
 * One exception a person made. `undo` is the host's sentence for how to
 * remove it ("Revoke exc-1a2b3c4d on the Exclusions page"), set as text: a
 * command to type comes only as a `Step`, with its Copy button.
 */
type Exception = { what: string; kind: "allow" | "mute"; since: string; by?: string; undo: string };
type Finding = { state: "ok" | "suggest"; title: string; fix?: string };
/**
 * One rule file a person added (`rule list` reads each with the sensor's own
 * parser): whether it runs, is turned off, or does not load and why. A rule
 * that does not load must be said, never counted as working: the loader used
 * to drop it with no word, which reads the same as a rule that never matches.
 */
export type OwnRule = { id: string; title: string; type: string; file: string; state: "runs" | "disabled" | "wont_load"; reason?: string; level?: string; added?: string };
/** A list the host can mark as partial: it shows what the host read, and the host keeps more of it than it listed. */
export type PartialList = "rules" | "exceptions";
export type ProtectionMoreReport = {
  rules: RuleSet[];
  /** The rules a person added, one by one; absent from a host that does not list them. */
  own_rules?: OwnRule[];
  add_rule?: Step;
  /**
   * The exceptions a person made. Absent: the host did not list them, which
   * is never "none" (a host keeps them in more places than it may read, and a
   * loosening it did not list is still in force). Only an explicit empty list
   * from the host reads as none.
   */
  exceptions?: Exception[];
  /** The host's own command to see every exception, shown when the list here is absent or partial. */
  list_exceptions?: Step;
  /** The lists the host marked as partial: never counted as the whole. */
  partial?: PartialList[];
  /**
   * Entries the host listed that this screen could not read (an unknown kind,
   * a missing field). Said, and never dropped into a smaller count: an
   * exception left out of the list reads as one never made.
   */
  unread?: { rules?: number; exceptions?: number };
  notifications: { on: boolean; channels: string[]; step?: Step };
  hardening?: { at: string; findings: Finding[]; step: Step };
  drill?: { at: string; stopped: number; total: number; refused_ordinary: number; step: Step };
};

function record(value: unknown): Record<string, unknown> | undefined {
  return typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Record<string, unknown>) : undefined;
}
const text = (value: unknown, max = 400): string | undefined => (typeof value === "string" && value.length > 0 && value.length <= max ? value : undefined);
const count = (value: unknown): number | undefined => (typeof value === "number" && Number.isInteger(value) && value >= 0 ? value : undefined);

function step(value: unknown): Step | undefined {
  const item = record(value);
  const label = text(item?.label, 120);
  const command = text(item?.command, 300);
  const line = text(item?.line, 600);
  return label && command && line ? { label, command, line } : undefined;
}

/** PURE. The report, or `undefined` for a shape this screen cannot read. Parts it cannot read are left out, never guessed. */
export function parseProtectionMore(body: unknown): ProtectionMoreReport | undefined {
  const top = record(body);
  if (top === undefined || !Array.isArray(top.rules)) return undefined;
  const rules = top.rules.flatMap((raw) => {
    const item = record(raw);
    const id = text(item?.id, 32);
    const label = text(item?.label, 120);
    const on = count(item?.on);
    const where = text(item?.where, 200);
    return id && label && on !== undefined && where ? [{ id, label, on, off: count(item?.off) ?? 0, where }] : [];
  });
  // Absent, or a shape that is not a list: not listed. Never an empty list,
  // which would read as "none" and hide a loosening still in force.
  const exceptions = Array.isArray(top.exceptions)
    ? top.exceptions.flatMap((raw): Exception[] => {
        const item = record(raw);
        const what = text(item?.what, 200);
        const kind: Exception["kind"] | undefined = item?.kind === "allow" ? "allow" : item?.kind === "mute" ? "mute" : undefined;
        const since = text(item?.since, 40);
        const undo = text(item?.undo, 300);
        const by = text(item?.by, 64);
        return what && kind && since && undo ? [{ what, kind, since, undo, ...(by ? { by } : {}) }] : [];
      })
    : undefined;
  const unreadRules = top.rules.length - rules.length;
  const unreadExceptions = Array.isArray(top.exceptions) && exceptions !== undefined ? top.exceptions.length - exceptions.length : 0;
  const unread = { ...(unreadRules > 0 ? { rules: unreadRules } : {}), ...(unreadExceptions > 0 ? { exceptions: unreadExceptions } : {}) };
  const partial = Array.isArray(top.partial) ? [...new Set(top.partial.filter((entry): entry is PartialList => entry === "rules" || entry === "exceptions"))] : [];
  const listExceptions = step(top.list_exceptions);
  const notifyRaw = record(top.notifications);
  const channels = Array.isArray(notifyRaw?.channels) ? notifyRaw.channels.flatMap((entry) => text(entry, 40) ?? []) : [];
  const notifyStep = step(notifyRaw?.step);
  const hardRaw = record(top.hardening);
  const hardStep = step(hardRaw?.step);
  const hardAt = text(hardRaw?.at, 40);
  const findings = (Array.isArray(hardRaw?.findings) ? hardRaw.findings : []).flatMap((raw) => {
    const item = record(raw);
    const state: Finding["state"] | undefined = item?.state === "ok" ? "ok" : item?.state === "suggest" ? "suggest" : undefined;
    const title = text(item?.title, 200);
    const fix = text(item?.fix, 300);
    return state && title ? [{ state, title, ...(fix ? { fix } : {}) }] : [];
  });
  const drillRaw = record(top.drill);
  const drillStep = step(drillRaw?.step);
  const drillAt = text(drillRaw?.at, 40);
  const stopped = count(drillRaw?.stopped);
  const total = count(drillRaw?.total);
  const addRule = step(top.add_rule);
  const ownRules = Array.isArray(top.own_rules)
    ? top.own_rules.flatMap((raw): OwnRule[] => {
        const item = record(raw);
        const id = text(item?.id, 200);
        const title = text(item?.title, 200);
        const type = text(item?.type, 32);
        const file = text(item?.file, 300);
        const state: OwnRule["state"] | undefined = item?.state === "runs" || item?.state === "disabled" || item?.state === "wont_load" ? item.state : undefined;
        if (!id || !title || !type || !file || !state) return [];
        const reason = text(item?.reason, 200);
        const level = text(item?.level, 16);
        const added = text(item?.added, 40);
        return [{ id, title, type, file, state, ...(reason ? { reason } : {}), ...(level ? { level } : {}), ...(added ? { added } : {}) }];
      })
    : undefined;
  return {
    rules,
    ...(ownRules === undefined ? {} : { own_rules: ownRules }),
    ...(exceptions === undefined ? {} : { exceptions }),
    ...(listExceptions ? { list_exceptions: listExceptions } : {}),
    ...(partial.length > 0 ? { partial } : {}),
    ...(Object.keys(unread).length > 0 ? { unread } : {}),
    notifications: { on: notifyRaw?.on === true, channels, ...(notifyStep ? { step: notifyStep } : {}) },
    ...(addRule ? { add_rule: addRule } : {}),
    ...(hardRaw && hardStep && hardAt ? { hardening: { at: hardAt, findings, step: hardStep } } : {}),
    ...(drillRaw && drillStep && drillAt && stopped !== undefined && total !== undefined
      ? { drill: { at: drillAt, stopped, total, refused_ordinary: count(drillRaw.refused_ordinary) ?? 0, step: drillStep } }
      : {}),
  };
}

const CARD = "min-w-0 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm";
const TITLE = "text-base font-semibold text-slate-950";
const SUB = "mt-1 text-xs leading-5 text-slate-500";

function Chip({ tone, children }: { tone: "ok" | "attention" | "off"; children: string }) {
  const style = tone === "ok" ? "border-emerald-200 bg-emerald-50 text-emerald-900" : tone === "attention" ? "border-amber-200 bg-amber-50 text-amber-900" : "border-slate-200 bg-slate-50 text-slate-700";
  return <span className={`inline-flex shrink-0 items-center whitespace-nowrap rounded-full border px-2 py-0.5 text-xs font-semibold ${style}`}>{children}</span>;
}

/** A command for a person to run, with a Copy button and the line that says what it does. */
export function CommandStep({ step: value, className = "mt-4" }: { step: Step; className?: string }) {
  return (
    <div data-command-step="" className={className}>
      <p className="text-xs font-semibold text-slate-700">{value.label}</p>
      <CommandCopy command={value.command} className="mt-1" />
      <p className="mt-1 text-xs leading-5 text-slate-600">{value.line}</p>
    </div>
  );
}

/**
 * PURE. Whether a count of this list is the whole of it: the host did not
 * mark the list partial and this screen read every entry the host sent.
 */
export function isWhole(report: ProtectionMoreReport, list: PartialList): boolean {
  return !(report.partial ?? []).includes(list) && (report.unread?.[list] ?? 0) === 0;
}

/** PURE. How many rules are on, as a count only when it is the whole; otherwise a floor. */
function rulesOn(report: ProtectionMoreReport): string {
  const total = report.rules.reduce((sum, set) => sum + set.on, 0);
  if (isWhole(report, "rules")) return `${total} rules on`;
  return total > 0 ? `At least ${total} rules on` : "Rules partly listed";
}

/** PURE. The exceptions in a few words: "not listed" is never "none", and a partial list is never the whole. */
function exceptionsWords(report: ProtectionMoreReport): string {
  if (report.exceptions === undefined) return "Exceptions not listed";
  const count = report.exceptions.length + (report.unread?.exceptions ?? 0);
  const noun = count === 1 ? "exception" : "exceptions";
  if (!(report.partial ?? []).includes("exceptions")) return count === 0 ? "No exceptions" : `${count} ${noun}`;
  return count > 0 ? `At least ${count} ${noun}` : "Exceptions partly listed";
}

function Rules({ report }: { report: ProtectionMoreReport }) {
  const total = report.rules.reduce((sum, set) => sum + set.on, 0);
  const whole = isWhole(report, "rules");
  const unread = report.unread?.rules ?? 0;
  const notes = [
    ...((report.partial ?? []).includes("rules") ? ["This server listed only part of its rules here, so the count is not the whole."] : []),
    ...(unread > 0 ? [`The server listed ${unread} more ${unread === 1 ? "rule set" : "rule sets"} this screen could not read.`] : []),
  ];
  return (
    <section aria-labelledby="protection-rules-title" data-rules-whole={whole ? "yes" : "no"} className={CARD}>
      <h3 id="protection-rules-title" className={TITLE}>Rules on</h3>
      <p className={SUB}>
        {whole
          ? `${total} rules judge what happens here. Each line says where its rules come from.`
          : total > 0
            ? `At least ${total} rules judge what happens here. Each line says where its rules come from.`
            : "This server listed none of its rules here."}
      </p>
      <ul className="mt-3">
        {report.rules.map((set, index) => (
          <li key={set.id} data-rule-set={set.id} className={`flex min-w-0 items-baseline justify-between gap-3 py-2 ${rowLine(index)}`}>
            <span className="min-w-0">
              <span className="block text-sm font-medium text-slate-900">{set.label}</span>
              <span className="block text-xs text-slate-500 [overflow-wrap:anywhere]">{set.where}</span>
            </span>
            <span className="shrink-0 text-right text-sm tabular-nums text-slate-900">
              {set.on}
              {set.off > 0 ? <span className="block text-xs text-slate-500">{`${set.off} turned off`}</span> : null}
            </span>
          </li>
        ))}
      </ul>
      {notes.length > 0 ? <p data-rules-partial="" className="mt-3 text-sm text-slate-700">{notes.join(" ")}</p> : null}
      {report.own_rules === undefined ? null : <OwnRules rules={report.own_rules} />}
      {report.add_rule ? <CommandStep step={report.add_rule} /> : null}
    </section>
  );
}

const OWN_STATE: Record<OwnRule["state"], { label: string; tone: "ok" | "attention" | "off" }> = {
  // Neutral: the sensor's parser loads it, which is not a confirmed reading
  // of it matching anything (emerald is for that alone).
  runs: { label: "Runs", tone: "off" },
  disabled: { label: "Turned off", tone: "off" },
  wont_load: { label: "Does not load", tone: "attention" },
};

/** The rules a person added, each by name, with what the sensor does with it. */
function OwnRules({ rules }: { rules: OwnRule[] }) {
  const broken = rules.filter((rule) => rule.state === "wont_load").length;
  return (
    <details data-own-rules="" open={broken > 0} className="mt-3 rounded-xl border border-slate-200 bg-slate-50">
      <summary className="cursor-pointer px-3 py-2 text-sm font-semibold text-slate-900">
        Rules you added ({rules.length})
        {broken > 0 ? <span className="ml-1 text-xs font-semibold text-amber-800">{broken} {broken === 1 ? "does" : "do"} not load</span> : null}
      </summary>
      {rules.length === 0 ? (
        <p className="px-3 pb-3 text-sm text-slate-600">None yet. A rule file you add is listed here with what the sensor does with it.</p>
      ) : (
        <ul className="border-t border-slate-200 bg-white">
          {rules.map((rule, index) => (
            <li key={rule.id} data-own-rule={rule.state} className={`px-3 py-2 ${rowLine(index)}`}>
              <p className="flex min-w-0 flex-wrap items-center gap-2 text-sm text-slate-900">
                <Chip tone={OWN_STATE[rule.state].tone}>{OWN_STATE[rule.state].label}</Chip>
                <span className="min-w-0 font-medium">{rule.title}</span>
                <span className="text-xs uppercase text-slate-500">{rule.type}{rule.level ? ` · ${rule.level}` : ""}</span>
              </p>
              <p className="mt-0.5 text-xs text-slate-500 [overflow-wrap:anywhere]">
                <code className="font-mono">{rule.file}</code>
                {rule.added ? <>{", added "}<When at={rule.added} relative /></> : null}
                {rule.state === "wont_load" && rule.reason ? <span className="text-amber-800">{`. Why: ${rule.reason}. innerwarden-ctl rule validate says the same.`}</span> : null}
              </p>
              {rule.state === "wont_load" ? <AskAgent ask={wontLoadAsk(rule)} className="mt-1.5" /> : null}
            </li>
          ))}
        </ul>
      )}
    </details>
  );
}

function Exceptions({ report }: { report: ProtectionMoreReport }) {
  const listed = report.exceptions;
  const partial = (report.partial ?? []).includes("exceptions");
  const unread = report.unread?.exceptions ?? 0;
  const check = report.list_exceptions;
  // "None" only when the host said so: an explicit empty list, whole, every
  // entry read. Not listed, partial or unreadable is never none.
  const state = listed === undefined ? "unlisted" : partial || unread > 0 ? "partial" : listed.length === 0 ? "none" : "listed";
  const notes = [
    ...(partial ? [listed !== undefined && listed.length > 0 ? "This list is partial: the server may have exceptions it did not list here." : "None listed here, but this list is partial: the server may have exceptions it did not list."] : []),
    ...(unread > 0 ? [`The server listed ${unread}${listed !== undefined && listed.length > 0 ? " more" : ""} ${unread === 1 ? "exception" : "exceptions"} this screen could not read.`] : []),
  ];
  return (
    <section aria-labelledby="protection-exceptions-title" data-exceptions-state={state} className={CARD}>
      <h3 id="protection-exceptions-title" className={TITLE}>Exceptions you made</h3>
      <p className={SUB}>What a person told InnerWarden to let through or stop flagging. Each line says how to remove it.</p>
      {listed === undefined ? (
        <p className="mt-3 text-sm text-slate-700">{`This server did not list its exceptions here. That does not mean there are none${check ? ": check them with the command below." : "."}`}</p>
      ) : state === "none" ? (
        <p className="mt-3 text-sm text-slate-700">None. Every rule applies.</p>
      ) : listed.length === 0 ? null : (
        <ul className="mt-3">
          {listed.map((entry, index) => (
            <li key={`${entry.kind}${entry.what}`} data-exception={entry.kind} className={`py-2 ${rowLine(index)}`}>
              <p className="flex min-w-0 flex-wrap items-center gap-2 text-sm text-slate-900">
                {/* Neutral: an exception is a decision a person already made;
                    nothing waits on anyone (amber is for that alone). */}
                <Chip tone="off">{entry.kind === "allow" ? "Let through" : "Not flagged"}</Chip>
                <code className="min-w-0 break-words font-mono text-xs">{entry.what}</code>
              </p>
              <p className="mt-0.5 text-xs text-slate-500">
                Since <When at={entry.since} relative />
                {entry.by ? `, by ${entry.by}` : ""}
                {". Remove: "}
                {/* A sentence from the host, not a command: in monospace it
                    reads as something to type into a shell. */}
                <span data-exception-undo="" className="[overflow-wrap:anywhere]">{entry.undo}</span>
              </p>
            </li>
          ))}
        </ul>
      )}
      {notes.length > 0 ? <p data-exceptions-partial="" className="mt-3 text-sm text-slate-700">{notes.join(" ")}</p> : null}
      {check && state !== "none" && state !== "listed" ? <CommandStep step={check} /> : null}
    </section>
  );
}

function Notifications({ report }: { report: ProtectionMoreReport }) {
  const { on, channels, step: next } = report.notifications;
  return (
    // Alone in its group, so wide: what is true on the left, the command
    // that changes it on the right.
    <section aria-labelledby="protection-notify-title" className={`${CARD} lg:grid lg:grid-cols-2 lg:gap-6`}>
      <div className="min-w-0">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 id="protection-notify-title" className={TITLE}>Notifications</h3>
          {/* "On" is a channel set, not an alert seen to arrive: neutral. */}
          <Chip tone={on ? "off" : "attention"}>{on ? "On" : "Off"}</Chip>
        </div>
        <p className={SUB}>{on ? `A case that waits for a person is sent to ${channels.join(", ")}.` : "Nobody is told when a case waits for a person."}</p>
        {on ? null : <AskAgent ask={notifyAsk(report)} className="mt-3" />}
      </div>
      {next ? <CommandStep step={next} className="mt-4 lg:mt-0" /> : null}
    </section>
  );
}

/**
 * PURE. What the person's own agent is asked when nobody is told about a
 * waiting case. No command: writing a channel is the person's (the guard
 * refuses it to an agent, and the token is theirs). The agent explains the
 * step and checks a test alert once the person says it is set.
 */
export function notifyAsk(report: ProtectionMoreReport): AgentAsk {
  const next = report.notifications.step;
  return {
    task: "InnerWarden on this server tells nobody when a case waits for a person. Walk me through setting an alert channel: I type the command and any token or webhook in my own terminal, never you. When I say it is set, help me check that a test alert arrives.",
    context: ["Notifications: off.", ...(next === undefined ? [] : [`The dashboard's step for it: ${next.label}: ${next.command}. ${next.line}`])],
  };
}

/** PURE. What the person's own agent is asked about a rule file that does not load: find why and show the fix first. */
export function wontLoadAsk(rule: OwnRule): AgentAsk {
  return {
    task: "A rule file I added to InnerWarden does not load. Read the file, tell me in plain words why it does not load and what to change, and show me the change before you write it.",
    context: [`Rule: ${rule.title} (${rule.type}).`, `File: ${rule.file}.`, ...(rule.reason === undefined ? [] : [`Why it does not load, as the server says: ${rule.reason}.`])],
  };
}

/**
 * PURE. The state the Rules and settings card says, from the same report:
 * what waits on the person there (a rule that does not load, nobody told
 * about a waiting case), or that nothing does.
 */
export function rulesStatus(report: ProtectionMoreReport | null | undefined): { words: string; attention?: boolean } | undefined {
  if (report === undefined || report === null) return undefined;
  const broken = (report.own_rules ?? []).filter((rule) => rule.state === "wont_load").length;
  const needs = [
    ...(broken > 0 ? [`${broken} ${broken === 1 ? "rule does" : "rules do"} not load`] : []),
    ...(report.notifications.on ? [] : ["nobody is told"]),
  ];
  if (needs.length === 0) return { words: "Nothing needs you" };
  const words = needs.join(", ");
  return { words: words.charAt(0).toUpperCase() + words.slice(1), attention: true };
}

/**
 * The report, read once for the screen: the Rules part draws it and the
 * part's card says its state. `undefined` while reading, `null` for a host
 * that does not serve it or an answer this screen cannot read.
 */
export function useProtectionMoreReport(fetchImplementation: typeof globalThis.fetch = globalThis.fetch, enabled = true): ProtectionMoreReport | null | undefined {
  const plan = usePlan();
  const [report, setReport] = useState<ProtectionMoreReport | null>();
  useEffect(() => {
    if (!enabled) return undefined;
    const controller = new AbortController();
    let active = true;
    void fetchImplementation
      .call(globalThis, PROTECTION_MORE_URL, { method: "GET", cache: "no-store", credentials: "same-origin", headers: { accept: "application/json" }, signal: controller.signal })
      .then(async (response) => (response.ok ? parseProtectionMore(await response.json()) ?? null : null))
      .catch(() => null)
      .then((next) => {
        if (active) setReport(next);
      });
    return () => {
      active = false;
      controller.abort("protection-more-route-changed");
    };
  }, [fetchImplementation, plan, enabled]);
  return report;
}

function Hardening({ report }: { report: ProtectionMoreReport }) {
  const hardening = report.hardening;
  if (hardening === undefined) return null;
  const suggest = hardening.findings.filter((finding) => finding.state === "suggest");
  return (
    <section aria-labelledby="protection-harden-title" className={CARD}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 id="protection-harden-title" className={TITLE}>Harden this server</h3>
        <Chip tone={suggest.length > 0 ? "attention" : "ok"}>{suggest.length > 0 ? `${suggest.length} to fix` : "Nothing to fix"}</Chip>
      </div>
      <p className={SUB}>
        The server's own settings, checked <When at={hardening.at} relative />. InnerWarden suggests; it never changes them for you.
      </p>
      <ul className="mt-3">
        {hardening.findings.map((finding, index) => (
          <li key={finding.title} data-hardening={finding.state} className={`flex min-w-0 items-start gap-2 py-2 ${rowLine(index)}`}>
            <Chip tone={finding.state === "ok" ? "ok" : "attention"}>{finding.state === "ok" ? "OK" : "Fix"}</Chip>
            <span className="min-w-0 text-sm text-slate-900">
              {finding.title}
              {finding.fix ? <span className="block text-xs text-slate-500 [overflow-wrap:anywhere]">{finding.fix}</span> : null}
            </span>
          </li>
        ))}
      </ul>
      <CommandStep step={hardening.step} />
    </section>
  );
}

function Drill({ report }: { report: ProtectionMoreReport }) {
  const drill = report.drill;
  if (drill === undefined) return null;
  const clean = drill.stopped === drill.total && drill.refused_ordinary === 0;
  return (
    <section aria-labelledby="protection-drill-title" className={CARD}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 id="protection-drill-title" className={TITLE}>Prove it works</h3>
        <Chip tone={clean ? "ok" : "attention"}>{`${drill.stopped} of ${drill.total} stopped`}</Chip>
      </div>
      <p className={SUB}>
        Last attack drill <When at={drill.at} relative />: {drill.stopped} of {drill.total} attacks stopped, {drill.refused_ordinary} ordinary {drill.refused_ordinary === 1 ? "command" : "commands"} refused. Nothing in a drill touches your files.
      </p>
      <CommandStep step={drill.step} />
    </section>
  );
}

/** One group of the part: a heading that names the question it answers, then its cards. */
function Group({ id, title, question, children }: { id: string; title: string; question: string; children: ReactNode }) {
  return (
    <section data-rules-group={id} aria-labelledby={`rules-group-${id}`} className="space-y-3">
      <div>
        <h3 id={`rules-group-${id}`} className="text-xs font-semibold uppercase tracking-[0.16em] text-slate-500">{title}</h3>
        <p className="mt-0.5 text-sm text-slate-600">{question}</p>
      </div>
      {children}
    </section>
  );
}

type Glance = { target: string; words: string; tone: "ok" | "attention" | "off" };

/** PURE. The part in one row: each card's answer in a few words, in the order the cards come. */
export function glanceOf(report: ProtectionMoreReport, pro: boolean): Glance[] {
  const broken = (report.own_rules ?? []).filter((rule) => rule.state === "wont_load").length;
  const rules = rulesOn(report);
  const out: Glance[] = [
    { target: "protection-rules-title", words: broken > 0 ? `${rules}, ${broken} not loading` : rules, tone: broken > 0 ? "attention" : "off" },
    { target: "protection-exceptions-title", words: exceptionsWords(report), tone: "off" },
    { target: "protection-notify-title", words: report.notifications.on ? "Notifications on" : "Notifications off", tone: report.notifications.on ? "off" : "attention" },
  ];
  if (pro && report.hardening !== undefined) {
    const fix = report.hardening.findings.filter((finding) => finding.state === "suggest").length;
    out.push({ target: "protection-harden-title", words: fix > 0 ? `${fix} server ${fix === 1 ? "setting" : "settings"} to fix` : "Server settings fine", tone: fix > 0 ? "attention" : "ok" });
  }
  if (pro && report.drill !== undefined) {
    const clean = report.drill.stopped === report.drill.total && report.drill.refused_ordinary === 0;
    out.push({ target: "protection-drill-title", words: `Drill: ${report.drill.stopped} of ${report.drill.total} stopped`, tone: clean ? "ok" : "attention" });
  }
  return out;
}

/** The part's answers in one row, each a link to its card. */
function AtAGlance({ report, pro }: { report: ProtectionMoreReport; pro: boolean }) {
  return (
    <ul data-rules-glance="" aria-label="Rules and settings at a glance" className="flex flex-wrap gap-2">
      {glanceOf(report, pro).map((entry) => (
        <li key={entry.target}>
          <a
            href={`#${entry.target}`}
            onClick={(event) => {
              event.preventDefault();
              document.getElementById(entry.target)?.scrollIntoView({ behavior: "smooth", block: "center" });
            }}
            className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-semibold hover:opacity-80 ${
              entry.tone === "ok" ? "border-emerald-200 bg-emerald-50 text-emerald-900" : entry.tone === "attention" ? "border-amber-200 bg-amber-50 text-amber-900" : "border-slate-200 bg-white text-slate-800"
            }`}
          >
            {entry.words}
          </a>
        </li>
      ))}
    </ul>
  );
}

export function ProtectionMore({ shared, fetchImplementation }: {
  /** The report the screen already read (it also says the part's state from it). Absent: this card reads its own. */
  shared?: { report: ProtectionMoreReport | null | undefined };
  fetchImplementation?: typeof globalThis.fetch;
}) {
  const plan = usePlan();
  const own = useProtectionMoreReport(fetchImplementation, shared === undefined);
  const report = shared === undefined ? own : shared.report;
  // Never a bare heading: while reading, and when the host did not answer,
  // the part says so.
  if (report === undefined) return <p data-protection-more-state="reading" className="text-sm text-slate-500">Reading the rules and settings of this server.</p>;
  if (report === null) {
    return (
      <p data-protection-more-state="unanswered" className="rounded-lg border border-slate-200 bg-slate-50 px-4 py-3 text-sm leading-6 text-slate-600">
        This server did not answer for its rules and settings. Nothing here is guessed; open this part again to read it once more.
      </p>
    );
  }
  return (
    <section aria-labelledby="protection-more-title" data-protection-more="" data-tour="protection-rules" className="space-y-6">
      <h2 id="protection-more-title" className="sr-only">Rules and settings</h2>
      <AtAGlance report={report} pro={plan === "pro"} />
      <Group id="judge" title="What InnerWarden judges by" question="The rules it applies, and the exceptions a person made to them.">
        <div className="grid gap-4 lg:grid-cols-2">
          <Rules report={report} />
          <Exceptions report={report} />
        </div>
      </Group>
      <Group id="told" title="Who is told" question="Whether anyone hears about a case that waits for a person.">
        <Notifications report={report} />
      </Group>
      {plan === "pro" ? (
        report.hardening === undefined && report.drill === undefined ? null : (
          <Group id="checks" title="Checks of this server" question="The server's own settings, and a drill that proves the guards still stop attacks.">
            <div className="grid gap-4 lg:grid-cols-2">
              <Hardening report={report} />
              <Drill report={report} />
            </div>
          </Group>
        )
      ) : (
        <ProLine about="server-rules">
          Pro adds server rules (Sigma, YARA, correlation and your own), a hardening check of this server's settings, and attack drills that prove every guard still stops what it should.
        </ProLine>
      )}
    </section>
  );
}
