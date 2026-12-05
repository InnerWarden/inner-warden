import { useSyncExternalStore } from "react";

/**
 * Which plan this host runs, as its bootstrap says (`plan`). One layout for
 * both: a Community host draws the same screens, and each part only Pro
 * gives is said in one line where it would be (`ProOnly`), never hidden
 * without a word. A host that sends no plan is the Pro agent of a release
 * older than the field, so it reads as Pro.
 */
export type Plan = "community" | "pro";

/**
 * The system this host runs, as its bootstrap says (`platform.os`, the
 * agent's own build target). Pro installs on Linux only.
 */
export type HostOs = "linux" | "macos" | "windows" | "other";

let current: Plan = "pro";
let os: HostOs = "other";
const listeners = new Set<() => void>();

function changed(): void {
  for (const listener of listeners) listener();
}

export function setPlanOf(next: Plan): void {
  if (next === current) return;
  current = next;
  changed();
}

/** PURE. A system name as this page knows it; anything else, or nothing, is `other`. */
export function hostOsOf(value: unknown): HostOs {
  return value === "linux" || value === "macos" || value === "windows" ? value : "other";
}

export function setHostOsOf(next: HostOs): void {
  if (next === os) return;
  os = next;
  changed();
}

export function hostOsNow(): HostOs {
  return os;
}

/**
 * PURE. Whether this host is offered Pro: a Community host that said it runs
 * Linux. Pro installs on Linux only, so a Mac, a PC, or a host that has not
 * said is offered nothing it could not install; it sees Community as it is.
 */
export function offersPro(plan: Plan, system: HostOs): boolean {
  return plan === "community" && system === "linux";
}

export function offersProNow(): boolean {
  return offersPro(current, os);
}

export function planNow(): Plan {
  return current;
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

export function usePlan(): Plan {
  return useSyncExternalStore(subscribe, () => current, () => current);
}

export function useHostOs(): HostOs {
  return useSyncExternalStore(subscribe, hostOsNow, hostOsNow);
}

export function useOffersPro(): boolean {
  return useSyncExternalStore(subscribe, offersProNow, offersProNow);
}

/** PURE. The edition's name in the header and the tab title. Enterprise is not a plan yet. */
export function planLabel(plan: Plan): string {
  return plan === "community" ? "Community" : "Pro";
}
