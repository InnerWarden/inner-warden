import { describe, expect, it } from "vitest";

import { setupProgress, watchSetupProgress, type SetupProgress, type SetupRead, type VisibilityTarget } from "./SetupNudge";

/** Timers the test runs by hand: `fire` runs the one pending callback. */
function handTimers() {
  let pending: (() => void) | undefined;
  return {
    timers: {
      setTimeout: (callback: () => void) => {
        pending = callback;
        return 1;
      },
      clearTimeout: () => {
        pending = undefined;
      },
    },
    fire: () => {
      const run = pending;
      pending = undefined;
      run?.();
    },
    pending: () => pending !== undefined,
  };
}

function visibilityTarget(): VisibilityTarget & { show: () => void; hide: () => void; listeners: number } {
  const listeners = new Set<() => void>();
  const target = {
    visibilityState: "visible",
    addEventListener: (_: "visibilitychange", listener: () => void) => listeners.add(listener),
    removeEventListener: (_: "visibilitychange", listener: () => void) => listeners.delete(listener),
    show: () => {
      target.visibilityState = "visible";
      for (const listener of listeners) listener();
    },
    hide: () => {
      target.visibilityState = "hidden";
      for (const listener of listeners) listener();
    },
    get listeners() {
      return listeners.size;
    },
  };
  return target;
}

const settle = () => new Promise((resolve) => setTimeout(resolve, 0));

const list = (states: ("done" | "todo")[]) => ({ items: states.map((state, index) => ({ state, title: `Step ${index + 1}` })) });

describe("the Overview setup line reads the host's list again", () => {
  it("moves when a step is done after the page was opened, and goes when the last one is", async () => {
    const answers: SetupRead[] = [
      { answered: true, progress: setupProgress(list(["done", "todo", "todo"])) },
      { answered: true, progress: setupProgress(list(["done", "done", "todo"])) },
      { answered: true, progress: setupProgress(list(["done", "done", "done"])) },
    ];
    const seen: (SetupProgress | undefined)[] = [];
    const clock = handTimers();
    const stop = watchSetupProgress({ read: async () => answers.shift()!, onProgress: (p) => seen.push(p), timers: clock.timers });
    await settle();
    expect(seen.at(-1)).toEqual({ done: 1, total: 3, next: "Step 2" });
    expect(clock.pending()).toBe(true);
    clock.fire();
    await settle();
    expect(seen.at(-1)).toEqual({ done: 2, total: 3, next: "Step 3" });
    clock.fire();
    await settle();
    // Every step done: no next, so the line draws nothing.
    expect(seen.at(-1)).toEqual({ done: 3, total: 3 });
    stop();
  });

  it("reads again the moment the page comes back into view, not while it is hidden", async () => {
    let reads = 0;
    const page = visibilityTarget();
    const clock = handTimers();
    const stop = watchSetupProgress({
      read: async () => {
        reads += 1;
        return { answered: true, progress: undefined };
      },
      onProgress: () => undefined,
      timers: clock.timers,
      visibility: page,
    });
    await settle();
    expect(reads).toBe(1);
    page.hide();
    await settle();
    expect(reads).toBe(1);
    page.show();
    await settle();
    expect(reads).toBe(2);
    stop();
    expect(page.listeners).toBe(0);
  });

  it("keeps what it knew when a read gets no answer", async () => {
    const answers: SetupRead[] = [{ answered: true, progress: { done: 1, total: 2, next: "Tell someone" } }, { answered: false }];
    const seen: (SetupProgress | undefined)[] = [];
    const clock = handTimers();
    const stop = watchSetupProgress({ read: async () => answers.shift()!, onProgress: (p) => seen.push(p), timers: clock.timers });
    await settle();
    clock.fire();
    await settle();
    expect(seen).toEqual([{ done: 1, total: 2, next: "Tell someone" }]);
    stop();
  });

  it("a read that throws changes nothing and the poll goes on", async () => {
    let reads = 0;
    const seen: (SetupProgress | undefined)[] = [];
    const clock = handTimers();
    const stop = watchSetupProgress({
      read: async () => {
        reads += 1;
        throw new Error("offline");
      },
      onProgress: (p) => seen.push(p),
      timers: clock.timers,
    });
    await settle();
    expect(seen).toEqual([]);
    expect(clock.pending()).toBe(true);
    clock.fire();
    await settle();
    expect(reads).toBe(2);
    stop();
  });

  it("hands nothing over after it was stopped", async () => {
    let release: (read: SetupRead) => void = () => undefined;
    const seen: (SetupProgress | undefined)[] = [];
    const stop = watchSetupProgress({ read: () => new Promise((resolve) => (release = resolve)), onProgress: (p) => seen.push(p), timers: handTimers().timers });
    stop();
    release({ answered: true, progress: { done: 0, total: 1, next: "Step 1" } });
    await settle();
    expect(seen).toEqual([]);
  });
});

describe("the setup line's ask to the person's own agent", () => {
  /** FAILS ON REVERT: no ask on the setup line, or one that hands the agent a step's command. */
  it("names the next step and what the dashboard says about it, as data, with no command", async () => {
    const { setupNudgeAsk } = await import("./SetupNudge");
    const progress = setupProgress({ items: [
      { state: "done", title: "Connect your AI agent" },
      { state: "todo", title: "Ask for a code before changes that last", detail: "Off. With it on, unblocking an address asks for a 6-digit code.", command: "sudo innerwarden-ctl config 2fa" },
    ] });
    expect(progress).toEqual({ done: 1, total: 2, next: "Ask for a code before changes that last", nextDetail: "Off. With it on, unblocking an address asks for a 6-digit code." });
    const ask = setupNudgeAsk(progress!);
    expect(ask.command).toBeUndefined();
    expect(ask.task).toContain("Steps only I can take, you explain and leave to me.");
    expect(ask.context).toEqual([
      "Setup: 1 of 2 steps done.",
      "Next step: Ask for a code before changes that last.",
      "What the dashboard says about it: Off. With it on, unblocking an address asks for a 6-digit code.",
    ]);
    // The step's own command never travels: this one is the person's alone.
    expect(JSON.stringify(ask)).not.toContain("2fa");
  });
});
