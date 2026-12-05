import type { ProtectionLayer } from "../api/v1";

/**
 * What stands between one host control and the last stage of its ladder
 * (Verified), and who can move it there. PURE.
 *
 * The ladder says HOW FAR a control is proven; an owner reading five rows of
 * dots asked why they were not all at the end and what to do about it. The
 * answer is one of four, and it is never the same for every control:
 *
 *  - `done`: Verified on this host.
 *  - `watch_only`: a control that only watches (host visibility). It never
 *    blocks, so Enforcing and Verified do not apply: its end is Running.
 *  - `you`: the reader moves it, with the command the host names. Watching
 *    first is the product's own order (observe, rehearse, then enforce), so
 *    a control set to watch is waiting for that decision, not broken.
 *  - `innerwarden`: it blocks, and the last proof (that the kernel program
 *    enforcing it is the one this server's sensor loaded) could not be read.
 *    Nothing for the reader to change; a new check reads it again.
 *  - `optional`: the host reports it not turned on. Turning a guard on is the
 *    reader's choice, never a fault, so it wears no "Your step" and names no
 *    missing stage: every stage of a guard that is off is "no", and printing
 *    "Missing: Configured" beside its card's "Nothing is wrong" gave the one
 *    guard two readings. It is not counted among the steps that are yours.
 *  - `offer`: a step the reader may take when ready, that the host does not
 *    wait on (a guard that watches on purpose and only offers to block). It
 *    wears no "Your step": the host counted nothing for it.
 *
 * Read only from what the host sent (`convergence`, its reason codes and its
 * own sentences); a stage it did not explain reads `unknown`, never a guess.
 *
 * A stage the host reports as not applying on a control is never the one a
 * step says is missing: its card draws that stage as "does not apply". A
 * guard set to watch has Enforcing and Verified at "not applicable"; when the
 * host waits on the reader there, the line is the host's own reason for that
 * step. A step that read "Missing: Enforcing" and "switch it to blocking"
 * over a command that routes the agent's lookups through the guard named a
 * stage the card said did not apply, and a step the command does not take.
 *
 * Who the step waits on is the host's to say when it sent a verdict: the
 * verdict's `waiting` counts each control whose `required_next_step` is set,
 * or that it calls `needs_operator`, so those, and only those, are `you`. A
 * page that chose its own badges put "Your step" on the Execution Gate's offer
 * while the host waited on the Secret Read Guard's command, and the header's
 * "1 step is yours" sat over the wrong guard. Without a verdict (an older
 * host) the page reads the stages as it always did.
 */
export type LastStepOwner = "done" | "watch_only" | "you" | "offer" | "innerwarden" | "optional" | "unknown";

export type LastStep = {
  owner: LastStepOwner;
  /**
   * The first stage that is not so, in the ladder's words; absent when done,
   * and absent when that stage is one the host says does not apply here.
   */
  missing?: string;
  /** One sentence: why it is not at the end. */
  why: string;
  /** The command that moves it, when the host named one. */
  command?: string;
};

const STAGE_WORDS: [keyof ProtectionLayer["convergence"], string][] = [
  ["configured", "Configured"],
  ["loaded", "Loaded"],
  ["running", "Running"],
  ["enforcing", "Enforcing"],
  ["verified_effective", "Verified"],
];

/** The last proof of a blocking control: whose program is attached. */
const PROVENANCE_UNREAD = /(prog_provenance|prog_record_missing|build_unrecognised|attachment_provenance)/;

/** PURE. The first command a host sentence names in backticks. */
export function commandIn(sentence: string | null | undefined): string | undefined {
  const match = /`([^`]+)`/.exec(sentence ?? "");
  return match?.[1];
}

type StepLayer = Pick<ProtectionLayer, "convergence" | "disposition_reason" | "known_gaps" | "disposition" | "required_next_step">;

/** PURE. The command the host says this control waits on, when it says one. */
export function requiredStep(layer: Pick<ProtectionLayer, "required_next_step">): string | undefined {
  const step = layer.required_next_step?.trim();
  return step === undefined || step === "" ? undefined : step;
}

/**
 * PURE. See `LastStepOwner`. `hostDecides`: the host sent a verdict on this
 * read, so who the step waits on is its `required_next_step` and its
 * `needs_operator`, never this page's reading of the stages.
 */
export function lastStep(layer: StepLayer, hostDecides = false): LastStep {
  const step = fromStages(layer);
  if (!hostDecides || step.owner === "done") return step;
  const required = requiredStep(layer);
  if (required !== undefined || layer.disposition === "needs_operator") {
    // The host waits on the reader here. A guard that is off and does nothing
    // until its command runs names no missing stage: every stage is "no", and
    // "Missing: Configured" read as a fault where nothing is wrong.
    if (layer.disposition === "not_enabled") return { owner: "you", why: "Turn it on: it does nothing until this command runs.", command: required };
    // When the stages name no stage that applies (a guard set to watch), the
    // page's own sentence would be about a stage, and the step the host waits
    // on may be another thing entirely. The host said why; say that.
    return {
      owner: "you",
      ...(step.missing === undefined ? {} : { missing: step.missing }),
      why: step.owner === "you" && step.missing !== undefined ? step.why : layer.disposition_reason ?? step.why,
      command: required ?? step.command,
    };
  }
  if (step.owner !== "you") return step;
  // The stages read as the reader's step, and the host does not wait on it.
  if (layer.disposition === "cannot_verify") {
    // The host's own rule: a control nobody could read is ours to fix, so it
    // never carries a required step.
    return { owner: "innerwarden", missing: step.missing, why: layer.disposition_reason ?? step.why };
  }
  return {
    ...step,
    owner: "offer",
    why: watchingFirst(layer)
      ? "It is set to watch and record, the first step on purpose, so nothing waits on you. When you are ready for it to block, this switches it:"
      : step.why,
  };
}

/** A control that runs, set to watch first on purpose: enforcing is its next stage. */
function watchingFirst(layer: Pick<ProtectionLayer, "convergence">): boolean {
  const c = layer.convergence;
  return c.enforcing.state === "not_applicable" && c.verified_effective.state === "not_applicable" && c.running.state === "yes"
    && c.enforcing.reason_code === "control_not_in_enforce";
}

/** PURE. The step read from the stages alone: an older host's whole answer. */
function fromStages(layer: StepLayer): LastStep {
  const c = layer.convergence;
  const gapStep = layer.known_gaps.find((gap) => gap.next_step.trim() !== "")?.next_step;
  if (c.verified_effective.state === "yes") return { owner: "done", why: "Verified on this host." };
  // Read from the host's own disposition, never guessed from the stages: a
  // guard that is configured and failing also has stages at "no".
  if (layer.disposition === "not_enabled") {
    // The command stays on the guard's own card below, in the host's sentence;
    // here it would sit under a line saying nothing is needed.
    const how = commandIn(layer.disposition_reason) ?? commandIn(gapStep);
    return {
      owner: "optional",
      why: `Not turned on, and that is your choice: nothing is wrong while it is off.${how === undefined ? "" : " Its card below has the command that turns it on."}`,
    };
  }
  if (c.enforcing.state === "not_applicable" && c.verified_effective.state === "not_applicable" && c.running.state === "yes") {
    if (watchingFirst(layer)) {
      // No `missing`: the host reports Enforcing as not applying while the
      // guard watches, and its card draws it so.
      return {
        owner: "you",
        why: "It is set to watch and record, the first step on purpose: let it watch your agents work, then switch it to blocking.",
        command: commandIn(gapStep) ?? commandIn(layer.disposition_reason),
      };
    }
    return { owner: "watch_only", why: "It only watches and records; it never blocks, so Enforcing and Verified do not apply. Running is its last step." };
  }
  const first = STAGE_WORDS.find(([key]) => c[key].state !== "yes");
  const stage = first === undefined ? undefined : c[first[0]];
  // Never "Missing:" a stage the host says does not apply on this control.
  const missing = stage?.state === "not_applicable" ? undefined : first?.[1];
  if (first?.[0] === "verified_effective" && stage?.state === "unknown" && PROVENANCE_UNREAD.test(stage.reason_code ?? "")) {
    return {
      owner: "innerwarden",
      missing,
      why: "It is blocking. Verified also needs proof that the kernel program doing it is the one this server's sensor loaded, and that proof could not be read. Nothing for you to change: Check now reads it again.",
    };
  }
  const command = commandIn(gapStep) ?? commandIn(layer.disposition_reason);
  if (stage?.state === "no" || command !== undefined) {
    return { owner: "you", missing, why: gapStep ?? layer.disposition_reason ?? `${missing ?? "A stage"} is not so on this host.`, command };
  }
  return { owner: "unknown", missing, why: `The host did not say why ${missing ?? "a stage"} is not so.` };
}
