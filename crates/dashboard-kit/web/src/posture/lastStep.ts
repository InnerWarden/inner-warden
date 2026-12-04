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
 *
 * Read only from what the host sent (`convergence`, its reason codes and its
 * own sentences); a stage it did not explain reads `unknown`, never a guess.
 */
export type LastStepOwner = "done" | "watch_only" | "you" | "innerwarden" | "optional" | "unknown";

export type LastStep = {
  owner: LastStepOwner;
  /** The first stage that is not so, in the ladder's words; absent when done. */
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

/** PURE. See `LastStepOwner`. */
export function lastStep(layer: Pick<ProtectionLayer, "convergence" | "disposition_reason" | "known_gaps" | "disposition">): LastStep {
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
    if (c.enforcing.reason_code === "control_not_in_enforce") {
      return {
        owner: "you",
        missing: "Enforcing",
        why: "It is set to watch and record, the first step on purpose: let it watch your agents work, then switch it to blocking.",
        command: commandIn(gapStep) ?? commandIn(layer.disposition_reason),
      };
    }
    return { owner: "watch_only", why: "It only watches and records; it never blocks, so Enforcing and Verified do not apply. Running is its last step." };
  }
  const first = STAGE_WORDS.find(([key]) => c[key].state !== "yes");
  const missing = first?.[1];
  const stage = first === undefined ? undefined : c[first[0]];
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
