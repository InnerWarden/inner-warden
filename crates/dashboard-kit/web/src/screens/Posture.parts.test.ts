import { describe, expect, it } from "vitest";
import { partStatus, type ControlPill } from "./Posture";

const pill = (disposition: ControlPill["disposition"]): ControlPill =>
  ({ name: "x", mode: "x", scope: "x", freshness: "x", tone: "neutral", verified: false, disposition, softened: false, reason: "x" }) as ControlPill;

/**
 * The Host guards card says what the ring and the verdict agree on, and
 * only what the screen read: never on Community, never while refreshing.
 *
 * FAILS ON REVERT: print the ring's "N of M working", which the verdict's
 * sentence contradicts, or say all is well while a control needs the reader.
 */
describe("the state on the Host guards card", () => {
  it("says whether a control needs the reader, and nothing the verdict contradicts", () => {
    expect(partStatus("pro", [pill("proven"), pill("working_as_configured")], true, 2)).toEqual({ guards: { words: "Nothing needs you" } });
    expect(partStatus("pro", [pill("proven"), pill("needs_operator")], true, 2)).toEqual({ guards: { words: "1 needs you", attention: true } });
  });

  it("says nothing it did not read", () => {
    expect(partStatus("community", [pill("proven")], true, 1)).toEqual({});
    expect(partStatus("pro", [pill("proven")], false, 1)).toEqual({});
    expect(partStatus("pro", [], true, 0)).toEqual({});
  });
});
