import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import { parseProtectionMore, ProtectionMore, type ProtectionMoreReport } from "./ProtectionMore";

/**
 * The host says how to undo an exception as a sentence ("Revoke exc-1a2b3c4d
 * on the Exclusions page"): it is done on a page, not typed in a terminal.
 * Only a `Step` carries a command, in `<code>` with its Copy button.
 */
const UNDO = "Revoke exc-1a2b3c4d on the Exclusions page";
const CHECK = { label: "See every exception", command: "sudo innerwarden-ctl allow list", line: "Lists the exceptions from every place this server keeps them." };

function read(body: Record<string, unknown>): ProtectionMoreReport {
  const report = parseProtectionMore({
    rules: [{ id: "agent_guard", label: "Agent screening", on: 85, off: 0, where: "built in" }],
    notifications: { on: true, channels: ["slack"] },
    ...body,
  });
  if (report === undefined) throw new Error("the screen could not read the body");
  return report;
}
const exceptionsCard = (report: ProtectionMoreReport) => {
  const html = renderToStaticMarkup(<ProtectionMore shared={{ report }} />);
  const start = html.lastIndexOf("<section", html.indexOf('aria-labelledby="protection-exceptions-title"'));
  return html.slice(start, html.indexOf("</section>", start));
};
const codes = (html: string) => [...html.matchAll(/<code[^>]*>([^<]*)<\/code>/g)].map((match) => match[1]);

describe("an exception's undo", () => {
  const card = exceptionsCard(
    read({
      exceptions: [{ what: "ssh_bruteforce from 10.0.0.5", kind: "mute", since: "2026-12-01T10:00:00Z", by: "admin", undo: UNDO }],
      partial: ["rules", "exceptions"],
      list_exceptions: CHECK,
    }),
  );

  /**
   * FAILS ON REVERT: the kit set every undo in monospace `<code>`, so the
   * host's sentence looked like something to paste into a shell.
   */
  it("is said as text, never set as code", () => {
    expect(card).toContain(`<span data-exception-undo="" class="[overflow-wrap:anywhere]">${UNDO}</span>`);
    expect(codes(card)).not.toContain(UNDO);
    expect(card).not.toContain(`aria-label="Copy the command ${UNDO}"`);
  });

  it("leaves a step's command as the one thing in code with a Copy button", () => {
    expect(codes(card)).toContain(CHECK.command);
    expect(card).toContain(`aria-label="Copy the command ${CHECK.command}"`);
    expect(card.split("aria-label=\"Copy the command ").length - 1).toBe(1);
  });
});
