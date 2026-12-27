import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import logo from "../assets/logo.svg?raw";
import { glanceOf, isWhole, parseProtectionMore, ProtectionMore, type ProtectionMoreReport } from "./ProtectionMore";

const RULES = [{ id: "atr", label: "Agent screening (ATR)", on: 85, off: 1, where: "built in" }];
const ALLOW = { what: "npm test", kind: "allow", since: "2026-12-01T10:00:00Z", undo: "Revoke exc-1a2b3c4d on the Exclusions page" };
const CHECK = { label: "See every exception", command: "sudo innerwarden-ctl allow list", line: "Lists the exceptions from every place this server keeps them." };

/** A host body, parsed the way the screen parses it. */
function read(body: Record<string, unknown>): ProtectionMoreReport {
  const report = parseProtectionMore({ rules: RULES, notifications: { on: true, channels: ["slack"] }, ...body });
  if (report === undefined) throw new Error("the screen could not read the body");
  return report;
}
const render = (report: ProtectionMoreReport) => renderToStaticMarkup(<ProtectionMore shared={{ report }} />);
const section = (html: string, id: string) => {
  const start = html.lastIndexOf("<section", html.indexOf(`aria-labelledby="${id}"`));
  return html.slice(start, html.indexOf("</section>", start));
};
const exceptionsCard = (report: ProtectionMoreReport) => section(render(report), "protection-exceptions-title");
const glanceWords = (report: ProtectionMoreReport, target: string) => glanceOf(report, true).find((entry) => entry.target === target)?.words;

/**
 * An exception the host did not send is not "no exception". A Pro host keeps
 * them in several places and cannot yet list them all; drawing "None. Every
 * rule applies." for a missing list hides a loosening still in force.
 *
 * FAILS ON REVERT: read a missing `exceptions` as `[]` (the parser did), and
 * the card says "None" and the row says "No exceptions" for a host that said
 * nothing about them.
 */
describe("exceptions the host did not list", () => {
  it("are said as not listed, never as none", () => {
    const report = read({});
    expect(report.exceptions).toBeUndefined();
    const card = exceptionsCard(report);
    expect(card).toContain('data-exceptions-state="unlisted"');
    expect(card).toContain("This server did not list its exceptions here. That does not mean there are none.");
    expect(card).not.toContain("None. Every rule applies.");
    expect(glanceWords(report, "protection-exceptions-title")).toBe("Exceptions not listed");
  });

  it("reads a shape that is not a list as not listed too", () => {
    for (const exceptions of [null, "none", 0, { what: "x" }]) {
      const report = read({ exceptions });
      expect(report.exceptions).toBeUndefined();
      expect(exceptionsCard(report)).not.toContain("None. Every rule applies.");
    }
  });

  it("shows the host's command to see them, when the host sends one", () => {
    const card = exceptionsCard(read({ list_exceptions: CHECK }));
    expect(card).toContain("check them with the command below.");
    expect(card).toContain("sudo innerwarden-ctl allow list");
    expect(card).toContain("data-command-step");
  });
});

/** FAILS ON REVERT: drop the "None" line, or show it for anything but an explicit, whole, empty list. */
describe("an explicit empty list from the host", () => {
  it("is the only thing that reads as none", () => {
    const report = read({ exceptions: [], list_exceptions: CHECK });
    expect(report.exceptions).toEqual([]);
    const card = exceptionsCard(report);
    expect(card).toContain('data-exceptions-state="none"');
    expect(card).toContain("None. Every rule applies.");
    expect(card).not.toContain("did not list");
    // A whole list needs no command to see the rest.
    expect(card).not.toContain("data-command-step");
    expect(glanceWords(report, "protection-exceptions-title")).toBe("No exceptions");
  });

  it("lists what the host listed, with its count", () => {
    const report = read({ exceptions: [ALLOW] });
    expect(exceptionsCard(report)).toContain('data-exceptions-state="listed"');
    expect(glanceWords(report, "protection-exceptions-title")).toBe("1 exception");
  });
});

/**
 * The host marks a list it could only read in part with `partial`. The screen
 * says so and never counts it as the whole.
 *
 * FAILS ON REVERT: ignore `partial`, and an empty partial list reads "None",
 * a partial count reads as the total.
 */
describe("a list the host marked partial", () => {
  it("is never none, and its command is shown", () => {
    const report = read({ exceptions: [], partial: ["exceptions"], list_exceptions: CHECK });
    const card = exceptionsCard(report);
    expect(card).toContain('data-exceptions-state="partial"');
    expect(card).not.toContain("None. Every rule applies.");
    expect(card).toContain("None listed here, but this list is partial");
    expect(card).toContain("sudo innerwarden-ctl allow list");
    expect(glanceWords(report, "protection-exceptions-title")).toBe("Exceptions partly listed");
  });

  it("counts what was listed as a floor, not a total", () => {
    const report = read({ exceptions: [ALLOW], partial: ["exceptions"] });
    expect(exceptionsCard(report)).toContain("This list is partial");
    expect(glanceWords(report, "protection-exceptions-title")).toBe("At least 1 exception");
  });

  it("says the rules are partial and does not count them as the whole", () => {
    const report = read({ exceptions: [], partial: ["rules"] });
    expect(isWhole(report, "rules")).toBe(false);
    const card = section(render(report), "protection-rules-title");
    expect(card).toContain('data-rules-whole="no"');
    expect(card).toContain("At least 85 rules judge what happens here.");
    expect(card).toContain("This server listed only part of its rules here, so the count is not the whole.");
    expect(glanceWords(report, "protection-rules-title")).toBe("At least 85 rules on");
    // The rules being partial says nothing about the exceptions.
    expect(exceptionsCard(report)).toContain("None. Every rule applies.");
  });

  it("keeps the whole count when the host did not mark it", () => {
    const report = read({ exceptions: [] });
    expect(isWhole(report, "rules")).toBe(true);
    expect(section(render(report), "protection-rules-title")).toContain('data-rules-whole="yes"');
    expect(glanceWords(report, "protection-rules-title")).toBe("85 rules on");
  });

  it("ignores a list name it does not know", () => {
    expect(read({ exceptions: [], partial: ["drill", 3, "rules", "rules"] }).partial).toEqual(["rules"]);
    expect(read({ exceptions: [], partial: "rules" }).partial).toBeUndefined();
  });
});

/**
 * An entry the host listed and the screen cannot read (a kind it does not
 * know, a field missing) is said, never dropped into a smaller count.
 *
 * FAILS ON REVERT: drop it silently, and a host that sent one exception of a
 * new kind reads "None. Every rule applies."
 */
describe("entries this screen could not read", () => {
  it("are never dropped into none", () => {
    const report = read({ exceptions: [{ ...ALLOW, kind: "suppress" }] });
    expect(report.exceptions).toEqual([]);
    expect(report.unread).toEqual({ exceptions: 1 });
    const card = exceptionsCard(report);
    expect(card).not.toContain("None. Every rule applies.");
    expect(card).toContain("The server listed 1 exception this screen could not read.");
    expect(glanceWords(report, "protection-exceptions-title")).toBe("1 exception");
  });

  it("make the rules count a floor", () => {
    const report = read({ exceptions: [], rules: [...RULES, { id: "yara", label: "YARA", on: "many", where: "/etc" }] });
    expect(report.unread).toEqual({ rules: 1 });
    expect(glanceWords(report, "protection-rules-title")).toBe("At least 85 rules on");
    expect(section(render(report), "protection-rules-title")).toContain("The server listed 1 more rule set this screen could not read.");
  });
});

/**
 * FAILS ON REVERT: "Each one is a file you can read" beside rules built into
 * the program, and "stays until someone removes it" beside an exception with
 * an end date.
 */
describe("what the cards say of every line", () => {
  it("claims no file for a built in rule and no end for an exception", () => {
    const report = read({ exceptions: [ALLOW] });
    const rules = section(render(report), "protection-rules-title");
    expect(rules).toContain("Each line says where its rules come from.");
    expect(rules).not.toContain("file you can read");
    expect(exceptionsCard(report)).toContain("Each line says how to remove it.");
    expect(exceptionsCard(report)).not.toContain("until someone removes");
  });

  /** FAILS ON REVERT: without its font the name was drawn wider and lost its last letter. */
  it("keeps the whole name inside the logo whatever font draws it", () => {
    const box = Number(logo.match(/viewBox="0 0 (\d+) /)?.[1]);
    const name = logo.match(/<text x="(\d+)"[^>]* textLength="(\d+)" lengthAdjust="spacingAndGlyphs"/);
    expect(name).not.toBeNull();
    expect(Number(name?.[1]) + Number(name?.[2])).toBeLessThanOrEqual(box);
  });
});
