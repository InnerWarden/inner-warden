import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { latestCaseWindow, overviewLaneCards, parseLaneCard, type LaneCard } from "../lanes";
import { LaneCards, laneLink, lanesIntro, outcomeTone, type LaneOpenOptions } from "./LaneCards";
import { When } from "./When";
// Both written by the paid server's own tests, not by hand.
import lanesOverview from "../../tests/fixtures/enterprise/overview-lanes.json";
import noSourceOverview from "../../tests/fixtures/enterprise/overview-lanes-no-source.json";

/**
 * The lane cards, RENDERED: one number and what it counts, one sentence, the
 * newest case and a way into the cases behind it, for each lane the host
 * answered.
 */

const cards = overviewLaneCards(lanesOverview.lanes) as LaneCard[];
const noop = () => undefined;

function card(html: string, lane: string): string {
  const start = html.indexOf(`data-lane="${lane}"`);
  if (start === -1) return "";
  const next = html.indexOf("data-lane=", start + 1);
  return html.slice(start, next === -1 ? undefined : next);
}

/** The React element tree, walked, so a test can press a button without a DOM. */
type Element = { type: unknown; props: Record<string, unknown> };

function buttons(node: unknown, found: Element[] = []): Element[] {
  if (Array.isArray(node)) {
    for (const child of node) buttons(child, found);
    return found;
  }
  if (typeof node !== "object" || node === null || !("props" in node)) return found;
  const element = node as Element;
  // A time holds no button, and it reads the technical switch through a hook,
  // which only runs inside a render.
  if (element.type === When) return found;
  if (typeof element.type === "function") {
    return buttons((element.type as (props: Record<string, unknown>) => unknown)(element.props), found);
  }
  if (element.type === "button") found.push(element);
  buttons(element.props.children, found);
  return found;
}

function text(node: unknown): string {
  if (typeof node === "string" || typeof node === "number") return String(node);
  if (Array.isArray(node)) return node.map(text).join("");
  if (typeof node === "object" && node !== null && "props" in node) return text((node as Element).props.children);
  return "";
}

describe("a lane card on a paid host", () => {
  const html = renderToStaticMarkup(
    <LaneCards cards={cards} edition="enterprise" onOpenLane={noop} onOpenCase={noop} onOpenActivity={noop} />,
  );

  it("draws one card per lane, named the way the operator names them", () => {
    expect(html.match(/data-lane="/g)).toHaveLength(3);
    expect(card(html, "agent_messages")).toContain("Messages to your AI agent");
    expect(card(html, "agent_actions")).toContain("What your AI agent did");
    expect(card(html, "server_attacks")).toContain("Attacks on this server");
  });

  /**
   * THE RULE THIS PINS: the number says what it counts. The agent's card
   * counts COMMANDS and its link opens one case per session; a bare "2"
   * beside a tab counting cases reads as the same thing, and it is not.
   *
   * FAILS ON REVERT: print the number with the window alone and the unit is
   * gone from every card.
   */
  it("gives each card its number, what it counts, the span it covers and the host's sentence", () => {
    const agent = card(html, "agent_actions");
    expect(agent).toMatch(/data-lane-count="[^"]*"[^>]*>2<\/span>/);
    expect(agent).toContain(">commands in the last 7 days<");
    expect(agent).toContain("Your AI agent tried 2 commands in the last 7 days: InnerWarden refused 1 before they ran");
    expect(card(html, "agent_messages")).toContain(">messages in the last 7 days<");
    const server = card(html, "server_attacks");
    expect(server).toMatch(/data-lane-count="[^"]*"[^>]*>3<\/span>/);
    expect(server).toContain(">findings in the last 24 hours<");
  });

  it("prints one of a thing in the singular, and a number it was given no unit for on its own", () => {
    const one = parseLaneCard("agent_actions", { ...lanesOverview.lanes.agent_actions, count: 1 }) as LaneCard;
    expect(renderToStaticMarkup(<LaneCards cards={[one]} edition="enterprise" />)).toContain(">command in the last 7 days<");
    const bare = parseLaneCard("agent_actions", { ...lanesOverview.lanes.agent_actions, count_of: "rows" }) as LaneCard;
    const unitless = renderToStaticMarkup(<LaneCards cards={[bare]} edition="enterprise" />);
    expect(unitless).toContain(">in the last 7 days<");
    // The unit lives in the small print after the number; the host's own
    // sentence below it may say "commands" and is not the unit.
    expect(unitless).not.toContain(">commands in the last");
  });

  it("names the newest case and makes it the way to that case", () => {
    const agent = card(html, "agent_actions");
    expect(agent).toContain("Latest: ");
    expect(agent).toMatch(/<button[^>]*>Visitor 28eb7f9c asked your AI agent to run a command as root/);
    expect(agent).toContain(`dateTime="${lanesOverview.lanes.agent_actions.latest.at}"`);
  });

  it("links each card into Cases with words that say where it goes", () => {
    expect(card(html, "agent_messages")).toContain("See the messages");
    expect(card(html, "agent_actions")).toContain("See the sessions");
    expect(card(html, "server_attacks")).toContain("See the attacks");
    expect(html).toContain("Each card opens what is behind it.");
  });

  /**
   * Something waiting on a person is never hidden: an agent card says how
   * many, as a way to them, and a card with nothing waiting says nothing. The
   * server's own card counts no waiting (it sends `null`; its sentence says
   * what waits there today), so it draws no chip.
   */
  it("says what is waiting on a person, and only where something is", () => {
    expect(card(html, "agent_messages")).toContain("1 waiting on you");
    expect(card(html, "agent_actions")).not.toContain("waiting on you");
    expect(card(html, "server_attacks")).not.toContain("waiting on you");
  });

  /**
   * THE RULE THIS PINS: the host counts what is waiting inside the card's
   * own window, so the chip opens that window, and the number on the chip and
   * the list behind it describe the same span.
   *
   * FAILS ON REVERT: open the waiting list over all time and the list can
   * hold cases the chip never counted.
   */
  it("opens what is waiting in the window the host counted it in", () => {
    const opened: [string, LaneOpenOptions][] = [];
    const tree = LaneCards({
      cards,
      edition: "enterprise",
      onOpenLane: (lane, options) => void opened.push([lane, options]),
      onOpenCase: noop,
      onOpenActivity: noop,
    });
    const chip = buttons(tree).find((button) => text(button.props.children).includes("waiting on you"));
    if (chip === undefined) throw new Error("the messages card should offer its waiting cases");
    (chip.props.onClick as () => void)();
    expect(opened).toEqual([["agent_messages", { window: "7d", status: "waiting" }]]);
  });
});

describe("a lane with nothing to read", () => {
  const noSourceCards = overviewLaneCards(noSourceOverview.lanes) as LaneCard[];
  const noSource = noSourceCards.find((entry) => entry.lane === "agent_messages") as LaneCard;

  /**
   * THE RULE THIS PINS: a lane with no source shows no number at all, and no
   * link into an empty list. Its sentence says what is not being read.
   *
   * FAILS ON REVERT: render `count ?? 0` for every card and this one shows a
   * zero the host never claimed.
   */
  it("shows the host's sentence and no number, not a zero", () => {
    const html = renderToStaticMarkup(<LaneCards cards={[noSource]} edition="enterprise" onOpenLane={noop} />);
    expect(html).toContain("InnerWarden is not reading your AI agent&#x27;s messages yet");
    expect(html).not.toContain("data-lane-count");
    expect(html).not.toMatch(/>0</);
    expect(html).not.toContain("See the messages");
    expect(html).toContain('data-lane-state="no_source"');
  });

  /**
   * THE RULE THIS PINS: the line over the cards promises that each one opens
   * what is behind it, so it is said only when every card does. Beside a card
   * with no source, which has no link, it was a promise one card broke.
   *
   * FAILS ON REVERT: say it when any card links and this page, whose first
   * card has no link, says it.
   */
  it("promises a link on every card only when every card has one", () => {
    const html = renderToStaticMarkup(<LaneCards cards={noSourceCards} edition="enterprise" onOpenLane={noop} />);
    expect(html.match(/data-lane="/g)).toHaveLength(3);
    expect(card(html, "agent_actions")).toContain("See the sessions");
    expect(html).not.toContain("Each card opens");
    expect(html).toContain("Answered from this host&#x27;s own records.");
  });
});

describe("where a lane card leads", () => {
  it("opens Cases on the lane wherever there is a Cases screen", () => {
    for (const lane of ["agent_messages", "agent_actions", "server_attacks"] as const) {
      expect(laneLink(lane, "enterprise", true)).toBe("cases");
      expect(laneLink(lane, "community", true)).toBe("cases");
    }
  });

  /**
   * Community has no Cases screen. Its Activity screen is its record of what
   * the agent did, so the agent's card opens that, and the other lanes link
   * nowhere rather than to an Overview that bounces back.
   */
  it("sends Community's agent card to Activity and draws the others as statements", () => {
    expect(laneLink("agent_actions", "community", false)).toBe("activity");
    expect(laneLink("agent_messages", "community", false)).toBe("none");
    expect(laneLink("server_attacks", "community", false)).toBe("none");
    expect(laneLink("agent_actions", "enterprise", false)).toBe("none");
  });

  it("renders a host that sends only the agent's lane, with no Cases screen, as one card linking to Activity", () => {
    const agentOnly = overviewLaneCards({ agent_actions: lanesOverview.lanes.agent_actions }) as LaneCard[];
    const html = renderToStaticMarkup(<LaneCards cards={agentOnly} edition="community" onOpenActivity={noop} />);
    expect(html.match(/data-lane="/g)).toHaveLength(1);
    expect(html).toContain("See every command in Activity");
    // No Cases screen, so the newest case is text, not a button to nowhere.
    expect(html).not.toMatch(/<button[^>]*>Visitor 28eb7f9c/);
  });

  it("keeps waiting visible as text when there is no Cases screen to open", () => {
    const messages = overviewLaneCards({ agent_messages: lanesOverview.lanes.agent_messages }) as LaneCard[];
    const html = renderToStaticMarkup(<LaneCards cards={messages} edition="community" />);
    expect(html).toContain("1 waiting on you");
    expect(html).not.toMatch(/<button[^>]*>1 waiting/);
  });
});

describe("the cards fill their row", () => {
  it("asks for no more columns than there are cards", () => {
    const one = renderToStaticMarkup(<LaneCards cards={cards.slice(0, 1)} edition="enterprise" />);
    expect(one).not.toContain("md:grid-cols-2");
    const two = renderToStaticMarkup(<LaneCards cards={cards.slice(0, 2)} edition="enterprise" />);
    expect(two).toContain("md:grid-cols-2");
    expect(two).not.toContain("lg:grid-cols-6");
    const three = renderToStaticMarkup(<LaneCards cards={cards} edition="enterprise" />);
    expect(three).toContain("lg:grid-cols-6");
  });
});

/**
 * The three numbers are read side by side, so the page says what span they
 * cover: once, when every card counts the same one, and plainly when they do
 * not. The Overview used to mix 7 days and 24 hours under one heading with
 * nothing above the cards saying so.
 */
describe("the span the cards count", () => {
  const sevenDays = cards.map((entry) => (entry.state === "available" ? { ...entry, window: "7d" as const } : entry));

  it("names the one span every card counts", () => {
    expect(lanesIntro(sevenDays, true)).toBe("Answered from this host's own records, over the last 7 days. Each card opens what is behind it.");
    expect(lanesIntro(sevenDays, false)).toBe("Answered from this host's own records, over the last 7 days.");
  });

  /**
   * FAILS ON REVERT: drop the mixed branch and a page counting 7 days on two
   * cards and 24 hours on the third reads as one picture.
   */
  it("says the cards count different spans when they do", () => {
    expect(lanesIntro(cards, true)).toBe(
      "Answered from this host's own records. The cards count different spans, and each one says which. Each card opens what is behind it.",
    );
  });

  it("names no span when no card has a number", () => {
    const noSource = parseLaneCard("agent_messages", { availability: "no_source", sentence: "Not read yet." }) as LaneCard;
    expect(lanesIntro([noSource], false)).toBe("Answered from this host's own records.");
  });
});

/**
 * THE RULE THIS PINS: a card's newest case opens inside the span the card
 * counted. It opened every day, so the list beside the case was not the one
 * the card described.
 *
 * FAILS ON REVERT: call `onOpenCase` without the card's window and the case
 * opens over all time.
 */
describe("the newest case on a card", () => {
  // The fixture's newest cases are from the evening of 25 September; the
  // clock is set just after, so each is inside its card's span.
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-09-25T18:00:00Z"));
  });
  afterEach(() => vi.useRealTimers());

  it("opens in its lane, in the window the card counted", () => {
    const opened: unknown[][] = [];
    const tree = LaneCards({
      cards,
      edition: "enterprise",
      onOpenLane: noop,
      onOpenCase: (...args) => void opened.push(args),
      onOpenActivity: noop,
    });
    const latest = buttons(tree).filter((button) => text(button.props.children) === lanesOverview.lanes.agent_actions.latest.title);
    expect(latest).toHaveLength(1);
    (latest[0].props.onClick as () => void)();
    expect(opened).toEqual([[lanesOverview.lanes.agent_actions.latest.case_id, "agent_actions", "7d"]]);
    const server = buttons(tree).find((button) => text(button.props.children) === lanesOverview.lanes.server_attacks.latest.title);
    if (server === undefined) throw new Error("the server card should open its newest case");
    (server.props.onClick as () => void)();
    expect(opened[1]).toEqual([lanesOverview.lanes.server_attacks.latest.case_id, "server_attacks", "24h"]);
  });

  /**
   * Nothing makes the host's newest case fall inside the card's span (a walk
   * found a 7 September case under "7 days"). Opened over a list that does
   * not hold it, the case is the broken link a reader reports, so a case
   * older than the span opens over every day.
   *
   * FAILS ON REVERT: pass the card's window unconditionally and the 24-hour
   * card opens its two-day-old case over the last 24 hours.
   */
  it("opens over every day when the case is older than the card's span", () => {
    vi.setSystemTime(new Date("2026-09-27T18:00:00Z"));
    const opened: unknown[][] = [];
    const tree = LaneCards({ cards, edition: "enterprise", onOpenLane: noop, onOpenCase: (...args) => void opened.push(args), onOpenActivity: noop });
    const server = buttons(tree).find((button) => text(button.props.children) === lanesOverview.lanes.server_attacks.latest.title);
    (server?.props.onClick as () => void)();
    const agent = buttons(tree).find((button) => text(button.props.children) === lanesOverview.lanes.agent_actions.latest.title);
    (agent?.props.onClick as () => void)();
    expect(opened).toEqual([
      [lanesOverview.lanes.server_attacks.latest.case_id, "server_attacks", "all"],
      [lanesOverview.lanes.agent_actions.latest.case_id, "agent_actions", "7d"],
    ]);
  });
});

describe("one tone per outcome, on every screen that draws one", () => {
  const SECURITY_OUTCOMES = ["observed_only", "allowed", "blocked_before_execution", "would_block", "contained", "failed", "reverted", "not_observed", "unknown"] as const;

  /**
   * A case's outcome is drawn in the same jobs as a lane's: InnerWarden
   * stopping it is the accent (the kernel's refusal the lighter one, never
   * rose), a failed action the one bad outcome, and what the record does not
   * say an outline.
   *
   * FAILS ON REVERT: drop a case outcome from the table and it falls to the
   * unknown key's plain grey; colour a kernel refusal rose and this sees it.
   */
  it("gives every case outcome its own tone, with failed the only bad one", () => {
    for (const outcome of SECURITY_OUTCOMES) {
      const tone = outcomeTone(outcome);
      expect(tone.tone === "bad", outcome).toBe(outcome === "failed");
    }
    expect(outcomeTone("contained")).toEqual({ tone: "accent" });
    expect(outcomeTone("blocked_before_execution")).toEqual({ tone: "accentLight" });
    expect(outcomeTone("kernel_stopped")).toEqual(outcomeTone("blocked_before_execution"));
    expect(outcomeTone("unknown")).toEqual({ tone: "unknown", hollow: true });
    expect(outcomeTone("not_observed").hatched).toBe(true);
    expect(outcomeTone("a_key_from_a_newer_host")).toEqual({ tone: "other" });
  });
});

describe("the span a newest case opens in", () => {
  const now = Date.parse("2026-09-27T12:00:00Z");
  it("is the card's span when the case is in it, and every day when it is not", () => {
    expect(latestCaseWindow({ at: "2026-09-27T11:30:00Z" }, "1h", now)).toBe("1h");
    expect(latestCaseWindow({ at: "2026-09-27T10:30:00Z" }, "1h", now)).toBe("all");
    expect(latestCaseWindow({ at: "2026-09-20T12:00:01Z" }, "7d", now)).toBe("7d");
    expect(latestCaseWindow({ at: "2026-09-07T09:00:00Z" }, "7d", now)).toBe("all");
    expect(latestCaseWindow({ at: "2026-08-28T12:00:01Z" }, "30d", now)).toBe("30d");
    expect(latestCaseWindow({ at: "2020-01-01T00:00:00Z" }, "all", now)).toBe("all");
    // A little after now (the host's clock ahead of the reader's) is inside.
    expect(latestCaseWindow({ at: "2026-09-27T12:00:05Z" }, "24h", now)).toBe("24h");
  });
});

/**
 * The server lane on a Community host: an offer that fills the card, under
 * the Warden's mark, only where Pro installs (a Linux host). Off Linux the
 * lane is not drawn, and the grid holds the lanes the host has.
 */
describe("the server lane on a Community host", () => {
  afterEach(async () => {
    const { setPlanOf, setHostOsOf } = await import("../plan-of");
    setPlanOf("pro");
    setHostOsOf("other");
  });

  it("is a full Pro offer on Linux, linking to what Pro adds there", async () => {
    const { setPlanOf, setHostOsOf } = await import("../plan-of");
    setPlanOf("community");
    setHostOsOf("linux");
    const html = renderToStaticMarkup(<LaneCards cards={cards} edition="enterprise" />);
    expect(html).toContain('data-pro-card=""');
    expect(html).toContain('href="?view=pro&amp;about=server"');
    expect(html).toContain("InnerWarden Pro");
  });

  it("is not drawn off Linux", async () => {
    const { setPlanOf, setHostOsOf } = await import("../plan-of");
    setPlanOf("community");
    setHostOsOf("macos");
    const html = renderToStaticMarkup(<LaneCards cards={cards} edition="enterprise" />);
    expect(html).not.toContain("data-pro-card");
    expect(html).not.toContain('data-lane-card="server_attacks"');
  });
});
