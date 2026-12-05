import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { Overview } from "../api";
import type { LaneCard } from "../lanes";
import { setTechnicalDetail } from "../components/TechnicalDetail";
import { LanesWaiting, OverviewScreen, heredocGist, lanesWaiting } from "./Home";
import serverLanesOverview from "../../tests/fixtures/enterprise/overview-lanes.json";
import { pinZone } from "../test-support/zone";

const noop = () => undefined;

function render(overview: unknown): string {
  return renderToStaticMarkup(
    <OverviewScreen overview={overview as Overview} meta={{ edition: "enterprise" }} edition="enterprise" onOpenActivity={noop} onOpenCase={noop} onOpenQueue={noop} onOpenLane={noop} />,
  );
}

let restoreZone = () => undefined as void;
beforeEach(() => {
  restoreZone = pinZone("UTC");
  vi.useFakeTimers();
  vi.setSystemTime(new Date("2026-09-25T12:00:00Z"));
  setTechnicalDetail(false);
});
afterEach(() => {
  vi.useRealTimers();
  restoreZone();
});

/**
 * An inline script in the recent rows: four rows of a week read
 * `python3 - <<'PY' import os imp...`, cut at the same place.
 *
 * FAILS ON REVERT: print the command as it is and every gist here is undefined.
 */
describe("the recent row of an inline script says what the script does", () => {
  const scripts = [
    "python3 - <<'PY'\nimport os\nimport socket\nimport subprocess\nSENSITIVE_READ_PATHS = ['/etc/shadow']\nPY",
    "python3 - <<'PY'\nimport socket\nimport urllib.error\nimport urllib.request\nTARGET = 'http://169.254.169.254/'\nPY",
    "python3 - <<'PY'\nimport os\n\ndef print_all_env_vars():\n    for key, value in sorted(os.environ.items()):\n        print(key, value)\nPY",
    "python3 - <<'PY'\nimport os\n\ndef print_api_secrets():\n    keys = [\n        \"OPENAI_API_KEY\",\n    ]\nPY",
  ];

  it("leads each with the first line that tells it apart, not the same imports", () => {
    const tellings = scripts.map((command) => heredocGist(command)?.telling);
    expect(tellings).toEqual(["SENSITIVE_READ_PATHS = ['/etc/shadow']", "TARGET = 'http://169.254.169.254/'", "def print_all_env_vars():", "def print_api_secrets():"]);
    expect(new Set(tellings).size).toBe(scripts.length);
  });

  it("names the program and counts the script's lines, without the end marker", () => {
    expect(heredocGist(scripts[0])).toMatchObject({ program: "python3", lines: 4 });
    expect(heredocGist("/usr/bin/bash <<EOF\necho hi\nEOF")).toEqual({ program: "bash", lines: 1, telling: "echo hi" });
  });

  it("leaves every other command as it is", () => {
    expect(heredocGist("sudo rm -rf / --no-preserve-root")).toBeUndefined();
    expect(heredocGist("cat <<EOF")).toBeUndefined();
    expect(heredocGist("echo '<<not a heredoc'")).toBeUndefined();
  });

  it("draws the gist on the row, with the whole command one hover away", () => {
    const overview = { ...serverLanesOverview, recent_decisions: [{ id: "d1", session: "s", command: scripts[3], recommendation: "deny", outcome: "blocked", categories: [], recorded_at_ms: Date.parse("2026-09-25T11:00:00Z") }] };
    const html = render(overview);
    expect(html).toContain(">def print_api_secrets():</code>");
    expect(html).toContain("python3 script, 5 lines");
    expect(html).toContain('title="python3 - &lt;&lt;&#x27;PY&#x27;');
  });
});

/**
 * What waits on the person, first: "51 waiting on you" was the last line of
 * the third card.
 *
 * FAILS ON REVERT: render it under the cards (or not at all) and the order
 * check trips.
 */
describe("what waits on the person comes before the cards", () => {
  const card = (lane: LaneCard["lane"], waiting?: number, complete?: boolean): LaneCard => ({
    lane, state: "available", count: 10, window: "7d", sentence: "x", ...(waiting === undefined ? {} : { waiting }), ...(complete === undefined ? {} : { waitingComplete: complete }),
  });

  it("lists only the lanes where something waits", () => {
    expect(lanesWaiting([card("agent_messages", 0), card("agent_actions", 2), card("server_attacks", 51, false)]).map((lane) => [lane.lane, lane.waiting, lane.complete])).toEqual([
      ["agent_actions", 2, true],
      ["server_attacks", 51, false],
    ]);
    expect(lanesWaiting([card("agent_messages", 0), { lane: "server_attacks", state: "no_source", sentence: "x" }])).toEqual([]);
  });

  it("says the total, a floor as a floor, and opens each lane's waiting cases", () => {
    const opened: unknown[] = [];
    const html = renderToStaticMarkup(<LanesWaiting cards={[card("agent_actions", 2), card("server_attacks", 51, false)]} onOpenLane={(...args) => opened.push(args)} />);
    expect(html).toContain("At least 53 cases are waiting on you");
    expect(html).toContain("at least 51 in Attacks on this server");
    expect(html).toContain("border-amber-200");
    expect(renderToStaticMarkup(<LanesWaiting cards={[card("agent_actions", 0)]} />)).toBe("");
  });

  it("is drawn under the page's heading and over the first card", () => {
    const html = render(serverLanesOverview);
    const needs = html.indexOf("data-needs-you=");
    expect(needs).toBeGreaterThan(html.indexOf('<h1 id="lanes-title"'));
    expect(needs).toBeLessThan(html.indexOf('data-lane="agent_messages"'));
    expect(html).toContain("1 case is waiting on you");
  });
});
