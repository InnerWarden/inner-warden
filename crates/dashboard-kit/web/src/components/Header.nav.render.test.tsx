import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import { Header, navFade, navScrollLeft, type HeaderNavigationItem } from "./Header";

const SIX: HeaderNavigationItem<string>[] = ["Overview", "Protection", "Agents", "Cases", "Changes", "Compliance"].map((label) => ({ route: label.toLowerCase(), label }));

function render(props: { navLayout?: "wrap" | "fit"; offersSetup?: boolean; navigation?: HeaderNavigationItem<string>[] }) {
  return renderToStaticMarkup(
    <Header editionLabel="Pro" navigation={props.navigation ?? SIX} activeRoute="overview" homeRoute="overview" onNavigate={() => undefined} status={null} navLayout={props.navLayout} offersSetup={props.offersSetup} />,
  );
}

/** The class list of the first element carrying `marker`. */
function classesOf(html: string, marker: string): string[] {
  const at = html.indexOf(marker);
  expect(at).toBeGreaterThan(-1);
  const tagStart = html.lastIndexOf("<", at);
  const tag = html.slice(tagStart, html.indexOf(">", at));
  return (/class="([^"]*)"/.exec(tag)?.[1] ?? "").split(/\s+/);
}

describe("the header nav on a phone", () => {
  it("keeps six tabs on ONE row that scrolls inside itself (it wrapped to two at 320 px)", () => {
    const nav = classesOf(render({}), 'aria-label="Dashboard views"');
    // One row is the flex default: no wrap below the small breakpoint.
    expect(nav).toContain("flex");
    expect(nav).toContain("overflow-x-auto");
    expect(nav).not.toContain("flex-wrap");
    // From the small breakpoint up the row wraps as it did.
    expect(nav).toContain("sm:flex-wrap");
    for (const label of ["Overview", "Compliance"]) {
      const tab = classesOf(render({}), `data-route="${label.toLowerCase()}"`);
      expect(tab).toContain("shrink-0");
      expect(tab).toContain("whitespace-nowrap");
    }
  });

  it("shows Setup & help at the end of that row, outside the menu, when the shell has the page", () => {
    const html = render({ offersSetup: true });
    const row = html.slice(html.indexOf("data-nav-row"), html.indexOf('id="header-menu"'));
    expect(row).toContain('data-header-setup-row=""');
    expect(row).toContain("Setup &amp; help");
    expect(classesOf(html, "data-header-setup-row")).toContain("sm:hidden");
    // The menu's own copy is for the desk only, so a phone shows one, not two.
    expect(classesOf(html, 'data-header-setup=""')).toEqual(expect.arrayContaining(["hidden", "sm:inline-block"]));
  });

  it("draws no Setup link on a shell without the Setup page (it landed on the Overview)", () => {
    for (const navLayout of ["wrap", "fit"] as const) {
      const html = render({ navLayout });
      expect(html).not.toContain("?view=setup");
      expect(html).not.toContain("Setup &amp; help");
    }
  });

  it("leaves the fitted Community nav as it was: one grid row of equal columns", () => {
    const html = render({ navLayout: "fit", navigation: SIX.slice(0, 5), offersSetup: true });
    const nav = classesOf(html, 'aria-label="Dashboard views"');
    expect(nav).toEqual(expect.arrayContaining(["grid", "auto-cols-fr", "grid-flow-col"]));
    expect(html).not.toContain("data-nav-row");
    // With the page, the fitted shell keeps its one link in the menu.
    expect(classesOf(html, 'data-header-setup=""')).not.toContain("hidden");
  });
});

describe("navScrollLeft brings the open tab into view by moving the row", () => {
  it("leaves the row where it is when the tab is already in full view", () => {
    expect(navScrollLeft(0, 288, 10, 80)).toBe(0);
    expect(navScrollLeft(40, 288, 100, 80)).toBe(40);
  });
  it("moves just far enough for a tab past the right edge", () => {
    expect(navScrollLeft(0, 288, 300, 100)).toBe(112);
  });
  it("moves back for a tab before the left edge, never below zero", () => {
    expect(navScrollLeft(200, 288, 50, 80)).toBe(50);
    expect(navScrollLeft(200, 288, -4, 80)).toBe(0);
  });
});

describe("navScrollLeft keeps the open tab clear of the edge fade", () => {
  it("brings a tab past the right edge a fade's width inside it", () => {
    // Agents on a 320 px phone: 183 px into a 187 px row, 69 px wide.
    expect(navScrollLeft(0, 187, 183, 69, 32)).toBe(97);
  });
  it("brings a tab before the left edge a fade's width inside it, never below zero", () => {
    expect(navScrollLeft(200, 187, 100, 80, 32)).toBe(68);
    expect(navScrollLeft(200, 187, 20, 80, 32)).toBe(0);
  });
  it("leaves a tab already clear of both fades where it is", () => {
    expect(navScrollLeft(0, 187, 40, 80, 32)).toBe(0);
  });
});

describe("navFade marks the edge that hides tabs", () => {
  it("fades nothing when the row shows every tab, within a pixel of rounding", () => {
    expect(navFade(0, 900, 900)).toBeUndefined();
    expect(navFade(0, 288, 288.6)).toBeUndefined();
  });
  it("fades the right edge at the start of a row with more tabs past it", () => {
    // The 320 px case measured in the preview: 187 px of row, 509 px of tabs.
    expect(navFade(0, 187, 509)).toBe("linear-gradient(to right, #000 calc(100% - 2rem), transparent)");
  });
  it("fades both edges in the middle and only the left edge at the end", () => {
    expect(navFade(100, 187, 509)).toBe("linear-gradient(to right, transparent, #000 2rem, #000 calc(100% - 2rem), transparent)");
    expect(navFade(322, 187, 509)).toBe("linear-gradient(to right, transparent, #000 2rem)");
  });
});
