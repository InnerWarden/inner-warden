import { describe, expect, it } from "vitest";
import { followNeeding, SECTION_COPY, sectionStyle, sectionsFor } from "./ProtectionSections";

describe("the parts of the Protection screen", () => {
  /**
   * FAILS ON REVERT: give Community the host guards, the sensor or the
   * footprint and its Protection screen opens tabs on parts its host cannot
   * fill, or fills them with a Pro host's reading.
   */
  it("offers Community only the parts its host serves, and Pro all five", () => {
    expect(sectionsFor("community")).toEqual(["agents", "rules"]);
    expect(sectionsFor("pro")).toEqual(["guards", "agents", "rules", "sensors", "footprint"]);
  });

  it("names every part and says in one sentence what it holds", () => {
    for (const section of sectionsFor("pro")) {
      expect(SECTION_COPY[section].label.length).toBeGreaterThan(0);
      expect(SECTION_COPY[section].lead).toMatch(/\.$/);
      // The card's few words: short enough for a fifth of the row.
      expect(SECTION_COPY[section].card.length).toBeLessThanOrEqual(40);
    }
  });

  /**
   * FAILS ON REVERT: hide a Pro layer's slot on its own part and the Sensors
   * or Footprint tab opens on an empty page; leave it shown on another part
   * and the long page comes back.
   */
  it("hides each Pro slot on every part but its own", () => {
    const css = sectionStyle();
    expect(css).toContain('[data-protection-tab="guards"] > [data-sensors-slot]{display:none}');
    expect(css).not.toContain('[data-protection-tab="sensors"] > [data-sensors-slot]');
    expect(css).not.toContain('[data-protection-tab="footprint"] > [data-footprint-slot]');
    expect(css).not.toContain('[data-protection-tab="guards"] > [data-control-limits-slot]');
    expect(css).not.toContain('[data-protection-tab="guards"] > [data-agent-kernel-slot]');
    expect(css).toContain('[data-protection-tab="agents"] > [data-section]:not([data-section="agents"]){display:none}');
  });
});

/**
 * Community's Protection opened on Agent screening while Rules and settings
 * said "Nobody is told": the rules report arrives after the first render, so
 * a choice made at mount never saw it.
 *
 * FAILS ON REVERT: without it the part that needs the reader stays behind a
 * card they did not pick, however soon its report lands.
 */
describe("followNeeding opens the part that needs the reader once it is known", () => {
  const community = sectionsFor("community");
  it("moves to the part that needs the reader while they have not picked one", () => {
    expect(followNeeding(false, "agents", community, "rules")).toBe("rules");
  });
  it("keeps the part the reader picked", () => {
    expect(followNeeding(true, "agents", community, "rules")).toBe("agents");
  });
  it("stays when nothing needs the reader, or the part is not on this plan", () => {
    expect(followNeeding(false, "agents", community, undefined)).toBe("agents");
    expect(followNeeding(false, "agents", community, "guards")).toBe("agents");
  });
});
