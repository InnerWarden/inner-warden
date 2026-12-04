import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it } from "vitest";

import type { AgentLayerReport, DashboardBootstrap, DashboardPosture, LocalModelReport, ProtectionLayer } from "../api/v1";
import { LastStepPanel } from "../components/LastStepPanel";
import { SECTION_COPY, openingSection, sectionStyle, sectionsFor } from "../components/ProtectionSections";
import { setTechnicalDetail } from "../components/TechnicalDetail";
import { setHostOsOf, setPlanOf } from "../plan-of";
import { plainScope, Posture, withCode } from "./Posture";

afterEach(() => {
  setTechnicalDetail(false);
  setPlanOf("pro");
  setHostOsOf("other");
});

const bootstrap = {
  schema_version: "innerwarden.dashboard.v1",
  generated_at: "2026-07-18T12:00:01Z",
  edition: "enterprise",
  product_version: "0.16.4",
  community_contract: { id: "CJC-090", version: "CJC-090-v1", canonicalization: "RAW-UTF8-BYTES-SHA256", digest: `sha256:${"d".repeat(64)}` },
  assurance_matrix: null,
  capabilities: [],
  privacy: { storage: [], redactions: [], egress: [] },
} as unknown as DashboardBootstrap;

const SCREENING = {
  state: "screening",
  reason: "agent_layer_screening",
  display_name: "Command and prompt screening, and MCP tool calls",
  evidence_basis: "Counted from the guardrail's own decision record on this host.",
  evidence_source: "/var/lib/innerwarden/guard/graph.json",
  sessions: [],
  measured: [{ id: "commands_screened", label: "Commands screened", value: "7", covers: "the record" }],
  not_measured: [],
  summary: "The guardrail screened 7 commands on this host.",
} as unknown as AgentLayerReport;

const MODEL = {
  state: "loaded",
  display_name: "Local Warden Model",
  provider: "local_classifier",
  model_id: "warden-student-v3",
  roles: ["decides what to do about an incident"],
  measured: [{ id: "ai_decision_count", label: "Decisions returned", value: "4", covers: "today" }],
  not_measured: [],
  summary: "The Local Warden Model is loaded and decides on this host.",
} as unknown as LocalModelReport;

const posture = (over: Partial<DashboardPosture> = {}): DashboardPosture => ({ schema_version: "innerwarden.dashboard.v1", generated_at: "2026-07-18T12:00:01Z", layers: [], gaps: [], ...over }) as DashboardPosture;
const render = (value: DashboardPosture) => renderToStaticMarkup(<Posture bootstrap={bootstrap} posture={value} current evaluatedAt="2026-07-18T12:00:01Z" />);
const count = (html: string, text: string) => html.split(text).length - 1;

describe("one name for one thing", () => {
  /** FAILS ON REVERT: the part said "Host guards" over a verdict counting "host controls". */
  it("calls the part what the verdict, the Overview and the Pro line call it", () => {
    expect(SECTION_COPY.guards.label).toBe("Host controls");
  });

  /** FAILS ON REVERT: the kernel's group number sat in the plain view, under every scoped control. */
  it("keeps the kernel's group number out of the plain view", () => {
    expect(plainScope("agent workload `challenge-agent.service` (cgroup 13775145)")).toBe("agent workload `challenge-agent.service`");
    expect(plainScope("this host")).toBe("this host");
  });
});

describe("a part is never a bare heading", () => {
  /**
   * FAILS ON REVERT: without the rule an empty or failed part shows its
   * heading and nothing under it.
   */
  it("shows the empty line on a part with nothing drawn in it, and only there", () => {
    const css = sectionStyle();
    expect(css).toContain("[data-part-empty]{display:none}");
    for (const tab of sectionsFor("pro")) {
      expect(css).toContain(`[data-protection-tab="${tab}"]:not(:has(> [data-section="${tab}"]:not(:empty):not([data-pro-line])`);
    }
    // A Pro layer's slot fills its own part.
    expect(css).toContain('[data-protection-tab="sensors"]:not(:has(> [data-section="sensors"]:not(:empty):not([data-pro-line]), > [data-sensors-slot]:not(:empty))) > [data-part-empty]{display:block}');
  });

  it("draws the line on every Protection screen, for the rule to show", () => {
    expect(render(posture())).toContain("data-part-empty");
  });

  it("says the Rules part is being read, never nothing", () => {
    const html = render(posture());
    expect(html).toContain('data-protection-more-state="reading"');
  });
});

describe("the part that needs the reader opens first", () => {
  it("opens the part the address names, else the first that needs the reader, else the first", () => {
    const pro = sectionsFor("pro");
    expect(openingSection(pro, "sensors", "rules")).toBe("sensors");
    expect(openingSection(pro, null, "rules")).toBe("rules");
    expect(openingSection(pro, null, undefined)).toBe("guards");
    expect(openingSection(sectionsFor("community"), null, "guards")).toBe("agents");
  });
});

describe("the agent band says what it is once", () => {
  /** FAILS ON REVERT: each card carried the same line, twice under the part's heading. */
  it("says it is in the agent, not a host control, once over both cards", () => {
    const html = render(posture({ agent_layer: SCREENING, local_model: MODEL }));
    expect(count(html, "In the agent, not a host control")).toBe(1);
    expect(html).toContain(SCREENING.display_name);
    expect(html).toContain(MODEL.display_name);
  });
});

describe("one Pro line per Community part", () => {
  /** FAILS ON REVERT: the host controls' line showed on Rules too, beside that part's own. */
  it("puts the host controls' line on the agents part only", () => {
    setPlanOf("community");
    setHostOsOf("linux");
    const html = render(posture({ agent_layer: SCREENING }));
    expect(html).toMatch(/data-pro-line="host-controls" data-section="agents"/);
    expect(html).not.toContain("its hook is bypassed");
  });
});

const watching = {
  id: "dns",
  capability_ids: ["dns_guard"],
  convergence: { configured: { state: "yes" }, loaded: { state: "yes" }, running: { state: "yes" }, enforcing: { state: "not_applicable", reason_code: "control_not_in_enforce" }, verified_effective: { state: "not_applicable" } },
  disposition_reason: "DNS Guard is watching. When you are ready for it to block, run `innerwarden-config-sign dns-guard arm`.",
  known_gaps: [],
} as unknown as ProtectionLayer;

describe("a command has one look, with Copy, and is shown once", () => {
  /** FAILS ON REVERT: the panel drew a bare dark chip with no Copy button. */
  it("draws the reader's step with its Copy button", () => {
    const html = renderToStaticMarkup(<LastStepPanel layers={[watching]} labelOf={() => "DNS Guard"} />);
    expect(html).toContain('aria-label="Copy the command innerwarden-config-sign dns-guard arm"');
    expect(html).not.toContain("bg-slate-950");
  });

  /** FAILS ON REVERT: the row printed the same command a second time under the panel. */
  it("points the row at the panel's command instead of repeating it", () => {
    const sentence = watching.disposition_reason ?? "";
    const shown = renderToStaticMarkup(<p>{withCode(sentence, "innerwarden-config-sign dns-guard arm")}</p>);
    expect(shown).not.toContain("<code");
    expect(shown).toContain('href="#last-step-title"');
    const alone = renderToStaticMarkup(<p>{withCode(sentence)}</p>);
    expect(alone).toContain("<code");
  });
});
