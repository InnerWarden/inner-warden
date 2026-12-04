import { useEffect, useRef, useState, type ReactNode } from "react";
import { TechnicalDetailToggle, useTechnicalDetail } from "./TechnicalDetail";
import logo from "../assets/logo.svg";
import { TITLE_SM } from "./classes";
import { useOffersPro } from "../plan-of";
import { openInDashboard, proHref } from "./ProOnly";

/**
 * Where the tour's button goes: the header's own slot, inside the small-screen
 * menu with the technical switch. `TourLauncher` looks for it first.
 */
export const HEADER_TOUR_SLOT = "data-tour-slot";

export type HeaderNavigationItem<Route extends string> = {
  route: Route;
  label: string;
};

/**
 * Whether a key press closes the small-screen menu: Escape, the way every
 * menu that floats over a page closes.
 */
/**
 * The release a reader names ("0.16.66"), without the build it came from
 * ("+g267f0bd5..."): the build is evidence, one switch away.
 */
export function shortVersion(version: string): string {
  return version.split("+")[0];
}

export function closesMenu(key: string): boolean {
  return key === "Escape";
}

/**
 * PURE. Where a one-row nav scrolls to so its open tab is in full view: left
 * as it is when the tab already is, else just far enough. `tabLeft` is the
 * tab's offset from the row's start. `edge` keeps the tab that far inside
 * each edge, clear of the fade (`navFade`); the browser clamps a scroll past
 * the row's end, where no fade is drawn.
 */
export function navScrollLeft(scrollLeft: number, rowWidth: number, tabLeft: number, tabWidth: number, edge = 0): number {
  if (tabLeft - edge < scrollLeft) return Math.max(0, tabLeft - edge);
  if (tabLeft + tabWidth + edge > scrollLeft + rowWidth) return tabLeft + tabWidth + edge - rowWidth;
  return scrollLeft;
}

/** The width of the nav's edge fade, in pixels: the 2rem of `navFade`. */
const NAV_FADE_PX = 32;

/**
 * PURE. The fade at an edge of a one-row nav that says more tabs sit past
 * that edge, as a CSS mask; `undefined` when the row shows every tab (a wide
 * screen, where the nav wraps and never scrolls). A one-pixel slack absorbs
 * the rounding of fractional widths.
 */
export function navFade(scrollLeft: number, rowWidth: number, contentWidth: number): string | undefined {
  const before = scrollLeft > 1;
  const after = scrollLeft + rowWidth < contentWidth - 1;
  if (before && after) return "linear-gradient(to right, transparent, #000 2rem, #000 calc(100% - 2rem), transparent)";
  if (after) return "linear-gradient(to right, #000 calc(100% - 2rem), transparent)";
  if (before) return "linear-gradient(to right, transparent, #000 2rem)";
  return undefined;
}

export function Header<Route extends string>({
  editionLabel,
  version,
  navigation,
  activeRoute,
  homeRoute,
  onNavigate,
  status,
  account,
  navLayout = "wrap",
  technicalLabel,
  offersSetup = false,
}: {
  /**
   * "wrap" (the default): below the small breakpoint the tabs keep ONE row
   * that scrolls sideways inside itself (the page never does), the open tab
   * scrolled into view; six tabs wrapped onto two rows at 320 px and pushed
   * the page down. From the small breakpoint up they wrap as before. "fit":
   * below it they share ONE row in equal
   * columns with smaller type, for a shell with few, short tabs (Community's
   * five), so a phone does not lose a row to one orphan tab. From the small
   * breakpoint up, "fit" also spends a little less space between the tabs and
   * the header's parts, so five tabs and a status keep one row at a desk.
   */
  navLayout?: "wrap" | "fit";
  /**
   * The words drawn beside the technical switch, for a shell whose one header
   * row is full. Absent: "Show technical detail". The switch's accessible name
   * is "Show technical detail" either way.
   */
  technicalLabel?: string;
  /**
   * Whether this shell has the Setup page (`?view=setup`, a contributed
   * screen). Absent, no Setup & help link is drawn: on a shell without the
   * page it would land on the Overview and say nothing.
   */
  offersSetup?: boolean;
  editionLabel: string;
  version?: string;
  navigation: HeaderNavigationItem<Route>[];
  activeRoute: Route;
  homeRoute: Route;
  onNavigate: (route: Route) => void;
  status: ReactNode;
  /**
   * Who is signed in ("Signed in as alice"), said inside the small-screen
   * menu. Below 400 px the status badge keeps only its check, so the menu is
   * where a phone reader sees the name a change is recorded under.
   */
  account?: string;
}) {
  // Below the small breakpoint the switch and the tour sit behind one
  // button, so the header is one row over the nav instead of three: at 320
  // px it took 175 of 640 px before the page began.
  const [menuOpen, setMenuOpen] = useState(false);
  const offersPro = useOffersPro();
  const [technical] = useTechnicalDetail();
  const menuButton = useRef<HTMLButtonElement>(null);
  const menuPanel = useRef<HTMLDivElement>(null);
  const navRow = useRef<HTMLElement>(null);
  const [navMask, setNavMask] = useState<string | undefined>(undefined);

  // The one-row nav scrolls inside itself on a phone: the open tab is brought
  // into view by moving the row, never the page. A scrolled row hides tabs
  // past its edges, so the edge that hides some fades out; without it a
  // phone shows two tabs and no hint of the rest. The fade is inline, so the
  // shared stylesheet carries no class for it. Both run again when the row
  // changes size: a stylesheet or a font that lands after the first render
  // is what makes the row scroll at all.
  useEffect(() => {
    const row = navRow.current;
    if (!row) return;
    const measure = () => setNavMask(navFade(row.scrollLeft, row.clientWidth, row.scrollWidth));
    const reveal = () => {
      const open = row.querySelector<HTMLElement>('[aria-current="page"]');
      if (open) row.scrollLeft = navScrollLeft(row.scrollLeft, row.clientWidth, open.offsetLeft - row.offsetLeft, open.offsetWidth, NAV_FADE_PX);
      measure();
    };
    reveal();
    const observer = typeof ResizeObserver === "undefined" ? undefined : new ResizeObserver(reveal);
    observer?.observe(row);
    row.addEventListener("scroll", measure, { passive: true });
    window.addEventListener("resize", reveal);
    return () => {
      observer?.disconnect();
      row.removeEventListener("scroll", measure);
      window.removeEventListener("resize", reveal);
    };
  }, [activeRoute, navigation.length]);

  // The menu floats over the page, so it closes the ways a floating menu
  // does: Escape (focus back on its button), a press anywhere outside it,
  // and going to another screen.
  useEffect(() => {
    if (!menuOpen) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (!closesMenu(event.key)) return;
      setMenuOpen(false);
      menuButton.current?.focus();
    };
    const onPointerDown = (event: PointerEvent) => {
      const target = event.target as Node | null;
      if (target !== null && (menuPanel.current?.contains(target) || menuButton.current?.contains(target))) return;
      setMenuOpen(false);
    };
    document.addEventListener("keydown", onKeyDown);
    document.addEventListener("pointerdown", onPointerDown);
    return () => {
      document.removeEventListener("keydown", onKeyDown);
      document.removeEventListener("pointerdown", onPointerDown);
    };
  }, [menuOpen]);

  const navigate = (route: Route) => {
    setMenuOpen(false);
    onNavigate(route);
  };

  const navButton = (item: HeaderNavigationItem<Route>) => (
    <button
      key={item.route}
      type="button"
      // The route, not only its label: this nav is the one place that
      // knows which screens this shell really offers, and the product
      // tour reads it back from here so it cannot walk an operator to
      // a tab that does not exist (see `stepsForShell`).
      data-route={item.route}
      onClick={() => navigate(item.route)}
      aria-current={activeRoute === item.route ? "page" : undefined}
      aria-pressed={activeRoute === item.route}
      className={`rounded-lg ${navLayout === "fit" ? "min-w-0 px-1 py-2 text-xs sm:px-2 sm:text-sm" : "shrink-0 whitespace-nowrap px-3 py-2 text-sm"} font-semibold transition-colors ${
        activeRoute === item.route
          ? "bg-slate-900 text-white"
          : "text-slate-600 hover:bg-slate-100 hover:text-slate-950"
      }`}
    >
      {item.label}
    </button>
  );

  return (
    <header className="relative border-b border-slate-200 bg-white">
      {/* With the Linux runner's fonts (DejaVu Sans) Community's one row at
          1440 was 25 px short beside "Partly connected" and 50 px short beside
          "Open to the network". "fit" gives back 36 px from the gaps and the
          tabs' padding, and Community's shorter switch words 35 more. */}
      <div className={`mx-auto flex max-w-6xl flex-wrap items-center gap-x-3 gap-y-2 px-4 py-2 ${navLayout === "fit" ? "sm:gap-x-4" : "sm:gap-x-5"} sm:gap-y-3 sm:px-6 sm:py-3 lg:px-8`}>
        <button
          type="button"
          onClick={() => navigate(homeRoute)}
          aria-label="Go to overview"
          title="Go to dashboard home"
          className="flex min-w-0 items-center gap-3 rounded-lg text-left transition-opacity hover:opacity-80 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 focus-visible:ring-offset-2"
        >
          <img src={logo} alt="InnerWarden" className="h-7 w-auto sm:h-9" />
          <div className="flex min-w-0 items-baseline gap-2 border-l border-slate-200 pl-3 leading-tight">
            <span className={TITLE_SM}>{editionLabel}</span>
            {/* Below 400 px the version costs the header a row; it is one
                click away in the product's own status. */}
            {version ? <span className="hidden text-[11px] font-medium text-slate-500 min-[400px]:inline" title={`v${version}`}>v{technical ? version : shortVersion(version)}</span> : null}
          </div>
        </button>

        {/* A Community host's one standing offer: beside its plan's name, the
            page that says what Pro adds to these screens. Below 400 px it
            would cost the header a row; there each "Pro" line links to it. Only
            on a Linux host, where Pro installs (`offersPro`). */}
        {offersPro ? (
          <a
            href={proHref()}
            onClick={openInDashboard}
            data-get-pro=""
            className="hidden items-center rounded-full border border-violet-200 bg-violet-50 px-2.5 py-1 text-xs font-semibold text-violet-800 hover:border-violet-300 hover:bg-violet-100 min-[400px]:inline-flex"
          >
            Get Pro
          </a>
        ) : null}

        {navigation.length > 0 && navLayout === "wrap" ? (
          // Below the small breakpoint: one row, the tabs scrolling inside it
          // and Setup & help at its end, always in sight (it used to sit
          // behind the menu button on a phone).
          <div data-nav-row="" className="order-3 flex w-full min-w-0 items-center gap-2 border-t border-slate-100 pt-2 sm:order-none sm:w-auto sm:border-0 sm:pt-0">
            <nav
              ref={navRow}
              className="flex min-w-0 flex-1 flex-nowrap gap-1 overflow-x-auto [scrollbar-width:none] sm:flex-wrap sm:overflow-visible [&::-webkit-scrollbar]:hidden"
              aria-label="Dashboard views"
              data-tour="nav"
              style={navMask ? { maskImage: navMask, WebkitMaskImage: navMask } : undefined}
            >
              {navigation.map((item) => navButton(item))}
            </nav>
            {offersSetup ? (
              <a href="?view=setup" onClick={openInDashboard} data-header-setup-row="" className="shrink-0 rounded-lg border border-slate-200 px-2 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-100 hover:text-slate-950 sm:hidden">
                Setup &amp; help
              </a>
            ) : null}
          </div>
        ) : null}
        {navigation.length > 0 && navLayout === "fit" ? (
          <nav
            className="order-3 grid w-full auto-cols-fr grid-flow-col gap-1 sm:gap-0.5 border-t border-slate-100 pt-2 sm:order-none sm:flex sm:w-auto sm:flex-wrap sm:border-0 sm:pt-0"
            aria-label="Dashboard views"
            data-tour="nav"
          >
            {navigation.map((item) => navButton(item))}
          </nav>
        ) : null}

        {/* The switch lives here, next to the status, because that is where
          * someone looks when they want to know more about what they are being
          * told. Off by default: the plain answer is the one a buyer needs, and
          * the evidence is for whoever asks for it.
          *
          * `min-w-0`, so a long status (a 64-character name) wraps inside the
          * header instead of pushing it past the edge. */}
        <div className={`ml-auto flex min-w-0 items-center gap-2 text-xs ${navLayout === "fit" ? "" : "sm:gap-3"}`}>
          <button
            ref={menuButton}
            type="button"
            className="rounded-lg border border-slate-300 bg-white px-2 py-1 text-sm leading-4 text-slate-700 shadow-sm hover:bg-slate-100 sm:hidden"
            aria-label="Menu"
            aria-expanded={menuOpen}
            aria-controls="header-menu"
            onClick={() => setMenuOpen((open) => !open)}
          >
            <span aria-hidden="true">☰</span>
          </button>
          <div
            ref={menuPanel}
            id="header-menu"
            {...{ [HEADER_TOUR_SLOT]: "" }}
            className={`${menuOpen ? "absolute right-4 top-full z-40 mt-1 flex max-w-[calc(100vw-2rem)] flex-col items-start gap-3 rounded-xl border border-slate-200 bg-white p-3 shadow-lg" : "hidden"} sm:static sm:z-auto sm:mt-0 sm:flex sm:max-w-none sm:flex-row sm:items-center ${navLayout === "fit" ? "sm:gap-2" : "sm:gap-3"} sm:rounded-none sm:border-0 sm:bg-transparent sm:p-0 sm:shadow-none`}
          >
            {account === undefined ? null : (
              <p data-header-account className="text-xs font-medium text-slate-700 [overflow-wrap:anywhere] min-[400px]:hidden">{account}</p>
            )}
            {/* What to do next and where to get help, one click from any
                screen (`?view=setup`, a contributed screen with no tab). */}
            {offersSetup ? (
              <a href="?view=setup" onClick={openInDashboard} data-header-setup="" className={`text-xs font-semibold text-slate-600 hover:text-slate-950 ${navLayout === "wrap" && navigation.length > 0 ? "hidden sm:inline" : ""}`}>
                Setup &amp; help
              </a>
            ) : null}
            <TechnicalDetailToggle label={technicalLabel} />
          </div>
          {/* Who is signed in opens their account: password, codes, sessions. */}
          {account === undefined ? status : (
            <a href="?view=account" onClick={openInDashboard} data-header-account-link="" title="Your account: password, codes and sessions" className="rounded-full hover:opacity-80">
              {status}
            </a>
          )}
        </div>
      </div>
    </header>
  );
}
