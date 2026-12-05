import assert from "node:assert/strict";
import test from "node:test";
import {
  bundleBytes,
  bundleMeasures,
  FIRST_SCREEN_LIMITS,
  FIRST_SCREEN_MAX_CSS_BYTES,
  FIRST_SCREEN_MAX_JS_BYTES,
  firstScreenFiles,
  namedFiles,
  overAllBudgets,
  overBudget,
  readMeasures,
  staticImports,
  TOTAL_MAX_CSS_BYTES,
  TOTAL_MAX_JS_BYTES,
} from "./bundle-budget.mjs";

test("the committed bundle fits its first-screen and its total ceilings", async () => {
  const measures = await readMeasures();
  assert.ok(measures.firstScreen.js > 0, "the first screen has a script, so the gate measured something");
  assert.ok(measures.firstScreen.css > 0, "the first screen has a stylesheet, so the gate measured something");
  assert.ok(measures.total.js > measures.firstScreen.js, "the screens after the first are their own files");
  assert.deepEqual(overAllBudgets(measures), []);
});

test("the first screen holds the tighter ceiling, and the total its own", () => {
  assert.equal(FIRST_SCREEN_MAX_JS_BYTES, 610_400);
  assert.equal(FIRST_SCREEN_MAX_CSS_BYTES, 56_000);
  assert.equal(TOTAL_MAX_JS_BYTES, 680_000);
  assert.equal(TOTAL_MAX_CSS_BYTES, 60_000);
});

// A small bundle in the shape Vite writes: the entry, a screen it loads later
// with `import()` (named again in the preload list), and a chunk the entry
// imports statically.
const entry = 'import{a as r}from"./shared-B.js";const __vite__mapDeps=(i,m=__vite__mapDeps,d=(m.f||(m.f=["./Later-C.js","./later-D.css"])))=>i.map(i=>d[i]);const L=()=>import("./Later-C.js");r(L);';
const shared = "export const a=1;";
const later = 'import{a as e}from"./shared-B.js";export const later=e;';
const indexHtml = '<script type="module" crossorigin src="./assets/index-A.js"></script>\n<link rel="stylesheet" crossorigin href="./assets/index-A.css">';
const sources = { "assets/index-A.js": entry, "assets/shared-B.js": shared, "assets/Later-C.js": later };
const sourceOf = (path) => sources[path];
const manifestOf = (sizes) => ({
  assets: Object.entries(sizes).map(([path, size]) => ({ path, size })),
});
const fitting = manifestOf({
  "assets/Later-C.js": 300,
  "assets/index-A.css": 40,
  "assets/index-A.js": 500,
  "assets/later-D.css": 7,
  "assets/shared-B.js": 20,
  "index.html": 9,
});

test("reads a static import, never an import() or a preload entry", () => {
  assert.deepEqual(staticImports(entry, "assets/index-A.js"), ["assets/shared-B.js"]);
  assert.deepEqual(staticImports('import"./side-E.js";export{x as y}from"./re-F.js";', "assets/z.js"), ["assets/re-F.js", "assets/side-E.js"]);
  assert.deepEqual(staticImports('const m=()=>import("./Later-C.js");', "assets/z.js"), []);
  assert.deepEqual(namedFiles(entry, "assets/index-A.js"), ["assets/Later-C.js", "assets/later-D.css", "assets/shared-B.js"]);
});

test("the first screen is index.html's files and their static imports, not the later screens", () => {
  assert.deepEqual([...firstScreenFiles(fitting, indexHtml, sourceOf)].sort(), ["assets/index-A.css", "assets/index-A.js", "assets/shared-B.js"]);
  assert.deepEqual(bundleMeasures(fitting, indexHtml, sourceOf), { firstScreen: { js: 520, css: 40 }, total: { js: 820, css: 47 } });
});

/** FAILS ON REVERT: count the later screen in the first screen, or drop the first-screen ceiling, and this passes a bundle it must refuse. */
test("a first screen over its ceiling fails, even when the total fits", () => {
  const heavy = manifestOf({
    "assets/Later-C.js": 1,
    "assets/index-A.css": 40,
    "assets/index-A.js": FIRST_SCREEN_MAX_JS_BYTES,
    "assets/later-D.css": 7,
    "assets/shared-B.js": 1,
    "index.html": 9,
  });
  const measures = bundleMeasures(heavy, indexHtml, sourceOf);
  assert.ok(measures.total.js <= TOTAL_MAX_JS_BYTES);
  assert.deepEqual(overAllBudgets(measures), [`first-screen JS is ${FIRST_SCREEN_MAX_JS_BYTES + 1} bytes, over the ${FIRST_SCREEN_MAX_JS_BYTES} byte ceiling`]);
});

test("a total over its ceiling fails, even when the first screen fits", () => {
  const sprawling = manifestOf({
    "assets/Later-C.js": TOTAL_MAX_JS_BYTES,
    "assets/index-A.css": 40,
    "assets/index-A.js": 500,
    "assets/later-D.css": 7,
    "assets/shared-B.js": 20,
    "index.html": 9,
  });
  assert.deepEqual(overAllBudgets(bundleMeasures(sprawling, indexHtml, sourceOf)), [`total JS is ${TOTAL_MAX_JS_BYTES + 520} bytes, over the ${TOTAL_MAX_JS_BYTES} byte ceiling`]);
});

test("a script no file reaches is refused, so the first screen is never measured short", () => {
  const stray = manifestOf({ "assets/index-A.css": 40, "assets/index-A.js": 500, "assets/Later-C.js": 300, "assets/later-D.css": 7, "assets/shared-B.js": 20, "assets/stray-G.js": 5 });
  assert.throws(() => firstScreenFiles(stray, indexHtml, sourceOf), /no file of the bundle reaches assets\/stray-G\.js/);
});

test("over a ceiling says which measure and by how much", () => {
  assert.deepEqual(overBudget({ js: 11, css: 3 }, { js: 10, css: 3 }, "first-screen"), ["first-screen JS is 11 bytes, over the 10 byte ceiling"]);
  assert.deepEqual(overBudget({ js: 10, css: 4 }, FIRST_SCREEN_LIMITS, "total").length, 0);
});

test("sums the JS and the CSS a manifest lists, and refuses an asset with no size", () => {
  assert.deepEqual(bundleBytes({ assets: [{ path: "assets/a.js", size: 3 }, { path: "assets/b.js", size: 4 }, { path: "assets/c.css", size: 5 }, { path: "index.html", size: 9 }] }), { js: 7, css: 5 });
  assert.throws(() => bundleBytes({ assets: [{ path: "assets/a.js" }] }));
});
