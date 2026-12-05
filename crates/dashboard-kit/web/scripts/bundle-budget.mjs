import { readFile } from "node:fs/promises";
import { dirname, join, posix, resolve } from "node:path";
import { fileURLToPath } from "node:url";

/**
 * The size the Community bundle may reach, checked on the files the build
 * writes (`dist/`, whose inventory `dist/bundle-manifest.json` holds to the
 * bytes). A ceiling a gate never reads is a ceiling nobody keeps: these are
 * read by `npm run test:bundle`, which CI runs, and printed by
 * `npm run bundle:check`.
 *
 * Two measures, each with its own ceilings (operator decision, 2026-12-04):
 *
 * FIRST SCREEN: what the browser downloads before it can draw the first page.
 * That is every file `dist/index.html` names (the entry script, any
 * modulepreload, the stylesheet) and every script those import statically,
 * followed through. A screen that is not the first one loads with
 * `import()` when it opens and is not counted here.
 *   FIRST_SCREEN_MAX_JS_BYTES  610,400: the ceiling the whole bundle had
 *     before the screens after the first were split out. Raised once from
 *     610,000 to the next hundred above 610,394, the bundle that names the
 *     host install by its licence.
 *   FIRST_SCREEN_MAX_CSS_BYTES  56,000: likewise the whole bundle's.
 *
 * TOTAL: every JS and CSS file in the bundle, the screens that load later
 * included.
 *   TOTAL_MAX_JS_BYTES   680,000 and
 *   TOTAL_MAX_CSS_BYTES   60,000: the totals measured when the split landed
 *     (671,755 and 55,978 bytes), rounded up to the next 10,000.
 *
 * Tailwind writes one stylesheet from every source file, and the first
 * screen links it, so today the first screen's CSS is all of the CSS: making
 * a screen load later moves its JS, never its classes. The shared stylesheet
 * a composing build pays for has its own gate (`npm run css:shared`).
 *
 * Raising a ceiling is a decision, made here on purpose with its reason in
 * the commit, never by a build that happens to be larger.
 */
export const FIRST_SCREEN_MAX_JS_BYTES = 610_400;
export const FIRST_SCREEN_MAX_CSS_BYTES = 56_000;
export const TOTAL_MAX_JS_BYTES = 680_000;
export const TOTAL_MAX_CSS_BYTES = 60_000;

export const FIRST_SCREEN_LIMITS = { js: FIRST_SCREEN_MAX_JS_BYTES, css: FIRST_SCREEN_MAX_CSS_BYTES };
export const TOTAL_LIMITS = { js: TOTAL_MAX_JS_BYTES, css: TOTAL_MAX_CSS_BYTES };

const webRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const distRoot = join(webRoot, "dist");

/** The JS and CSS bytes a manifest lists, summed by kind: the TOTAL measure. */
export function bundleBytes(manifest) {
  return bytesOf(manifest, () => true);
}

function bytesOf(manifest, counted) {
  let js = 0;
  let css = 0;
  for (const asset of manifest.assets ?? []) {
    if (typeof asset.size !== "number") throw new Error(`manifest asset without a size: ${asset.path}`);
    if (!counted(asset.path)) continue;
    if (asset.path.endsWith(".js")) js += asset.size;
    else if (asset.path.endsWith(".css")) css += asset.size;
  }
  return { js, css };
}

/** The bundle files `index.html` names, as paths from the bundle's root. */
export function entryReferences(indexHtml) {
  const references = new Set();
  for (const match of indexHtml.matchAll(/(?:src|href)="\.\/([^"?#]+)(?:[?#][^"]*)?"/g)) references.add(match[1]);
  return [...references].sort();
}

/**
 * The files a built script imports STATICALLY (`import{a}from"./x.js"`,
 * `import"./x.js"`, `export{a}from"./x.js"`), as paths from the bundle's
 * root. `import("./x.js")` is not one: no parenthesis may follow `import`.
 */
export function staticImports(code, from) {
  const found = new Set();
  const pattern = /(?:^|[;}\n])\s*(?:import|export)\s*(?:[^;"'()]*?\bfrom\s*)?"(\.\.?\/[^"]+\.js)"/g;
  for (const match of code.matchAll(pattern)) found.add(posix.join(posix.dirname(from), match[1]));
  return [...found].sort();
}

/** Every bundle file a built script names in a string, static or loaded later. */
export function namedFiles(code, from) {
  const found = new Set();
  for (const match of code.matchAll(/"(\.\.?\/[^"]+\.(?:js|css))"/g)) found.add(posix.join(posix.dirname(from), match[1]));
  return [...found].sort();
}

/**
 * The FIRST SCREEN's files: what `index.html` names and every script those
 * import statically, followed through. A script the bundle holds that no
 * file reaches, statically or later, is refused: it would mean an import this
 * reader does not understand, and the measure would come out too small.
 */
export function firstScreenFiles(manifest, indexHtml, sourceOf) {
  const listed = new Set((manifest.assets ?? []).map((asset) => asset.path));
  const first = new Set();
  const queue = [...entryReferences(indexHtml)];
  while (queue.length > 0) {
    const path = queue.shift();
    if (first.has(path)) continue;
    if (!listed.has(path)) throw new Error(`index.html or a first-screen script names ${path}, which the bundle does not hold`);
    first.add(path);
    if (path.endsWith(".js")) queue.push(...staticImports(sourceOf(path), path));
  }
  const reached = new Set(first);
  const walk = [...first].filter((path) => path.endsWith(".js"));
  while (walk.length > 0) {
    const path = walk.shift();
    for (const named of namedFiles(sourceOf(path), path)) {
      if (reached.has(named) || !listed.has(named)) continue;
      reached.add(named);
      if (named.endsWith(".js")) walk.push(named);
    }
  }
  const lost = [...listed].filter((path) => (path.endsWith(".js") || path.endsWith(".css")) && !reached.has(path));
  if (lost.length > 0) throw new Error(`no file of the bundle reaches ${lost.join(", ")}: the first-screen measure cannot place it`);
  return first;
}

/** Both measures of a built bundle: what the first screen downloads, and all of it. */
export function bundleMeasures(manifest, indexHtml, sourceOf) {
  const first = firstScreenFiles(manifest, indexHtml, sourceOf);
  return { firstScreen: bytesOf(manifest, (path) => first.has(path)), total: bundleBytes(manifest) };
}

/** What is over its ceiling, in words; empty when the bundle fits. */
export function overBudget({ js, css }, limits, label) {
  const over = [];
  if (js > limits.js) over.push(`${label} JS is ${js} bytes, over the ${limits.js} byte ceiling`);
  if (css > limits.css) over.push(`${label} CSS is ${css} bytes, over the ${limits.css} byte ceiling`);
  return over;
}

/** Every ceiling the measures break, in words; empty when the bundle fits. */
export function overAllBudgets(measures) {
  return [
    ...overBudget(measures.firstScreen, FIRST_SCREEN_LIMITS, "first-screen"),
    ...overBudget(measures.total, TOTAL_LIMITS, "total"),
  ];
}

export async function readManifest() {
  return JSON.parse(await readFile(join(distRoot, "bundle-manifest.json"), "utf8"));
}

/** Both measures of the committed `dist/`. */
export async function readMeasures() {
  const manifest = await readManifest();
  const indexHtml = await readFile(join(distRoot, manifest.entrypoint ?? "index.html"), "utf8");
  const sources = new Map();
  for (const asset of manifest.assets ?? []) {
    if (asset.path.endsWith(".js")) sources.set(asset.path, await readFile(join(distRoot, asset.path), "utf8"));
  }
  return bundleMeasures(manifest, indexHtml, (path) => {
    const code = sources.get(path);
    if (code === undefined) throw new Error(`no script ${path} in dist`);
    return code;
  });
}

/** The two measures against their ceilings, one line each. */
export function describeMeasures({ firstScreen, total }) {
  return [
    `first screen: JS ${firstScreen.js}/${FIRST_SCREEN_MAX_JS_BYTES}, CSS ${firstScreen.css}/${FIRST_SCREEN_MAX_CSS_BYTES}`,
    `total:        JS ${total.js}/${TOTAL_MAX_JS_BYTES}, CSS ${total.css}/${TOTAL_MAX_CSS_BYTES}`,
  ];
}
