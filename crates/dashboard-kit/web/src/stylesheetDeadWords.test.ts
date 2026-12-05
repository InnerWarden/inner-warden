import { describe, expect, it } from "vitest";

/**
 * The stylesheet, read as text from disk: the test runner hands a CSS import
 * back empty. The module name is a variable so the web tsconfig, which
 * carries no Node types, does not need them (as in `community/boundary.test.ts`).
 */
const NODE_FS = "node:fs";
const { readFileSync } = (await import(/* @vite-ignore */ NODE_FS)) as { readFileSync: (path: URL, encoding: "utf8") => string };
const STYLESHEET = readFileSync(new URL("./index.css", import.meta.url), "utf8");

// The sources, read through Vite like `stylesheetSentinel.test.ts`. A CSS file
// comes back empty here, which costs nothing: no stylesheet holds a class list.
const SOURCES = import.meta.glob(["./**/*.{ts,tsx,css,html}", "!./**/node_modules/**", "!./stylesheetDeadWords.test.ts"], {
  query: "?raw",
  eager: true,
  import: "default",
}) as Record<string, string>;

/** The words `index.css` keeps out of the stylesheet with `@source not inline(...)`. */
function excludedWords(css: string): string[] {
  return [...css.matchAll(/@source\s+not\s+inline\(\s*"([^"]*)"\s*\)/g)].flatMap((match) => match[1].split(/\s+/)).filter(Boolean);
}

/** A token shaped like a utility with a value or a variant: `px-3`, `sm:grid`, `min-w-0`. */
function utilityShaped(token: string): boolean {
  return /^[!-]?[a-z@[][a-z0-9@[\]()\-:/.%_#,>=&*~!]*$/.test(token) && /[a-z0-9\]][-:][a-z0-9[(!-]/.test(token);
}

/**
 * The lines of `text` where an excluded word stands as a class: any word of
 * a class attribute's own string, or a token beside a utility-shaped one in
 * the same string. Prose, comments and
 * names are not: `walk.table`, `.filter(`, a `transform:` style key, "Show as
 * a table".
 */
function classListsNaming(text: string, words: readonly string[]): string[] {
  const found: string[] = [];
  text.split("\n").forEach((line, index) => {
    // A comment draws nothing, and its prose pairs words with hyphenated ones.
    if (/^\s*(?:@source\b|\*|\/\/|\/\*)/.test(line)) return;
    for (const word of words) {
      for (const match of line.matchAll(new RegExp(`(^|[\\s"'\`])${word}(?=$|[\\s"'\`])`, "g"))) {
        const start = (match.index ?? 0) + match[1].length;
        const before = line.slice(0, start);
        const after = line.slice(start + word.length);
        const previous = /\s$/.test(before) ? (before.trimEnd().split(/[\s"'`]/).pop() ?? "") : "";
        const next = /^\s/.test(after) ? (after.trimStart().split(/[\s"'`]/)[0] ?? "") : "";
        // Inside a class attribute's own string, every word is a class.
        const opener = before.slice(0, Math.max(before.lastIndexOf('"'), before.lastIndexOf("'"), before.lastIndexOf("`")));
        const attribute = /\bclass(?:Name)?=\{?$/.test(opener);
        if (attribute || utilityShaped(previous) || utilityShaped(next)) found.push(`${index + 1}: ${line.trim()}`);
      }
    }
  });
  return found;
}

const WORDS = excludedWords(STYLESHEET);

describe("the English words the stylesheet leaves out", () => {
  it("are listed in index.css, and the composing bundle's own classes are not among them", () => {
    expect(WORDS.length).toBeGreaterThan(0);
    // The paid bundle lets its sensor cards fill a row with a utility that is
    // one bare English word, so that word must keep its rule.
    expect(WORDS).not.toContain(["g", "row"].join(""));
  });

  /**
   * FAILS ON REVERT: an excluded word in a class list draws nothing, silently.
   * Put one of the words in a class list on any screen and this names the line.
   */
  it("are never used as a class by any source", () => {
    expect(Object.keys(SOURCES).length).toBeGreaterThan(50);
    const naming = Object.entries(SOURCES).flatMap(([path, text]) => classListsNaming(text, WORDS).map((line) => `${path}:${line}`));
    expect(naming).toEqual([]);
  });

  it("tells a class list from prose and from names", () => {
    const words = ["transition", "table", "filter", "ring", "transform"];
    expect(classListsNaming('<p className="transition">', words)).toHaveLength(1);
    expect(classListsNaming('const STEP = "rounded-xl transition px-3";', words)).toHaveLength(1);
    expect(classListsNaming("<p className={`${STEP} transition`}>", words)).toHaveLength(1);
    expect(classListsNaming('const LIST = "min-w-0 ring";', words)).toHaveLength(1);
    expect(classListsNaming('<summary>Show as a table</summary>', words)).toEqual([]);
    expect(classListsNaming('<button aria-label={`Remove the ${what} filter`} className="rounded-full">', words)).toEqual([]);
    expect(classListsNaming('"three is a value this filter accepts: it compares"', words)).toEqual([]);
    expect(classListsNaming("const next = walk.table.filter((_, at) => at !== index);", words)).toEqual([]);
    expect(classListsNaming('style={{ transform: "translate(-50%, -50%)" }}', words)).toEqual([]);
    expect(classListsNaming("// The posture ring counts what the host sent.", words)).toEqual([]);
    expect(classListsNaming(" * the telemetry-only filter says 1 where two rows say it.", words)).toEqual([]);
    expect(classListsNaming('@source not inline("transition table");', words)).toEqual([]);
  });
});
