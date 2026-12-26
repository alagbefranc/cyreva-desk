/**
 * The client's source, read as text: the ways a page turns text into markup,
 * script or a link must not appear in it at all. With the page's
 * Content-Security-Policy (Trusted Types, no inline script) this is the
 * second of two independent barriers.
 */
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const here = dirname(fileURLToPath(import.meta.url));
const clientDir = join(here, "..", "src", "client");
const publicDir = join(here, "..", "public");

function sources(dir: string): { file: string; text: string }[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? sources(join(dir, e.name)) : e.name.endsWith(".ts") ? [{ file: join(dir, e.name), text: readFileSync(join(dir, e.name), "utf8") }] : [],
  );
}
/** Comments say what the code does not do; only the code is scanned. */
const code = (text: string) => text.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");

const FORBIDDEN: [string, RegExp][] = [
  ["innerHTML", /innerHTML/],
  ["outerHTML", /outerHTML/],
  ["insertAdjacentHTML", /insertAdjacent(HTML|Element|Text)/],
  ["document.write", /document\s*\.\s*write/],
  ["eval", /\beval\s*\(/],
  ["new Function", /new\s+Function\b|\bFunction\s*\(/],
  ["DOMParser", /DOMParser|createContextualFragment|parseFromString|setHTML(Unsafe)?\b/],
  ["srcdoc", /srcdoc/i],
  ["an assigned href, src or action", /\.\s*(href|src|action|formAction)\s*=[^=]/],
  ["location.assign / replace / open", /location\s*\.\s*(assign|replace)\s*\(|window\s*\.\s*open\s*\(|\bopen\s*\(\s*["'`]/],
  ["a string given to a timer", /set(Timeout|Interval)\s*\(\s*["'`]/],
  ["a style attribute", /\.style\b|cssText/],
  ["storage or cookies", /localStorage|sessionStorage|indexedDB|document\s*\.\s*cookie/],
  ["an event handler attribute", /\.on[a-z]+\s*=[^=]/],
];

describe("the client's source", () => {
  const files = sources(clientDir);

  it("is all there", () => {
    expect(files.length).toBeGreaterThanOrEqual(15);
    expect(files.some((f) => f.file.endsWith("dom.ts"))).toBe(true);
  });

  it.each(FORBIDDEN)("never uses %s", (_name, pattern) => {
    for (const f of files) expect(code(f.text), f.file).not.toMatch(pattern);
  });

  it("the scan itself catches what it is for", () => {
    const bad = ['el.innerHTML = x', 'a.href = url', 'eval("1")', 'new Function("x")', 'el.style.color = "red"', "sessionStorage.setItem(k, v)", 'el.onclick = f', 'setTimeout("x()", 1)'];
    for (const line of bad) expect(FORBIDDEN.some(([, p]) => p.test(line)), line).toBe(true);
    const fine = ['if (a.href === b) x()', 'h("button", { onClick: go })', "el.textContent = text", "location.hash = routeHash(route)"];
    for (const line of fine) expect(FORBIDDEN.some(([, p]) => p.test(line)), line).toBe(false);
  });

  it("sets attributes only by a name written out in the code", () => {
    for (const f of files) {
      const calls = [...code(f.text).matchAll(/setAttribute(NS)?\s*\(\s*([^,)]*)/g)];
      for (const c of calls) {
        expect(c[1], f.file).toBeUndefined();
        expect(c[2], f.file).toMatch(/^"[a-z-]+"$/);
        expect(c[2], f.file).not.toMatch(/^"(on|href|src|style|srcdoc|action|formaction)/);
      }
    }
  });

  it("makes elements in dom.ts only, and never a link, a frame, a script or an image", () => {
    for (const f of files) {
      const made = [...code(f.text).matchAll(/createElement(NS)?\s*\(\s*([^)]*)\)/g)];
      if (!f.file.endsWith("dom.ts")) expect(made, f.file).toHaveLength(0);
    }
    const dom = code(files.find((f) => f.file.endsWith("dom.ts"))!.text);
    const tags = /type Tag =([\s\S]*?);/.exec(dom)![1]!;
    const list = [...tags.matchAll(/"([a-z0-9]+)"/g)].map((m) => m[1]);
    expect(list.length).toBeGreaterThan(20);
    for (const banned of ["a", "script", "iframe", "img", "object", "embed", "link", "style", "base", "meta", "svg", "area", "frame", "audio", "video", "source"]) {
      expect(list, banned).not.toContain(banned);
    }
  });

  it("keeps the token in one module variable in api.ts", () => {
    for (const f of files) {
      if (f.file.endsWith("api.ts")) continue;
      expect(code(f.text), f.file).not.toMatch(/Bearer|authorization/i);
    }
  });
});

describe("the static page", () => {
  const html = readFileSync(join(publicDir, "index.html"), "utf8");
  const css = readFileSync(join(publicDir, "app.css"), "utf8");

  it("has no inline script, style or event handler, and loads nothing from elsewhere", () => {
    expect(html).not.toMatch(/<script(?![^>]*\bsrc=)[^>]*>/i);
    expect(html).not.toMatch(/<style|\sstyle=|\son[a-z]+=/i);
    expect(html).not.toMatch(/https?:\/\/|\/\/[a-z]/i);
    expect(css).not.toMatch(/url\(|@import|https?:|expression\(/i);
    expect(html).toMatch(/<html lang="en-CA">/);
  });

  it("has a token field that a plain form submit cannot put in a URL", () => {
    const form = /<form[^>]*>/i.exec(html)![0];
    expect(form).toMatch(/method="post"/);
    const input = /<input[^>]*type="password"[^>]*>/i.exec(html)![0];
    expect(input).not.toMatch(/\sname=/);
    expect(input).toMatch(/autocomplete="off"/);
  });
});
