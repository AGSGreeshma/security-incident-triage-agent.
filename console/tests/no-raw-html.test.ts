/**
 * A grep, as a test.
 *
 * The rule "untrusted text is rendered as plain text only" is kept by not
 * having an escape hatch anywhere in the console. This test fails the moment
 * one is added - including in code nobody thought of as rendering untrusted
 * data, which is where it would go wrong.
 */

import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

function sourceFiles(dir: string): string[] {
  const found: string[] = [];
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) {
      found.push(...sourceFiles(path));
    } else if (/\.(ts|tsx)$/.test(name)) {
      found.push(path);
    }
  }
  return found;
}

const FILES = sourceFiles(join(process.cwd(), "src"));

/**
 * The code, without its comments.
 *
 * Several of these files explain in prose why they do not use localStorage,
 * and a test that cannot tell an explanation from a use is a test that
 * punishes documentation.
 */
function code(file: string): string {
  return readFileSync(file, "utf8")
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/(^|[^:])\/\/.*$/gm, "$1");
}

describe("the console has no way to render markup from data", () => {
  it("finds source files to check", () => {
    expect(FILES.length).toBeGreaterThan(10);
  });

  it.each([
    "dangerouslySetInnerHTML",
    "innerHTML",
    "outerHTML",
    "document.write",
    "eval(",
    "new Function(",
  ])("never uses %s", (needle) => {
    const offenders = FILES.filter((file) => code(file).includes(needle));
    expect(offenders).toEqual([]);
  });

  it("never puts a credential in localStorage or sessionStorage", () => {
    const offenders = FILES.filter((file) => {
      const text = code(file);
      return text.includes("localStorage") || text.includes("sessionStorage");
    });
    expect(offenders).toEqual([]);
  });

  it("reads the session cookie only on the server", () => {
    // `document.cookie` anywhere would mean the token is readable by script,
    // which is the whole thing httpOnly is for.
    const offenders = FILES.filter((file) => code(file).includes("document.cookie"));
    expect(offenders).toEqual([]);
  });

  it("renders no markdown or HTML library over untrusted fields", () => {
    const offenders = FILES.filter((file) => {
      const text = code(file);
      return /from "(react-markdown|marked|dompurify|html-react-parser)"/.test(text);
    });
    expect(offenders).toEqual([]);
  });
});
