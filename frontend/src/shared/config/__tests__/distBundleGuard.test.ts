import { describe, expect, it } from "vitest";
import {
  checkHtmlNoExternalFonts,
  extractStaticImports,
  findChunkCycles,
} from "../../../../scripts/check_dist_cycles.mjs";

describe("distBundleGuard", () => {
  describe("findChunkCycles", () => {
    it("returns empty array for empty or acyclic chunk graphs", () => {
      expect(findChunkCycles({})).toEqual([]);
      expect(
        findChunkCycles({
          "index.js": ["vendor-react.js", "utils.js"],
          "vendor-react.js": [],
          "utils.js": ["vendor-react.js"],
        }),
      ).toEqual([]);
    });

    it("detects 2-node and 3-node circular ESM chunk cycles", () => {
      expect(
        findChunkCycles({
          "a.js": ["b.js"],
          "b.js": ["a.js"],
        }),
      ).toEqual([["a.js", "b.js", "a.js"]]);

      expect(
        findChunkCycles({
          "vendor-react.js": ["vendor-charts.js"],
          "vendor-charts.js": ["utils.js", "vendor-react.js"],
          "utils.js": ["vendor-react.js"],
        }),
      ).toEqual([
        ["utils.js", "vendor-react.js", "vendor-charts.js", "utils.js"],
        ["vendor-charts.js", "vendor-react.js", "vendor-charts.js"],
      ]);
    });

    it("detects self-imports and ignores missing external edges", () => {
      expect(
        findChunkCycles({
          "self.js": ["self.js", "missing.js"],
          "leaf.js": ["external.js"],
        }),
      ).toEqual([["self.js", "self.js"]]);
    });
  });

  describe("extractStaticImports", () => {
    it("parses minified consecutive static imports and export-from while ignoring dynamic imports", () => {
      const code = [
        'import{c as t}from"./utils-abc.js";import{r as e,R as r}from"./vendor-react-xyz.js";',
        'import"./polyfill-123.js";',
        'export{e as default}from"./reexport-456.js";',
        'const lazy=()=>import("./Dashboard-lazy.js");',
      ].join("");

      expect(extractStaticImports(code)).toEqual([
        "./utils-abc.js",
        "./vendor-react-xyz.js",
        "./polyfill-123.js",
        "./reexport-456.js",
      ]);
    });
  });

  describe("checkHtmlNoExternalFonts", () => {
    it("passes HTML without external Google Fonts links", () => {
      const html = `<!DOCTYPE html>
<html>
  <head>
    <link rel="icon" type="image/svg+xml" href="/favicon.svg" />
    <!-- <link href="https://fonts.googleapis.com/css2?family=Inter" rel="stylesheet" /> -->
  </head>
  <body><div id="root"></div></body>
</html>`;
      expect(checkHtmlNoExternalFonts(html)).toEqual({ ok: true, violations: [] });
    });

    it("rejects fonts.googleapis.com, fonts.gstatic.com, and protocol-relative font links", () => {
      const html = `<!DOCTYPE html>
<html>
  <head>
    <link rel="preconnect" href="https://fonts.googleapis.com" />
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
    <link href="//fonts.googleapis.com/css2?family=Inter" rel="stylesheet" />
  </head>
</html>`;
      const result = checkHtmlNoExternalFonts(html);
      expect(result.ok).toBe(false);
      expect(result.violations).toHaveLength(3);
    });
  });
});
