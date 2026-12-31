import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const STATIC_IMPORT_RE =
  /(?:^|(?<=[;\n\r{}]))\s*import\s*(?:(?:\*\s*as\s+[$\w]+|\{[^}]*\}|[$\w]+(?:\s*,\s*(?:\*\s*as\s+[$\w]+|\{[^}]*\}))?)\s*from\s*)?["'](\.{1,2}\/[^"']+\.js)["']/g;
const STATIC_EXPORT_FROM_RE =
  /(?:^|(?<=[;\n\r{}]))\s*export\s*(?:\*(?:\s+as\s+[$\w]+)?|\{[^}]*\})\s*from\s*["'](\.{1,2}\/[^"']+\.js)["']/g;
const HTML_COMMENT_RE = /<!--[\s\S]*?-->/g;
const LINK_TAG_RE = /<link\b[^>]*>/gi;
const EXTERNAL_FONT_HOST_RE = /fonts\.(?:googleapis|gstatic)\.com/i;

/**
 * Extract static ESM import/export-from relative JS chunk specifiers from code.
 * Dynamic `import("./lazy.js")` calls are intentionally ignored.
 */
export function extractStaticImports(code) {
  const deps = new Set();
  for (const regex of [STATIC_IMPORT_RE, STATIC_EXPORT_FROM_RE]) {
    regex.lastIndex = 0;
    let match;
    while ((match = regex.exec(code)) !== null) {
      if (match[1]) deps.add(match[1]);
    }
  }
  return [...deps];
}

function canonicalizeCycle(cycleNodes) {
  let minIdx = 0;
  for (let i = 1; i < cycleNodes.length; i += 1) {
    if (cycleNodes[i] < cycleNodes[minIdx]) minIdx = i;
  }
  const rotated = [...cycleNodes.slice(minIdx), ...cycleNodes.slice(0, minIdx)];
  return [...rotated, rotated[0]];
}

/**
 * Find all unique circular dependencies in a directed chunk graph using DFS.
 * @param {Record<string, readonly string[]>} graph
 * @returns {string[][]}
 */
export function findChunkCycles(graph) {
  const nodes = Object.keys(graph).sort();
  const state = new Map(); // 0/undefined = unvisited, 1 = visiting, 2 = visited
  const stack = [];
  const seen = new Set();
  const cycles = [];

  function dfs(node) {
    state.set(node, 1);
    stack.push(node);

    const neighbors = graph[node] ?? [];
    for (const next of neighbors) {
      if (!Object.prototype.hasOwnProperty.call(graph, next)) continue;
      const nextState = state.get(next) ?? 0;
      if (nextState === 1) {
        const startIdx = stack.indexOf(next);
        const rawCycle = stack.slice(startIdx);
        const normalized = canonicalizeCycle(rawCycle);
        const key = normalized.join(" -> ");
        if (!seen.has(key)) {
          seen.add(key);
          cycles.push(normalized);
        }
      } else if (nextState === 0) {
        dfs(next);
      }
    }

    stack.pop();
    state.set(node, 2);
  }

  for (const node of nodes) {
    if ((state.get(node) ?? 0) === 0) dfs(node);
  }

  return cycles;
}

/**
 * Check that HTML contains no <link> tags referencing Google Fonts hosts.
 * @param {string} html
 * @returns {{ ok: boolean, violations: string[] }}
 */
export function checkHtmlNoExternalFonts(html) {
  const withoutComments = String(html ?? "").replace(HTML_COMMENT_RE, "");
  const violations = [];
  LINK_TAG_RE.lastIndex = 0;
  let match;
  while ((match = LINK_TAG_RE.exec(withoutComments)) !== null) {
    const tag = match[0];
    if (EXTERNAL_FONT_HOST_RE.test(tag)) {
      violations.push(tag.trim());
    }
  }
  return { ok: violations.length === 0, violations };
}

function collectJsFiles(dir, baseDir = dir) {
  const results = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectJsFiles(fullPath, baseDir));
    } else if (entry.isFile() && entry.name.endsWith(".js")) {
      results.push(path.relative(baseDir, fullPath).split(path.sep).join("/"));
    }
  }
  return results.sort();
}

export function buildDistChunkGraph(assetsDir) {
  const files = collectJsFiles(assetsDir);
  const graph = {};
  for (const relPath of files) {
    const code = fs.readFileSync(path.join(assetsDir, relPath), "utf8");
    const rawDeps = extractStaticImports(code);
    const resolvedDeps = rawDeps.map((spec) =>
      path.posix.normalize(path.posix.join(path.posix.dirname(relPath), spec)),
    );
    graph[relPath] = [...new Set(resolvedDeps)].sort();
  }
  return graph;
}

function parseDistArg(argv) {
  const idx = argv.indexOf("--dist");
  if (idx !== -1 && argv[idx + 1]) return path.resolve(argv[idx + 1]);
  if (argv[0] && !argv[0].startsWith("-")) return path.resolve(argv[0]);
  const scriptDir = path.dirname(fileURLToPath(import.meta.url));
  return path.resolve(scriptDir, "../dist");
}

function runCli() {
  const distDir = parseDistArg(process.argv.slice(2));
  const assetsDir = path.join(distDir, "assets");
  const indexHtmlPath = path.join(distDir, "index.html");

  if (!fs.existsSync(assetsDir) || !fs.statSync(assetsDir).isDirectory()) {
    console.error(`[dist-guard] Missing assets directory: ${assetsDir}`);
    process.exit(1);
  }
  if (!fs.existsSync(indexHtmlPath)) {
    console.error(`[dist-guard] Missing index.html: ${indexHtmlPath}`);
    process.exit(1);
  }

  const graph = buildDistChunkGraph(assetsDir);
  const chunkCount = Object.keys(graph).length;
  const cycles = findChunkCycles(graph);

  const html = fs.readFileSync(indexHtmlPath, "utf8");
  const fontCheck = checkHtmlNoExternalFonts(html);

  let failed = false;
  if (cycles.length > 0) {
    failed = true;
    console.error(`[dist-guard] FAIL: detected ${cycles.length} circular ESM chunk cycle(s):`);
    for (const cycle of cycles) {
      console.error(`  - ${cycle.join(" -> ")}`);
    }
  } else {
    console.log(`[dist-guard] OK: ${chunkCount} chunks scanned, 0 circular ESM cycles.`);
  }

  if (!fontCheck.ok) {
    failed = true;
    console.error(
      `[dist-guard] FAIL: detected ${fontCheck.violations.length} external Google Fonts <link> tag(s) in ${indexHtmlPath}:`,
    );
    for (const tag of fontCheck.violations) {
      console.error(`  - ${tag}`);
    }
  } else {
    console.log("[dist-guard] OK: no external Google Fonts <link> tags in dist/index.html.");
  }

  if (failed) process.exit(1);
}

const isMain =
  Boolean(process.argv[1]) &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  runCli();
}
