import { readFileSync } from "node:fs";
import path from "node:path";
import { createElement } from "react";
import { act, cleanup, fireEvent, render, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import i18n from "@/i18n";
import {
  buildClientHtmlReport,
  safeReportImageUrl,
  safeReportUrl,
} from "@/pages/AgentAudit/components/report-export/htmlReport";
import {
  collectRoleActivityGroups,
  groupItemsByCategory,
} from "@/pages/AgentAudit/components/live-activity-rail/grouping";
import {
  classifyControlCategory,
  controlStatusTone,
  deriveSecurityControls,
  parseFileLineRef,
  SecurityControlsSection,
  type ProjectMapSecurityControl,
} from "@/pages/AgentAudit/components/stage-architect/SecurityControlsSection";
import { emptyTrace, reduceTrace, type TraceRow, type TraceState } from "@/pages/AgentAudit/trace";
import { isSafeHref as isSafeProjectDetailHref } from "@/pages/project-detail/hooks/projectDetailUtils";
import { isSafeHref as isSafeProjectCardHref } from "@/pages/projects-page/projectHelpers";
import type { AgentFinding, AgentTask, AgentTreeNode } from "@/shared/api/agentTasks";
import { sanitizeLogData, sanitizeLogUrl } from "@/shared/utils/logRedaction";

const MASTER_SEED = 0x51a7f00d;

function createRng(seed: number) {
  let state = seed >>> 0;
  const next = () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 0x100000000;
  };
  const int = (maxExclusive: number) => Math.floor(next() * maxExclusive);
  const pick = <T,>(items: readonly T[]): T => items[int(items.length)];
  const bool = (probability = 0.5) => next() < probability;
  const hex = (len: number) => {
    let out = "";
    for (let i = 0; i < len; i++) out += int(16).toString(16);
    return out;
  };
  return { next, int, pick, bool, hex };
}

function makeTask(overrides: Partial<AgentTask> = {}): AgentTask {
  return {
    id: "11111111-2222-3333-4444-555555555555",
    project_id: "proj-fuzz",
    name: "Fuzz Task",
    status: "completed",
    progress: 100,
    audit_scope: "full",
    audit_domain: "security",
    security_score: 72,
    findings_count: 3,
    critical_count: 1,
    high_count: 1,
    medium_count: 1,
    low_count: 0,
    verified_count: 1,
    tokens_used: 1200,
    tokens_prompt: 800,
    tokens_completion: 400,
    total_iterations: 4,
    tool_calls_count: 10,
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
    ...overrides,
  } as AgentTask;
}

function makeFinding(overrides: Partial<AgentFinding> = {}): AgentFinding {
  return {
    id: "finding-fuzz",
    task_id: "task-fuzz",
    title: "Sample Finding",
    severity: "high",
    status: "open",
    vulnerability_type: "xss",
    description: "desc",
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
    ...overrides,
  } as AgentFinding;
}

function makeTreeNode(overrides: Partial<AgentTreeNode> = {}): AgentTreeNode {
  return {
    agent_id: "agent-1",
    agent_name: "Agent One",
    agent_type: "hunter",
    role: "hunter",
    status: "completed",
    children: [],
    ...overrides,
  } as AgentTreeNode;
}

const SAFE_DATA_IMAGE_RE =
  /^data:image\/(?:png|jpe?g|gif|webp)(?:;charset=[^;,]+)?;base64,[A-Za-z0-9+/=\s]+$/i;

const DANGEROUS_SCHEMES = [
  "javascript",
  "vbscript",
  "data",
  "blob",
  "file",
  "ftp",
  "about",
  "filesystem",
  "chrome",
  "jar",
] as const;

const HTML_XSS_PAYLOADS = [
  "<script>alert(1)</script>",
  "<img src=x onerror=alert(1)>",
  "<svg onload=alert(1)><script>alert(2)</script></svg>",
  "</title><script>alert(3)</script>",
  "</article><svg/onload=alert(4)>",
  "</style><script>alert(5)</script>",
  "<!-- <script>alert(6)</script> -->",
  "<iframe srcdoc=\"<script>alert(7)</script>\"></iframe>",
  "<object data=\"javascript:alert(8)\"></object>",
  "<embed src=\"data:image/svg+xml;base64,PHN2Zz4=\">",
  "<form action=\"javascript:alert(9)\"><button>Go</button></form>",
  "<base href=\"https://evil.example/\">",
  "<meta http-equiv=\"refresh\" content=\"0;url=javascript:alert(10)\">",
  "<link rel=\"stylesheet\" href=\"https://evil.example/a.css\">",
  "<a href=\"javascript:alert(11)\" onclick=\"alert(12)\">click</a>",
  "\" onmouseover=\"alert(13)\" x=\"",
  "' onfocus='alert(14)' y='",
] as const;

const WHITESPACE_PREFIXES = ["", " ", "  ", "\t", "\n", "\r\n", "\u0000", "\u000c", "\u00a0"] as const;

const PROTO_KEYS = ["__proto__", "constructor", "prototype", "toString", "valueOf", "hasOwnProperty"] as const;

function randomizeCase(str: string, rng: ReturnType<typeof createRng>): string {
  return [...str].map((ch) => (rng.bool() ? ch.toUpperCase() : ch.toLowerCase())).join("");
}

function obfuscateScheme(scheme: string, rng: ReturnType<typeof createRng>): string {
  const mixed = randomizeCase(scheme, rng);
  if (mixed.length > 2 && rng.bool(0.45)) {
    const pos = 1 + rng.int(mixed.length - 1);
    const sep = rng.pick(["\t", "\n", "\r"]);
    return mixed.slice(0, pos) + sep + mixed.slice(pos);
  }
  return mixed;
}

function assertNoActiveDomInjection(doc: Document, options: { allowHeaderSvg?: boolean; allowLucideSvg?: boolean } = {}) {
  expect(doc.querySelectorAll("script, iframe, object, embed, form, base, link, applet")).toHaveLength(0);
  const refreshMetas = [...doc.querySelectorAll("meta[http-equiv]")].filter(
    (el) => el.getAttribute("http-equiv")?.toLowerCase() === "refresh",
  );
  expect(refreshMetas).toHaveLength(0);

  for (const el of doc.querySelectorAll("*")) {
    for (const attr of [...el.attributes]) {
      expect(attr.name.toLowerCase().startsWith("on"), `unexpected event handler attribute ${attr.name} on <${el.tagName}>`).toBe(false);
    }
  }

  for (const svg of doc.querySelectorAll("svg")) {
    if (options.allowHeaderSvg && svg.closest("header")) continue;
    if (options.allowLucideSvg && svg.classList.contains("lucide")) continue;
    throw new Error(`unexpected <svg> element found: ${svg.outerHTML.slice(0, 120)}`);
  }
}

function isStrictRootRelativePath(value: string): boolean {
  if (!value.startsWith("/")) return false;
  if (/^\/[\\/\s]/.test(value)) return false;
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f || code === 0x5c) return false;
  }
  try {
    return new URL(value, "https://shadowlens.invalid").origin === "https://shadowlens.invalid";
  } catch {
    return false;
  }
}

beforeEach(async () => {
  await act(() => i18n.changeLanguage("en"));
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  // Ensure prototype was never polluted by any fuzz input.
  expect(({} as Record<string, unknown>).polluted).toBeUndefined();
});

describe("w11 frontend security fuzz: report-export/htmlReport.ts", () => {
  it("fuzzes safeReportUrl to allow only safe schemes, fragments, and non-protocol-relative root paths", () => {
    const rng = createRng(MASTER_SEED ^ 0x101);
    expect(safeReportUrl(null)).toBeNull();
    expect(safeReportUrl(undefined)).toBeNull();
    expect(safeReportUrl("")).toBeNull();
    expect(safeReportUrl("   ")).toBeNull();

    const blockedUrls = [
      "javascript:alert(1)",
      "JaVaScRiPt:alert(1)",
      "java\tscript:alert(1)",
      "java\nscript:alert(1)",
      "  \t javascript:alert(1)",
      "\u0000javascript:alert(1)",
      "vbscript:msgbox(1)",
      "data:text/html,<script>alert(1)</script>",
      "data:image/svg+xml;base64,PHN2Zz4=",
      "blob:https://example.com/uuid",
      "file:///etc/passwd",
      "ftp://example.com/file",
      "//evil.example/path",
      "///evil.example/path",
      "  //evil.example/path",
      "/\\evil.example/path",
      "/\t/evil.example/path",
      "/\n/evil.example/path",
      "/\r/evil.example/path",
      "/ /evil.example/path",
      "/\u0000/evil.example/path",
      "/\u00a0/evil.example/path",
      "/reports\\evil.example",
      "/reports\t/evil.example",
      "relative/path.html",
      "example.com/path",
    ];
    for (const url of blockedUrls) {
      expect(safeReportUrl(url), `expected safeReportUrl to reject ${JSON.stringify(url)}`).toBeNull();
    }

    const allowedUrls = [
      "http://example.org/guide",
      "https://example.org/guide?a=1#top",
      "mailto:security@example.org",
      "#finding-1",
      "/reports/summary",
      "  https://example.org/trimmed  ",
    ];
    for (const url of allowedUrls) {
      expect(safeReportUrl(url), `expected safeReportUrl to accept ${JSON.stringify(url)}`).not.toBeNull();
    }

    // Seeded fuzz over 500 adversarial URLs
    for (let i = 0; i < 500; i++) {
      const prefix = rng.pick(WHITESPACE_PREFIXES);
      const mode = rng.int(5);
      let candidate = "";
      if (mode === 0) {
        candidate = `${prefix}${obfuscateScheme(rng.pick(DANGEROUS_SCHEMES), rng)}:${rng.pick(["alert(1)", "//evil.example", "text/html,<svg>", "///etc/passwd"])}`;
      } else if (mode === 1) {
        candidate = `${prefix}${rng.pick(["//", "///", "////", "/\\", "/\t/", "/\n/", "/\r/", "/ /", "/\u0000/", "/\u00a0/"])}evil-${rng.hex(4)}.example/${rng.hex(4)}`;
      } else if (mode === 2) {
        candidate = `${prefix}${obfuscateScheme(rng.pick(["http", "https", "mailto"]), rng)}:${rng.bool() ? "//" : ""}example-${rng.hex(3)}.org/${rng.hex(4)}`;
      } else if (mode === 3) {
        candidate = `${prefix}${rng.pick(["#", "/"])}${rng.pick(["section-", "docs/"])}${rng.hex(5)}`;
      } else {
        candidate = `${prefix}${rng.pick(["", "./", "../"])}file-${rng.hex(4)}.html`;
      }

      const result = safeReportUrl(candidate);
      if (result === null) continue;
      if (result.startsWith("#")) continue;
      if (result.startsWith("/")) {
        expect(isStrictRootRelativePath(result), `protocol-relative bypass accepted: ${JSON.stringify(candidate)} -> ${JSON.stringify(result)}`).toBe(true);
        continue;
      }
      const parsed = new URL(result);
      expect(["http:", "https:", "mailto:"]).toContain(parsed.protocol);
    }
  });

  it("fuzzes safeReportImageUrl to accept only raster base64 data URIs and block SVG/remote/active URIs", () => {
    const rng = createRng(MASTER_SEED ^ 0x102);
    expect(safeReportImageUrl(null)).toBeNull();
    expect(safeReportImageUrl(undefined)).toBeNull();
    expect(safeReportImageUrl("")).toBeNull();

    const blockedImages = [
      "data:image/svg+xml;base64,PHN2Zz4=",
      "data:image/svg+xml,<svg onload=alert(1)>",
      "data:image/SVG+XML;charset=utf-8;base64,PHN2Zz4=",
      "data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==",
      "data:application/xhtml+xml;base64,PHN2Zz4=",
      "data:image/png,not-base64",
      "data:image/png;base64,<script>",
      "data:image/png;base64,AAAA\"onerror=\"alert(1)",
      "https://evil.example/pixel.png",
      "http://evil.example/pixel.gif",
      "//evil.example/pixel.webp",
      "javascript:alert(1)",
    ];
    for (const img of blockedImages) {
      expect(safeReportImageUrl(img), `expected safeReportImageUrl to reject ${JSON.stringify(img)}`).toBeNull();
    }

    const allowedImages = [
      "data:image/png;base64,iVBORw0KGgo=",
      "data:image/jpeg;base64,/9j/4AAQ=",
      "data:image/jpg;charset=utf-8;base64,AAAA",
      "data:image/gif;base64,R0lGODlh",
      "data:image/webp;base64,UklGRg==",
    ];
    for (const img of allowedImages) {
      expect(safeReportImageUrl(img)).toBe(img);
    }

    const badMimes = ["image/svg+xml", "image/svg", "text/html", "text/javascript", "application/pdf", "image/bmp", "image/x-icon"];
    const goodMimes = ["image/png", "image/jpeg", "image/jpg", "image/gif", "image/webp"];
    for (let i = 0; i < 300; i++) {
      const prefix = rng.pick(WHITESPACE_PREFIXES);
      const kind = rng.int(4);
      let candidate = "";
      if (kind === 0) {
        candidate = `${prefix}data:${randomizeCase(rng.pick(badMimes), rng)}${rng.bool() ? ";charset=utf-8" : ""};base64,PHN2Zz4=`;
      } else if (kind === 1) {
        candidate = `${prefix}data:${randomizeCase(rng.pick(goodMimes), rng)}${rng.bool() ? `;charset=utf-8${rng.pick(["", "\"onerror=1", "'x'"])}` : ""};base64,${rng.hex(8)}${rng.pick(["==", "=", "", "<>", "\"'", ";"])}`;
      } else if (kind === 2) {
        candidate = `${prefix}${rng.pick(["http://", "https://", "//", "javascript:", "blob:"])}host-${rng.hex(3)}/a.png`;
      } else {
        candidate = `${prefix}data:${rng.pick(goodMimes)},rawbytes-${rng.hex(4)}`;
      }
      const result = safeReportImageUrl(candidate);
      if (result !== null) {
        expect(SAFE_DATA_IMAGE_RE.test(result)).toBe(true);
        expect(result.toLowerCase()).not.toContain("image/svg");
      }
    }
  });

  it("enforces strict CSP and escapes HTML, markdown, SVG, links, images, and metadata in buildClientHtmlReport", async () => {
    const rng = createRng(MASTER_SEED ^ 0x103);

    // Explicit regression check for attribute breakout via image charset and hostile task metadata
    const explicitMarkdown = [
      ...HTML_XSS_PAYLOADS,
      "![svg-img](data:image/svg+xml;base64,PHN2Zz4=)",
      "![evil-charset](data:image/png;charset=x\"onerror=\"1;base64,AAAA \"t\\\" onclick=\\\"1\")",
      "![valid](data:image/png;base64,iVBORw0KGgo= \"Safe title\")",
      "[js](javascript:alert(1))",
      "[ent](&#106;avascript:alert(1))",
      "[proto-rel](<//evil.example>)",
      "[bs](/\\evil.example)",
      "[tab](</\t/evil.example>)",
      "[nl](</\n/evil.example>)",
      "[cr](</\r/evil.example>)",
      "[ok](https://example.org/doc \"Doc\\\" onmouseover=\\\"1\")",
      "```js\"onerror=\"alert(1)\n<script>alert(1)</script>\n```",
      "| <svg onload=1> |\n| --- |\n| [x](javascript:alert(1)) |",
      "- [x] <img src=x onerror=1>",
    ].join("\n\n");

    const explicitHtml = await buildClientHtmlReport(
      explicitMarkdown,
      makeTask({
        name: "</title><script>alert(1)</script>",
        id: "<img src=x onerror=1>",
      }),
      { includeMetadata: true, compactMode: false },
    );
    const explicitDoc = new DOMParser().parseFromString(explicitHtml, "text/html");

    const cspMeta = explicitDoc.querySelector('meta[http-equiv="Content-Security-Policy"]');
    expect(cspMeta).not.toBeNull();
    const csp = cspMeta!.getAttribute("content") ?? "";
    const directives = new Map(
      csp
        .split(";")
        .map((part) => part.trim())
        .filter(Boolean)
        .map((part) => {
          const [name, ...values] = part.split(/\s+/);
          return [name.toLowerCase(), values];
        }),
    );
    expect(directives.get("default-src")).toEqual(["'none'"]);
    expect(directives.get("style-src")).toEqual(["'unsafe-inline'"]);
    expect(directives.get("img-src")).toEqual(["data:"]);
    expect(directives.get("font-src")).toEqual(["data:"]);
    expect(directives.has("script-src")).toBe(false);
    expect(directives.has("connect-src")).toBe(false);
    expect(directives.has("object-src")).toBe(false);
    expect(csp.toLowerCase()).not.toContain("unsafe-eval");
    expect(csp).not.toContain("*");

    assertNoActiveDomInjection(explicitDoc, { allowHeaderSvg: true });
    expect(explicitDoc.querySelectorAll("style")).toHaveLength(1);
    expect(explicitDoc.querySelectorAll("header svg")).toHaveLength(1);
    expect(explicitDoc.querySelectorAll("article svg")).toHaveLength(0);
    expect(explicitDoc.title).toContain("</title><script>alert(1)</script>");
    expect(explicitDoc.querySelector("article img[src*='image/svg']")).toBeNull();

    for (const anchor of explicitDoc.querySelectorAll("a")) {
      const href = anchor.getAttribute("href") ?? "";
      expect(anchor.getAttribute("target")).toBe("_blank");
      expect(anchor.getAttribute("rel")).toBe("noopener noreferrer");
      if (href.startsWith("/")) {
        expect(isStrictRootRelativePath(href), `unsafe anchor href emitted: ${JSON.stringify(href)}`).toBe(true);
      } else if (!href.startsWith("#")) {
        expect(["http:", "https:", "mailto:"]).toContain(new URL(href).protocol);
      }
    }

    for (const img of explicitDoc.querySelectorAll("img")) {
      const src = img.getAttribute("src") ?? "";
      expect(SAFE_DATA_IMAGE_RE.test(src), `unsafe img src emitted: ${JSON.stringify(src)}`).toBe(true);
    }

    // Seeded fuzz across 80 randomized markdown documents
    for (let i = 0; i < 80; i++) {
      const lines: string[] = [];
      const count = 4 + rng.int(6);
      for (let j = 0; j < count; j++) {
        const branch = rng.int(6);
        if (branch === 0) {
          lines.push(rng.pick(HTML_XSS_PAYLOADS));
        } else if (branch === 1) {
          const url = rng.pick([
            `${obfuscateScheme(rng.pick(DANGEROUS_SCHEMES), rng)}:alert(${i})`,
            `//evil-${rng.hex(3)}.example`,
            `///evil-${rng.hex(3)}.example`,
            "https://example.org/safe",
            "#anchor",
          ]);
          const wrapped = url.startsWith("<") ? url : rng.bool() ? `<${url}>` : url;
          lines.push(`[${rng.pick(HTML_XSS_PAYLOADS)}](${wrapped} "${rng.pick(["t", "x\\\" onload=\\\"1"])}")`);
        } else if (branch === 2) {
          const src = rng.pick([
            "data:image/svg+xml;base64,PHN2Zz4=",
            "data:text/html;base64,PHNjcmlwdD4=",
            "data:image/png;base64,iVBORw0KGgo=",
            "https://evil.example/a.png",
            "data:image/png;charset=a\"onerror=\"1;base64,AAAA",
          ]);
          lines.push(`![${rng.pick(HTML_XSS_PAYLOADS)}](${src})`);
        } else if (branch === 3) {
          lines.push(`\`\`\`${rng.pick(["js", "html\"onclick=\"1", "svg><script>"])}\n${rng.pick(HTML_XSS_PAYLOADS)}\n\`\`\``);
        } else if (branch === 4) {
          lines.push(`> ${rng.pick(HTML_XSS_PAYLOADS)}`);
        } else {
          lines.push(`\`${rng.pick(HTML_XSS_PAYLOADS)}\``);
        }
      }

      const html = await buildClientHtmlReport(
        lines.join("\n\n"),
        makeTask({
          name: rng.bool() ? rng.pick(HTML_XSS_PAYLOADS) : "",
          id: `id-${rng.hex(6)}-${rng.pick(["<b>", "\"><script>"])}`,
        }),
        { includeMetadata: rng.bool(), compactMode: rng.bool() },
      );
      const doc = new DOMParser().parseFromString(html, "text/html");
      assertNoActiveDomInjection(doc, { allowHeaderSvg: true });
      expect(doc.querySelectorAll("style")).toHaveLength(1);
      expect(doc.querySelectorAll("article svg")).toHaveLength(0);
      for (const anchor of doc.querySelectorAll("a")) {
        const href = anchor.getAttribute("href") ?? "";
        expect(anchor.getAttribute("target")).toBe("_blank");
        expect(anchor.getAttribute("rel")).toBe("noopener noreferrer");
        if (href.startsWith("/")) {
          expect(isStrictRootRelativePath(href), `unsafe fuzzed anchor href: ${JSON.stringify(href)}`).toBe(true);
        } else if (!href.startsWith("#")) {
          expect(["http:", "https:", "mailto:"]).toContain(new URL(href).protocol);
        }
      }
      for (const img of doc.querySelectorAll("img")) {
        expect(SAFE_DATA_IMAGE_RE.test(img.getAttribute("src") ?? "")).toBe(true);
      }
    }
  });
});

describe("w11 frontend security fuzz: isSafeHref across all 4 copies", () => {
  it("keeps RecycleBin and AuditRules private copies identical and fuzzes exported helpers", () => {
    const normalizeFn = (source: string) => {
      const match = source.match(/function\s+isSafeHref\s*\([^)]*\)\s*:\s*boolean\s*\{[\s\S]*?\n\}/);
      expect(match, "expected isSafeHref definition").not.toBeNull();
      return match![0].replace(/\s+/g, " ").trim();
    };
    const root = process.cwd();
    const expected = normalizeFn(
      readFileSync(path.join(root, "src/pages/project-detail/hooks/projectDetailUtils.ts"), "utf8"),
    );
    for (const rel of [
      "src/pages/projects-page/projectHelpers.tsx",
      "src/pages/RecycleBin.tsx",
      "src/pages/AuditRules.tsx",
    ]) {
      expect(normalizeFn(readFileSync(path.join(root, rel), "utf8")), rel).toBe(expected);
    }

    const rng = createRng(MASTER_SEED ^ 0x201);
    const mustReject = [
      "",
      "   ",
      "//evil.example",
      "/\\evil.example",
      "/relative/path",
      "./local",
      "../secret",
      "#frag",
      "mailto:a@b.com",
      "javascript:alert(1)",
      "java\tscript:alert(1)",
      "  JAVASCRIPT:alert(1)",
      "\u0000javascript:alert(1)",
      "data:text/html,<script>alert(1)</script>",
      "vbscript:msgbox(1)",
      "file:///etc/passwd",
      "ftp://example.com",
      "blob:https://example.com/123",
    ];
    for (const raw of mustReject) {
      expect(isSafeProjectDetailHref(raw), `detail rejected ${JSON.stringify(raw)}`).toBe(false);
      expect(isSafeProjectCardHref(raw), `card rejected ${JSON.stringify(raw)}`).toBe(false);
    }
    expect(isSafeProjectDetailHref("http://example.com/repo")).toBe(true);
    expect(isSafeProjectCardHref("https://github.com/org/repo")).toBe(true);

    for (let i = 0; i < 500; i++) {
      const prefix = rng.pick(WHITESPACE_PREFIXES);
      const mode = rng.int(4);
      const candidate =
        mode === 0
          ? `${prefix}${obfuscateScheme(rng.pick(DANGEROUS_SCHEMES), rng)}:${rng.pick(["//evil.example", "alert(1)", "x"])}`
          : mode === 1
            ? `${prefix}${rng.pick(["//", "/\\", "/", "./", "../", "#", ""])}path-${rng.hex(4)}`
            : mode === 2
              ? `${prefix}${obfuscateScheme(rng.pick(["http", "https"]), rng)}://example-${rng.hex(3)}.com/${rng.hex(4)}`
              : `${prefix}${rng.pick(["http:", "https:", "mailto:", "ftp:"])}no-slashes-${rng.hex(3)}`;

      const a = isSafeProjectDetailHref(candidate);
      const b = isSafeProjectCardHref(candidate);
      expect(a).toBe(b);
      if (a) {
        const parsed = new URL(candidate);
        expect(["http:", "https:"]).toContain(parsed.protocol);
      }
    }
  });
});

describe("w11 frontend security fuzz: logRedaction.ts", () => {
  it("fuzzes sanitizeLogUrl to strip queries, fragments, and URL userinfo credentials", () => {
    const rng = createRng(MASTER_SEED ^ 0x301);
    for (let i = 0; i < 300; i++) {
      const user = `SL_U_${i}_${rng.hex(4)}`;
      const pass = `SL_P_${i}_${rng.hex(4)}`;
      const querySec = `SL_Q_${i}_${rng.hex(4)}`;
      const fragSec = `SL_F_${i}_${rng.hex(4)}`;
      const proto = rng.pick(["http://", "https://", "ftp://", "//"]);
      const pathPart = `/api/v${1 + rng.int(3)}/${rng.hex(4)}`;
      const url = `${proto}${user}:${pass}@example.org${pathPart}?token=${querySec}&next=${encodeURIComponent(`https://evil.org?k=${querySec}`)}#frag=${fragSec}`;
      const cleaned = sanitizeLogUrl(url);
      expect(cleaned).not.toContain(user);
      expect(cleaned).not.toContain(pass);
      expect(cleaned).not.toContain(querySec);
      expect(cleaned).not.toContain(fragSec);
      expect(cleaned).not.toContain("?");
      expect(cleaned).not.toContain("#");
      expect(cleaned).toContain("[REDACTED]@example.org");
      expect(cleaned).toContain(pathPart);
    }
  });

  it("fuzzes sanitizeLogData to redact secrets across strings, tuples, objects, errors, JSON, and circular graphs", () => {
    const rng = createRng(MASTER_SEED ^ 0x302);
    const credKeys = [
      "Authorization",
      "Proxy-Authorization",
      "Cookie",
      "Set-Cookie",
      "password",
      "password_hash",
      "passwd",
      "apiKey",
      "api_key",
      "api_key_confirmation",
      "access_token",
      "token_value",
      "clientSecret",
      "custom_headers",
    ] as const;

    for (let i = 0; i < 200; i++) {
      const sec = `SL_FUZZ_SEC_${i}_${rng.hex(8)}`;
      const key = rng.pick(credKeys);
      const samples: unknown[] = [
        `Authorization: Bearer ${sec}`,
        `Proxy-Authorization: Basic ${sec}`,
        `Cookie: sid=${sec}; theme=dark`,
        `Set-Cookie: sid=${sec}; HttpOnly`,
        `Bearer ${sec}`,
        `Basic ${sec}`,
        `${key}=${sec}&ok=1`,
        `token_value=${sec}&ok=1`,
        `password_hash=${sec}&ok=1`,
        `api_key_confirmation=${sec}&ok=1`,
        `custom_headers=${sec}&ok=1`,
        `${key}="${sec}\\"tail"`,
        `${key}: '${sec}'`,
        `https://alice:${sec}@api.example.org/v1?token=${sec}#state=${sec}`,
        JSON.stringify({ [key]: sec, nested: { url: `/cb?code=${sec}` } }),
        JSON.stringify({ __proto__: { token: sec } }),
        `{"${key}":"${sec}", broken`,
        `{"token_value":"${sec}", broken`,
        { [key]: sec, keep: "visible" },
        { config: { headers: { "X-Tenant": sec } }, ok: true },
        [key, sec],
        [`${key}: %s`, sec],
        ["Bearer", sec],
        ["Authorization: Bearer", sec],
        ["Basic", sec],
        ["Authorization: Basic", sec],
        {
          isAxiosError: true,
          message: `failed Bearer ${sec}`,
          code: "ERR_BAD_RESPONSE",
          config: {
            method: "post",
            url: `https://alice:${sec}@example.org/x?token=${sec}`,
            headers: { "X-Custom": sec },
          },
          response: {
            status: 401,
            headers: { "Set-Cookie": `sid=${sec}` },
            data: { secret: sec },
          },
        },
        Object.assign(new Error(`boom api_key=${sec}`), { extraSecret: sec }),
      ];

      const leaks: string[] = [];
      for (const sample of samples) {
        const sanitized = sanitizeLogData(sample);
        const json = JSON.stringify(sanitized);
        if (json.includes(sec)) {
          leaks.push(`${JSON.stringify(sample)} -> ${json}`);
        }
      }
      expect(leaks, `secrets leaked:\n${leaks.join("\n")}`).toEqual([]);
    }

    // Special values, circular graphs, null-prototype objects, and immutability
    const circular: Record<string, unknown> = {
      token: "SL_CIRC_SECRET",
      fn: () => "ignored",
      sym: Symbol("ignored"),
      big: BigInt("9007199254740993"),
      validDate: new Date("2026-01-01T00:00:00.000Z"),
      invalidDate: new Date("invalid"),
    };
    circular.self = circular;
    const out = sanitizeLogData(circular) as Record<string, unknown>;
    expect(out.token).toBe("[REDACTED]");
    expect(out.self).toBe("[Circular]");
    expect(out.fn).toBeUndefined();
    expect(out.sym).toBeUndefined();
    expect(out.big).toBe("9007199254740993");
    expect(out.validDate).toBe("2026-01-01T00:00:00.000Z");
    expect(out.invalidDate).toBeNull();
    // Original object must not be mutated
    expect(circular.token).toBe("SL_CIRC_SECRET");
    expect(circular.self).toBe(circular);

    const nullProto = Object.assign(Object.create(null) as Record<string, unknown>, {
      api_key: "SL_NULL_PROTO_SECRET",
      note: "ok",
    });
    expect(sanitizeLogData(nullProto)).toEqual({ api_key: "[REDACTED]", note: "ok" });
  });

  it("processes repeated credential-like prefixes in linear time", () => {
    const adversarial = "token-".repeat(6000) + "x";
    const start = performance.now();
    const result = sanitizeLogData(adversarial);
    const elapsedMs = performance.now() - start;
    expect(result).toBe(adversarial);
    expect(elapsedMs).toBeLessThan(20);
  });
});

describe("w11 frontend security fuzz: live-activity-rail/grouping.ts", () => {
  it("handles malformed trace states, prototype event types, duplicate agent names, and slot collisions", () => {
    const rng = createRng(MASTER_SEED ^ 0x401);
    const translate = (key: string, opts?: Record<string, unknown>) =>
      typeof opts?.defaultValue === "string" ? opts.defaultValue : key;

    const protoKeys = ["__proto__", "constructor", "prototype", "toString", "valueOf", "hasOwnProperty"] as const;
    const protoEvents = protoKeys.map((key, idx) => ({
      id: `proto-${idx}`,
      event_type: "artifact_submitted",
      agent_id: `hunter-proto-${idx}`,
      payload: { artifact_type: key },
      sequence: idx + 1,
      timestamp: "2026-01-01T12:00:00Z",
    }));
    const protoState = reduceTrace(emptyTrace(), protoEvents);
    for (const [idx, key] of protoKeys.entries()) {
      protoState.rows.push({
        kind: "event",
        key: `proto-ev-${idx}`,
        order: protoKeys.length + idx,
        agent: `hunter-proto-${idx}`,
        timestamp: "2026-01-01T12:01:00Z",
        eventType: key,
        text: "",
        detail: "",
      });
      protoState.positions.push({
        row: protoKeys.length + idx,
        agent: `hunter-proto-${idx}`,
        order: protoKeys.length + idx,
      });
    }
    const protoGroups = collectRoleActivityGroups(
      protoState,
      protoKeys.map((key, idx) =>
        makeTreeNode({ agent_id: `hunter-proto-${idx}`, agent_name: key, role: "hunter" }),
      ),
      new Map(),
      translate,
    );
    expect(protoGroups.length).toBeGreaterThan(0);
    for (const roleGroup of protoGroups) {
      for (const item of roleGroup.items) {
        expect(typeof item.text).toBe("string");
        expect(item.text.length).toBeGreaterThan(0);
        expect(item.text).not.toContain("function Object()");
        expect(item.text).not.toContain("[native code]");
      }
      for (const agentGroup of roleGroup.agentGroups) {
        for (const item of agentGroup.items) {
          expect(typeof item.text).toBe("string");
          expect(item.text.length).toBeGreaterThan(0);
          expect(item.text).not.toContain("function Object()");
          expect(item.text).not.toContain("[native code]");
        }
      }
    }

    // Seeded fuzz over 120 malformed trace states + duplicate names + slot collisions
    const toolNames = ["read_code", "code_search", "symbol_nav", "blackboard_ops", "sandbox_exec", "sandbox_http", "submit_artifact", "unknown_tool", ""];
    const eventTypes = ["phase_start", "finding_new", "slice_complete", "artifact_submitted", "agent_error", "ignored_type"];
    const badTimestamps = [undefined, "", "not-a-date", "9999-99-99T99:99:99Z", "2026-01-01T14:30:00Z"];
    const badPayloads = ["", "{", "[1,2", "null", "123", JSON.stringify({ file_path: "../../etc/passwd", query: "<script>alert(1)</script>" }), JSON.stringify({ payload: { title: "XSS <svg onload=1>" } })];

    for (let iter = 0; iter < 120; iter++) {
      const agentCount = 2 + rng.int(12);
      const tree: AgentTreeNode[] = [];
      const dupName = `Shared Name ${rng.pick(["", "T1", "Hunter"])}`.trim();
      for (let a = 0; a < agentCount; a++) {
        const slotSuffix = rng.pick(["", "-t1", "-T1", "-t2", "-T2", `-${a + 1}`, "-T9"]);
        const agentId = rng.bool(0.08) ? rng.pick(PROTO_KEYS) : `hunter-${a}${slotSuffix}`;
        const agentName = rng.bool(0.45) ? dupName : rng.pick([`Slice T1`, `Slice t1`, `Slice ${a}`, "", ...HTML_XSS_PAYLOADS]);
        tree.push(
          makeTreeNode({
            agent_id: agentId,
            agent_name: agentName,
            role: rng.pick(["hunter", "critic", "verifier", "architect", "arbiter", "orchestrator"]),
            status: rng.pick(["running", "completed", "failed", "waiting"]),
          }),
        );
      }

      const state: TraceState = emptyTrace();
      state.firstRow = rng.int(5);
      const rowCount = 4 + rng.int(18);
      for (let r = 0; r < rowCount; r++) {
        const agent = rng.bool(0.25) ? dupName : rng.bool(0.15) ? "" : rng.pick(tree).agent_id;
        const ts = rng.pick(badTimestamps);
        if (rng.bool(0.6)) {
          const firstCall = rng.int(3);
          const callsLen = rng.int(4);
          const calls = Array.from({ length: callsLen }, (_, ci) => ({
            id: `c-${r}-${ci}`,
            name: rng.pick(toolNames),
            status: rng.pick(["running", "completed", "failed"] as const),
            started: ts,
            input: rng.pick(badPayloads),
            output: rng.pick(badPayloads),
          }));
          const row: TraceRow = {
            kind: "tools",
            key: `row-${r}`,
            order: r,
            agent,
            timestamp: ts,
            eventType: "tool_result",
            firstCall,
            calls,
          };
          state.rows.push(row);
          state.positions.push({
            row: state.firstRow + r + (rng.bool(0.2) ? rng.pick([-99, 999, Number.NaN]) : 0),
            call: firstCall + (rng.bool(0.25) ? rng.pick([-5, 99, Number.NaN]) : rng.int(Math.max(1, callsLen))),
            agent,
            order: r,
          });
        } else {
          const row: TraceRow = {
            kind: "event",
            key: `ev-${r}`,
            order: r,
            agent,
            timestamp: ts,
            eventType: rng.pick(eventTypes),
            text: rng.pick(["", "submit_artifact", ...HTML_XSS_PAYLOADS]),
            detail: "",
            findingId: rng.bool(0.3) ? "f-1" : undefined,
            artifactType: rng.bool(0.2) ? rng.pick(["prototype", "custom_artifact", "architecture_plan"]) : undefined,
          };
          state.rows.push(row);
          state.positions.push({
            row: state.firstRow + r + (rng.bool(0.15) ? rng.pick([-10, 500]) : 0),
            agent,
            order: r,
          });
        }
      }

      const findingsMap = new Map<string, AgentFinding>([
        ["f-1", makeFinding({ id: "f-1", title: rng.pick(["SQLi", ...HTML_XSS_PAYLOADS]) })],
      ]);
      const isTaskRunning = rng.pick([true, false, undefined]);
      const roleGroups = collectRoleActivityGroups(state, tree, findingsMap, translate, {
        isTaskRunning,
        locale: rng.pick(["en-US", "zh-CN"]),
      });

      for (const roleGroup of roleGroups) {
        expect(roleGroup.items.length).toBeLessThanOrEqual(6);
        expect(Number.isNaN(roleGroup.latestOrder)).toBe(false);
        if (isTaskRunning === false) {
          expect(roleGroup.hasRunning).toBe(false);
        }

        const seenSlots = new Set<string>();
        const seenAgentIds = new Set<string>();
        for (const agentGroup of roleGroup.agentGroups) {
          expect(seenAgentIds.has(agentGroup.agentId)).toBe(false);
          seenAgentIds.add(agentGroup.agentId);
          expect(agentGroup.slotLabel).toMatch(/^T[1-9]\d*$/);
          expect(seenSlots.has(agentGroup.slotLabel), `slot collision in ${roleGroup.role}: ${agentGroup.slotLabel}`).toBe(false);
          seenSlots.add(agentGroup.slotLabel);
          expect(agentGroup.items.length).toBeLessThanOrEqual(6);
          expect(agentGroup.readCount + agentGroup.searchCount + agentGroup.toolCount).toBeLessThanOrEqual(
            agentGroup.totalEvents,
          );
          expect(Number.isNaN(agentGroup.latestTimestampMs)).toBe(false);
          if (isTaskRunning === false) {
            expect(agentGroup.hasRunning).toBe(false);
          }

          for (const item of agentGroup.items) {
            expect(typeof item.text).toBe("string");
            expect(item.text.length).toBeGreaterThan(0);
          }

          const buckets = groupItemsByCategory(agentGroup);
          const seenKinds = new Set<string>();
          let bucketItemSum = 0;
          for (const bucket of buckets) {
            expect(seenKinds.has(bucket.kind)).toBe(false);
            seenKinds.add(bucket.kind);
            expect(bucket.totalCount).toBeGreaterThanOrEqual(bucket.items.length);
            expect(Number.isFinite(bucket.totalCount)).toBe(true);
            bucketItemSum += bucket.items.length;
          }
          expect(bucketItemSum).toBe(agentGroup.items.length);
        }
      }
    }

    // Distinct agent_ids sharing identical agent_name never merge; ambiguous name stays separate
    const dupState = reduceTrace(emptyTrace(), [
      { id: "d1", event_type: "tool_result", agent_id: "h-alpha", tool_name: "read_code", tool_input: { file_path: "a.ts" }, sequence: 1 },
      { id: "d2", event_type: "tool_result", agent_id: "h-beta", tool_name: "read_code", tool_input: { file_path: "b.ts" }, sequence: 2 },
      { id: "d3", event_type: "tool_result", agent_id: "Dup Hunter", tool_name: "read_code", tool_input: { file_path: "c.ts" }, sequence: 3 },
    ]);
    const dupGroups = collectRoleActivityGroups(
      dupState,
      [
        makeTreeNode({ agent_id: "h-alpha", agent_name: "Dup Hunter", role: "hunter" }),
        makeTreeNode({ agent_id: "h-beta", agent_name: "Dup Hunter", role: "hunter" }),
      ],
      new Map(),
      translate,
    );
    const hunters = dupGroups.find((g) => g.role === "hunter")!;
    expect(hunters.agentGroups.map((a) => a.agentId).sort()).toEqual(["Dup Hunter", "h-alpha", "h-beta"]);
    expect(new Set(hunters.agentGroups.map((a) => a.slotLabel)).size).toBe(3);
  });
});

describe("w11 frontend security fuzz: stage-architect/SecurityControlsSection.tsx", () => {
  it("fuzzes helpers and renders untrusted control titles, categories, statuses, and paths without DOM injection", () => {
    const rng = createRng(MASTER_SEED ^ 0x501);
    const hostilePaths = [
      "../../etc/passwd",
      "..\\..\\windows\\system32\\config\\sam",
      "/etc/shadow",
      "src/auth.ts\u0000.png",
      "javascript:alert(1)",
      "data:text/html,<script>alert(1)</script>",
      "src/app/<img src=x onerror=1>.ts",
      "https://evil.example/a.ts",
      "   ",
      null,
    ];

    // Fuzz helper invariants
    for (let i = 0; i < 200; i++) {
      const name = `${rng.pick([...HTML_XSS_PAYLOADS, ...PROTO_KEYS, "AuthFilter", "Captcha\u202eCheck"])} ${rng.hex(3)}`;
      const category = rng.pick([undefined, "", "other", ...PROTO_KEYS, ...HTML_XSS_PAYLOADS, "captcha", "rate_limit", `custom_${rng.hex(4)}`]);
      const status = rng.pick([undefined, "", "bypass", "weak", "partial", "verified", "enforced", ...HTML_XSS_PAYLOADS]);
      const ctrl: ProjectMapSecurityControl = { name, category, status, file_path: rng.pick(hostilePaths) };

      const cat = classifyControlCategory(ctrl);
      expect(typeof cat.key).toBe("string");
      expect(cat.spec !== null || (typeof cat.customLabel === "string" && cat.customLabel.length > 0)).toBe(true);

      const tone = controlStatusTone(status);
      expect(["critical", "warning", "ok", "neutral"]).toContain(tone.level);

      const rawRef = rng.pick([
        "",
        "   ",
        "../../etc/passwd:12-20",
        "src/app.ts:0",
        "src/app.ts:10-5",
        "src/app.ts:999999999999999999999999",
        "not a path",
        "src/a/b.ts",
        "javascript:alert(1)/x",
      ]);
      const parsed = parseFileLineRef(rawRef);
      if (parsed !== null) {
        expect(parsed.filePath.length).toBeGreaterThan(0);
        if (parsed.lineStart !== undefined) {
          expect(Number.isFinite(parsed.lineStart)).toBe(true);
          expect(parsed.lineStart).toBeGreaterThan(0);
        }
        if (parsed.lineEnd !== undefined && parsed.lineStart !== undefined) {
          expect(Number.isFinite(parsed.lineEnd)).toBe(true);
          expect(parsed.lineEnd).toBeGreaterThanOrEqual(parsed.lineStart);
        }
      }
    }

    // Malformed deriveSecurityControls inputs
    const derived = deriveSecurityControls(
      [null, 123, "str", { name: "" }, { name: "   " }, { name: 42 }, { name: "<script>alert(1)</script>", category: "auth", line: -1 }],
      null,
    );
    expect(derived).toHaveLength(1);
    expect(derived[0].name).toBe("<script>alert(1)</script>");

    // Render hostile controls into jsdom and assert zero active DOM injection + bounded line numbers
    const controls: ProjectMapSecurityControl[] = [
      { name: "inf-line", file_path: "a.ts", line: Infinity },
      { name: "neg-inf-line", file_path: "b.ts", line: -Infinity },
      ...HTML_XSS_PAYLOADS.map((payload, idx) => ({
        name: payload,
        category: idx % 3 === 0 ? payload : idx % 3 === 1 ? PROTO_KEYS[idx % PROTO_KEYS.length] : "authz",
        scope: payload,
        status: payload,
        file_path: hostilePaths[idx % hostilePaths.length],
        line: idx === 0 ? 0 : idx === 1 ? Number.NaN : idx === 2 ? -5 : idx + 1,
      })),
    ];
    const onOpenSource = vi.fn();
    const { container, unmount } = render(
      createElement(SecurityControlsSection, { controls, onOpenSource }),
    );
    const doc = document;
    assertNoActiveDomInjection(doc, { allowLucideSvg: true });
    expect(container.querySelectorAll("a")).toHaveLength(0);

    const section = within(container).getByTestId("security-controls-section");
    const cards = [...section.querySelectorAll("[data-control-category]")];
    let totalRendered = 0;
    for (const card of cards) {
      const liCount = card.querySelectorAll("li").length;
      const badge = within(card as HTMLElement).getByTestId("control-category-count").textContent;
      expect(Number(badge)).toBe(liCount);
      totalRendered += liCount;
    }
    expect(totalRendered).toBe(controls.length);

    for (const btn of section.querySelectorAll("button")) {
      fireEvent.click(btn);
    }
    for (const call of onOpenSource.mock.calls) {
      const target = call[0] as { filePath: string; lineStart: number; lineEnd: number };
      expect(target.filePath.trim().length).toBeGreaterThan(0);
      expect(Number.isFinite(target.lineStart), `non-finite lineStart passed to onOpenSource: ${target.lineStart}`).toBe(true);
      expect(target.lineStart).toBeGreaterThan(0);
      expect(Number.isFinite(target.lineEnd), `non-finite lineEnd passed to onOpenSource: ${target.lineEnd}`).toBe(true);
      expect(target.lineEnd).toBeGreaterThanOrEqual(target.lineStart);
    }
    expect(onOpenSource).toHaveBeenCalledWith({ filePath: "a.ts", lineStart: 1, lineEnd: 1 });
    expect(onOpenSource).toHaveBeenCalledWith({ filePath: "b.ts", lineStart: 1, lineEnd: 1 });
    unmount();

    // Without onOpenSource, zero buttons are rendered even for hostile paths
    const readOnly = render(createElement(SecurityControlsSection, { controls }));
    expect(readOnly.container.querySelectorAll("button")).toHaveLength(0);
    assertNoActiveDomInjection(document, { allowLucideSvg: true });
    readOnly.unmount();

    // Linear-time classification check on long adversarial control titles
    const start = performance.now();
    for (let i = 0; i < 50; i++) {
      classifyControlCategory({ name: `${"aB".repeat(500)}_${"captcha_".repeat(10)}${i}`, category: "other" });
    }
    expect(performance.now() - start).toBeLessThan(100);
  });
});
