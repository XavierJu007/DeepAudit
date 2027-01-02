import { Marked } from "marked";
import { uiLocale } from "@/i18n";
import type { AgentTask } from "@/shared/api/agentTasks";
import { formatTitle } from "../../utils";
import { reportDomainTitle, resolveReportDomain } from "../../reportExport";

const SHADOWLENS_REPORT_MARK_SVG = (size: number) =>
  `<svg width="${size}" height="${size}" viewBox="0 0 40 40" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">` +
  `<path d="M 6.71 30.60 A 17 17 0 0 1 30.60 6.71 L 28.04 9.28 A 13.4 13.4 0 0 0 9.28 28.04 Z" fill="currentColor"/>` +
  `<path d="M 33.29 9.40 A 17 17 0 0 1 9.40 33.29 L 11.96 30.72 A 13.4 13.4 0 0 0 30.72 11.96 Z" fill="currentColor"/>` +
  `<path d="M 20 10.2 A 9.8 9.8 0 1 0 29.8 20 A 8.95 8.95 0 1 1 20 10.2 Z" fill="currentColor" fill-opacity="0.65"/>` +
  `<path d="M 20 14.2 Q 20.8 19.2 25.8 20 Q 20.8 20.8 20 25.8 Q 19.2 20.8 14.2 20 Q 19.2 19.2 20 14.2 Z" fill="var(--sl-secondary)"/>` +
  `</svg>`;

const escapeHtml = (value: string): string =>
  value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");

const REPORT_BASE_URL = "https://shadowlens.invalid";

const hasUnsafePathChars = (value: string): boolean => {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f || code === 0x5c) return true;
  }
  return false;
};

export const safeReportUrl = (href?: string | null): string | null => {
  if (!href) return null;
  const trimmed = href.trim();
  if (!trimmed) return null;
  if (trimmed.startsWith("#")) return trimmed;
  if (trimmed.startsWith("/")) {
    if (/^\/[\\/\s]/.test(trimmed) || hasUnsafePathChars(trimmed)) return null;
    try {
      const parsed = new URL(trimmed, REPORT_BASE_URL);
      return parsed.origin === REPORT_BASE_URL ? trimmed : null;
    } catch {
      return null;
    }
  }
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === "http:" ||
      parsed.protocol === "https:" ||
      parsed.protocol === "mailto:"
      ? trimmed
      : null;
  } catch {
    return null;
  }
};

const SAFE_DATA_IMAGE_RE =
  /^data:image\/(?:png|jpe?g|gif|webp)(?:;charset=[^;,]+)?;base64,[A-Za-z0-9+/=\s]+$/i;

export const safeReportImageUrl = (href?: string | null): string | null => {
  if (!href) return null;
  const trimmed = href.trim();
  return SAFE_DATA_IMAGE_RE.test(trimmed) ? trimmed : null;
};

export async function buildClientHtmlReport(
  markdown: string,
  targetTask: AgentTask,
  options: { includeMetadata: boolean; compactMode: boolean },
): Promise<string> {
  const safeMarked = new Marked({
    renderer: {
      html({ text }) {
        return escapeHtml(text);
      },
      link({ href, title, tokens }) {
        const label = this.parser.parseInline(tokens);
        const safeHref = safeReportUrl(href);
        if (!safeHref) return label;
        const titleAttr = title ? ` title="${escapeHtml(title)}"` : "";
        return `<a href="${escapeHtml(safeHref)}"${titleAttr} target="_blank" rel="noopener noreferrer">${label}</a>`;
      },
      image({ href, title, text }) {
        const safeHref = safeReportImageUrl(href);
        if (!safeHref) return escapeHtml(text || "");
        const titleAttr = title ? ` title="${escapeHtml(title)}"` : "";
        return `<img src="${escapeHtml(safeHref)}" alt="${escapeHtml(text || "")}"${titleAttr} />`;
      },
    },
  });
  const contentHtml = await safeMarked.parse(markdown);
  const score = targetTask.security_score;
  const scoreDisplay = score?.toFixed(0) ?? "—";
  const totalFindings = targetTask.findings_count || 0;
  const criticalCount = targetTask.critical_count || 0;
  const highCount = targetTask.high_count || 0;
  const verifiedCount = targetTask.verified_count || 0;
  const reportDomain = resolveReportDomain(targetTask.audit_domain);
  const reportTitle = escapeHtml(reportDomainTitle(reportDomain));
  const taskName = options.includeMetadata
    ? escapeHtml(formatTitle(targetTask.name || "") || `Task ${targetTask.id.slice(0, 8)}`)
    : "";
  const generateDate = escapeHtml(
    new Date().toLocaleString(uiLocale(), {
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    }),
  );

  return `<!DOCTYPE html>
<html lang="${escapeHtml(uiLocale())}">
<head>
  <meta charset="UTF-8">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:;">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>ShadowLens — ${reportTitle}${taskName ? " — " + taskName : ""}</title>
  <style>
    :root {
      color-scheme: light dark;
      --sl-bg: #f6f7fa;
      --sl-surface: #ffffff;
      --sl-sunken: #eff2f6;
      --sl-border: #dce1ea;
      --sl-ink: #171e2b;
      --sl-ink-secondary: #3c4658;
      --sl-ink-muted: #596579;
      --sl-accent: #4356c8;
      --sl-secondary: #08768c;
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --sl-bg: #0b0d13;
        --sl-surface: #12151e;
        --sl-sunken: #080a0f;
        --sl-border: #272d3a;
        --sl-ink: #e8ecf4;
        --sl-ink-secondary: #c2cad8;
        --sl-ink-muted: #9aa5b8;
        --sl-accent: #99a9ff;
        --sl-secondary: #76d8ec;
      }
    }
    *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--sl-bg);
      color: var(--sl-ink-secondary);
      line-height: 1.65;
      font-size: 14px;
    }
    .container { max-width: 920px; margin: 0 auto; padding: 0 1.5rem; }
    .header { background: var(--sl-surface); border-bottom: 1px solid var(--sl-border); padding: 1.15rem 0; }
    .header-content { display: flex; justify-content: space-between; align-items: center; gap: 1rem; }
    .brand { display: inline-flex; align-items: center; gap: 0.5rem; color: var(--sl-ink); font-weight: 700; }
    .header-title { font-size: 1.1rem; font-weight: 600; color: var(--sl-ink); flex: 1; text-align: center; }
    .header-meta { font-size: 0.75rem; font-family: ui-monospace, monospace; color: var(--sl-ink-muted); }
    .summary { display: flex; gap: 1.5rem; padding: 0.85rem 0; border-bottom: 1px solid var(--sl-border); font-family: ui-monospace, monospace; font-size: 0.8rem; color: var(--sl-ink-muted); }
    .summary strong { color: var(--sl-ink); }
    .main { padding: 1.75rem 0 2.5rem; }
    .article { background: var(--sl-surface); border: 1px solid var(--sl-border); border-radius: 10px; padding: 1.75rem 2rem; }
    h1, h2, h3 { color: var(--sl-ink); margin: 1.25rem 0 0.6rem; }
    p, li { margin-bottom: 0.55rem; }
    ul, ol { margin-left: 1.35rem; }
    pre { background: var(--sl-sunken); border: 1px solid var(--sl-border); border-radius: 6px; padding: 0.85rem; overflow-x: auto; margin: 0.8rem 0; }
    code { font-family: ui-monospace, monospace; font-size: 0.86em; }
    a { color: var(--sl-accent); }
    ${options.compactMode ? ".article { padding: 1rem 1.25rem; } p, pre { margin: 0.3rem 0; }" : ""}
  </style>
</head>
<body>
  <header class="header">
    <div class="container">
      <div class="header-content">
        <div class="brand">${SHADOWLENS_REPORT_MARK_SVG(18)}<span>ShadowLens</span></div>
        <h1 class="header-title">${taskName || reportTitle}</h1>
        ${options.includeMetadata ? `<div class="header-meta">${generateDate}</div>` : ""}
      </div>
    </div>
  </header>
  <section class="container summary">
    <span>Score: <strong>${scoreDisplay}</strong></span>
    <span>Findings: <strong>${totalFindings}</strong></span>
    <span>Crit/High: <strong>${criticalCount + highCount}</strong></span>
    <span>Verified: <strong>${verifiedCount}</strong></span>
  </section>
  <main class="main">
    <div class="container">
      <article class="article">${contentHtml}</article>
    </div>
  </main>
</body>
</html>`;
}
