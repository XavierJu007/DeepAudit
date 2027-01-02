/**
 * Report Export Dialog (v26 First-Principles Redesign)
 * Focal point: large live preview + one-click Deliverable ZIP bundle download.
 * Interactive HTML v2 and 16:9 Slides render strictly inside sandbox="allow-scripts"
 * iframes (never allow-same-origin).
 */

import { useTranslation } from "react-i18next";
import { uiLocale } from "@/i18n";
import { useState, useEffect, useLayoutEffect, useCallback, memo, useMemo, useRef } from "react";
import { Marked } from "marked";
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Switch } from "@/components/ui/switch";
import { toast } from "sonner";
import {
  AlertTriangle,
  Archive,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  Download,
  FileCode,
  FileCode2,
  FileDown,
  FileJson,
  FileSpreadsheet,
  FileText,
  Loader2,
  Presentation,
  RefreshCw,
  Search,
  Settings2,
  Terminal,
} from "lucide-react";
import { apiClient } from "@/shared/api/serverClient";
import type { AgentTask, AgentFinding } from "@/shared/api/agentTasks";
import { cn } from "@/shared/utils/utils";
import { formatTitle } from "../utils";
import {
  compactMarkdown,
  DEFAULT_EXPORT_OPTIONS,
  downloadAgentReportFormat,
  exportAgentSarif,
  filteredReportMarkdown,
  isHtmlDocument,
  reportDomainTitle,
  resolveReportDomain,
  serializeReportJson,
  type ExportOptions,
} from "../reportExport";

// ============ Types ============

type ReportFormat = "markdown" | "json" | "html" | "slides" | "pdf" | "csv" | "sarif";

interface ReportExportDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  task: AgentTask | null;
  findings: AgentFinding[];
}

interface ReportPreview {
  content: string;
  key: string;
  isBackendHtml: boolean;
  loading: boolean;
  error: string | null;
}

// ============ Constants ============

const FORMAT_ORDER: ReportFormat[] = [
  "markdown",
  "json",
  "html",
  "slides",
  "pdf",
  "csv",
  "sarif",
];

const FORMAT_META: Record<
  ReportFormat,
  {
    labelKey?: string;
    staticLabel?: string;
    downloadLabel: string;
    extension: string;
    mime: string;
    icon: React.ReactNode;
    previewable: boolean;
  }
> = {
  markdown: {
    staticLabel: "Markdown",
    downloadLabel: "Markdown",
    extension: ".md",
    mime: "text/markdown",
    icon: <FileText className="w-3.5 h-3.5 shrink-0" />,
    previewable: true,
  },
  json: {
    staticLabel: "JSON",
    downloadLabel: "JSON",
    extension: ".json",
    mime: "application/json",
    icon: <FileJson className="w-3.5 h-3.5 shrink-0" />,
    previewable: true,
  },
  html: {
    labelKey: "agent:reportTabHtmlV2",
    downloadLabel: "HTML",
    extension: ".html",
    mime: "text/html",
    icon: <FileCode className="w-3.5 h-3.5 shrink-0" />,
    previewable: true,
  },
  slides: {
    labelKey: "agent:reportTabSlides",
    downloadLabel: "Slides",
    extension: ".html",
    mime: "text/html",
    icon: <Presentation className="w-3.5 h-3.5 shrink-0" />,
    previewable: true,
  },
  pdf: {
    labelKey: "agent:reportTabPdfV2",
    downloadLabel: "PDF",
    extension: ".pdf",
    mime: "application/pdf",
    icon: <FileDown className="w-3.5 h-3.5 shrink-0" />,
    previewable: false,
  },
  csv: {
    labelKey: "agent:reportTabCsv",
    downloadLabel: "CSV",
    extension: ".csv",
    mime: "text/csv; charset=utf-8",
    icon: <FileSpreadsheet className="w-3.5 h-3.5 shrink-0" />,
    previewable: false,
  },
  sarif: {
    labelKey: "agent:reportTabSarif",
    downloadLabel: "SARIF",
    extension: ".sarif",
    mime: "application/sarif+json",
    icon: <FileCode2 className="w-3.5 h-3.5 shrink-0" />,
    previewable: false,
  },
};

const SHADOWLENS_REPORT_MARK_SVG = (size: number) =>
  `<svg width="${size}" height="${size}" viewBox="0 0 40 40" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">` +
  `<path d="M 6.71 30.60 A 17 17 0 0 1 30.60 6.71 L 28.04 9.28 A 13.4 13.4 0 0 0 9.28 28.04 Z" fill="currentColor"/>` +
  `<path d="M 33.29 9.40 A 17 17 0 0 1 9.40 33.29 L 11.96 30.72 A 13.4 13.4 0 0 0 30.72 11.96 Z" fill="currentColor"/>` +
  `<path d="M 20 10.2 A 9.8 9.8 0 1 0 29.8 20 A 8.95 8.95 0 1 1 20 10.2 Z" fill="currentColor" fill-opacity="0.65"/>` +
  `<path d="M 20 14.2 Q 20.8 19.2 25.8 20 Q 20.8 20.8 20 25.8 Q 19.2 20.8 14.2 20 Q 19.2 19.2 20 14.2 Z" fill="var(--sl-secondary)"/>` +
  `</svg>`;

// ============ Helpers ============

function formatBytes(bytes: number): string {
  if (bytes === 0) return "0 B";
  const k = 1024;
  const sizes = ["B", "KB", "MB"];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return `${parseFloat((bytes / Math.pow(k, i)).toFixed(1))} ${sizes[i]}`;
}

const escapeHtml = (value: string): string =>
  value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");

const safeReportUrl = (href?: string | null): string | null => {
  if (!href) return null;
  const trimmed = href.trim();
  if (trimmed.startsWith("//")) return null;
  if (trimmed.startsWith("#") || trimmed.startsWith("/")) return trimmed;
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === "http:" || parsed.protocol === "https:" || parsed.protocol === "mailto:"
      ? trimmed
      : null;
  } catch {
    return null;
  }
};

const SAFE_DATA_IMAGE_RE = /^data:image\/(?:png|jpe?g|gif|webp)(?:;charset=[^;,]+)?;base64,[A-Za-z0-9+/=\s]+$/i;

const safeReportImageUrl = (href?: string | null): string | null => {
  if (!href) return null;
  const trimmed = href.trim();
  return SAFE_DATA_IMAGE_RE.test(trimmed) ? trimmed : null;
};

const ENRICHABLE_FINDING_FIELDS = [
  "verification_status",
  "verification_artifact",
  "poc_code",
  "poc_script",
  "poc_steps",
  "poc_output",
  "expected_observation",
  "suppressed",
  "suppression_rule",
] as const;

function enrichJsonReport(
  rawData: unknown,
  task: AgentTask | null,
  findings: AgentFinding[],
): unknown {
  const report = typeof rawData === "string" ? JSON.parse(rawData) : rawData;
  if (!report || typeof report !== "object" || Array.isArray(report)) return rawData;
  const record = report as Record<string, unknown>;
  const byId = new Map<string, AgentFinding>();
  for (const item of findings) {
    if (item?.id) byId.set(item.id, item);
  }
  const nextFindings = Array.isArray(record.findings)
    ? record.findings.map((entry) => {
        if (!entry || typeof entry !== "object" || Array.isArray(entry)) return entry;
        const findingObj = entry as Record<string, unknown>;
        const match = typeof findingObj.id === "string" ? byId.get(findingObj.id) : undefined;
        if (!match) return entry;
        let patched: Record<string, unknown> | null = null;
        for (const key of ENRICHABLE_FINDING_FIELDS) {
          if (findingObj[key] == null && match[key] != null) {
            if (!patched) patched = { ...findingObj };
            patched[key] = match[key];
          }
        }
        return patched ?? entry;
      })
    : record.findings;

  const hasSuppressedArray =
    Array.isArray(record.suppressed_findings) && record.suppressed_findings.length > 0;
  const hasInlineSuppressed =
    Array.isArray(nextFindings) &&
    nextFindings.some(
      (item) => item && typeof item === "object" && (item as Record<string, unknown>).suppressed === true,
    );
  const localSuppressed =
    !hasSuppressedArray && !hasInlineSuppressed
      ? findings.filter((item) => item.suppressed === true)
      : null;

  const repoStats = record.repo_stats as Record<string, unknown> | null | undefined;
  const hasChains =
    (Array.isArray(record.composed_attack_chains) && record.composed_attack_chains.length > 0) ||
    (repoStats &&
      typeof repoStats === "object" &&
      Array.isArray(repoStats.composed_attack_chains) &&
      repoStats.composed_attack_chains.length > 0);
  const taskChains = task?.repo_stats?.composed_attack_chains;
  const fallbackChains =
    !hasChains && Array.isArray(taskChains) && taskChains.length > 0 ? taskChains : null;

  if (nextFindings === record.findings && !localSuppressed?.length && !fallbackChains) {
    return report;
  }
  return {
    ...record,
    findings: nextFindings,
    ...(localSuppressed && localSuppressed.length > 0 ? { suppressed_findings: localSuppressed } : {}),
    ...(fallbackChains ? { composed_attack_chains: fallbackChains } : {}),
  };
}

function isEditableElement(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName;
  return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || target.isContentEditable;
}

// ============ Preview Sub-Components ============

const PreviewSkeleton = memo(function PreviewSkeleton() {
  return (
    <div className="space-y-4 p-6 animate-pulse">
      <div className="h-5 bg-muted/40 rounded w-2/3" />
      <div className="space-y-2">
        <div className="h-3.5 bg-muted/30 rounded w-full" />
        <div className="h-3.5 bg-muted/30 rounded w-5/6" />
        <div className="h-3.5 bg-muted/30 rounded w-4/6" />
      </div>
      <div className="h-24 bg-muted/25 rounded" />
      <div className="space-y-2">
        <div className="h-3.5 bg-muted/30 rounded w-full" />
        <div className="h-3.5 bg-muted/30 rounded w-3/4" />
      </div>
    </div>
  );
});

const MarkdownPreview = memo(function MarkdownPreview({
  content,
  searchQuery = "",
}: {
  content: string;
  searchQuery?: string;
}) {
  const highlightText = useCallback((text: string, query: string) => {
    if (!query) return text;
    const regex = new RegExp(`(${query.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")})`, "gi");
    return text.split(regex).map((part, i) =>
      i % 2 === 1 ? (
        <mark key={i} className="bg-primary/30 text-foreground px-0.5 rounded">
          {part}
        </mark>
      ) : (
        part
      ),
    );
  }, []);

  const renderInline = (text: string) => {
    const tokens = text.split(/(\*\*[^*]+\*\*|`[^`]+`)/g);
    return tokens.map((token, i) => {
      if (token.startsWith("**") && token.endsWith("**") && token.length > 4) {
        return (
          <strong key={i} className="text-foreground font-semibold">
            {highlightText(token.slice(2, -2), searchQuery)}
          </strong>
        );
      }
      if (token.startsWith("`") && token.endsWith("`") && token.length > 2) {
        return (
          <code key={i} className="px-1 py-0.5 mx-0.5 rounded bg-surface-sunken border border-border/60 font-mono text-xs text-foreground">
            {highlightText(token.slice(1, -1), searchQuery)}
          </code>
        );
      }
      return <span key={i}>{highlightText(token, searchQuery)}</span>;
    });
  };

  const lines = content.split("\n");
  const elements: React.ReactNode[] = [];
  let inCodeBlock = false;
  let codeContent: string[] = [];
  let codeLanguage = "";

  lines.forEach((line, index) => {
    if (line.startsWith("```")) {
      if (inCodeBlock) {
        elements.push(
          <div key={`code-${index}`} className="my-3 rounded border border-border/60 bg-surface-sunken overflow-hidden">
            <div className="flex items-center justify-between px-3 py-1.5 border-b border-border/50 text-[11px] font-mono text-muted-foreground uppercase">
              <span>{codeLanguage || "code"}</span>
              <Terminal className="w-3 h-3" />
            </div>
            <pre className="p-3 text-xs font-mono text-foreground overflow-x-auto leading-5">
              {codeContent.map((codeLine, i) => (
                <div key={i}>{highlightText(codeLine, searchQuery) || " "}</div>
              ))}
            </pre>
          </div>,
        );
        codeContent = [];
        codeLanguage = "";
        inCodeBlock = false;
      } else {
        inCodeBlock = true;
        codeLanguage = line.slice(3).trim();
      }
      return;
    }

    if (inCodeBlock) {
      codeContent.push(line);
      return;
    }

    if (line.startsWith("# ")) {
      elements.push(
        <h1 key={index} className="text-lg font-semibold text-foreground mt-5 first:mt-0 mb-3 pb-2 border-b border-border/60">
          {highlightText(line.slice(2), searchQuery)}
        </h1>,
      );
      return;
    }
    if (line.startsWith("## ")) {
      elements.push(
        <h2 key={index} className="text-base font-semibold text-foreground mt-5 mb-2">
          {highlightText(line.slice(3), searchQuery)}
        </h2>,
      );
      return;
    }
    if (line.startsWith("### ")) {
      elements.push(
        <h3 key={index} className="text-sm font-semibold text-foreground mt-4 mb-1.5 pl-2.5 border-l-2 border-primary/60">
          {highlightText(line.slice(4), searchQuery)}
        </h3>,
      );
      return;
    }
    if (/^---+$/.test(line)) {
      elements.push(<hr key={index} className="my-4 border-border/60" />);
      return;
    }
    if (/^[-*]\s/.test(line)) {
      elements.push(
        <div key={index} className="flex gap-2.5 text-sm text-foreground ml-2 my-1">
          <span className="text-primary mt-1.5 text-[10px]">●</span>
          <span className="flex-1 leading-relaxed">{renderInline(line.slice(2))}</span>
        </div>,
      );
      return;
    }
    if (line.includes("**") || line.includes("`")) {
      elements.push(
        <p key={index} className="text-sm text-foreground my-1.5 leading-relaxed">
          {renderInline(line)}
        </p>,
      );
      return;
    }
    if (line.trim() === "") {
      elements.push(<div key={index} className="h-2" />);
      return;
    }
    elements.push(
      <p key={index} className="text-sm text-foreground my-1.5 leading-relaxed">
        {highlightText(line, searchQuery)}
      </p>,
    );
  });

  return <div className="max-w-none">{elements}</div>;
});

const JsonPreview = memo(function JsonPreview({
  content,
  searchQuery = "",
}: {
  content: string;
  searchQuery?: string;
}) {
  const renderHighlightedJson = (jsonText: string) => {
    if (searchQuery) {
      const regex = new RegExp(`(${searchQuery.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")})`, "gi");
      return jsonText.split(regex).map((part, idx) =>
        idx % 2 === 1 ? (
          <mark key={idx} className="bg-primary/30 text-foreground px-0.5 rounded">
            {part}
          </mark>
        ) : (
          <span key={idx}>{part}</span>
        ),
      );
    }
    const tokenRegex = /("(?:\\.|[^"\\])*")(\s*:)?|\b(true|false|null)\b|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g;
    const nodes: React.ReactNode[] = [];
    let lastIndex = 0;
    let key = 0;
    let match: RegExpExecArray | null;
    while ((match = tokenRegex.exec(jsonText)) !== null) {
      if (match.index > lastIndex) nodes.push(jsonText.slice(lastIndex, match.index));
      const [full, strToken, colonSuffix, boolNull] = match;
      if (strToken !== undefined) {
        if (colonSuffix) {
          nodes.push(<span key={key++} className="text-violet-600 dark:text-violet-400">{strToken}</span>);
          nodes.push(colonSuffix);
        } else {
          nodes.push(<span key={key++} className="text-emerald-600 dark:text-emerald-400">{strToken}</span>);
        }
      } else if (boolNull !== undefined) {
        nodes.push(
          <span key={key++} className={boolNull === "null" ? "text-muted-foreground" : "text-sky-600 dark:text-sky-400"}>
            {boolNull}
          </span>,
        );
      } else {
        nodes.push(<span key={key++} className="text-amber-600 dark:text-amber-400">{full}</span>);
      }
      lastIndex = match.index + full.length;
    }
    if (lastIndex < jsonText.length) nodes.push(jsonText.slice(lastIndex));
    return nodes;
  };

  return (
    <pre className="text-xs font-mono text-foreground whitespace-pre-wrap leading-5">
      {renderHighlightedJson(content)}
    </pre>
  );
});

const HtmlSourcePreview = memo(function HtmlSourcePreview({
  content,
  searchQuery = "",
}: {
  content: string;
  searchQuery?: string;
}) {
  const { t: translate } = useTranslation();
  const truncatedContent = content.slice(0, 5000);
  const isTruncated = content.length > 5000;

  const renderHighlightedHtml = (html: string) => {
    if (searchQuery) {
      const regex = new RegExp(`(${searchQuery.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")})`, "gi");
      return html.split(regex).map((part, idx) =>
        idx % 2 === 1 ? (
          <mark key={idx} className="bg-primary/30 text-foreground px-0.5 rounded">
            {part}
          </mark>
        ) : (
          <span key={idx}>{part}</span>
        ),
      );
    }
    const tokenRegex = /(<!DOCTYPE[^>]*>|<\/?[a-zA-Z][a-zA-Z0-9-]*|\s+[a-zA-Z-:]+(?==)|"[^"]*"|\/?>)/gi;
    const nodes: React.ReactNode[] = [];
    let lastIndex = 0;
    let key = 0;
    let match: RegExpExecArray | null;
    while ((match = tokenRegex.exec(html)) !== null) {
      if (match.index > lastIndex) nodes.push(html.slice(lastIndex, match.index));
      const token = match[0];
      let cls = "text-muted-foreground";
      if (token.startsWith("<!DOCTYPE")) cls = "text-muted-foreground";
      else if (token.startsWith("<") || token === ">" || token === "/>") cls = "text-rose-500 dark:text-rose-400";
      else if (token.startsWith('"')) cls = "text-emerald-600 dark:text-emerald-400";
      else cls = "text-amber-600 dark:text-amber-400";
      nodes.push(<span key={key++} className={cls}>{token}</span>);
      lastIndex = match.index + token.length;
    }
    if (lastIndex < html.length) nodes.push(html.slice(lastIndex));
    return nodes;
  };

  return (
    <div>
      <pre className="text-xs font-mono text-muted-foreground whitespace-pre-wrap leading-5">
        {renderHighlightedHtml(truncatedContent)}
      </pre>
      {isTruncated && (
        <p className="mt-4 pt-3 border-t border-border/60 text-center text-xs text-muted-foreground">
          {translate("agent:previewTruncatedDownloadTheReportToSeeTheFull")}
        </p>
      )}
    </div>
  );
});

// ============ Main Component ============

export const ReportExportDialog = memo(function ReportExportDialog({
  open,
  onOpenChange,
  task,
  findings,
}: ReportExportDialogProps) {
  const { t: translate } = useTranslation();
  const [activeFormat, setActiveFormat] = useState<ReportFormat>("markdown");
  const [loadedPreview, setPreview] = useState<ReportPreview>({
    content: "",
    key: "",
    isBackendHtml: false,
    loading: false,
    error: null,
  });
  const [copied, setCopied] = useState(false);
  const [downloading, setDownloading] = useState(false);
  const [exportingBundle, setExportingBundle] = useState(false);
  const [exportingInteractiveHtml, setExportingInteractiveHtml] = useState(false);
  const [downloadSuccess, setDownloadSuccess] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const [exportOptions, setExportOptions] = useState<ExportOptions>(DEFAULT_EXPORT_OPTIONS);
  const [optionsExpanded, setOptionsExpanded] = useState(false);

  const previewCache = useRef<Map<string, { content: string; isBackendHtml: boolean }>>(new Map());
  const reportSources = useRef(new Map<string, unknown>());
  const previewRequest = useRef(0);
  const printFrame = useRef<HTMLIFrameElement | null>(null);

  const cacheKey = JSON.stringify([task?.id, activeFormat, uiLocale(), exportOptions]);
  const isPreviewable = FORMAT_META[activeFormat].previewable;
  const preview =
    !isPreviewable
      ? { content: "", isBackendHtml: false, loading: false, error: null }
      : loadedPreview.key === cacheKey
        ? loadedPreview
        : { content: "", isBackendHtml: false, loading: true, error: null };

  const searchMatchCount = useMemo(() => {
    if (!searchQuery || !preview.content || preview.isBackendHtml) return 0;
    const regex = new RegExp(searchQuery.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "gi");
    return (preview.content.match(regex) || []).length;
  }, [searchQuery, preview.content, preview.isBackendHtml]);

  const generateHtmlReport = useCallback(
    async (markdown: string, targetTask: AgentTask): Promise<string> => {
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
      const taskName = exportOptions.includeMetadata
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
    ${exportOptions.compactMode ? ".article { padding: 1rem 1.25rem; } p, pre { margin: 0.3rem 0; }" : ""}
  </style>
</head>
<body>
  <header class="header">
    <div class="container">
      <div class="header-content">
        <div class="brand">${SHADOWLENS_REPORT_MARK_SVG(18)}<span>ShadowLens</span></div>
        <h1 class="header-title">${taskName || reportTitle}</h1>
        ${exportOptions.includeMetadata ? `<div class="header-meta">${generateDate}</div>` : ""}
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
    },
    [exportOptions.includeMetadata, exportOptions.compactMode],
  );

  const fetchPreview = useCallback(
    async (forceRefresh = false) => {
      if (!task || !FORMAT_META[activeFormat].previewable) return;
      const request = ++previewRequest.current;
      if (forceRefresh) {
        reportSources.current.clear();
        previewCache.current.clear();
      }
      const cached = previewCache.current.get(cacheKey);
      if (cached !== undefined) {
        setPreview({ key: cacheKey, ...cached, loading: false, error: null });
        return;
      }

      setPreview({ key: cacheKey, content: "", isBackendHtml: false, loading: true, error: null });
      try {
        const filtered =
          !exportOptions.includeCodeSnippets ||
          !exportOptions.includeMetadata ||
          !exportOptions.includeRemediation;
        const reportDomain = resolveReportDomain(task.audit_domain);
        const locale = uiLocale();

        if (activeFormat === "slides") {
          const sourceKey = JSON.stringify([task.id, "slides", locale]);
          let data = reportSources.current.get(sourceKey);
          if (data === undefined) {
            const response = await apiClient.get(`/agent-tasks/${task.id}/report`, {
              params: { format: "slides", locale },
              responseType: "text",
            });
            if (request !== previewRequest.current) return;
            data = response.data;
            reportSources.current.set(sourceKey, data);
          }
          if (typeof data !== "string") throw new Error("Invalid slides content");
          previewCache.current.set(cacheKey, { content: data, isBackendHtml: true });
          setPreview({ key: cacheKey, content: data, isBackendHtml: true, loading: false, error: null });
          return;
        }

        if (activeFormat === "html" && !filtered && !exportOptions.compactMode) {
          const sourceKey = JSON.stringify([task.id, "html", locale]);
          let data = reportSources.current.get(sourceKey);
          if (data === undefined) {
            const response = await apiClient.get(`/agent-tasks/${task.id}/report`, {
              params: { format: "html", locale },
              responseType: "text",
            });
            if (request !== previewRequest.current) return;
            data = response.data;
            reportSources.current.set(sourceKey, data);
          }
          if (typeof data !== "string") throw new Error("Invalid report content");
          if (isHtmlDocument(data)) {
            previewCache.current.set(cacheKey, { content: data, isBackendHtml: true });
            setPreview({ key: cacheKey, content: data, isBackendHtml: true, loading: false, error: null });
            return;
          }
          const html = await generateHtmlReport(data, task);
          if (request !== previewRequest.current) return;
          previewCache.current.set(cacheKey, { content: html, isBackendHtml: false });
          setPreview({ key: cacheKey, content: html, isBackendHtml: false, loading: false, error: null });
          return;
        }

        const needsStructuredMarkdown =
          filtered ||
          reportDomain !== "security" ||
          findings.some((item) => item.suppressed === true);
        const format = activeFormat === "json" || needsStructuredMarkdown ? "json" : "markdown";
        const sourceKey = JSON.stringify([task.id, format, locale]);
        let data = reportSources.current.get(sourceKey);
        if (data === undefined) {
          const response = await apiClient.get(`/agent-tasks/${task.id}/report`, {
            params: { format, locale },
            responseType: format === "json" ? "json" : "text",
          });
          if (request !== previewRequest.current) return;
          data = response.data;
          reportSources.current.set(sourceKey, data);
        }
        const source =
          format === "json"
            ? serializeReportJson(enrichJsonReport(data, task, findings), exportOptions)
            : data;
        if (typeof source !== "string") throw new Error("Invalid report content");
        let content = source;
        if (activeFormat !== "json") {
          if (needsStructuredMarkdown) {
            content = filteredReportMarkdown(content, { auditDomain: reportDomain });
          }
          if (exportOptions.compactMode) content = compactMarkdown(content);
          if (activeFormat === "html") content = await generateHtmlReport(content, task);
        }
        if (request !== previewRequest.current) return;
        previewCache.current.set(cacheKey, { content, isBackendHtml: false });
        setPreview({ key: cacheKey, content, isBackendHtml: false, loading: false, error: null });
      } catch {
        if (request === previewRequest.current) {
          setPreview({
            key: cacheKey,
            content: "",
            isBackendHtml: false,
            loading: false,
            error: translate("agent:couldNotLoadPreviewTryAgain"),
          });
        }
      }
    },
    [task, activeFormat, exportOptions, cacheKey, translate, generateHtmlReport, findings],
  );

  useEffect(() => {
    if (open && task && isPreviewable) {
      void fetchPreview();
    }
    return () => {
      previewRequest.current++;
    };
  }, [open, task, isPreviewable, fetchPreview]);

  useEffect(() => {
    if (!open) {
      reportSources.current.clear();
      previewCache.current.clear();
      setPreview({ key: "", content: "", isBackendHtml: false, loading: false, error: null });
      setSearchQuery("");
      setDownloadSuccess(false);
    }
  }, [open]);

  useLayoutEffect(() => () => { printFrame.current?.remove(); }, [open, cacheKey]);

  const handleCopy = useCallback(async () => {
    if (!preview.content) return;
    try {
      await navigator.clipboard.writeText(preview.content);
      setCopied(true);
      toast.success(translate("common:copiedToClipboard"));
      setTimeout(() => setCopied(false), 2000);
    } catch {
      toast.error(translate("agent:copyFailed"));
    }
  }, [preview.content, translate]);

  const handleDownload = useCallback(async () => {
    if (!task) return;
    if (isPreviewable && !preview.content) return;

    setDownloading(true);
    try {
      const meta = FORMAT_META[activeFormat];
      if (activeFormat === "pdf") {
        await downloadAgentReportFormat(task.id, "pdf", uiLocale());
        toast.success(translate("agent:reportPdfV2Exported"));
      } else if (activeFormat === "csv") {
        await downloadAgentReportFormat(task.id, "csv", uiLocale());
        toast.success(translate("agent:reportCsvExported"));
      } else if (activeFormat === "sarif") {
        await exportAgentSarif(task.id);
        toast.success(translate("audit:sarifExported"));
      } else {
        const filename = exportOptions.includeMetadata
          ? `shadowlens-report-${task.name || task.id.slice(0, 8)}-${new Date().toISOString().slice(0, 10)}${meta.extension}`
          : `shadowlens-report${meta.extension}`;
        const blob = new Blob([preview.content], { type: meta.mime });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
        toast.success(
          activeFormat === "slides"
            ? translate("agent:reportSlidesExported")
            : translate("agent:reportExportedAs", { label: meta.downloadLabel }),
        );
      }

      setDownloadSuccess(true);
      setTimeout(() => {
        onOpenChange(false);
      }, 800);
    } catch {
      toast.error(translate("common:couldNotExportReportTryAgain"));
    } finally {
      setDownloading(false);
    }
  }, [task, activeFormat, isPreviewable, preview.content, exportOptions.includeMetadata, translate, onOpenChange]);

  const handleExportBundle = async () => {
    if (!task || exportingBundle) return;
    setExportingBundle(true);
    try {
      await downloadAgentReportFormat(task.id, "bundle", uiLocale());
      toast.success(translate("agent:reportBundleExported"));
    } catch {
      toast.error(translate("agent:reportBundleExportFailed"));
    } finally {
      setExportingBundle(false);
    }
  };

  const handleExportInteractiveHtml = async () => {
    if (!task || exportingInteractiveHtml) return;
    setExportingInteractiveHtml(true);
    try {
      await downloadAgentReportFormat(task.id, "html", uiLocale());
      toast.success(translate("agent:interactiveHtmlExported"));
    } catch {
      toast.error(translate("agent:interactiveHtmlExportFailed"));
    } finally {
      setExportingInteractiveHtml(false);
    }
  };

  useLayoutEffect(() => {
    if (!open) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key === "c" && !window.getSelection()?.toString() && !isEditableElement(e.target)) {
        e.preventDefault();
        void handleCopy();
      }
      if ((e.metaKey || e.ctrlKey) && e.key === "s") {
        e.preventDefault();
        void handleDownload();
      }
      if (isEditableElement(e.target)) return;
      if (e.key === "1") setActiveFormat("markdown");
      if (e.key === "2") setActiveFormat("json");
      if (e.key === "3") setActiveFormat("html");
      if (e.key === "4") setActiveFormat("slides");
      if (e.key === "5") setActiveFormat("pdf");
      if (e.key === "6") setActiveFormat("csv");
      if (e.key === "7") setActiveFormat("sarif");
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [open, handleCopy, handleDownload]);

  function printHtmlReport() {
    if (activeFormat !== "html" || !preview.content) return;
    printFrame.current?.remove();
    const frame = document.createElement("iframe");
    printFrame.current = frame;
    frame.title = translate("agent:printOrSavePdf");
    frame.setAttribute("sandbox", "allow-same-origin allow-modals");
    frame.style.cssText = "position:fixed;width:0;height:0;border:0";
    frame.onload = () => {
      const target = frame.contentWindow;
      if (!target) return;
      target.addEventListener("afterprint", () => frame.remove(), { once: true });
      target.print();
    };
    frame.srcdoc = preview.content;
    document.body.appendChild(frame);
  }

  if (!task) return null;

  const activeMeta = FORMAT_META[activeFormat];
  const highCritCount = (task.critical_count || 0) + (task.high_count || 0);
  const formatTabLabel = (fmt: ReportFormat) =>
    FORMAT_META[fmt].labelKey ? translate(FORMAT_META[fmt].labelKey!) : FORMAT_META[fmt].staticLabel!;

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="flex flex-col max-w-6xl h-[92vh] bg-background border-border p-0 gap-0 overflow-hidden shadow-2xl">
        {/* Compact Header: Title + Quiet Metric Line + Primary Deliverable ZIP */}
        <div className="shrink-0 pl-6 pr-12 py-4 border-b border-border bg-card flex flex-wrap items-center justify-between gap-4">
          <DialogHeader className="min-w-0 flex-1 space-y-1">
            <DialogTitle className="text-base font-semibold tracking-tight text-foreground truncate">
              {translate("common:exportAuditReport")}
            </DialogTitle>
            <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 text-xs text-muted-foreground font-mono tabular-nums">
              {exportOptions.includeMetadata && (
                <span className="truncate max-w-[260px]">
                  {formatTitle(task.name || "") || `Task ${task.id.slice(0, 8)}`}
                </span>
              )}
              <span>
                {translate("agent:reportStatActive")} <strong className="text-foreground">{task.findings_count || 0}</strong>
              </span>
              <span aria-hidden="true" className="text-border">·</span>
              <span>
                {translate("agent:reportStatHighCrit")}{" "}
                <strong className={highCritCount > 0 ? "text-severity-critical" : "text-foreground"}>
                  {highCritCount}
                </strong>
              </span>
              <span aria-hidden="true" className="text-border">·</span>
              <span>
                {translate("agent:reportStatVerified")} <strong className="text-success">{task.verified_count || 0}</strong>
              </span>
            </div>
          </DialogHeader>

          <Button
            type="button"
            onClick={() => void handleExportBundle()}
            disabled={exportingBundle}
            className="h-9 px-4 bg-primary text-primary-foreground hover:bg-primary/90 text-xs font-medium shrink-0"
          >
            {exportingBundle ? (
              <Loader2 className="w-3.5 h-3.5 mr-2 animate-spin" />
            ) : (
              <Archive className="w-3.5 h-3.5 mr-2" />
            )}
            {exportingBundle ? translate("agent:reportBundleExporting") : translate("agent:reportBundleZip")}
          </Button>
        </div>

        {/* Clean Single-Row Hairline Format Tabs (No card boxes) */}
        <div
          role="group"
          aria-label={translate("agent:selectFormat")}
          className="shrink-0 flex items-center gap-1 overflow-x-auto px-6 border-b border-border bg-card/60"
        >
          {FORMAT_ORDER.map((fmt) => {
            const meta = FORMAT_META[fmt];
            const isActive = fmt === activeFormat;
            return (
              <button
                key={fmt}
                type="button"
                aria-pressed={isActive}
                onClick={() => setActiveFormat(fmt)}
                className={cn(
                  "relative -mb-px flex items-center gap-1.5 px-3 py-2.5 text-xs font-medium whitespace-nowrap border-b-2 transition-colors",
                  isActive
                    ? "border-primary text-foreground"
                    : "border-transparent text-muted-foreground hover:text-foreground",
                )}
              >
                <span className={isActive ? "text-primary" : "text-muted-foreground"}>{meta.icon}</span>
                <span>{formatTabLabel(fmt)}</span>
              </button>
            );
          })}
        </div>

        {/* Focal Area: Large Live Preview */}
        <div className="flex-1 min-h-0 flex flex-col bg-surface-sunken">
          {isPreviewable && (
            <div className="shrink-0 flex items-center justify-between gap-3 px-6 py-2 border-b border-border/60 bg-background/80">
              <div className="flex items-center gap-3 text-xs text-muted-foreground font-mono tabular-nums">
                <span>{formatTabLabel(activeFormat)}</span>
                {preview.content && <span>{formatBytes(preview.content.length)}</span>}
              </div>

              <div className="flex items-center gap-2">
                {!preview.isBackendHtml && (
                  <div className="flex items-center gap-1.5 px-2 py-1 rounded border border-border/70 bg-surface-sunken">
                    <Search className="w-3 h-3 text-muted-foreground" />
                    <input
                      type="text"
                      value={searchQuery}
                      onChange={(e) => setSearchQuery(e.target.value)}
                      placeholder={translate("agent:search")}
                      className="w-28 bg-transparent text-xs text-foreground placeholder:text-muted-foreground outline-none"
                    />
                    {searchQuery && (
                      <span className="text-[11px] font-mono tabular-nums text-muted-foreground">
                        {searchMatchCount}
                      </span>
                    )}
                  </div>
                )}

                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  onClick={() => void handleCopy()}
                  disabled={preview.loading || !preview.content}
                  className="h-7 px-2 text-xs text-muted-foreground hover:text-foreground"
                >
                  {copied ? (
                    <Check className="w-3.5 h-3.5 mr-1 text-success" />
                  ) : (
                    <Copy className="w-3.5 h-3.5 mr-1" />
                  )}
                  {copied ? translate("agent:copied") : translate("common:copy")}
                </Button>

                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  onClick={() => void fetchPreview(true)}
                  disabled={preview.loading}
                  className="h-7 px-2 text-xs text-muted-foreground hover:text-foreground"
                >
                  <RefreshCw className={cn("w-3.5 h-3.5 mr-1", preview.loading && "animate-spin")} />
                  {translate("common:refresh")}
                </Button>
              </div>
            </div>
          )}

          <div className="flex-1 min-h-0 overflow-hidden">
            {!isPreviewable ? (
              <div className="h-full flex items-center justify-center p-8">
                <div className="max-w-md text-center space-y-4">
                  <div className="mx-auto inline-flex items-center justify-center w-10 h-10 text-primary">
                    {activeFormat === "pdf" && <FileDown className="w-8 h-8" />}
                    {activeFormat === "csv" && <FileSpreadsheet className="w-8 h-8" />}
                    {activeFormat === "sarif" && <FileCode2 className="w-8 h-8" />}
                  </div>
                  <div className="space-y-1.5">
                    <h3 className="text-base font-semibold text-foreground">
                      {activeFormat === "pdf" && translate("agent:reportPdfV2Title")}
                      {activeFormat === "csv" && translate("agent:reportCsvTitle")}
                      {activeFormat === "sarif" && translate("agent:reportSarifTitle")}
                    </h3>
                    <p className="text-xs leading-relaxed text-muted-foreground">
                      {activeFormat === "pdf" && translate("agent:reportPdfV2Desc")}
                      {activeFormat === "csv" && translate("agent:reportCsvDesc")}
                      {activeFormat === "sarif" && translate("audit:sarifFormatDescription")}
                    </p>
                  </div>
                  <p className="font-mono text-[11px] text-muted-foreground">
                    {activeFormat === "csv"
                      ? `shadowlens-findings-${task.id.slice(0, 8)}.csv`
                      : activeFormat === "sarif"
                        ? `shadowlens-agent-${task.id.slice(0, 8)}.sarif`
                        : `shadowlens-report-${task.id.slice(0, 8)}.pdf`}
                  </p>
                  <Button
                    type="button"
                    onClick={() => void handleDownload()}
                    disabled={downloading}
                    className="h-9 px-5 bg-primary text-primary-foreground hover:bg-primary/90 text-xs font-medium"
                  >
                    {downloading ? (
                      <Loader2 className="w-3.5 h-3.5 mr-2 animate-spin" />
                    ) : (
                      <Download className="w-3.5 h-3.5 mr-2" />
                    )}
                    {translate("agent:download")} {activeMeta.downloadLabel}
                  </Button>
                </div>
              </div>
            ) : preview.loading ? (
              <PreviewSkeleton />
            ) : preview.error ? (
              <div className="h-full flex items-center justify-center p-8">
                <div className="text-center space-y-3">
                  <AlertTriangle className="w-7 h-7 mx-auto text-severity-medium" />
                  <p className="text-sm font-medium text-foreground">{translate("agent:couldNotLoad")}</p>
                  <p className="text-xs text-muted-foreground">{preview.error}</p>
                  <Button variant="outline" size="sm" onClick={() => void fetchPreview(true)}>
                    <RefreshCw className="w-3.5 h-3.5 mr-1.5" />
                    {translate("common:retry")}
                  </Button>
                </div>
              </div>
            ) : preview.isBackendHtml ? (
              <div
                className={cn(
                  "h-full w-full",
                  activeFormat === "slides" ? "flex items-center justify-center p-4" : "",
                )}
              >
                <iframe
                  title={
                    activeFormat === "slides"
                      ? translate("agent:reportSlidesPreviewLabel")
                      : translate("agent:reportSandboxPreviewLabel")
                  }
                  sandbox="allow-scripts"
                  referrerPolicy="no-referrer"
                  srcDoc={preview.content}
                  className={cn(
                    "bg-background border-0",
                    activeFormat === "slides"
                      ? "w-full max-w-5xl aspect-video max-h-full rounded border border-border/60 shadow-sm"
                      : "w-full h-full",
                  )}
                />
              </div>
            ) : (
              <ScrollArea className="h-full">
                <div className="p-6 max-w-4xl mx-auto">
                  {activeFormat === "markdown" && (
                    <MarkdownPreview content={preview.content} searchQuery={searchQuery} />
                  )}
                  {activeFormat === "json" && (
                    <JsonPreview content={preview.content} searchQuery={searchQuery} />
                  )}
                  {activeFormat === "html" && (
                    <HtmlSourcePreview content={preview.content} searchQuery={searchQuery} />
                  )}
                </div>
              </ScrollArea>
            )}
          </div>
        </div>

        {/* Quiet Collapsible Secondary Options Row */}
        <div className="shrink-0 border-t border-border bg-card/60">
          <div className="flex items-center justify-between px-6 py-2">
            <button
              type="button"
              aria-expanded={optionsExpanded}
              onClick={() => setOptionsExpanded((prev) => !prev)}
              className="inline-flex items-center gap-2 text-xs font-medium text-muted-foreground hover:text-foreground transition-colors"
            >
              <Settings2 className="w-3.5 h-3.5" />
              <span>{translate("agent:exportOptions")}</span>
              {optionsExpanded ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
            </button>
            <span className="hidden sm:inline text-[11px] text-muted-foreground/80">
              {translate("agent:reportSecondaryOptionsHint")}
            </span>
          </div>

          {optionsExpanded && (
            <div className="px-6 pb-3 pt-1 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 border-t border-border/40">
              {(
                [
                  { key: "includeCodeSnippets", label: translate("agent:includeCodeSnippets") },
                  { key: "includeRemediation", label: translate("agent:includeRemediation") },
                  { key: "includeMetadata", label: translate("agent:includeMetadata") },
                  { key: "compactMode", label: translate("agent:compactLayout") },
                ] as const
              ).map((item) => (
                <label
                  key={item.key}
                  className="flex items-center justify-between gap-2 py-1 text-xs text-foreground cursor-pointer"
                >
                  <span className="truncate">{item.label}</span>
                  <Switch
                    checked={exportOptions[item.key]}
                    onCheckedChange={(checked) =>
                      setExportOptions((prev) => ({ ...prev, [item.key]: checked }))
                    }
                    className="data-[state=checked]:bg-primary"
                  />
                </label>
              ))}
            </div>
          )}
        </div>

        {/* Footer Actions */}
        <div className="shrink-0 px-6 py-3 border-t border-border bg-card flex flex-wrap items-center justify-between gap-3">
          {activeFormat === "html" || activeFormat === "slides" || activeFormat === "pdf" || activeFormat === "csv" ? (
            <span className="text-xs font-mono text-muted-foreground">
              {activeFormat === "html"
                ? "CSP-isolated · Light / Dark · SVG"
                : activeFormat === "slides"
                  ? "16:9 · Arrow / G keys · Print PDF"
                  : activeFormat === "pdf"
                    ? "WeasyPrint · Auto TOC · Diff"
                    : "UTF-8 BOM · Formula-safe"}
            </span>
          ) : (
            <button
              type="button"
              onClick={() => void handleExportInteractiveHtml()}
              disabled={exportingInteractiveHtml}
              className="text-xs text-muted-foreground hover:text-primary underline-offset-4 hover:underline transition-colors inline-flex items-center gap-1.5 disabled:opacity-50"
            >
              {exportingInteractiveHtml && <Loader2 className="w-3 h-3 animate-spin" />}
              {translate("agent:interactiveHtmlFormatLabel")}
            </button>
          )}

          <div className="flex items-center gap-2.5 ml-auto">
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={() => onOpenChange(false)}
              className="h-9 px-3 text-xs text-muted-foreground hover:text-foreground"
            >
              {translate("common:cancel")}
            </Button>

            {activeFormat === "html" && (
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={printHtmlReport}
                disabled={!preview.content}
                className="h-9 px-3 text-xs"
              >
                {translate("agent:printOrSavePdf")}
              </Button>
            )}

            <Button
              type="button"
              onClick={() => void handleDownload()}
              disabled={downloading || (isPreviewable && (preview.loading || !preview.content))}
              className={cn(
                "h-9 px-4 text-xs font-medium",
                downloadSuccess
                  ? "bg-emerald-600 hover:bg-emerald-600 text-white"
                  : "bg-primary hover:bg-primary/90 text-primary-foreground",
              )}
            >
              {downloading ? (
                <>
                  <Loader2 className="w-3.5 h-3.5 mr-1.5 animate-spin" />
                  {translate("common:exporting")}
                </>
              ) : downloadSuccess ? (
                <>
                  <Check className="w-3.5 h-3.5 mr-1.5" />
                  {translate("common:exportComplete")}
                </>
              ) : (
                <>
                  <Download className="w-3.5 h-3.5 mr-1.5" />
                  {translate("agent:download")} {activeMeta.downloadLabel}
                </>
              )}
            </Button>
          </div>
        </div>
      </DialogContent>
    </Dialog>
  );
});

export default ReportExportDialog;
