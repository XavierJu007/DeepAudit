/**
 * Report Export Dialog Component
 * Multi-format security audit report export (Markdown, JSON, standalone HTML/PDF)
 * aligned with ShadowLens semantic tokens and publication-grade offline HTML output.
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
import { formatTitle } from "../utils";
import { compactMarkdown, DEFAULT_EXPORT_OPTIONS, exportAgentSarif, filteredReportMarkdown, reportDomainTitle, resolveReportDomain, serializeReportJson, type ExportOptions } from "../reportExport";
import { Badge } from "@/components/ui/badge";
import { toast } from "sonner";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Switch } from "@/components/ui/switch";
import {
  FileText,
  FileJson,
  FileCode,
  FileCode2,
  Download,
  Loader2,
  Copy,
  Check,
  AlertTriangle,
  RefreshCw,
  Eye,
  Terminal,
  Bug,
  CheckCircle2,
  Sparkles,
  Settings2,
  ChevronDown,
  ChevronUp,
  Search,
  Keyboard,
  FileDown,
  Zap,
  Clock,
} from "lucide-react";
import { apiClient } from "@/shared/api/serverClient";
import { downloadBlob } from "@/shared/utils/utils";
import type { AgentTask, AgentFinding } from "@/shared/api/agentTasks";

// ============ Types ============

type ReportFormat = "markdown" | "json" | "html";

interface ReportExportDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  task: AgentTask | null;
  findings: AgentFinding[];
}

interface ReportPreview {
  content: string;
  key: string;
  loading: boolean;
  error: string | null;
}

// ============ Constants ============

const FORMAT_CONFIG: Record<ReportFormat, {
  label: string;
  descriptionKey: string;
  icon: React.ReactNode;
  extension: string;
  mime: string;
  color: string;
  bgColor: string;
}> = {
  markdown: {
    label: "Markdown",
    descriptionKey: "agent:editableDocument",
    icon: <FileText className="w-5 h-5" />,
    extension: ".md",
    mime: "text/markdown",
    color: "text-primary",
    bgColor: "bg-primary/10 border-primary/30",
  },
  json: {
    label: "JSON",
    descriptionKey: "agent:structuredData",
    icon: <FileJson className="w-5 h-5" />,
    extension: ".json",
    mime: "application/json",
    color: "text-severity-medium",
    bgColor: "bg-severity-medium/10 border-severity-medium/30",
  },
  html: {
    label: "HTML",
    descriptionKey: "agent:webPage",
    icon: <FileCode className="w-5 h-5" />,
    extension: ".html",
    mime: "text/html",
    color: "text-brand-secondary",
    bgColor: "bg-brand-secondary/10 border-brand-secondary/30",
  },
};

const SHADOWLENS_REPORT_MARK_SVG = (size: number) =>
  `<svg width="${size}" height="${size}" viewBox="0 0 40 40" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">` +
  `<path d="M 6.71 30.60 A 17 17 0 0 1 30.60 6.71 L 28.04 9.28 A 13.4 13.4 0 0 0 9.28 28.04 Z" fill="currentColor"/>` +
  `<path d="M 33.29 9.40 A 17 17 0 0 1 9.40 33.29 L 11.96 30.72 A 13.4 13.4 0 0 0 30.72 11.96 Z" fill="currentColor"/>` +
  `<path d="M 20 10.2 A 9.8 9.8 0 1 0 29.8 20 A 8.95 8.95 0 1 1 20 10.2 Z" fill="currentColor" fill-opacity="0.65"/>` +
  `<path d="M 20 14.2 Q 20.8 19.2 25.8 20 Q 20.8 20.8 20 25.8 Q 19.2 20.8 14.2 20 Q 19.2 19.2 20 14.2 Z" fill="var(--sl-secondary)"/>` +
  `</svg>`;

// ============ Helper Functions ============

function formatBytes(bytes: number): string {
  if (bytes === 0) return "0 B";
  const k = 1024;
  const sizes = ["B", "KB", "MB"];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return `${parseFloat((bytes / Math.pow(k, i)).toFixed(1))} ${sizes[i]}`;
}

// Generate HTML report from markdown (XSS-safe: escape raw HTML and disallow unsafe URL schemes)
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

// 获取安全评分颜色
function getScoreColor(score: number): { text: string; bg: string } {
  if (score >= 80) return { text: "text-emerald-600 dark:text-emerald-400", bg: "stroke-emerald-500" };
  if (score >= 60) return { text: "text-severity-medium", bg: "stroke-severity-medium" };
  if (score >= 40) return { text: "text-severity-high", bg: "stroke-severity-high" };
  return { text: "text-severity-critical", bg: "stroke-severity-critical" };
}

// ============ Sub Components ============

// 环形进度条组件
const CircularProgress = memo(function CircularProgress({
  value,
  size = 80,
  strokeWidth = 6,
  className = "",
}: {
  value: number;
  size?: number;
  strokeWidth?: number;
  className?: string;
}) {
  const { t: translate } = useTranslation();
  const radius = (size - strokeWidth) / 2;
  const circumference = radius * 2 * Math.PI;
  const offset = circumference - (value / 100) * circumference;
  const colors = getScoreColor(value);

  return (
    <div className={`relative inline-flex items-center justify-center ${className}`}>
      <svg width={size} height={size} className="-rotate-90">
        {/* Background circle */}
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke="currentColor"
          strokeWidth={strokeWidth}
          className="text-border"
        />
        {/* Progress circle */}
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          strokeWidth={strokeWidth}
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          strokeLinecap="round"
          className={`${colors.bg} transition-all duration-700 ease-out`}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className={`text-xl font-bold font-mono tabular-nums ${colors.text}`}>
          {value.toFixed(0)}
        </span>
        <span className="text-[8px] text-muted-foreground uppercase tracking-wider">{translate("agent:points")}</span>
      </div>
    </div>
  );
});

// 增强统计卡片组件
const EnhancedStatsPanel = memo(function EnhancedStatsPanel({
  task,
}: {
  task: AgentTask;
  findings: AgentFinding[];
}) {
  const { t: translate } = useTranslation();
  const totalFindings = task.findings_count || 0;
  const criticalAndHigh = (task.critical_count || 0) + (task.high_count || 0);
  const verified = task.verified_count || 0;
  const score = task.security_score;
  const domain = resolveReportDomain(task.audit_domain);

  const stats = [
    {
      icon: <Bug className="w-4 h-4" />,
      label: translate(domain === "security" ? "agent:totalVulnerabilities" : "agent:reportTotalFindings"),
      value: totalFindings,
      color: "text-foreground",
      iconColor: "text-severity-critical",
      trend: totalFindings > 0 ? "up" : null,
    },
    {
      icon: <AlertTriangle className="w-4 h-4" />,
      label: translate("agent:highSeverityIssues"),
      value: criticalAndHigh,
      color: criticalAndHigh > 0 ? "text-severity-critical" : "text-muted-foreground",
      iconColor: "text-severity-high",
      trend: criticalAndHigh > 0 ? "critical" : null,
    },
    {
      icon: <CheckCircle2 className="w-4 h-4" />,
      label: translate("common:verified"),
      value: verified,
      color: "text-emerald-600 dark:text-emerald-400",
      iconColor: "text-emerald-600 dark:text-emerald-400",
      trend: null,
    },
  ];

  return (
    <div className="flex items-stretch gap-4">
      {/* 环形安全评分 */}
      <div className="flex items-center justify-center p-3 rounded-xl bg-surface-sunken border border-border">
        {score == null ? <span className="text-xs text-muted-foreground">{translate("agent:unscored")}</span> : <CircularProgress value={score} size={72} strokeWidth={5} />}
      </div>

      {/* 统计数字网格 */}
      <div className="flex-1 grid grid-cols-3 gap-2">
        {stats.map((stat, index) => (
          <div
            key={index}
            className="relative p-3 rounded-xl bg-surface-sunken border border-border transition-colors"
          >
            <div className="flex items-center gap-2 mb-1.5">
              <div className={stat.iconColor}>
                {stat.icon}
              </div>
              <span className="text-xs text-muted-foreground uppercase tracking-wider font-medium">
                {stat.label}
              </span>
            </div>
            <div className="flex items-baseline gap-1">
              <span className={`text-2xl font-bold font-mono tabular-nums ${stat.color}`}>
                {stat.value}
              </span>
              {stat.trend === "critical" && stat.value > 0 && (
                <Zap className="w-3 h-3 text-severity-critical" />
              )}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
});

// 格式选择卡片组件
const FormatSelector = memo(function FormatSelector({
  activeFormat,
  onFormatChange,
}: {
  activeFormat: ReportFormat;
  onFormatChange: (format: ReportFormat) => void;
}) {
  const { t: translate } = useTranslation();
  return (
    <div className="space-y-2">
      {(Object.keys(FORMAT_CONFIG) as ReportFormat[]).map((format) => {
        const config = FORMAT_CONFIG[format];
        const isActive = format === activeFormat;

        return (
          <button
            key={format}
            onClick={() => onFormatChange(format)}
            className={`
              relative w-full px-3 py-2.5 rounded-xl border transition-all duration-200 text-left flex items-center gap-3 group
              ${isActive
                ? `${config.bgColor} border-opacity-100 shadow-sm`
                : "bg-surface-sunken border-border hover:bg-surface-hover"
              }
            `}
          >
            <div className={`shrink-0 ${isActive ? config.color : "text-muted-foreground group-hover:text-foreground"}`}>
              {config.icon}
            </div>
            <div className="min-w-0 flex-1">
              <div className="text-sm font-semibold text-foreground leading-tight">
                {config.label}
              </div>
              <div className="text-xs text-muted-foreground truncate mt-0.5">
                {translate(config.descriptionKey)}
              </div>
            </div>
            {isActive && (
              <div className="w-5 h-5 shrink-0 rounded-full bg-primary flex items-center justify-center">
                <Check className="w-3 h-3 text-primary-foreground" />
              </div>
            )}
          </button>
        );
      })}
    </div>
  );
});

// 导出选项面板
const ExportOptionsPanel = memo(function ExportOptionsPanel({
  options,
  onOptionsChange,
  expanded,
  onToggle,
}: {
  options: ExportOptions;
  onOptionsChange: (options: ExportOptions) => void;
  expanded: boolean;
  onToggle: () => void;
}) {
  const { t: translate } = useTranslation();
  const optionItems = [
    { key: "includeCodeSnippets", label: translate("agent:includeCodeSnippets"), description: translate("agent:exportRelevantCodeExamples") },
    { key: "includeRemediation", label: translate("agent:includeRemediation"), description: translate("agent:exportRecommendedFixes") },
    { key: "includeMetadata", label: translate("agent:includeMetadata"), description: translate("agent:exportTaskAndFileInformation") },
    { key: "compactMode", label: translate("agent:compactLayout"), description: translate("agent:reduceWhitespaceAndSpacing") },
  ];

  return (
    <div className="rounded-xl border border-border bg-muted/50 overflow-hidden">
      <button
        onClick={onToggle}
        className="w-full flex items-center justify-between p-3 hover:bg-muted/20 transition-colors"
      >
        <div className="flex items-center gap-2">
          <Settings2 className="w-4 h-4 text-muted-foreground" />
          <span className="text-sm font-medium text-foreground">{translate("agent:exportOptions")}</span>
        </div>
        {expanded ? (
          <ChevronUp className="w-4 h-4 text-muted-foreground" />
        ) : (
          <ChevronDown className="w-4 h-4 text-muted-foreground" />
        )}
      </button>

      <div
        className={`
          grid transition-all duration-300 ease-out
          ${expanded ? "grid-rows-[1fr] opacity-100" : "grid-rows-[0fr] opacity-0"}
        `}
      >
        <div className="overflow-hidden">
          <div className="p-3 pt-0 space-y-2">
            {optionItems.map((item) => (
              <label
                key={item.key}
                className="flex items-center justify-between p-2 rounded-lg hover:bg-muted/20 cursor-pointer transition-colors"
              >
                <div className="flex-1">
                  <div className="text-xs font-medium text-foreground">{item.label}</div>
                  <div className="text-xs text-muted-foreground">{item.description}</div>
                </div>
                <Switch
                  checked={options[item.key as keyof ExportOptions]}
                  onCheckedChange={(checked) =>
                    onOptionsChange({ ...options, [item.key]: checked })
                  }
                  className="data-[state=checked]:bg-primary"
                />
              </label>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
});

// 骨架屏加载组件
const PreviewSkeleton = memo(function PreviewSkeleton() {
  return (
    <div className="space-y-4 animate-pulse">
      <div className="h-6 bg-muted/30 rounded w-3/4" />
      <div className="space-y-2">
        <div className="h-4 bg-muted/20 rounded w-full" />
        <div className="h-4 bg-muted/20 rounded w-5/6" />
        <div className="h-4 bg-muted/20 rounded w-4/6" />
      </div>
      <div className="h-20 bg-muted/20 rounded" />
      <div className="space-y-2">
        <div className="h-4 bg-muted/20 rounded w-full" />
        <div className="h-4 bg-muted/20 rounded w-3/4" />
      </div>
      <div className="h-16 bg-muted/20 rounded" />
    </div>
  );
});

// Markdown preview renderer - Enhanced with search highlighting
const MarkdownPreview = memo(function MarkdownPreview({
  content,
  searchQuery = "",
}: {
  content: string;
  searchQuery?: string;
}) {
  // 高亮搜索匹配文本
  const highlightText = useCallback((text: string, query: string) => {
    if (!query) return text;
    const regex = new RegExp(`(${query.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')})`, 'gi');
    const parts = text.split(regex);
    return parts.map((part, i) =>
      regex.test(part) ? (
        <mark key={i} className="bg-primary/40 text-foreground px-0.5 rounded">{part}</mark>
      ) : (
        part
      )
    );
  }, []);

  // Simple markdown to styled elements renderer
  const renderMarkdown = (text: string) => {
    const lines = text.split("\n");
    const elements: React.ReactNode[] = [];
    let inCodeBlock = false;
    let codeContent: string[] = [];
    let codeLanguage = "";

    lines.forEach((line, index) => {
      // Code block handling
      if (line.startsWith("```")) {
        if (inCodeBlock) {
          elements.push(
            <div key={`code-${index}`} className="my-4 rounded-xl bg-surface-sunken border border-border overflow-hidden">
              <div className="flex items-center justify-between px-4 py-2 bg-card border-b border-border">
                <span className="text-xs text-muted-foreground uppercase tracking-wider font-mono">
                  {codeLanguage || "code"}
                </span>
                <Terminal className="w-3.5 h-3.5 text-muted-foreground" />
              </div>
              <div className="relative">
                {/* 行号 */}
                <div className="absolute left-0 top-0 bottom-0 w-10 bg-card/60 border-r border-border select-none">
                  <div className="p-3 text-xs font-mono text-muted-foreground leading-5">
                    {codeContent.map((_, i) => (
                      <div key={i}>{i + 1}</div>
                    ))}
                  </div>
                </div>
                <pre className="p-3 pl-14 text-xs font-mono text-foreground overflow-x-auto leading-5">
                  {codeContent.map((codeLine, i) => (
                    <div key={i}>{highlightText(codeLine, searchQuery) || " "}</div>
                  ))}
                </pre>
              </div>
            </div>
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

      // Headers with decorative elements
      if (line.startsWith("# ")) {
        elements.push(
          <h1 key={index} className="text-xl font-bold text-foreground mt-8 mb-4 pb-3 border-b border-border/50 flex items-center gap-3">
            <span className="w-1 h-6 bg-primary rounded-full" />
            {highlightText(line.slice(2), searchQuery)}
          </h1>
        );
        return;
      }
      if (line.startsWith("## ")) {
        elements.push(
          <h2 key={index} className="text-lg font-bold text-foreground mt-6 mb-3 flex items-center gap-2">
            <Sparkles className="w-4 h-4 text-primary/60" />
            {highlightText(line.slice(3), searchQuery)}
          </h2>
        );
        return;
      }
      if (line.startsWith("### ")) {
        elements.push(
          <h3 key={index} className="text-base font-semibold text-foreground mt-5 mb-2 pl-2 border-l-2 border-border">
            {highlightText(line.slice(4), searchQuery)}
          </h3>
        );
        return;
      }

      // Horizontal rule with style
      if (line.match(/^---+$/)) {
        elements.push(
          <div key={index} className="my-6 flex items-center gap-3">
            <div className="flex-1 h-px bg-gradient-to-r from-transparent via-border to-transparent" />
            <div className="w-1.5 h-1.5 rounded-full bg-muted" />
            <div className="flex-1 h-px bg-gradient-to-r from-transparent via-border to-transparent" />
          </div>
        );
        return;
      }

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
              <code key={i} className="px-1.5 py-0.5 mx-0.5 rounded bg-muted border border-border font-mono text-xs text-foreground">
                {highlightText(token.slice(1, -1), searchQuery)}
              </code>
            );
          }
          return <span key={i}>{highlightText(token, searchQuery)}</span>;
        });
      };

      // List items with better styling
      if (line.match(/^[-*]\s/)) {
        elements.push(
          <div key={index} className="flex gap-3 text-sm text-foreground ml-3 my-1 group">
            <span className="text-primary mt-1.5 text-xs group-hover:scale-125 transition-transform">●</span>
            <span className="flex-1 leading-relaxed">{renderInline(line.slice(2))}</span>
          </div>
        );
        return;
      }

      // Bold / inline-code text handling
      if (line.includes("**") || line.includes("`")) {
        elements.push(
          <p key={index} className="text-sm text-foreground my-1.5 leading-relaxed">
            {renderInline(line)}
          </p>
        );
        return;
      }

      // Empty lines
      if (line.trim() === "") {
        elements.push(<div key={index} className="h-3" />);
        return;
      }

      // Regular paragraphs
      elements.push(
        <p key={index} className="text-sm text-foreground my-1.5 leading-relaxed">
          {highlightText(line, searchQuery)}
        </p>
      );
    });

    return elements;
  };

  return (
    <div className="max-w-none">
      {renderMarkdown(content)}
    </div>
  );
});

// JSON preview with XSS-safe single-pass React syntax highlighting
const JsonPreview = memo(function JsonPreview({
  content,
  searchQuery = "",
}: {
  content: string;
  searchQuery?: string;
}) {
  const renderHighlightedJson = (jsonText: string) => {
    if (searchQuery) {
      const regex = new RegExp(`(${searchQuery.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')})`, 'gi');
      return jsonText.split(regex).map((part, idx) =>
        idx % 2 === 1
          ? <mark key={idx} className="bg-primary/40 text-foreground px-0.5 rounded">{part}</mark>
          : <span key={idx}>{part}</span>
      );
    }
    const tokenRegex = /("(?:\\.|[^"\\])*")(\s*:)?|\b(true|false|null)\b|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g;
    const nodes: React.ReactNode[] = [];
    let lastIndex = 0;
    let key = 0;
    let match: RegExpExecArray | null;
    while ((match = tokenRegex.exec(jsonText)) !== null) {
      if (match.index > lastIndex) {
        nodes.push(jsonText.slice(lastIndex, match.index));
      }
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
          </span>
        );
      } else {
        nodes.push(<span key={key++} className="text-amber-600 dark:text-amber-400">{full}</span>);
      }
      lastIndex = match.index + full.length;
    }
    if (lastIndex < jsonText.length) {
      nodes.push(jsonText.slice(lastIndex));
    }
    return nodes;
  };

  const lines = content.split('\n');

  return (
    <div className="relative">
      {/* 行号区域 */}
      <div className="absolute left-0 top-0 bottom-0 w-10 bg-background border-r border-border select-none">
        <div className="py-3 text-xs font-mono text-muted-foreground text-right pr-2 leading-5">
          {lines.map((_, i) => (
            <div key={i}>{i + 1}</div>
          ))}
        </div>
      </div>
      <pre className="text-xs font-mono text-foreground whitespace-pre-wrap pl-14 py-3 leading-5">
        {renderHighlightedJson(content)}
      </pre>
    </div>
  );
});

// HTML预览组件（增强版）
const HtmlPreview = memo(function HtmlPreview({
  content,
  searchQuery = "",
}: {
  content: string;
  searchQuery?: string;
}) {
  const { t: translate } = useTranslation();
  const truncatedContent = content.slice(0, 5000);
  const isTruncated = content.length > 5000;

  // 单遍安全的 HTML 语法高亮（避免正则二次替换破坏已生成的 span 标签）
  const renderHighlightedHtml = (html: string) => {
    const tokenRegex = /(<!DOCTYPE[^>]*>|<\/?[a-zA-Z][a-zA-Z0-9-]*|\s+[a-zA-Z-:]+(?==)|"[^"]*"|\/?>)/gi;
    const nodes: React.ReactNode[] = [];
    let lastIndex = 0;
    let key = 0;
    let match: RegExpExecArray | null;
    while ((match = tokenRegex.exec(html)) !== null) {
      if (match.index > lastIndex) {
        nodes.push(html.slice(lastIndex, match.index));
      }
      const token = match[0];
      let cls = "text-muted-foreground";
      if (token.startsWith("<!DOCTYPE")) cls = "text-muted-foreground";
      else if (token.startsWith("<")) cls = "text-rose-500 dark:text-rose-400";
      else if (token.startsWith('"')) cls = "text-emerald-600 dark:text-emerald-400";
      else if (token === ">" || token === "/>") cls = "text-rose-500 dark:text-rose-400";
      else cls = "text-amber-600 dark:text-amber-400";
      nodes.push(<span key={key++} className={cls}>{token}</span>);
      lastIndex = match.index + token.length;
    }
    if (lastIndex < html.length) {
      nodes.push(html.slice(lastIndex));
    }
    if (!searchQuery) return nodes;
    const regex = new RegExp(`(${searchQuery.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')})`, 'gi');
    return html.split(regex).map((part, idx) =>
      idx % 2 === 1
        ? <mark key={idx} className="bg-primary/40 text-foreground px-0.5 rounded">{part}</mark>
        : <span key={idx}>{part}</span>
    );
  };

  return (
    <div className="relative">
      <pre className="text-xs font-mono text-muted-foreground whitespace-pre-wrap leading-5">
        {renderHighlightedHtml(truncatedContent)}
      </pre>
      {isTruncated && (
        <div className="mt-4 pt-4 border-t border-border text-center">
          <span className="text-xs text-muted-foreground bg-muted px-3 py-1.5 rounded-full">
            {translate("agent:previewTruncatedDownloadTheReportToSeeTheFull")}
          </span>
        </div>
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
  // 基础状态
  const [activeFormat, setActiveFormat] = useState<ReportFormat>("markdown");
  const [loadedPreview, setPreview] = useState<ReportPreview>({
    content: "",
    key: "",
    loading: false,
    error: null,
  });
  const [copied, setCopied] = useState(false);
  const [downloading, setDownloading] = useState(false);
  const [downloadSuccess, setDownloadSuccess] = useState(false);
  const [exportingSarif, setExportingSarif] = useState(false);
  const [exportingInteractiveHtml, setExportingInteractiveHtml] = useState(false);

  // 增强功能状态
  const [searchQuery, setSearchQuery] = useState("");
  const [exportOptions, setExportOptions] = useState<ExportOptions>(DEFAULT_EXPORT_OPTIONS);
  const [optionsExpanded, setOptionsExpanded] = useState(false);

  // 预览缓存
  const previewCache = useRef<Map<string, string>>(new Map());
  const reportSources = useRef(new Map<string, unknown>());
  const previewRequest = useRef(0);
  const cacheKey = JSON.stringify([task?.id, activeFormat, uiLocale(), exportOptions]);
  const preview = loadedPreview.key === cacheKey ? loadedPreview : { content: "", loading: true, error: null };
  const printFrame = useRef<HTMLIFrameElement | null>(null);

  // 计算搜索匹配数
  const searchMatchCount = useMemo(() => {
    if (!searchQuery || !preview.content) return 0;
    const regex = new RegExp(searchQuery.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'gi');
    return (preview.content.match(regex) || []).length;
  }, [searchQuery, preview.content]);

  const generateHtmlReport = useCallback(async (markdown: string, task: AgentTask): Promise<string> => {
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
          const safeHref = safeReportUrl(href);
          if (!safeHref) return escapeHtml(text || "");
          const titleAttr = title ? ` title="${escapeHtml(title)}"` : "";
          return `<img src="${escapeHtml(safeHref)}" alt="${escapeHtml(text || "")}"${titleAttr} />`;
        },
      },
    });
    const contentHtml = await safeMarked.parse(markdown);
    const score = task.security_score;
    const scoreDisplay = score?.toFixed(0) ?? "—";
    const totalFindings = task.findings_count || 0;
    const criticalCount = task.critical_count || 0;
    const highCount = task.high_count || 0;
    const mediumCount = task.medium_count || 0;
    const lowCount = task.low_count || 0;
    const verifiedCount = task.verified_count || 0;
    const reportDomain = resolveReportDomain(task.audit_domain);
    const reportTitle = escapeHtml(reportDomainTitle(reportDomain));
    const taskName = exportOptions.includeMetadata
      ? escapeHtml(formatTitle(task.name || "") || `Task ${task.id.slice(0, 8)}`)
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

    const getScoreGrade = (s: number) => {
      if (s >= 90) return { grade: "A", tone: "grade-a" };
      if (s >= 80) return { grade: "B", tone: "grade-b" };
      if (s >= 70) return { grade: "C", tone: "grade-c" };
      if (s >= 60) return { grade: "D", tone: "grade-d" };
      return { grade: "F", tone: "grade-f" };
    };
    const scoreInfo =
      score == null
        ? { grade: escapeHtml(translate("agent:unscored")), tone: "grade-none" }
        : getScoreGrade(score);

    const ringRadius = 23;
    const circumference = 2 * Math.PI * ringRadius;
    const clampedScore = Math.max(0, Math.min(100, score ?? 0));
    const strokeDashoffset = circumference - (clampedScore / 100) * circumference;

    const scoreLabel = escapeHtml(
      reportDomain === "security" || reportDomain === "all"
        ? translate("common:securityScore")
        : reportDomainTitle(reportDomain),
    );
    const totalLabel = escapeHtml(
      reportDomain === "security" ? translate("agent:total") : translate("agent:reportTotalFindings"),
    );
    const criticalLabel = escapeHtml(translate("common:critical"));
    const highLabel = escapeHtml(translate("agent:highSeverity"));
    const mediumLabel = escapeHtml(translate("agent:medium"));
    const lowLabel = escapeHtml(translate("agent:low"));
    const verificationLabel = escapeHtml(translate("agent:verification"));
    const distributionLabel = escapeHtml(translate("agent:distribution"));

    return `<!DOCTYPE html>
<html lang="${escapeHtml(uiLocale())}">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>ShadowLens — ${reportTitle}${taskName ? " — " + taskName : ""}</title>
  <style>
    :root {
      color-scheme: light dark;
      --sl-bg: #f6f7fa;
      --sl-surface: #ffffff;
      --sl-sunken: #eff2f6;
      --sl-border: #dce1ea;
      --sl-border-strong: #bcc5d4;
      --sl-ink: #171e2b;
      --sl-ink-secondary: #3c4658;
      --sl-ink-muted: #596579;
      --sl-accent: #4356c8;
      --sl-accent-soft: rgba(67, 86, 200, 0.08);
      --sl-secondary: #08768c;
      --sl-success: #166d46;
      --sl-success-bg: #e7f7ef;
      --sl-success-border: #b4e3cb;
      --sl-critical: #b4233b;
      --sl-critical-bg: #fdecee;
      --sl-critical-border: #f5c2ca;
      --sl-high: #a14212;
      --sl-high-bg: #fff1e8;
      --sl-high-border: #f4ccb3;
      --sl-medium: #805a00;
      --sl-medium-bg: #fef7e0;
      --sl-medium-border: #edd89a;
      --sl-low: #1858ad;
      --sl-low-bg: #eaf3ff;
      --sl-low-border: #bdd7f7;
      --sl-info: #4f5d73;
      --sl-info-bg: #f1f4f8;
      --sl-info-border: #d4dce6;
      --sl-code-bg: #f4f6fa;
      --sl-code-ink: #1e2636;
      --sl-shadow: 0 1px 2px rgba(15, 23, 42, 0.05), 0 8px 24px -16px rgba(15, 23, 42, 0.12);
    }

    @media (prefers-color-scheme: dark) {
      :root {
        --sl-bg: #0b0d13;
        --sl-surface: #12151e;
        --sl-sunken: #080a0f;
        --sl-border: #272d3a;
        --sl-border-strong: #414a5d;
        --sl-ink: #e8ecf4;
        --sl-ink-secondary: #c2cad8;
        --sl-ink-muted: #9aa5b8;
        --sl-accent: #99a9ff;
        --sl-accent-soft: rgba(153, 169, 255, 0.12);
        --sl-secondary: #76d8ec;
        --sl-success: #7ad8a7;
        --sl-success-bg: rgba(122, 216, 167, 0.12);
        --sl-success-border: rgba(122, 216, 167, 0.32);
        --sl-critical: #ff7085;
        --sl-critical-bg: rgba(255, 112, 133, 0.14);
        --sl-critical-border: rgba(255, 112, 133, 0.34);
        --sl-high: #ff9c6b;
        --sl-high-bg: rgba(255, 156, 107, 0.14);
        --sl-high-border: rgba(255, 156, 107, 0.34);
        --sl-medium: #ebd06b;
        --sl-medium-bg: rgba(235, 208, 107, 0.12);
        --sl-medium-border: rgba(235, 208, 107, 0.32);
        --sl-low: #85bfff;
        --sl-low-bg: rgba(133, 191, 255, 0.12);
        --sl-low-border: rgba(133, 191, 255, 0.32);
        --sl-info: #adb6c7;
        --sl-info-bg: rgba(173, 182, 199, 0.12);
        --sl-info-border: rgba(173, 182, 199, 0.28);
        --sl-code-bg: #0a0c12;
        --sl-code-ink: #dfe6f3;
        --sl-shadow: 0 1px 2px rgba(0, 0, 0, 0.35), 0 12px 32px -18px rgba(0, 0, 0, 0.55);
      }
    }

    *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
    html { scroll-behavior: smooth; }

    body {
      font-family: ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", sans-serif;
      background: var(--sl-bg);
      color: var(--sl-ink-secondary);
      line-height: 1.65;
      font-size: 14px;
      -webkit-font-smoothing: antialiased;
    }

    .container { max-width: 920px; margin: 0 auto; padding: 0 1.5rem; }

    /* Publication Header */
    .header {
      background: var(--sl-surface);
      border-bottom: 1px solid var(--sl-border);
      padding: 1.25rem 0;
    }

    .header-content {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 1rem;
    }

    .brand {
      display: inline-flex;
      align-items: center;
      gap: 0.5rem;
      color: var(--sl-ink);
      flex-shrink: 0;
    }

    .brand-mark {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      width: 30px;
      height: 30px;
      border-radius: 7px;
      border: 1px solid var(--sl-border);
      background: var(--sl-sunken);
      color: var(--sl-ink);
    }

    .brand-text {
      font-size: 0.95rem;
      font-weight: 700;
      letter-spacing: -0.015em;
      color: var(--sl-ink);
    }

    .brand-text span { color: var(--sl-accent); }

    .header-title {
      font-size: 1.15rem;
      font-weight: 700;
      color: var(--sl-ink);
      text-align: center;
      flex: 1;
      min-width: 0;
      margin: 0;
      padding: 0;
      border: none;
      letter-spacing: -0.015em;
      overflow-wrap: anywhere;
    }

    .header-meta {
      text-align: right;
      font-size: 0.75rem;
      font-family: ui-monospace, "SFMono-Regular", Menlo, Monaco, Consolas, monospace;
      color: var(--sl-ink-muted);
      flex-shrink: 0;
    }

    /* Executive Summary Strip */
    .stats-section {
      padding: 1.15rem 0 0.85rem;
      background: var(--sl-surface);
      border-bottom: 1px solid var(--sl-border);
    }

    .stats-grid {
      display: flex;
      align-items: stretch;
      gap: 1rem;
    }

    .score-ring-container {
      display: flex;
      align-items: center;
      gap: 0.85rem;
      padding: 0.75rem 1rem;
      background: var(--sl-sunken);
      border-radius: 10px;
      border: 1px solid var(--sl-border);
      flex-shrink: 0;
    }

    .score-ring {
      position: relative;
      width: 56px;
      height: 56px;
      flex-shrink: 0;
    }

    .score-ring svg {
      transform: rotate(-90deg);
      width: 56px;
      height: 56px;
    }

    .score-ring-bg { fill: none; stroke: var(--sl-border); stroke-width: 4.5; }
    .score-ring-progress {
      fill: none;
      stroke: var(--grade-color, var(--sl-ink-muted));
      stroke-width: 4.5;
      stroke-linecap: round;
      stroke-dasharray: ${circumference.toFixed(2)};
      stroke-dashoffset: ${strokeDashoffset.toFixed(2)};
    }

    .grade-a { --grade-color: var(--sl-success); --grade-bg: var(--sl-success-bg); }
    .grade-b { --grade-color: var(--sl-low); --grade-bg: var(--sl-low-bg); }
    .grade-c { --grade-color: var(--sl-medium); --grade-bg: var(--sl-medium-bg); }
    .grade-d { --grade-color: var(--sl-high); --grade-bg: var(--sl-high-bg); }
    .grade-f { --grade-color: var(--sl-critical); --grade-bg: var(--sl-critical-bg); }
    .grade-none { --grade-color: var(--sl-ink-muted); --grade-bg: var(--sl-info-bg); }

    .score-ring-content {
      position: absolute;
      inset: 0;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
    }

    .score-value {
      font-size: 1rem;
      font-weight: 700;
      color: var(--grade-color, var(--sl-ink));
      line-height: 1;
      font-family: ui-monospace, "SFMono-Regular", Menlo, Monaco, Consolas, monospace;
      font-variant-numeric: tabular-nums;
    }

    .score-grade {
      font-size: 0.6rem;
      font-weight: 700;
      color: var(--grade-color, var(--sl-ink-muted));
      background: var(--grade-bg, transparent);
      padding: 0.08rem 0.35rem;
      border-radius: 999px;
      margin-top: 0.2rem;
    }

    .score-label {
      font-size: 0.72rem;
      font-weight: 600;
      color: var(--sl-ink-muted);
      text-transform: uppercase;
      letter-spacing: 0.05em;
    }

    .stats-cards {
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 0.6rem;
      flex: 1;
    }

    .stat-card {
      background: var(--sl-sunken);
      border: 1px solid var(--sl-border);
      border-radius: 10px;
      padding: 0.65rem 0.85rem;
      display: flex;
      flex-direction: column;
      justify-content: space-between;
    }

    .stat-card-header {
      display: flex;
      align-items: center;
      gap: 0.45rem;
      margin-bottom: 0.35rem;
    }

    .stat-card-icon {
      width: 20px;
      height: 20px;
      border-radius: 5px;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      font-size: 0.68rem;
      font-weight: 700;
      border: 1px solid transparent;
    }

    .stat-card-icon.total { background: var(--sl-info-bg); color: var(--sl-info); border-color: var(--sl-info-border); }
    .stat-card-icon.critical { background: var(--sl-critical-bg); color: var(--sl-critical); border-color: var(--sl-critical-border); }
    .stat-card-icon.high { background: var(--sl-high-bg); color: var(--sl-high); border-color: var(--sl-high-border); }
    .stat-card-icon.verified { background: var(--sl-success-bg); color: var(--sl-success); border-color: var(--sl-success-border); }

    .stat-card-label {
      font-size: 0.65rem;
      font-weight: 600;
      color: var(--sl-ink-muted);
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }

    .stat-card-value {
      font-size: 1.35rem;
      font-weight: 700;
      color: var(--sl-ink);
      font-family: ui-monospace, "SFMono-Regular", Menlo, Monaco, Consolas, monospace;
      font-variant-numeric: tabular-nums;
      line-height: 1.1;
    }

    .stat-card-value.critical { color: var(--sl-critical); }
    .stat-card-value.high { color: var(--sl-high); }
    .stat-card-value.verified { color: var(--sl-success); }

    /* Severity Distribution Bar & Pills */
    .severity-section {
      padding: 0.75rem 0;
      background: var(--sl-surface);
      border-bottom: 1px solid var(--sl-border);
    }

    .severity-bar-wrap {
      display: flex;
      align-items: center;
      gap: 1rem;
      flex-wrap: wrap;
    }

    .severity-bar-title {
      font-size: 0.68rem;
      font-weight: 600;
      color: var(--sl-ink-muted);
      text-transform: uppercase;
      letter-spacing: 0.05em;
      white-space: nowrap;
    }

    .severity-bar {
      flex: 1;
      min-width: 140px;
      display: flex;
      height: 7px;
      border-radius: 999px;
      overflow: hidden;
      background: var(--sl-sunken);
      border: 1px solid var(--sl-border);
    }

    .severity-segment { height: 100%; }
    .severity-segment.critical { background: var(--sl-critical); }
    .severity-segment.high { background: var(--sl-high); }
    .severity-segment.medium { background: var(--sl-medium); }
    .severity-segment.low { background: var(--sl-low); }

    .severity-legend {
      display: flex;
      flex-wrap: wrap;
      gap: 0.45rem;
    }

    .severity-pill {
      display: inline-flex;
      align-items: center;
      gap: 0.3rem;
      padding: 0.16rem 0.55rem;
      border-radius: 999px;
      font-size: 0.68rem;
      font-weight: 600;
      font-family: ui-monospace, "SFMono-Regular", Menlo, Monaco, Consolas, monospace;
      font-variant-numeric: tabular-nums;
      border: 1px solid transparent;
    }

    .severity-pill.critical { background: var(--sl-critical-bg); color: var(--sl-critical); border-color: var(--sl-critical-border); }
    .severity-pill.high { background: var(--sl-high-bg); color: var(--sl-high); border-color: var(--sl-high-border); }
    .severity-pill.medium { background: var(--sl-medium-bg); color: var(--sl-medium); border-color: var(--sl-medium-border); }
    .severity-pill.low { background: var(--sl-low-bg); color: var(--sl-low); border-color: var(--sl-low-border); }

    .severity-dot { width: 6px; height: 6px; border-radius: 50%; background: currentColor; }

    /* Main Publication Content */
    .main-content {
      padding: 1.75rem 0 2.25rem;
      background: var(--sl-bg);
    }

    .content-wrapper {
      background: var(--sl-surface);
      border-radius: 12px;
      border: 1px solid var(--sl-border);
      box-shadow: var(--sl-shadow);
      padding: 2rem 2.25rem;
    }

    /* Typography */
    .content-wrapper h1,
    .content-wrapper h2,
    .content-wrapper h3,
    .content-wrapper h4 {
      color: var(--sl-ink);
      font-weight: 700;
      letter-spacing: -0.015em;
      line-height: 1.35;
    }

    .content-wrapper h1 {
      font-size: 1.4rem;
      margin: 0 0 1rem;
      padding-bottom: 0.65rem;
      border-bottom: 2px solid var(--sl-border);
    }

    .content-wrapper h2 {
      font-size: 1.125rem;
      margin: 1.75rem 0 0.75rem;
      padding-bottom: 0.4rem;
      border-bottom: 1px solid var(--sl-border);
    }

    .content-wrapper h3 {
      font-size: 1rem;
      margin: 1.35rem 0 0.5rem;
      padding-left: 0.75rem;
      border-left: 3px solid var(--sl-accent);
    }

    .content-wrapper h4 {
      font-size: 0.9rem;
      margin: 1rem 0 0.35rem;
      color: var(--sl-ink-secondary);
    }

    .content-wrapper p {
      margin-bottom: 0.75rem;
      font-size: 0.9rem;
    }

    /* Code Blocks */
    pre {
      background: var(--sl-code-bg);
      border: 1px solid var(--sl-border);
      border-radius: 8px;
      margin: 0.9rem 0;
      overflow: hidden;
      font-size: 0.8125rem;
    }

    pre code {
      display: block;
      padding: 0.9rem 1rem;
      overflow-x: auto;
      line-height: 1.55;
      color: var(--sl-code-ink);
      background: transparent;
      border: none;
    }

    code {
      font-family: ui-monospace, "SFMono-Regular", Menlo, Monaco, Consolas, monospace;
      font-size: 0.86em;
    }

    p code, li code, td code {
      background: var(--sl-sunken);
      color: var(--sl-ink);
      padding: 0.14em 0.4em;
      border-radius: 4px;
      font-size: 0.84em;
      border: 1px solid var(--sl-border);
    }

    /* Tables */
    table {
      width: 100%;
      border-collapse: collapse;
      margin: 0.9rem 0;
      background: var(--sl-surface);
      border-radius: 8px;
      overflow: hidden;
      border: 1px solid var(--sl-border);
      font-size: 0.825rem;
    }

    th {
      padding: 0.65rem 0.85rem;
      text-align: left;
      font-weight: 600;
      font-size: 0.72rem;
      color: var(--sl-ink-muted);
      text-transform: uppercase;
      letter-spacing: 0.04em;
      background: var(--sl-sunken);
      border-bottom: 1px solid var(--sl-border);
    }

    td {
      padding: 0.55rem 0.85rem;
      border-bottom: 1px solid var(--sl-border);
      vertical-align: top;
    }

    tr:last-child td { border-bottom: none; }
    tbody tr:hover td { background: var(--sl-accent-soft); }

    /* Lists */
    ul, ol { margin: 0.5rem 0 0.75rem 1.35rem; }
    li { margin-bottom: 0.3rem; font-size: 0.9rem; }
    li::marker { color: var(--sl-accent); }

    /* Blockquotes */
    blockquote {
      margin: 0.9rem 0;
      padding: 0.7rem 1rem;
      background: var(--sl-sunken);
      border-left: 3px solid var(--sl-accent);
      border-radius: 0 8px 8px 0;
      font-size: 0.875rem;
    }

    blockquote p:last-child { margin-bottom: 0; }

    /* Links */
    a { color: var(--sl-accent); text-decoration: none; font-weight: 500; }
    a:hover { text-decoration: underline; }

    /* Horizontal Rule */
    hr {
      border: none;
      height: 1px;
      background: var(--sl-border);
      margin: 1.5rem 0;
    }

    strong { color: var(--sl-ink); font-weight: 600; }
    em { color: var(--sl-ink-muted); }

    /* Footer */
    .report-footer {
      padding: 1.1rem 0;
      background: var(--sl-surface);
      border-top: 1px solid var(--sl-border);
    }

    .footer-content {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 0.75rem;
      font-size: 0.75rem;
      color: var(--sl-ink-muted);
      flex-wrap: wrap;
    }

    .footer-brand {
      display: inline-flex;
      align-items: center;
      gap: 0.45rem;
      color: var(--sl-ink);
      font-weight: 600;
    }

    .footer-meta {
      font-family: ui-monospace, "SFMono-Regular", Menlo, Monaco, Consolas, monospace;
      font-size: 0.72rem;
    }

    /* Responsive */
    @media (max-width: 768px) {
      .container { padding: 0 1rem; }
      .header-content { flex-wrap: wrap; }
      .header-title { order: 3; flex-basis: 100%; text-align: left; }
      .stats-grid { flex-direction: column; }
      .score-ring-container { justify-content: center; }
      .stats-cards { grid-template-columns: repeat(2, minmax(0, 1fr)); }
      .content-wrapper { padding: 1.25rem; }
    }

    ${exportOptions.compactMode ? `
    .header, .stats-section, .severity-section, .main-content, .report-footer { padding-block: 0.55rem; }
    .content-wrapper { padding: 1rem 1.25rem; }
    .content-wrapper p, .content-wrapper pre, .content-wrapper ul, .content-wrapper ol { margin-block: 0.3rem; }
    ` : ""}

    /* Print — force crisp Daylight print palette */
    @media print {
      :root {
        --sl-bg: #ffffff;
        --sl-surface: #ffffff;
        --sl-sunken: #f5f7fa;
        --sl-border: #d8dee8;
        --sl-border-strong: #b4bfd0;
        --sl-ink: #111827;
        --sl-ink-secondary: #374151;
        --sl-ink-muted: #526072;
        --sl-accent: #394ab5;
        --sl-secondary: #08768c;
        --sl-code-bg: #f5f7fa;
        --sl-code-ink: #111827;
        --sl-shadow: none;
      }
      body { background: #ffffff; font-size: 10.5pt; }
      .content-wrapper { border: none; box-shadow: none; padding: 0; }
      pre, table, blockquote { break-inside: avoid; }
      h1, h2, h3 { break-after: avoid; }
    }
  </style>
</head>
<body>
  <header class="header">
    <div class="container">
      <div class="header-content">
        <div class="brand">
          <div class="brand-mark">${SHADOWLENS_REPORT_MARK_SVG(18)}</div>
          <span class="brand-text">Shadow<span>Lens</span></span>
        </div>
        <h1 class="header-title">${taskName || reportTitle}</h1>
        ${exportOptions.includeMetadata ? `<div class="header-meta">${generateDate}</div>` : ""}
      </div>
    </div>
  </header>

  <section class="stats-section">
    <div class="container">
      <div class="stats-grid">
        <div class="score-ring-container ${scoreInfo.tone}">
          <div class="score-ring">
            <svg viewBox="0 0 56 56" aria-hidden="true">
              <circle class="score-ring-bg" cx="28" cy="28" r="${ringRadius}"></circle>
              <circle class="score-ring-progress" cx="28" cy="28" r="${ringRadius}"></circle>
            </svg>
            <div class="score-ring-content">
              <span class="score-value">${scoreDisplay}</span>
              <span class="score-grade">${scoreInfo.grade}</span>
            </div>
          </div>
          <span class="score-label">${scoreLabel}</span>
        </div>
        <div class="stats-cards">
          <div class="stat-card">
            <div class="stat-card-header">
              <div class="stat-card-icon total">∑</div>
              <span class="stat-card-label">${totalLabel}</span>
            </div>
            <div class="stat-card-value">${totalFindings}</div>
          </div>
          <div class="stat-card">
            <div class="stat-card-header">
              <div class="stat-card-icon critical">!</div>
              <span class="stat-card-label">${criticalLabel}</span>
            </div>
            <div class="stat-card-value critical">${criticalCount}</div>
          </div>
          <div class="stat-card">
            <div class="stat-card-header">
              <div class="stat-card-icon high">▲</div>
              <span class="stat-card-label">${highLabel}</span>
            </div>
            <div class="stat-card-value high">${highCount}</div>
          </div>
          <div class="stat-card">
            <div class="stat-card-header">
              <div class="stat-card-icon verified">✓</div>
              <span class="stat-card-label">${verificationLabel}</span>
            </div>
            <div class="stat-card-value verified">${verifiedCount}</div>
          </div>
        </div>
      </div>
    </div>
  </section>

  <section class="severity-section">
    <div class="container">
      <div class="severity-bar-wrap">
        <span class="severity-bar-title">${distributionLabel}</span>
        <div class="severity-bar">
          ${totalFindings > 0 ? `
            <div class="severity-segment critical" style="width:${(criticalCount / totalFindings) * 100}%"></div>
            <div class="severity-segment high" style="width:${(highCount / totalFindings) * 100}%"></div>
            <div class="severity-segment medium" style="width:${(mediumCount / totalFindings) * 100}%"></div>
            <div class="severity-segment low" style="width:${(lowCount / totalFindings) * 100}%"></div>
          ` : ""}
        </div>
        <div class="severity-legend">
          <span class="severity-pill critical"><span class="severity-dot"></span>${criticalLabel} ${criticalCount}</span>
          <span class="severity-pill high"><span class="severity-dot"></span>${highLabel} ${highCount}</span>
          <span class="severity-pill medium"><span class="severity-dot"></span>${mediumLabel} ${mediumCount}</span>
          <span class="severity-pill low"><span class="severity-dot"></span>${lowLabel} ${lowCount}</span>
        </div>
      </div>
    </div>
  </section>

  <main class="main-content">
    <div class="container">
      <article class="content-wrapper">
        ${contentHtml}
      </article>
    </div>
  </main>

  <footer class="report-footer">
    <div class="container">
      <div class="footer-content">
        <div class="footer-brand">
          ${SHADOWLENS_REPORT_MARK_SVG(16)}
          <span>ShadowLens ${reportTitle}</span>
        </div>
        ${exportOptions.includeMetadata ? `<span class="footer-meta">${generateDate}</span>` : ""}
      </div>
    </div>
  </footer>
</body>
</html>`;
  }, [translate, exportOptions.includeMetadata, exportOptions.compactMode]);

  const fetchPreview = useCallback(async (forceRefresh = false) => {
    if (!task) return;
    const request = ++previewRequest.current;
    if (forceRefresh) {
      reportSources.current.clear();
      previewCache.current.clear();
    }
    const cached = previewCache.current.get(cacheKey);
    if (cached !== undefined) {
      setPreview({ key: cacheKey, content: cached, loading: false, error: null });
      return;
    }

    setPreview({ key: cacheKey, content: "", loading: true, error: null });
    try {
      const filtered = !exportOptions.includeCodeSnippets || !exportOptions.includeMetadata || !exportOptions.includeRemediation;
      const reportDomain = resolveReportDomain(task.audit_domain);
      const needsStructuredMarkdown =
        filtered ||
        reportDomain !== "security" ||
        findings.some((item) => item.suppressed === true);
      const format = activeFormat === "json" || needsStructuredMarkdown ? "json" : "markdown";
      const sourceKey = JSON.stringify([task.id, format, uiLocale()]);
      let data = reportSources.current.get(sourceKey);
      if (data === undefined) {
        const response = await apiClient.get(`/agent-tasks/${task.id}/report`, {
          params: { format, locale: uiLocale() }, responseType: format === "json" ? "json" : "text",
        });
        if (request !== previewRequest.current) return;
        data = response.data;
        reportSources.current.set(sourceKey, data);
      }
      const source = format === "json" ? serializeReportJson(data, exportOptions) : data;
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
      previewCache.current.set(cacheKey, content);
      setPreview({ key: cacheKey, content, loading: false, error: null });
    } catch {
      if (request === previewRequest.current) {
        setPreview({ key: cacheKey, content: "", loading: false, error: translate("agent:couldNotLoadPreviewTryAgain") });
      }
    }
  }, [task, activeFormat, exportOptions, cacheKey, translate, generateHtmlReport, findings]);

  // Load preview when format changes or dialog opens
  useEffect(() => {
    if (open && task) {
      void fetchPreview();
    }
    return () => { previewRequest.current++; };
  }, [open, task, fetchPreview]);

  // 清除缓存当对话框关闭时
  useEffect(() => {
    if (!open) {
      reportSources.current.clear();
      previewCache.current.clear();
      setPreview({ key: "", content: "", loading: false, error: null });
      setSearchQuery("");
      setDownloadSuccess(false);
    }
  }, [open]);

  useLayoutEffect(() => () => { printFrame.current?.remove(); }, [open, cacheKey]);

  // 键盘快捷键
  useLayoutEffect(() => {
    if (!open) return;

    const handleKeyDown = (e: KeyboardEvent) => {
      // Ctrl/Cmd + C 复制
      if ((e.metaKey || e.ctrlKey) && e.key === 'c' && !window.getSelection()?.toString()) {
        e.preventDefault();
        handleCopy();
      }
      // Ctrl/Cmd + S 下载
      if ((e.metaKey || e.ctrlKey) && e.key === 's') {
        e.preventDefault();
        handleDownload();
      }
      // Ctrl/Cmd + F 搜索
      if ((e.metaKey || e.ctrlKey) && e.key === 'f') {
        e.preventDefault();
        // 聚焦搜索框（如果存在）
      }
      // 数字键 1-3 切换格式
      if (e.key === '1') setActiveFormat('markdown');
      if (e.key === '2') setActiveFormat('json');
      if (e.key === '3') setActiveFormat('html');
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [open, cacheKey, preview.content]);

  // Handle copy to clipboard
  const handleCopy = async () => {
    if (!preview.content) return;
    try {
      await navigator.clipboard.writeText(preview.content);
      setCopied(true);
      toast.success(translate("common:copiedToClipboard"));
      setTimeout(() => setCopied(false), 2000);
    } catch (err) {
      console.error("Failed to copy:", err);
      toast.error(translate("agent:copyFailed"));
    }
  };

  // Handle download
  const handleDownload = async () => {
    if (!task || !preview.content) return;

    setDownloading(true);
    try {
      const config = FORMAT_CONFIG[activeFormat];
      const filename = exportOptions.includeMetadata
        ? `shadowlens-report-${task.name || task.id.slice(0, 8)}-${new Date().toISOString().slice(0, 10)}${config.extension}`
        : `shadowlens-report${config.extension}`;
      const blob = new Blob([preview.content], { type: config.mime });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);

      // 显示成功状态
      setDownloadSuccess(true);
      toast.success(translate("agent:reportExportedAs", { label: config.label }));

      // 延迟关闭
      setTimeout(() => {
        onOpenChange(false);
      }, 1000);
    } catch (err) {
      console.error("Download failed:", err);
      toast.error(translate("common:couldNotExportReportTryAgain"));
    } finally {
      setDownloading(false);
    }
  };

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

  const handleExportSarif = async () => {
    if (!task || exportingSarif) return;
    setExportingSarif(true);
    try {
      await exportAgentSarif(task.id);
      toast.success(translate("audit:sarifExported"));
    } catch (err) {
      console.error("SARIF export failed:", err);
      toast.error(translate("audit:sarifExportFailed"));
    } finally {
      setExportingSarif(false);
    }
  };

  const handleExportInteractiveHtml = async () => {
    if (!task || exportingInteractiveHtml) return;
    setExportingInteractiveHtml(true);
    try {
      const response = await apiClient.get<Blob>(`/agent-tasks/${task.id}/report`, {
        params: { format: "html", locale: uiLocale() },
        responseType: "blob",
      });
      const blob =
        response.data instanceof Blob && response.data.type
          ? response.data
          : new Blob([response.data], { type: "text/html; charset=utf-8" });
      const safeId = task.id.replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, 8) || "task";
      downloadBlob(blob, `shadowlens-report-${safeId}.html`);
      toast.success(translate("agent:interactiveHtmlExported"));
    } catch (err) {
      console.error("Interactive HTML export failed:", err);
      toast.error(translate("agent:interactiveHtmlExportFailed"));
    } finally {
      setExportingInteractiveHtml(false);
    }
  };

  if (!task) return null;

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-5xl h-[90vh] bg-background border-border p-0 gap-0 overflow-hidden shadow-2xl">
        {/* Header */}
        <div className="relative px-6 py-5 border-b border-border bg-card">
          <DialogHeader className="relative">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-4">
                <div className="relative p-3 rounded-xl bg-primary/10 border border-primary/30">
                  <FileDown className="w-6 h-6 text-primary" />
                </div>
                <div>
                  <DialogTitle className="text-xl font-bold text-foreground flex items-center gap-2">
                    {translate("common:exportAuditReport")}
                    <Sparkles className="w-4 h-4 text-primary/60" />
                  </DialogTitle>
                  {exportOptions.includeMetadata && <p className="text-xs text-muted-foreground mt-1 font-mono flex items-center gap-2">
                    <Clock className="w-3 h-3" />
                    {formatTitle(task.name || "") || `Task ${task.id.slice(0, 8)}`}
                  </p>}
                </div>
              </div>

              {/* 快捷键提示 */}
              <div className="hidden md:flex items-center gap-2 text-xs text-muted-foreground">
                <div className="flex items-center gap-1 px-2 py-1 rounded bg-muted border border-border">
                  <Keyboard className="w-3 h-3" />
                  <span>{translate("agent:sDownload")}</span>
                </div>
                <div className="flex items-center gap-1 px-2 py-1 rounded bg-muted border border-border">
                  <span>{translate("agent:label13Switch")}</span>
                </div>
              </div>
            </div>
          </DialogHeader>
        </div>

        {/* 主体内容区域 */}
        <div className="flex-1 flex flex-col overflow-hidden">
          {/* Stats Summary - 增强统计卡片 */}
          <div className="px-6 py-4 border-b border-border bg-card/80">
            <EnhancedStatsPanel task={task} findings={findings} />
          </div>

          {/* 两栏布局：左侧配置，右侧预览 */}
          <div className="flex-1 flex min-h-0">
            {/* 左侧：格式选择和配置 */}
            <div className="w-72 flex-shrink-0 border-r border-border bg-card/50 p-4 space-y-4 overflow-y-auto">
              {/* 格式选择 */}
              <div>
                <h3 className="text-xs font-semibold text-muted-foreground uppercase tracking-wider mb-3 flex items-center gap-2">
                  <FileText className="w-3.5 h-3.5" />
                  {translate("agent:selectFormat")}
                </h3>
                <FormatSelector
                  activeFormat={activeFormat}
                  onFormatChange={setActiveFormat}
                />
              </div>

              {/* 导出选项 */}
              <ExportOptionsPanel
                options={exportOptions}
                onOptionsChange={setExportOptions}
                expanded={optionsExpanded}
                onToggle={() => setOptionsExpanded(!optionsExpanded)}
              />

              {/* 格式信息 */}
              <div className="p-3 rounded-xl bg-muted border border-border">
                <div className="flex items-center gap-2 mb-2">
                  <div className={FORMAT_CONFIG[activeFormat].color}>
                    {FORMAT_CONFIG[activeFormat].icon}
                  </div>
                  <span className="text-sm font-medium text-foreground">
                    {FORMAT_CONFIG[activeFormat].label}
                  </span>
                </div>
                <p className="text-xs text-muted-foreground leading-relaxed">
                  {activeFormat === "markdown" && translate("agent:openMarkdownInAnyTextEditorForEditingAnd")}
                  {activeFormat === "json" && translate("agent:useTheCompleteStructuredJsonDataForProcessingAnd")}
                  {activeFormat === "html" && translate("agent:openTheStyledHtmlReportDirectlyInABrowser")}
                </p>
              </div>

              {/* Interactive HTML (OWASP / CWE) & SARIF 2.1.0 exports */}
              <div className="border-t border-border pt-4 space-y-3">
                <div className="space-y-2">
                  <p className="text-xs text-muted-foreground leading-relaxed">
                    {translate("agent:interactiveHtmlFormatDescription")}
                  </p>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={() => void handleExportInteractiveHtml()}
                    disabled={exportingInteractiveHtml}
                    className="w-full justify-start gap-2 border-border bg-transparent text-xs font-medium text-foreground hover:bg-surface-hover"
                  >
                    {exportingInteractiveHtml ? (
                      <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin" />
                    ) : (
                      <FileCode className="h-3.5 w-3.5 shrink-0 text-primary" />
                    )}
                    <span className="truncate">
                      {exportingInteractiveHtml
                        ? translate("agent:exportingInteractiveHtml")
                        : translate("agent:interactiveHtmlFormatLabel")}
                    </span>
                  </Button>
                </div>

                <div className="space-y-2 border-t border-border/60 pt-3">
                  <p className="text-xs text-muted-foreground leading-relaxed">
                    {translate("audit:sarifFormatDescription")}
                  </p>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={() => void handleExportSarif()}
                    disabled={exportingSarif}
                    className="w-full justify-start gap-2 border-border bg-transparent text-xs font-medium text-foreground hover:bg-surface-hover"
                  >
                    {exportingSarif ? (
                      <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin" />
                    ) : (
                      <FileCode2 className="h-3.5 w-3.5 shrink-0 text-primary" />
                    )}
                    <span className="truncate">
                      {exportingSarif ? translate("audit:exportingSarif") : translate("audit:sarifFormatLabel")}
                    </span>
                  </Button>
                </div>
              </div>
            </div>

            {/* 右侧：预览区域 */}
            <div className="flex-1 flex flex-col min-h-0 bg-surface-sunken">
              {/* 预览工具栏 */}
              <div className="flex-shrink-0 flex items-center justify-between px-4 py-2.5 border-b border-border bg-card">
                <div className="flex items-center gap-3">
                  <div className="flex items-center gap-2">
                    <Eye className="w-4 h-4 text-muted-foreground" />
                    <span className="text-xs text-muted-foreground font-medium">{translate("agent:preview")}</span>
                  </div>
                  <Badge className="text-xs bg-surface-sunken text-muted-foreground border border-border font-mono">
                    {formatBytes(preview.content.length)}
                  </Badge>
                </div>

                <div className="flex items-center gap-2">
                  {/* 搜索框 */}
                  <div className="flex items-center gap-2 px-2.5 py-1.5 rounded-lg bg-surface-sunken border border-border">
                    <Search className="w-3.5 h-3.5 text-muted-foreground" />
                    <input
                      type="text"
                      value={searchQuery}
                      onChange={(e) => setSearchQuery(e.target.value)}
                      placeholder={translate("agent:search")}
                      className="w-24 bg-transparent text-xs text-foreground placeholder:text-muted-foreground outline-none"
                    />
                    {searchQuery && (
                      <span className="text-xs text-muted-foreground font-mono">
                        {searchMatchCount}
                      </span>
                    )}
                  </div>

                  {/* 操作按钮 */}
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={handleCopy}
                    disabled={preview.loading || !preview.content}
                    className="h-8 px-2.5 text-xs text-muted-foreground hover:text-foreground hover:bg-surface-hover"
                  >
                    {copied ? (
                      <Check className="w-3.5 h-3.5 mr-1.5 text-emerald-600 dark:text-emerald-400" />
                    ) : (
                      <Copy className="w-3.5 h-3.5 mr-1.5" />
                    )}
                    {copied ? translate("agent:copied") : translate("common:copy")}
                  </Button>

                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => fetchPreview(true)}
                    disabled={preview.loading}
                    className="h-8 px-2.5 text-xs text-muted-foreground hover:text-foreground hover:bg-surface-hover"
                  >
                    <RefreshCw className={`w-3.5 h-3.5 mr-1.5 ${preview.loading ? 'animate-spin' : ''}`} />
                    {translate("common:refresh")}
                  </Button>
                </div>
              </div>

              {/* 预览内容 */}
              <div className="flex-1 min-h-0 overflow-hidden">
                <ScrollArea className="h-full">
                  <div className="p-5">
                  {preview.loading ? (
                    <PreviewSkeleton />
                  ) : preview.error ? (
                    <div className="flex items-center justify-center py-16">
                      <div className="flex flex-col items-center gap-4 text-center">
                        <div className="p-4 rounded-full bg-severity-medium/10 border border-severity-medium/30">
                          <AlertTriangle className="w-8 h-8 text-severity-medium" />
                        </div>
                        <div>
                          <p className="text-sm text-foreground font-medium mb-1">{translate("agent:couldNotLoad")}</p>
                          <p className="text-xs text-muted-foreground">{preview.error}</p>
                        </div>
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() => fetchPreview(true)}
                          className="mt-2"
                        >
                          <RefreshCw className="w-3.5 h-3.5 mr-1.5" />
                          {translate("common:retry")}
                        </Button>
                      </div>
                    </div>
                  ) : (
                    <div className="rounded-xl border border-border overflow-hidden bg-card">
                      <div className="p-5 min-h-[300px]">
                        {activeFormat === "markdown" && (
                          <MarkdownPreview content={preview.content} searchQuery={searchQuery} />
                        )}
                        {activeFormat === "json" && (
                          <JsonPreview content={preview.content} searchQuery={searchQuery} />
                        )}
                        {activeFormat === "html" && (
                          <HtmlPreview content={preview.content} searchQuery={searchQuery} />
                        )}
                      </div>
                    </div>
                  )}
                </div>
                </ScrollArea>
              </div>
            </div>
          </div>
        </div>

        {/* Footer - 增强设计 */}
        <div className="px-6 py-4 border-t border-border bg-card">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3 text-xs text-muted-foreground">
              <div className={`flex items-center gap-2 px-3 py-1.5 rounded-lg border ${FORMAT_CONFIG[activeFormat].bgColor}`}>
                <span className={FORMAT_CONFIG[activeFormat].color}>
                  {FORMAT_CONFIG[activeFormat].icon}
                </span>
                <span className="font-mono">
                  {FORMAT_CONFIG[activeFormat].label} ({FORMAT_CONFIG[activeFormat].extension})
                </span>
              </div>
            </div>

            <div className="flex items-center gap-3">
              <Button
                variant="ghost"
                onClick={() => onOpenChange(false)}
                className="h-10 px-5 text-sm text-muted-foreground hover:text-foreground"
              >
                {translate("common:cancel")}
              </Button>

              {activeFormat === "html" && (
                <Button variant="outline" onClick={printHtmlReport} disabled={!preview.content}>
                  {translate("agent:printOrSavePdf")}
                </Button>
              )}
              <Button
                onClick={handleDownload}
                disabled={downloading || preview.loading || !preview.content}
                className={`
                  h-10 px-6 text-sm font-medium transition-all duration-300
                  ${downloadSuccess
                    ? "bg-emerald-600 hover:bg-emerald-600"
                    : "bg-primary hover:bg-primary/90"
                  }
                `}
              >
                {downloading ? (
                  <>
                    <Loader2 className="w-4 h-4 mr-2 animate-spin" />
                    {translate("common:exporting")}
                  </>
                ) : downloadSuccess ? (
                  <>
                    <Check className="w-4 h-4 mr-2" />
                    {translate("common:exportComplete")}
                  </>
                ) : (
                  <>
                    <Download className="w-4 h-4 mr-2" />
                    {translate("agent:download")} {FORMAT_CONFIG[activeFormat].label}
                  </>
                )}
              </Button>
            </div>
          </div>
        </div>
      </DialogContent>
    </Dialog>
  );
});

export default ReportExportDialog;
