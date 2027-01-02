import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { uiLocale } from "@/i18n";
import type { AgentFinding, AgentTask } from "@/shared/api/agentTasks";
import { apiClient } from "@/shared/api/serverClient";
import {
  compactMarkdown,
  DEFAULT_EXPORT_OPTIONS,
  downloadAgentReportFormat,
  exportAgentSarif,
  filteredReportMarkdown,
  isHtmlDocument,
  resolveReportDomain,
  serializeReportJson,
  type ExportOptions,
} from "../../reportExport";
import { FORMAT_META } from "./formatMeta";
import { buildClientHtmlReport } from "./htmlReport";
import { enrichJsonReport, isEditableElement } from "./reportHelpers";
import type { ActivePreviewState, ReportFormat, ReportPreview } from "./types";

interface UseReportExportParams {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  task: AgentTask | null;
  findings: AgentFinding[];
}

export function useReportExport({ open, onOpenChange, task, findings }: UseReportExportParams) {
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

  const findingsSignature = useMemo(() => {
    let suppressedCount = 0;
    let hash = 0x811c9dc5;
    const feed = (value: unknown) => {
      const text = value == null ? "" : typeof value === "string" ? value : JSON.stringify(value);
      for (let i = 0; i < text.length; i++) {
        hash ^= text.charCodeAt(i);
        hash = Math.imul(hash, 0x01000193);
      }
      hash ^= 0x1e;
      hash = Math.imul(hash, 0x01000193);
    };
    for (const item of findings) {
      if (item?.suppressed === true) suppressedCount += 1;
      feed(item?.id);
      feed(item?.status);
      feed(item?.verification_status);
      feed(item?.suppressed === true ? "1" : "0");
      feed(item?.suppression_rule);
      feed(item?.poc_code);
      feed(item?.poc_script);
      feed(item?.poc_steps);
      feed(item?.poc_output);
      feed(item?.expected_observation);
      feed(item?.verification_artifact);
    }
    return `${findings.length}:${suppressedCount}:${(hash >>> 0).toString(36)}`;
  }, [findings]);

  const cacheKey = JSON.stringify([task?.id, activeFormat, uiLocale(), exportOptions, findingsSignature]);
  const isPreviewable = FORMAT_META[activeFormat].previewable;
  const preview: ActivePreviewState = !isPreviewable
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
    (markdown: string, targetTask: AgentTask) =>
      buildClientHtmlReport(markdown, targetTask, {
        includeMetadata: exportOptions.includeMetadata,
        compactMode: exportOptions.compactMode,
      }),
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

  useLayoutEffect(() => () => {
    printFrame.current?.remove();
  }, [open, cacheKey]);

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
  }, [
    task,
    activeFormat,
    isPreviewable,
    preview.content,
    exportOptions.includeMetadata,
    translate,
    onOpenChange,
  ]);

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
      if (
        (e.metaKey || e.ctrlKey) &&
        e.key === "c" &&
        !window.getSelection()?.toString() &&
        !isEditableElement(e.target)
      ) {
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

  const printHtmlReport = () => {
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
  };

  return {
    activeFormat,
    setActiveFormat,
    isPreviewable,
    preview,
    copied,
    downloading,
    exportingBundle,
    exportingInteractiveHtml,
    downloadSuccess,
    searchQuery,
    setSearchQuery,
    searchMatchCount,
    exportOptions,
    setExportOptions,
    optionsExpanded,
    setOptionsExpanded,
    fetchPreview,
    handleCopy,
    handleDownload,
    handleExportBundle,
    handleExportInteractiveHtml,
    printHtmlReport,
  };
}
