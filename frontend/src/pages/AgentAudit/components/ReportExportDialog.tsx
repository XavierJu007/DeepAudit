/**
 * Report Export Dialog (v26 First-Principles Redesign)
 * Focal point: large live preview + one-click Deliverable ZIP bundle download.
 * Interactive HTML v2 and 16:9 Slides render strictly inside sandbox="allow-scripts"
 * iframes (never allow-same-origin).
 */

import { memo } from "react";
import { useTranslation } from "react-i18next";
import {
  Archive,
  Check,
  ChevronDown,
  ChevronUp,
  Download,
  Loader2,
  Settings2,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Switch } from "@/components/ui/switch";
import { cn } from "@/shared/utils/utils";
import { formatTitle } from "../utils";
import { FORMAT_META, FORMAT_ORDER } from "./report-export/formatMeta";
import { PreviewPane } from "./report-export/PreviewPane";
import { useReportExport } from "./report-export/useReportExport";
import type { ReportExportDialogProps, ReportFormat } from "./report-export/types";

export const ReportExportDialog = memo(function ReportExportDialog({
  open,
  onOpenChange,
  task,
  findings,
}: ReportExportDialogProps) {
  const { t: translate } = useTranslation();
  const {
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
  } = useReportExport({ open, onOpenChange, task, findings });

  if (!task) return null;

  const activeMeta = FORMAT_META[activeFormat];
  const highCritCount = (task.critical_count || 0) + (task.high_count || 0);
  const formatTabLabel = (fmt: ReportFormat) =>
    FORMAT_META[fmt].labelKey
      ? translate(FORMAT_META[fmt].labelKey!)
      : FORMAT_META[fmt].staticLabel!;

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
                {translate("agent:reportStatActive")}{" "}
                <strong className="text-foreground">{task.findings_count || 0}</strong>
              </span>
              <span aria-hidden="true" className="text-border">
                ·
              </span>
              <span>
                {translate("agent:reportStatHighCrit")}{" "}
                <strong className={highCritCount > 0 ? "text-severity-critical" : "text-foreground"}>
                  {highCritCount}
                </strong>
              </span>
              <span aria-hidden="true" className="text-border">
                ·
              </span>
              <span>
                {translate("agent:reportStatVerified")}{" "}
                <strong className="text-success">{task.verified_count || 0}</strong>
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
            {exportingBundle
              ? translate("agent:reportBundleExporting")
              : translate("agent:reportBundleZip")}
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
                <span className={isActive ? "text-primary" : "text-muted-foreground"}>
                  {meta.icon}
                </span>
                <span>{formatTabLabel(fmt)}</span>
              </button>
            );
          })}
        </div>

        {/* Focal Area: Large Live Preview */}
        <PreviewPane
          taskId={task.id}
          activeFormat={activeFormat}
          activeMeta={activeMeta}
          formatLabel={formatTabLabel(activeFormat)}
          isPreviewable={isPreviewable}
          preview={preview}
          searchQuery={searchQuery}
          onSearchQueryChange={setSearchQuery}
          searchMatchCount={searchMatchCount}
          copied={copied}
          downloading={downloading}
          onCopy={() => void handleCopy()}
          onRefresh={() => void fetchPreview(true)}
          onDownload={() => void handleDownload()}
        />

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
              {optionsExpanded ? (
                <ChevronUp className="w-3.5 h-3.5" />
              ) : (
                <ChevronDown className="w-3.5 h-3.5" />
              )}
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
          {activeFormat === "html" ||
          activeFormat === "slides" ||
          activeFormat === "pdf" ||
          activeFormat === "csv" ? (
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
