import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  Check,
  Copy,
  Download,
  FileCode2,
  FileDown,
  FileSpreadsheet,
  Loader2,
  RefreshCw,
  Search,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { ScrollArea } from "@/components/ui/scroll-area";
import { cn } from "@/shared/utils/utils";
import {
  HtmlSourcePreview,
  JsonPreview,
  MarkdownPreview,
  PreviewSkeleton,
} from "./PreviewRenderers";
import { formatBytes } from "./reportHelpers";
import type { ActivePreviewState, ReportFormat, ReportFormatMeta } from "./types";

interface PreviewPaneProps {
  taskId: string;
  activeFormat: ReportFormat;
  activeMeta: ReportFormatMeta;
  formatLabel: string;
  isPreviewable: boolean;
  preview: ActivePreviewState;
  searchQuery: string;
  onSearchQueryChange: (value: string) => void;
  searchMatchCount: number;
  copied: boolean;
  downloading: boolean;
  onCopy: () => void;
  onRefresh: () => void;
  onDownload: () => void;
}

export function PreviewPane({
  taskId,
  activeFormat,
  activeMeta,
  formatLabel,
  isPreviewable,
  preview,
  searchQuery,
  onSearchQueryChange,
  searchMatchCount,
  copied,
  downloading,
  onCopy,
  onRefresh,
  onDownload,
}: PreviewPaneProps) {
  const { t: translate } = useTranslation();

  return (
    <div className="flex-1 min-h-0 flex flex-col bg-surface-sunken">
      {isPreviewable && (
        <div className="shrink-0 flex items-center justify-between gap-3 px-6 py-2 border-b border-border/60 bg-background/80">
          <div className="flex items-center gap-3 text-xs text-muted-foreground font-mono tabular-nums">
            <span>{formatLabel}</span>
            {preview.content && <span>{formatBytes(preview.content.length)}</span>}
          </div>

          <div className="flex items-center gap-2">
            {!preview.isBackendHtml && (
              <div className="flex items-center gap-1.5 px-2 py-1 rounded border border-border/70 bg-surface-sunken">
                <Search className="w-3 h-3 text-muted-foreground" />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => onSearchQueryChange(e.target.value)}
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
              onClick={onCopy}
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
              onClick={onRefresh}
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
                  ? `shadowlens-findings-${taskId.slice(0, 8)}.csv`
                  : activeFormat === "sarif"
                    ? `shadowlens-agent-${taskId.slice(0, 8)}.sarif`
                    : `shadowlens-report-${taskId.slice(0, 8)}.pdf`}
              </p>
              <Button
                type="button"
                onClick={onDownload}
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
              <Button variant="outline" size="sm" onClick={onRefresh}>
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
  );
}
