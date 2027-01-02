import {
  FileCode,
  FileCode2,
  FileDown,
  FileJson,
  FileSpreadsheet,
  FileText,
  Presentation,
} from "lucide-react";
import type { ReportFormat, ReportFormatMeta } from "./types";

export const FORMAT_ORDER: ReportFormat[] = [
  "markdown",
  "json",
  "html",
  "slides",
  "pdf",
  "csv",
  "sarif",
];

export const FORMAT_META: Record<ReportFormat, ReportFormatMeta> = {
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
