import type { ReactNode } from "react";
import type { AgentFinding, AgentTask } from "@/shared/api/agentTasks";

export type ReportFormat = "markdown" | "json" | "html" | "slides" | "pdf" | "csv" | "sarif";

export interface ReportExportDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  task: AgentTask | null;
  findings: AgentFinding[];
}

export interface ReportPreview {
  content: string;
  key: string;
  isBackendHtml: boolean;
  loading: boolean;
  error: string | null;
}

export interface ActivePreviewState {
  content: string;
  isBackendHtml: boolean;
  loading: boolean;
  error: string | null;
}

export interface ReportFormatMeta {
  labelKey?: string;
  staticLabel?: string;
  downloadLabel: string;
  extension: string;
  mime: string;
  icon: ReactNode;
  previewable: boolean;
}
