import type { SourceLocationTarget } from "@/shared/api/interactiveWorkbench";

export type RegressionLifecycleBucket = "new" | "fixed" | "persisted" | "reopened";

export interface RegressionComparePanelProps {
  taskId: string;
  projectId: string;
  onSelectFinding?: (findingId: string) => void;
  onOpenSource?: (target: SourceLocationTarget) => void;
}

export interface BaselineOption {
  id: string;
  label: string;
}
