import type { SourceLocationTarget } from "@/shared/api/interactiveWorkbench";

export interface TaintStepLocation {
  file: string;
  line: number;
  symbol?: string;
  role: "source" | "propagator" | "guard" | "sink" | string;
  access_path?: string | null;
  dispatch_kind?: string | null;
  snippet?: string | null;
}

export interface SourceCodeCopilotContext {
  filePath: string;
  lineStart?: number;
  lineEnd?: number;
  snippet?: string;
}

export interface SourceCodeDrawerProps {
  taskId: string;
  target: SourceLocationTarget | null;
  onClose: () => void;
  onAskCopilot?: (context: SourceCodeCopilotContext) => void;
  onSelectFinding?: (findingId: string) => void;
  taintSteps?: TaintStepLocation[];
  activeStepIndex?: number;
  onActiveStepChange?: (index: number) => void;
}
