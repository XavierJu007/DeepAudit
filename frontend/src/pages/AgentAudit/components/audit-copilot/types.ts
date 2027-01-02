import type {
  CopilotPromotedFinding,
  SourceLocationTarget,
} from "@/shared/api/interactiveWorkbench";
import type { SourceCodeCopilotContext } from "../SourceCodeDrawer";

export interface CopilotContextTarget extends SourceCodeCopilotContext {
  findingId?: string;
}

export interface AuditCopilotDrawerProps {
  taskId: string;
  open: boolean;
  onClose: () => void;
  context?: CopilotContextTarget | null;
  onClearContext?: () => void;
  onOpenSource?: (loc: SourceLocationTarget) => void;
  onSelectFinding?: (findingId: string) => void;
  onFindingsPromoted?: (promoted: CopilotPromotedFinding[]) => void;
  disableEscape?: boolean;
}

export interface PresetPrompt {
  id: string;
  labelKey: string;
  defaultLabel: string;
}
