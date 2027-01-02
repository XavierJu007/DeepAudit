import type { ComposedAttackChain } from "@/shared/api/agentTasks";
import type { TaintStepLocation } from "../SourceCodeDrawer";

export type { TaintStepLocation };

export type AttackPathHopSourceHandler = (
  step: TaintStepLocation,
  allSteps: TaintStepLocation[],
  stepIndex: number,
) => void;

export interface CallChainHopItem {
  symbol_id?: string;
  symbol?: string;
  name?: string;
  label?: string;
  file_path?: string;
  line?: number;
  line_start?: number;
  line_end?: number;
  edge_kind?: string;
  [k: string]: unknown;
}

export interface CallChainGuardItem {
  file_path?: string;
  line?: number;
  symbol?: string;
  kind?: string;
  detail?: string;
  [k: string]: unknown;
}

export interface CallChainItem {
  chain_id?: string;
  entrypoint_id?: string;
  entrypoint_label?: string;
  entrypoint_file?: string;
  sink_id?: string;
  sink_label?: string;
  sink_file?: string;
  sink_line?: number;
  hops?: CallChainHopItem[];
  files?: string[];
  edge_kinds?: string[];
  guards_along_chain?: Array<string | CallChainGuardItem>;
  hop_count?: number;
  cwe_id?: string | null;
  pattern_id?: string | null;
  severity?: string;
}

export interface CompositionalSummaryItem {
  symbol_key?: string;
  file_path?: string;
  line_start?: number;
  line_end?: number;
  signature?: string;
  tainted_params_to_sink?: string[];
  tainted_params_to_return?: string[];
  sanitizers?: string[];
  auth_checks?: string[];
  sinks_reached?: string[];
  tier?: string;
  [k: string]: unknown;
}

export type AttackGraphNodeRole = "entrypoint" | "guard" | "hop" | "sink";

export interface AttackGraphNode {
  id: string;
  symbol_id: string | null;
  symbol: string;
  label: string;
  file_path: string | null;
  line_start: number | null;
  line_end: number | null;
  role: AttackGraphNodeRole;
  incoming_edge_kind: string | null;
  chain_id: string;
  col: number;
  row: number;
  x: number;
  y: number;
  guards: Array<string | CallChainGuardItem>;
  summary: CompositionalSummaryItem | null;
}

export interface AttackGraphEdge {
  id: string;
  from: string;
  to: string;
  edge_kind: string;
}

export interface EdgeVisualStyle {
  key: string;
  stroke: string;
  dashArray?: string;
  strokeWidth: number;
  markerId: string;
  doubleTick?: boolean;
  labelKey: string;
}

export interface GraphLayout {
  nodes: AttackGraphNode[];
  edges: AttackGraphEdge[];
  width: number;
  height: number;
  unmatchedGuards: Array<string | CallChainGuardItem>;
  columnHeaders: Array<{ col: number; x: number; labelKey: string }>;
}

export interface AttackPathGraphProps {
  chains: CallChainItem[];
  compositionalSummaries?: Record<string, unknown>;
  onSelectNode?: (node: AttackGraphNode) => void;
  onOpenHopSource?: AttackPathHopSourceHandler;
  className?: string;
}

export interface ComposedAttackChainsSectionProps {
  chains: ComposedAttackChain[];
  onSelectFinding?: (findingId: string) => void;
  className?: string;
}
