import type { AgentTask } from "@/shared/api/agentTasks";
import type { DiffFindingItem, TaskDiffResponse } from "@/shared/api/diffAndSarif";

export interface DriftBaselineCandidate {
  id: string;
  name?: string | null;
  label?: string | null;
  status?: string;
  created_at?: string | null;
  createdAt?: string | null;
  repo_stats?: Record<string, unknown> | null;
  attack_surface_summary?: Record<string, unknown> | null;
  findings_count?: number;
}

export interface AttackSurfaceDriftPanelProps {
  projectId?: string;
  task: AgentTask;
  baselineCandidates?: DriftBaselineCandidate[];
  defaultExpanded?: boolean;
  className?: string;
}

export interface ExposedRouteRecord {
  key: string;
  method: string;
  path: string;
  file_path: string;
  line: number | null;
  guard_status: string;
  guards: string[];
}

export interface AuthProtectionRecord {
  key: string;
  name: string;
  category: string;
  scope: string;
  file_path: string;
  line: number | null;
}

export interface AttackSurfaceDriftResult {
  hasRouteData: boolean;
  hasDefenseData: boolean;
  newExposedRoutes: ExposedRouteRecord[];
  removedAuthProtections: AuthProtectionRecord[];
}

export interface ClientFindingDriftResult {
  hasData: boolean;
  newFindings: DiffFindingItem[];
  fixedFindings: DiffFindingItem[];
  regressedFindings: DiffFindingItem[];
  persistentCount: number;
}

export interface ResolvedFindingDrift extends ClientFindingDriftResult {
  source: "api" | "client" | "none";
}

export type DriftDetailTab =
  | "newRoutes"
  | "removedAuth"
  | "newFindings"
  | "fixedFindings"
  | "regressedFindings";

export interface DriftTabItem {
  key: DriftDetailTab;
  label: string;
  count: number;
  activeBorder: string;
}

export interface ExtendedTaskDiffResponse extends TaskDiffResponse {
  regressed_findings?: DiffFindingItem[];
  baseline_diff?: {
    regressed?: Array<Partial<DiffFindingItem> & Record<string, unknown>>;
  } | null;
}
