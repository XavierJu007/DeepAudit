import type { AgentFinding, AgentTask, AgentTreeNode } from "@/shared/api/agentTasks";
import type { AgentAuditStateHook } from "../../hooks/useAgentAuditState";

export type RailRoleKey =
  | "orchestrator"
  | "architect"
  | "hunter"
  | "critic"
  | "arbiter"
  | "verifier";

export type RailActivityKind = "read" | "search" | "tool" | "event";

export interface RailActivityItem {
  id: string;
  role: RailRoleKey;
  agentId?: string;
  agentLabel: string;
  kind?: RailActivityKind;
  text: string;
  time: string;
  timestampMs: number;
  status?: "running" | "completed" | "failed";
  findingId?: string;
}

export interface RailAgentGroup {
  agentId: string;
  agentLabel: string;
  slotLabel: string;
  displayName: string;
  role: RailRoleKey;
  items: RailActivityItem[];
  totalEvents: number;
  readCount: number;
  searchCount: number;
  toolCount: number;
  latestOrder: number;
  latestTime: string;
  latestTimestampMs: number;
  hasRunning: boolean;
  treeStatus?: AgentTreeNode["status"];
}

export interface RailRoleGroup {
  role: RailRoleKey;
  items: RailActivityItem[];
  agentGroups: RailAgentGroup[];
  latestOrder: number;
  hasRunning: boolean;
}

export interface RailActivityCategoryBucket {
  kind: RailActivityKind;
  items: RailActivityItem[];
  totalCount: number;
}

export type RailTranslator = (key: string, options?: Record<string, unknown>) => string;

export interface CollectRoleActivityOptions {
  isTaskRunning?: boolean;
  locale?: "zh-CN" | "en-US";
}

export interface LiveActivityRailProps {
  task: AgentTask;
  findings: AgentFinding[] | null;
  trace: AgentAuditStateHook["trace"];
  treeNodes: AgentTreeNode[];
  isRunning: boolean;
  onSelectFinding: (findingId: string) => void;
  onOpenDebugTrace: () => void;
}
