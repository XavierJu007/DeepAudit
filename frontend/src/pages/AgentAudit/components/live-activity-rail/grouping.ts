import i18n, { uiLocale } from "@/i18n";
import type { AgentFinding, AgentTreeNode } from "@/shared/api/agentTasks";
import type { TraceState } from "../../trace";
import { formatTitle } from "../../utils";
import {
  classifyToolKind,
  extractExplicitSlotToken,
  formatRailTime,
  RAIL_VISIBLE_EVENTS,
  resolveAgentRole,
  resolveRoleLabel,
  translateToolCall,
  translateTraceEventRow,
} from "./format";
import type {
  CollectRoleActivityOptions,
  RailActivityCategoryBucket,
  RailActivityItem,
  RailActivityKind,
  RailAgentGroup,
  RailRoleGroup,
  RailRoleKey,
  RailTranslator,
} from "./types";

const MAX_POSITIONS_TO_SCAN = 360;
const MAX_ITEMS_PER_ROLE = 6;
const MAX_ITEMS_PER_AGENT = 6;

const naturalCollator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });

interface AgentLookupEntry {
  agentId: string;
  role: RailRoleKey;
  label: string;
  status: AgentTreeNode["status"];
}

function buildAgentLookup(treeNodes: AgentTreeNode[]) {
  const byId = new Map<string, AgentLookupEntry>();
  const byName = new Map<string, AgentLookupEntry | null>();
  const allEntries: AgentLookupEntry[] = [];

  function visit(nodes: AgentTreeNode[]) {
    for (const node of nodes) {
      const label = formatTitle(node.agent_name || "") || node.agent_id;
      const role = resolveAgentRole(node.role || node.agent_type, node.agent_id, node.agent_name);
      const entry: AgentLookupEntry = {
        agentId: node.agent_id,
        role,
        label,
        status: node.status,
      };
      byId.set(node.agent_id, entry);
      if (node.agent_name) {
        // Avoid merging distinct agents that share an identical display name.
        byName.set(node.agent_name, byName.has(node.agent_name) ? null : entry);
      }
      allEntries.push(entry);
      if (node.children?.length) visit(node.children);
    }
  }
  visit(treeNodes);
  return { byId, byName, allEntries };
}

function assignSlotLabels(agents: AgentBucket[]): void {
  const sorted = [...agents].sort((a, b) => naturalCollator.compare(a.agentId, b.agentId));
  const explicitById = new Map<string, string>();
  const explicitCounts = new Map<string, number>();

  for (const agent of sorted) {
    const token = extractExplicitSlotToken(agent.agentId, agent.agentLabel);
    if (!token) continue;
    explicitById.set(agent.agentId, token);
    explicitCounts.set(token, (explicitCounts.get(token) ?? 0) + 1);
  }

  const used = new Set<string>();
  const hasCollision = [...explicitCounts.values()].some((count) => count > 1);
  if (!hasCollision) {
    for (const agent of sorted) {
      const token = explicitById.get(agent.agentId);
      if (token) {
        agent.slotLabel = token;
        used.add(token);
      }
    }
  }

  let nextSlot = 1;
  for (const agent of sorted) {
    if (agent.slotLabel) continue;
    while (used.has(`T${nextSlot}`)) nextSlot++;
    const token = `T${nextSlot}`;
    agent.slotLabel = token;
    used.add(token);
    nextSlot++;
  }
}

interface AgentBucket extends RailAgentGroup {
  callRunning: boolean;
}

interface RoleBucket {
  role: RailRoleKey;
  latestOrder: number;
  hasRunning: boolean;
  items: Array<{ order: number; item: RailActivityItem }>;
  agents: Map<string, AgentBucket>;
}

function createAgentBucket(
  agentId: string,
  agentLabel: string,
  role: RailRoleKey,
  order: number,
  treeStatus?: AgentTreeNode["status"],
): AgentBucket {
  return {
    agentId,
    agentLabel,
    slotLabel: "",
    displayName: "",
    role,
    items: [],
    totalEvents: 0,
    readCount: 0,
    searchCount: 0,
    toolCount: 0,
    latestOrder: order,
    latestTime: "",
    latestTimestampMs: 0,
    hasRunning: false,
    callRunning: false,
    treeStatus,
  };
}

export function groupItemsByCategory(agentGroup: RailAgentGroup): RailActivityCategoryBucket[] {
  const buckets = new Map<RailActivityKind, { items: RailActivityItem[]; firstIndex: number }>();

  for (let i = 0; i < agentGroup.items.length; i++) {
    const item = agentGroup.items[i];
    const kind: RailActivityKind = item.kind ?? "event";
    const existing = buckets.get(kind);
    if (existing) {
      existing.items.push(item);
    } else {
      buckets.set(kind, { items: [item], firstIndex: i });
    }
  }

  const eventCount = Math.max(
    0,
    agentGroup.totalEvents - agentGroup.readCount - agentGroup.searchCount - agentGroup.toolCount,
  );
  const countByKind: Record<RailActivityKind, number> = {
    read: agentGroup.readCount,
    search: agentGroup.searchCount,
    tool: agentGroup.toolCount,
    event: eventCount,
  };

  return Array.from(buckets.entries())
    .sort((a, b) => a[1].firstIndex - b[1].firstIndex)
    .map(([kind, entry]) => ({
      kind,
      items: entry.items,
      totalCount: Math.max(entry.items.length, countByKind[kind]),
    }));
}

export function collectRoleActivityGroups(
  state: TraceState,
  treeNodes: AgentTreeNode[],
  findingsById: ReadonlyMap<string, AgentFinding>,
  t: RailTranslator = (k, o) => i18n.t(k, o),
  options?: CollectRoleActivityOptions,
): RailRoleGroup[] {
  const locale = options?.locale ?? uiLocale();
  const isTaskRunning = options?.isTaskRunning;
  const allowRunningState = isTaskRunning !== false;
  const lookup = buildAgentLookup(treeNodes);
  const roles = new Map<RailRoleKey, RoleBucket>();
  const positions = state.positions;
  const start = Math.max(0, positions.length - MAX_POSITIONS_TO_SCAN);

  for (let idx = positions.length - 1; idx >= start; idx--) {
    const pos = positions[idx];
    const row = state.rows[pos.row - state.firstRow];
    if (!row) continue;

    const byNameMatch = lookup.byName.get(pos.agent);
    const agentMeta = lookup.byId.get(pos.agent) ?? (byNameMatch ?? undefined);
    const role = agentMeta?.role ?? resolveAgentRole(null, pos.agent, null);
    const agentId = agentMeta?.agentId || pos.agent || role;
    const agentLabel = agentMeta?.label || formatTitle(pos.agent) || agentId;

    let text = "";
    let kind: RailActivityKind = "event";
    let timestamp: string | undefined = row.timestamp;
    let status: RailActivityItem["status"];
    let findingId: string | undefined;
    let key = row.key;

    if (row.kind === "tools" && pos.call !== undefined) {
      const call = row.calls[pos.call - (row.firstCall ?? 0)];
      if (!call) continue;
      text = translateToolCall(call, t);
      kind = classifyToolKind(call.name);
      timestamp = call.started ?? row.timestamp;
      status = call.status;
      key = `${row.key}/call-${pos.call}`;
    } else if (row.kind === "event") {
      if (!RAIL_VISIBLE_EVENTS.has(row.eventType)) continue;
      text = translateTraceEventRow(row, findingsById);
      kind = "event";
      findingId = row.findingId;
    } else {
      continue;
    }

    if (!text) continue;

    let roleBucket = roles.get(role);
    if (!roleBucket) {
      roleBucket = {
        role,
        latestOrder: pos.order,
        hasRunning: false,
        items: [],
        agents: new Map(),
      };
      roles.set(role, roleBucket);
    }

    let agentBucket = roleBucket.agents.get(agentId);
    if (!agentBucket) {
      agentBucket = createAgentBucket(agentId, agentLabel, role, pos.order, agentMeta?.status);
      roleBucket.agents.set(agentId, agentBucket);
    }

    const formattedTime = formatRailTime(timestamp);
    const tsMs = timestamp ? Date.parse(timestamp) : NaN;
    const safeTsMs = Number.isFinite(tsMs) ? tsMs : 0;

    if (!agentBucket.latestTime && formattedTime) agentBucket.latestTime = formattedTime;
    if (agentBucket.latestTimestampMs === 0 && safeTsMs > 0) agentBucket.latestTimestampMs = safeTsMs;

    agentBucket.totalEvents += 1;
    if (kind === "read") agentBucket.readCount += 1;
    else if (kind === "search") agentBucket.searchCount += 1;
    else if (kind === "tool") agentBucket.toolCount += 1;

    if (status === "running" && allowRunningState) {
      agentBucket.callRunning = true;
      agentBucket.hasRunning = true;
      roleBucket.hasRunning = true;
    }

    const item: RailActivityItem = {
      id: key,
      role,
      agentId,
      agentLabel,
      kind,
      text,
      time: formattedTime,
      timestampMs: safeTsMs,
      status,
      findingId,
    };

    if (roleBucket.items.length < MAX_ITEMS_PER_ROLE) {
      roleBucket.items.push({ order: pos.order, item });
    }
    if (agentBucket.items.length < MAX_ITEMS_PER_AGENT) {
      agentBucket.items.push(item);
    }
  }

  // Surface currently running agents from treeNodes even before their first visible trace event arrives.
  if (isTaskRunning === true) {
    for (const entry of lookup.allEntries) {
      if (entry.status !== "running") continue;
      let roleBucket = roles.get(entry.role);
      if (!roleBucket) {
        roleBucket = {
          role: entry.role,
          latestOrder: -1,
          hasRunning: true,
          items: [],
          agents: new Map(),
        };
        roles.set(entry.role, roleBucket);
      }
      if (!roleBucket.agents.has(entry.agentId)) {
        const bucket = createAgentBucket(entry.agentId, entry.label, entry.role, -1, entry.status);
        bucket.hasRunning = true;
        roleBucket.agents.set(entry.agentId, bucket);
        roleBucket.hasRunning = true;
      }
    }
  }

  const result: RailRoleGroup[] = [];
  for (const roleBucket of roles.values()) {
    const roleLabel = resolveRoleLabel(roleBucket.role, t, locale);
    const agentList = Array.from(roleBucket.agents.values());
    assignSlotLabels(agentList);

    for (const agent of agentList) {
      agent.displayName = `${roleLabel} ${agent.slotLabel}`;
      if (allowRunningState && (agent.callRunning || agent.treeStatus === "running")) {
        agent.hasRunning = true;
        roleBucket.hasRunning = true;
      }
    }

    agentList.sort((a, b) => {
      if (b.latestOrder !== a.latestOrder) return b.latestOrder - a.latestOrder;
      if (a.hasRunning !== b.hasRunning) return a.hasRunning ? -1 : 1;
      return naturalCollator.compare(a.agentId, b.agentId);
    });

    const agentGroups: RailAgentGroup[] = agentList.map(({ callRunning: _callRunning, ...rest }) => rest);

    result.push({
      role: roleBucket.role,
      items: roleBucket.items.map((entry) => entry.item),
      agentGroups,
      latestOrder: roleBucket.latestOrder,
      hasRunning: roleBucket.hasRunning,
    });
  }

  return result.sort((a, b) => {
    if (b.latestOrder !== a.latestOrder) return b.latestOrder - a.latestOrder;
    if (a.hasRunning !== b.hasRunning) return a.hasRunning ? -1 : 1;
    return 0;
  });
}
