import { useMemo, useSyncExternalStore } from "react";
import { useTranslation } from "react-i18next";
import { ChevronRight, Loader2, Terminal } from "lucide-react";
import i18n, { uiLocale } from "@/i18n";
import type { AgentFinding, AgentTask, AgentTreeNode } from "@/shared/api/agentTasks";
import { cn } from "@/shared/utils/utils";
import type { AgentAuditStateHook } from "../hooks/useAgentAuditState";
import { traceLabels, type TraceCall, type TraceRow, type TraceState } from "../trace";
import { formatTitle } from "../utils";
import { locationLabel, statusLabels } from "../workbench";

export type RailRoleKey =
  | "orchestrator"
  | "architect"
  | "hunter"
  | "critic"
  | "arbiter"
  | "verifier";

export interface RailActivityItem {
  id: string;
  role: RailRoleKey;
  agentLabel: string;
  text: string;
  time: string;
  timestampMs: number;
  status?: "running" | "completed" | "failed";
  findingId?: string;
}

export interface RailRoleGroup {
  role: RailRoleKey;
  items: RailActivityItem[];
  latestOrder: number;
  hasRunning: boolean;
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

const SEVERITY_ORDER: Record<string, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

const SEVERITY_DOT_CLASS: Record<string, string> = {
  critical: "bg-severity-critical",
  high: "bg-severity-high",
  medium: "bg-severity-medium",
  low: "bg-severity-low",
  info: "bg-severity-info",
};

const ROLE_META: Record<RailRoleKey, { labelKey: string; defaultLabel: string; dotClass: string }> = {
  orchestrator: { labelKey: "agent:railRoleOrchestrator", defaultLabel: "编排器", dotClass: "bg-muted-foreground" },
  architect: { labelKey: "agent:railRoleArchitect", defaultLabel: "架构师", dotClass: "bg-primary" },
  hunter: { labelKey: "agent:railRoleHunter", defaultLabel: "狩猎员", dotClass: "bg-severity-high" },
  critic: { labelKey: "agent:railRoleCritic", defaultLabel: "复核员", dotClass: "bg-brand-secondary" },
  arbiter: { labelKey: "agent:railRoleArbiter", defaultLabel: "仲裁员", dotClass: "bg-severity-medium" },
  verifier: { labelKey: "agent:railRoleVerifier", defaultLabel: "验证员", dotClass: "bg-emerald-500" },
};

const PHASE_LIVE_KEYS: Record<string, { key: string; fallback: string }> = {
  baseline: { key: "agent:railLivePhaseBaseline", fallback: "正在基线侦察…" },
  architect: { key: "agent:railLivePhaseArchitect", fallback: "正在架构建模…" },
  hunting: { key: "agent:railLivePhaseHunting", fallback: "正在并行狩猎…" },
  critic: { key: "agent:railLivePhaseCritic", fallback: "正在对抗复核…" },
  verification: { key: "agent:railLivePhaseVerification", fallback: "正在独立验证…" },
  reporting: { key: "agent:railLivePhaseReporting", fallback: "正在汇总定级…" },
};

const RAIL_VISIBLE_EVENTS = new Set([
  "phase_start",
  "phase_complete",
  "architecture_plan",
  "slice_complete",
  "finding",
  "finding_new",
  "finding_verified",
  "finding_rejected_fp",
  "finding_update",
  "note_recorded",
  "artifact_submitted",
  "task_complete",
  "task_error",
  "agent_error",
]);

const MAX_POSITIONS_TO_SCAN = 180;
const MAX_ITEMS_PER_ROLE = 6;

const timeOptions = { hourCycle: "h23", hour: "2-digit", minute: "2-digit" } as const;
const railTimeFormats = {
  "zh-CN": new Intl.DateTimeFormat("zh-CN", timeOptions),
  "en-US": new Intl.DateTimeFormat("en-US", timeOptions),
};

export function formatRailTime(timestamp?: string | null): string {
  if (!timestamp) return "";
  const parsed = Date.parse(timestamp);
  if (!Number.isFinite(parsed)) return "";
  return railTimeFormats[uiLocale()].format(parsed);
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function parseJsonSafe(raw: string | undefined): unknown {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed || (!trimmed.startsWith("{") && !trimmed.startsWith("["))) return null;
  try {
    return JSON.parse(trimmed);
  } catch {
    return null;
  }
}

function extractFieldFallback(raw: string | undefined, key: string): string | undefined {
  if (!raw) return undefined;
  const re = new RegExp(`"${key}"\\s*:\\s*"([^"\\\\]{1,180})`);
  const match = raw.match(re);
  return match?.[1];
}

function extractNumberFallback(raw: string | undefined, key: string): number | undefined {
  if (!raw) return undefined;
  const re = new RegExp(`"${key}"\\s*:\\s*(\\d+)`);
  const match = raw.match(re);
  if (!match) return undefined;
  const parsed = Number(match[1]);
  return Number.isFinite(parsed) ? parsed : undefined;
}

function pickString(record: Record<string, unknown> | null, raw: string | undefined, ...keys: string[]): string {
  for (const key of keys) {
    const val = record?.[key];
    if (typeof val === "string" && val.trim().length > 0) return val.trim();
    const fallback = extractFieldFallback(raw, key);
    if (fallback && fallback.trim().length > 0) return fallback.trim();
  }
  return "";
}

function pickNumber(record: Record<string, unknown> | null, raw: string | undefined, ...keys: string[]): number | undefined {
  for (const key of keys) {
    const val = record?.[key];
    if (typeof val === "number" && Number.isFinite(val)) return val;
    const fallback = extractNumberFallback(raw, key);
    if (fallback !== undefined) return fallback;
  }
  return undefined;
}

function sanitizeInline(text: string, maxLen = 42): string {
  const cleaned = text.replace(/\s+/g, " ").trim();
  if (!cleaned) return "";
  if (cleaned.startsWith("{") || cleaned.startsWith("[")) return "";
  return cleaned.length > maxLen ? `${cleaned.slice(0, maxLen - 1)}…` : cleaned;
}

export function compactPath(path: string, maxSegments = 2): string {
  const normalized = path.replace(/\\/g, "/").replace(/^\/+/, "").trim();
  if (!normalized) return "";
  const parts = normalized.split("/").filter(Boolean);
  if (parts.length <= maxSegments) return parts.join("/");
  return parts.slice(-maxSegments).join("/");
}

function extractSearchMatchCount(output: string | undefined): number | null {
  if (!output) return null;
  const parsed = parseJsonSafe(output);
  if (Array.isArray(parsed)) return parsed.length;
  const obj = asRecord(parsed);
  if (obj) {
    if (Array.isArray(obj.matches)) return obj.matches.length;
    if (Array.isArray(obj.results)) return obj.results.length;
    if (Array.isArray(obj.hits)) return obj.hits.length;
    if (typeof obj.total === "number" && Number.isFinite(obj.total)) return obj.total;
    if (typeof obj.count === "number" && Number.isFinite(obj.count)) return obj.count;
  }
  const matchCount = output.match(/"(?:total|count)"\s*:\s*(\d+)/);
  if (matchCount) {
    const parsedCount = Number(matchCount[1]);
    if (Number.isFinite(parsedCount)) return parsedCount;
  }
  return null;
}

export function resolveAgentRole(rawRole?: string | null, agentId?: string | null, agentName?: string | null): RailRoleKey {
  const candidates = [rawRole, agentName, agentId]
    .filter((value): value is string => typeof value === "string" && value.trim().length > 0)
    .map(value => value.toLowerCase());
  for (const text of candidates) {
    if (text.includes("arbiter") || text.includes("仲裁")) return "arbiter";
    if (text.includes("critic") || text.includes("复核") || text.includes("review")) return "critic";
    if (text.includes("verif") || text.includes("验证")) return "verifier";
    if (text.includes("architect") || text.includes("架构")) return "architect";
    if (text.includes("hunter") || text.includes("狩猎") || text.includes("slice")) return "hunter";
    if (text.includes("orchestrator") || text.includes("编排")) return "orchestrator";
  }
  return "orchestrator";
}

export function translateToolCall(
  call: Pick<TraceCall, "name" | "input" | "output">,
  t: (key: string, options?: Record<string, unknown>) => string = (k, o) => i18n.t(k, o),
): string {
  const name = (call.name || "").trim().toLowerCase();
  const inputObj = asRecord(parseJsonSafe(call.input));

  if (name === "read_code" || name === "read") {
    const filePath = compactPath(pickString(inputObj, call.input, "file_path", "path"));
    const startLine = pickNumber(inputObj, call.input, "start_line", "line_start");
    const endLine = pickNumber(inputObj, call.input, "end_line", "line_end");
    const symbolName = sanitizeInline(pickString(inputObj, call.input, "symbol_name", "symbol"), 28);
    if (!filePath) return t("agent:railActionReadGeneric", { defaultValue: "读取源码" });
    const range = startLine && endLine && endLine >= startLine
      ? `${filePath}:${startLine}-${endLine}`
      : startLine
        ? `${filePath}:${startLine}`
        : symbolName
          ? `${filePath}#${symbolName}`
          : filePath;
    return t("agent:railActionRead", { target: range, defaultValue: `读 ${range}` });
  }

  if (name === "code_search" || name === "ast_search" || name === "search") {
    const query = sanitizeInline(pickString(inputObj, call.input, "query", "pattern"), 32);
    if (!query) return t("agent:railActionSearchGeneric", { defaultValue: "搜索代码" });
    const count = extractSearchMatchCount(call.output);
    if (count !== null) {
      return t("agent:railActionSearchWithCount", {
        query,
        count,
        defaultValue: `搜 ${query} · ${count} 处`,
      });
    }
    return t("agent:railActionSearch", { query, defaultValue: `搜 ${query}` });
  }

  if (name === "symbol_nav") {
    const action = pickString(inputObj, call.input, "action").toLowerCase();
    const symbol = sanitizeInline(pickString(inputObj, call.input, "symbol_name", "symbol"), 32);
    const filePath = compactPath(pickString(inputObj, call.input, "file_path", "path"));
    const line = pickNumber(inputObj, call.input, "line");
    const target = symbol || (filePath ? (line ? `${filePath}:${line}` : filePath) : "");
    if (action === "goto_definition") {
      return t("agent:railActionSymbolDef", { target: target || "—", defaultValue: `查定义 ${target || "—"}` });
    }
    if (action === "find_references") {
      return t("agent:railActionSymbolRefs", { target: target || "—", defaultValue: `查引用 ${target || "—"}` });
    }
    if (action === "find_implementations") {
      return t("agent:railActionSymbolImpls", { target: target || "—", defaultValue: `查实现 ${target || "—"}` });
    }
    if (action === "call_hierarchy") {
      return t("agent:railActionSymbolHierarchy", { target: target || "—", defaultValue: `查调用层级 ${target || "—"}` });
    }
    return t("agent:railActionSymbolGeneric", { target: target || "—", defaultValue: `查引用/定义 ${target || "—"}` });
  }

  if (name === "trace_call_chain") {
    const symbol = sanitizeInline(pickString(inputObj, call.input, "symbol_name", "symbol"), 34);
    return symbol
      ? t("agent:railActionTraceChain", { symbol, defaultValue: `追踪调用链 ${symbol}` })
      : t("agent:railActionTraceChainGeneric", { defaultValue: "追踪调用链" });
  }

  if (name === "blackboard_ops") {
    const action = pickString(inputObj, call.input, "action").toLowerCase();
    const defenseRec = asRecord(inputObj?.defense_primitive);
    const summaryRec = asRecord(inputObj?.function_summary);
    const detail = sanitizeInline(
      pickString(defenseRec, undefined, "name", "control_type") ||
        pickString(summaryRec, undefined, "symbol_key", "function_name") ||
        pickString(inputObj, call.input, "symbol_key", "signal_id"),
      28,
    );
    const base =
      action === "record_defense"
        ? t("agent:railActionBlackboardDefense", { defaultValue: "记录防御原语" })
        : action === "record_function_summary"
          ? t("agent:railActionBlackboardSummary", { defaultValue: "记录函数摘要" })
          : action === "record_taint_spec"
            ? t("agent:railActionBlackboardTaint", { defaultValue: "记录污点规范" })
            : action === "update_signal_triage"
              ? t("agent:railActionBlackboardTriage", { defaultValue: "更新线索核对" })
              : action === "get_function_summary"
                ? t("agent:railActionBlackboardGetSummary", { defaultValue: "读取函数摘要" })
                : t("agent:railActionBlackboardRead", { defaultValue: "读取安全黑板" });
    return detail ? `${base} · ${detail}` : base;
  }

  if (name === "query_signals") {
    const filter = sanitizeInline(
      pickString(inputObj, call.input, "cwe_id", "tool_name", "severity") ||
        compactPath(pickString(inputObj, call.input, "file_path")),
      28,
    );
    const base = t("agent:railActionQuerySignals", { defaultValue: "查询扫描线索" });
    return filter ? `${base} · ${filter}` : base;
  }

  if (name === "repo_map") {
    const dir = sanitizeInline(pickString(inputObj, call.input, "directory"), 28);
    const base = t("agent:railActionRepoMap", { defaultValue: "梳理仓库目录" });
    return dir && dir !== "." ? `${base} · ${dir}` : base;
  }

  if (name === "taint_query") {
    return t("agent:railActionTaintQuery", { defaultValue: "执行污点查询" });
  }

  if (name === "run_custom_rule") {
    const rule = sanitizeInline(pickString(inputObj, call.input, "rule_id", "name"), 28);
    const base = t("agent:railActionCustomRule", { defaultValue: "执行自定义规则" });
    return rule ? `${base} · ${rule}` : base;
  }

  if (name === "read_artifact") {
    return t("agent:railActionReadArtifact", { defaultValue: "读取审计产物" });
  }

  if (
    name === "submit_artifact" ||
    name === "submit_candidate_finding" ||
    name === "submit_arbitration" ||
    name === "complete_slice"
  ) {
    const artifactType = pickString(inputObj, call.input, "artifact_type").toLowerCase();
    const payloadRec = asRecord(inputObj?.payload) ?? inputObj;
    const title = sanitizeInline(pickString(payloadRec, call.input, "title", "vulnerability_type"), 28);
    let base: string;
    if (name === "submit_candidate_finding" || artifactType.includes("finding")) {
      base = t("agent:railActionSubmitFinding", { defaultValue: "提交发现" });
    } else if (artifactType === "architecture_plan") {
      base = t("agent:railActionSubmitPlan", { defaultValue: "提交架构规划" });
    } else if (artifactType.includes("critic") || artifactType.includes("review")) {
      base = t("agent:railActionSubmitCritic", { defaultValue: "提交对抗复核" });
    } else if (artifactType.includes("verif")) {
      base = t("agent:railActionSubmitVerify", { defaultValue: "提交验证结果" });
    } else if (name === "submit_arbitration" || artifactType.includes("arbitr")) {
      base = t("agent:railActionSubmitArbiter", { defaultValue: "提交仲裁结论" });
    } else if (name === "complete_slice") {
      base = t("agent:railActionCompleteSlice", { defaultValue: "完成切片审计" });
    } else {
      base = t("agent:railActionSubmitGeneric", { defaultValue: "提交审计产物" });
    }
    return title ? `${base} · ${title}` : base;
  }

  if (name === "sandbox_exec") {
    const target = sanitizeInline(
      compactPath(pickString(inputObj, call.input, "test_path")) ||
        pickString(inputObj, call.input, "script_language"),
      28,
    );
    const base = t("agent:railActionSandboxExec", { defaultValue: "沙箱执行" });
    return target ? `${base} · ${target}` : base;
  }

  if (name === "sandbox_http") {
    const method = sanitizeInline(pickString(inputObj, call.input, "method").toUpperCase(), 10);
    const path = sanitizeInline(pickString(inputObj, call.input, "path"), 26);
    const base = t("agent:railActionSandboxHttp", { defaultValue: "本地验证" });
    const req = [method, path].filter(Boolean).join(" ");
    return req ? `${base} · ${req}` : base;
  }

  return sanitizeInline(formatTitle(call.name || ""), 36) || t("agent:tools", { defaultValue: "工具" });
}

export function translateTraceEventRow(
  row: Extract<TraceRow, { kind: "event" }>,
  findingsById: ReadonlyMap<string, AgentFinding>,
): string {
  const effectiveType = row.eventType === "artifact_submitted" && row.artifactType ? row.artifactType : row.eventType;
  const linked = row.findingId ? findingsById.get(row.findingId) : undefined;
  const label = traceLabels[effectiveType] ?? traceLabels[row.eventType] ?? formatTitle(effectiveType);
  const rawText = row.text === "submit_artifact" ? "" : sanitizeInline(formatTitle(row.text || ""), 42);
  if (linked?.title) {
    const shortTitle = sanitizeInline(formatTitle(linked.title), 32);
    return shortTitle ? `${label} · ${shortTitle}` : label;
  }
  return rawText || label;
}

function buildAgentLookup(treeNodes: AgentTreeNode[]) {
  const byId = new Map<string, { role: RailRoleKey; label: string }>();
  const byName = new Map<string, { role: RailRoleKey; label: string }>();
  function visit(nodes: AgentTreeNode[]) {
    for (const node of nodes) {
      const label = formatTitle(node.agent_name || "") || node.agent_id;
      const role = resolveAgentRole(node.role || node.agent_type, node.agent_id, node.agent_name);
      const entry = { role, label };
      byId.set(node.agent_id, entry);
      if (node.agent_name) byName.set(node.agent_name, entry);
      if (node.children?.length) visit(node.children);
    }
  }
  visit(treeNodes);
  return { byId, byName };
}

export function collectRoleActivityGroups(
  state: TraceState,
  treeNodes: AgentTreeNode[],
  findingsById: ReadonlyMap<string, AgentFinding>,
  t: (key: string, options?: Record<string, unknown>) => string = (k, o) => i18n.t(k, o),
): RailRoleGroup[] {
  const lookup = buildAgentLookup(treeNodes);
  const groups = new Map<RailRoleKey, RailRoleGroup>();
  const positions = state.positions;
  const start = Math.max(0, positions.length - MAX_POSITIONS_TO_SCAN);

  for (let idx = positions.length - 1; idx >= start; idx--) {
    const pos = positions[idx];
    const row = state.rows[pos.row - state.firstRow];
    if (!row) continue;

    const agentMeta = lookup.byId.get(pos.agent) ?? lookup.byName.get(pos.agent);
    const role = agentMeta?.role ?? resolveAgentRole(null, pos.agent, null);
    const agentLabel = agentMeta?.label || formatTitle(pos.agent) || "";

    let text = "";
    let timestamp: string | undefined = row.timestamp;
    let status: RailActivityItem["status"];
    let findingId: string | undefined;
    let key = row.key;

    if (row.kind === "tools" && pos.call !== undefined) {
      const call = row.calls[pos.call - (row.firstCall ?? 0)];
      if (!call) continue;
      text = translateToolCall(call, t);
      timestamp = call.started ?? row.timestamp;
      status = call.status;
      key = `${row.key}/call-${pos.call}`;
    } else if (row.kind === "event") {
      if (!RAIL_VISIBLE_EVENTS.has(row.eventType)) continue;
      text = translateTraceEventRow(row, findingsById);
      findingId = row.findingId;
    } else {
      continue;
    }

    if (!text) continue;

    let group = groups.get(role);
    if (!group) {
      group = { role, items: [], latestOrder: pos.order, hasRunning: false };
      groups.set(role, group);
    }
    if (status === "running") group.hasRunning = true;
    if (group.items.length < MAX_ITEMS_PER_ROLE) {
      const tsMs = timestamp ? Date.parse(timestamp) : NaN;
      group.items.push({
        id: key,
        role,
        agentLabel,
        text,
        time: formatRailTime(timestamp),
        timestampMs: Number.isFinite(tsMs) ? tsMs : 0,
        status,
        findingId,
      });
    }
  }

  return Array.from(groups.values()).sort((a, b) => b.latestOrder - a.latestOrder);
}

export function LiveActivityRail({
  task,
  findings,
  trace,
  treeNodes,
  isRunning,
  onSelectFinding,
  onOpenDebugTrace,
}: LiveActivityRailProps) {
  const { t: translate } = useTranslation();
  const traceState = useSyncExternalStore(
    trace.journal.subscribe,
    () => trace.journal.getSnapshot(),
  );

  const activeFindings = useMemo(() => {
    const list = (findings ?? []).filter(item => item.critic_verdict !== "rejected_fp");
    return [...list].sort((a, b) => {
      const sevDiff = (SEVERITY_ORDER[a.severity?.toLowerCase()] ?? 9) - (SEVERITY_ORDER[b.severity?.toLowerCase()] ?? 9);
      if (sevDiff !== 0) return sevDiff;
      return Date.parse(b.created_at || "") - Date.parse(a.created_at || "");
    });
  }, [findings]);

  const findingsById = useMemo(() => {
    const map = new Map<string, AgentFinding>();
    for (const item of findings ?? []) {
      map.set(item.id, item);
      if (item.candidate_id) map.set(item.candidate_id, item);
    }
    return map;
  }, [findings]);

  const roleGroups = useMemo(
    () => collectRoleActivityGroups(traceState, treeNodes, findingsById, translate),
    [traceState, treeNodes, findingsById, translate],
  );

  const phaseKey = (task.current_phase || "").toLowerCase();
  const livePhase = PHASE_LIVE_KEYS[phaseKey];
  const footerStatusText = isRunning
    ? livePhase
      ? translate(livePhase.key, { defaultValue: livePhase.fallback })
      : translate("agent:railLivePhaseRunning", { defaultValue: "正在执行审计…" })
    : statusLabels[task.status] ?? translate("agent:railStatusFinished", { defaultValue: "审计已结束" });

  return (
    <aside
      aria-label={translate("agent:railAriaLabel", { defaultValue: "实时动态侧栏" })}
      className="flex min-h-0 w-full shrink-0 flex-col border-t border-border/70 bg-background lg:w-[320px] lg:border-l lg:border-t-0 xl:w-[350px]"
    >
      {/* Top: Reported findings ticker */}
      <section
        aria-label={translate("agent:railReportedAriaLabel", { defaultValue: "已报出漏洞列表" })}
        className="flex min-h-0 max-h-[42%] shrink-0 flex-col border-b border-border/70"
      >
        <div className="flex items-center justify-between gap-2 border-b border-border/50 px-4 py-2.5">
          <h2 className="text-xs font-semibold tracking-tight text-foreground">
            {translate("agent:railReportedCount", {
              count: activeFindings.length,
              defaultValue: `已报出 ${activeFindings.length} 条`,
            })}
          </h2>
          <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
            {activeFindings.length}
          </span>
        </div>

        <div className="custom-scrollbar min-h-0 flex-1 overflow-y-auto">
          {activeFindings.length > 0 ? (
            <ul className="divide-y divide-border/40">
              {activeFindings.map(item => {
                const sevKey = (item.severity || "info").toLowerCase();
                const dotClass = SEVERITY_DOT_CLASS[sevKey] ?? SEVERITY_DOT_CLASS.info;
                const loc = compactPath(locationLabel(item.file_path, item.line_start, item.line_end), 2);
                const title = formatTitle(item.title || "") || item.vulnerability_type || item.id;
                return (
                  <li key={item.id}>
                    <button
                      type="button"
                      onClick={() => onSelectFinding(item.id)}
                      className="group flex w-full items-start gap-2.5 px-4 py-2 text-left transition-colors hover:bg-surface-hover/50 focus-visible:bg-surface-hover/60"
                    >
                      <span
                        aria-hidden="true"
                        className={cn("mt-1.5 size-1.5 shrink-0 rounded-full", dotClass)}
                      />
                      <span className="min-w-0 flex-1">
                        <span className="block truncate text-xs font-medium text-foreground group-hover:text-primary">
                          {title}
                        </span>
                        {loc && (
                          <span className="mt-0.5 block truncate font-mono text-[11px] text-muted-foreground">
                            {loc}
                          </span>
                        )}
                      </span>
                      <ChevronRight
                        aria-hidden="true"
                        className="mt-1 size-3.5 shrink-0 text-muted-foreground/50 transition-transform group-hover:translate-x-0.5 group-hover:text-foreground"
                      />
                    </button>
                  </li>
                );
              })}
            </ul>
          ) : (
            <p className="px-4 py-5 text-xs text-muted-foreground">
              {translate("agent:railReportedEmpty", { defaultValue: "暂未报出漏洞" })}
            </p>
          )}
        </div>
      </section>

      {/* Bottom: Role-grouped human-readable live activity */}
      <section
        aria-label={translate("agent:railActivityAriaLabel", { defaultValue: "按角色分组的实时动态" })}
        className="flex min-h-0 flex-1 flex-col"
      >
        <div className="flex items-center justify-between gap-2 border-b border-border/50 px-4 py-2.5">
          <h2 className="text-xs font-semibold tracking-tight text-foreground">
            {translate("agent:railActivityHeading", { defaultValue: "实时动态" })}
          </h2>
          <button
            type="button"
            onClick={onOpenDebugTrace}
            className="inline-flex items-center gap-1 text-[11px] font-medium text-muted-foreground transition-colors hover:text-primary"
          >
            <Terminal aria-hidden="true" className="size-3" />
            <span>{translate("agent:railOpenRawTrace", { defaultValue: "原始执行流" })}</span>
          </button>
        </div>

        <div className="custom-scrollbar min-h-0 flex-1 overflow-y-auto px-4 py-3">
          {roleGroups.length > 0 ? (
            <div className="space-y-4">
              {roleGroups.map(group => {
                const meta = ROLE_META[group.role];
                const roleLabel = translate(meta.labelKey, { defaultValue: meta.defaultLabel });
                return (
                  <div key={group.role} className="space-y-1.5">
                    <div className="flex items-center justify-between gap-2 border-b border-border/40 pb-1">
                      <span className="inline-flex items-center gap-1.5 text-[11px] font-semibold tracking-wide text-foreground">
                        <span aria-hidden="true" className={cn("size-1.5 rounded-full", meta.dotClass)} />
                        <span>{roleLabel}</span>
                      </span>
                      <span className="font-mono text-[10px] tabular-nums text-muted-foreground">
                        {group.items.length}
                      </span>
                    </div>
                    <ul className="space-y-1">
                      {group.items.map(item => (
                        <li
                          key={item.id}
                          className="flex items-baseline justify-between gap-2 text-xs leading-snug"
                        >
                          <span className="flex min-w-0 flex-1 items-baseline gap-1.5">
                            {item.status === "running" && (
                              <Loader2
                                aria-hidden="true"
                                className="size-3 shrink-0 self-center text-primary motion-safe:animate-spin"
                              />
                            )}
                            {item.findingId ? (
                              <button
                                type="button"
                                onClick={() => onSelectFinding(item.findingId!)}
                                className="min-w-0 truncate text-left text-foreground underline-offset-2 hover:text-primary hover:underline"
                                title={item.text}
                              >
                                {item.text}
                              </button>
                            ) : (
                              <span
                                className={cn(
                                  "min-w-0 truncate",
                                  item.status === "failed" ? "text-severity-critical" : "text-foreground/90",
                                )}
                                title={item.text}
                              >
                                {item.text}
                              </span>
                            )}
                          </span>
                          {item.time && (
                            <time className="shrink-0 font-mono text-[10px] tabular-nums text-muted-foreground">
                              {item.time}
                            </time>
                          )}
                        </li>
                      ))}
                    </ul>
                  </div>
                );
              })}
            </div>
          ) : (
            <p className="py-3 text-xs text-muted-foreground">
              {translate("agent:railActivityEmpty", { defaultValue: "等待 Agent 执行动作…" })}
            </p>
          )}
        </div>

        {/* Subtle live bottom indicator */}
        <footer className="flex shrink-0 items-center justify-between gap-2 border-t border-border/50 px-4 py-2 text-[11px] text-muted-foreground">
          <span className="flex min-w-0 items-center gap-2">
            {isRunning ? (
              <span aria-hidden="true" className="relative flex size-2 shrink-0">
                <span className="absolute inset-0 rounded-full bg-emerald-500/70 motion-safe:animate-ping" />
                <span className="relative size-2 rounded-full bg-emerald-500" />
              </span>
            ) : (
              <span aria-hidden="true" className="size-1.5 shrink-0 rounded-full bg-muted-foreground/60" />
            )}
            <span className="truncate">{footerStatusText}</span>
          </span>
          <span className="shrink-0 font-mono text-[10px] tabular-nums text-muted-foreground">
            {task.tool_calls_count} {translate("agent:tools", { defaultValue: "工具" })}
          </span>
        </footer>
      </section>
    </aside>
  );
}
