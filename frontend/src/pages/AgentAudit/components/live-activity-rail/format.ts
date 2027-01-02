import i18n, { uiLocale } from "@/i18n";
import type { AgentFinding } from "@/shared/api/agentTasks";
import { traceLabels, type TraceCall, type TraceRow } from "../../trace";
import { formatTitle } from "../../utils";
import type { RailActivityKind, RailRoleKey, RailTranslator } from "./types";

export const SEVERITY_ORDER: Record<string, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

export const SEVERITY_DOT_CLASS: Record<string, string> = {
  critical: "bg-severity-critical",
  high: "bg-severity-high",
  medium: "bg-severity-medium",
  low: "bg-severity-low",
  info: "bg-severity-info",
};

export const ROLE_META: Record<
  RailRoleKey,
  { labelKey: string; defaultZh: string; defaultEn: string; dotClass: string }
> = {
  orchestrator: {
    labelKey: "agent:railRoleOrchestrator",
    defaultZh: "编排器",
    defaultEn: "Orchestrator",
    dotClass: "bg-muted-foreground",
  },
  architect: {
    labelKey: "agent:railRoleArchitect",
    defaultZh: "架构师",
    defaultEn: "Architect",
    dotClass: "bg-primary",
  },
  hunter: {
    labelKey: "agent:railRoleHunter",
    defaultZh: "狩猎员",
    defaultEn: "Hunter",
    dotClass: "bg-severity-high",
  },
  critic: {
    labelKey: "agent:railRoleCritic",
    defaultZh: "复核员",
    defaultEn: "Critic",
    dotClass: "bg-brand-secondary",
  },
  arbiter: {
    labelKey: "agent:railRoleArbiter",
    defaultZh: "仲裁员",
    defaultEn: "Arbiter",
    dotClass: "bg-severity-medium",
  },
  verifier: {
    labelKey: "agent:railRoleVerifier",
    defaultZh: "验证员",
    defaultEn: "Verifier",
    dotClass: "bg-success",
  },
};

export const PHASE_LIVE_KEYS: Record<string, { key: string; fallbackZh: string; fallbackEn: string }> = {
  baseline: { key: "agent:railLivePhaseBaseline", fallbackZh: "正在基线侦察…", fallbackEn: "Running baseline recon…" },
  architect: { key: "agent:railLivePhaseArchitect", fallbackZh: "正在架构建模…", fallbackEn: "Building security map…" },
  hunting: { key: "agent:railLivePhaseHunting", fallbackZh: "正在并行狩猎…", fallbackEn: "Parallel hunting in progress…" },
  critic: { key: "agent:railLivePhaseCritic", fallbackZh: "正在对抗复核…", fallbackEn: "Running critic review…" },
  verification: { key: "agent:railLivePhaseVerification", fallbackZh: "正在独立验证…", fallbackEn: "Running independent verification…" },
  reporting: { key: "agent:railLivePhaseReporting", fallbackZh: "正在汇总定级…", fallbackEn: "Compiling audit report…" },
};

export const RAIL_VISIBLE_EVENTS = new Set([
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

const READ_TOOLS = new Set(["read_code", "read", "read_artifact"]);
const SEARCH_TOOLS = new Set([
  "code_search",
  "ast_search",
  "search",
  "symbol_nav",
  "trace_call_chain",
  "query_signals",
  "taint_query",
  "repo_map",
]);

const EXPLICIT_SLOT_RE = /(?:^|[\s_\-:/])(t[1-9]\d{0,2})(?:$|[\s_\-:/])/i;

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

function pickNumber(
  record: Record<string, unknown> | null,
  raw: string | undefined,
  ...keys: string[]
): number | undefined {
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

export function resolveAgentRole(
  rawRole?: string | null,
  agentId?: string | null,
  agentName?: string | null,
): RailRoleKey {
  const candidates = [rawRole, agentName, agentId]
    .filter((value): value is string => typeof value === "string" && value.trim().length > 0)
    .map((value) => value.toLowerCase());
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

export function classifyToolKind(toolName?: string | null): Exclude<RailActivityKind, "event"> {
  const name = (toolName || "").trim().toLowerCase();
  if (READ_TOOLS.has(name)) return "read";
  if (SEARCH_TOOLS.has(name)) return "search";
  return "tool";
}

export function extractExplicitSlotToken(agentId: string, agentLabel: string): string | null {
  for (const candidate of [agentLabel, agentId]) {
    if (!candidate) continue;
    const match = candidate.match(EXPLICIT_SLOT_RE);
    if (match?.[1]) return match[1].toUpperCase();
  }
  return null;
}

export function resolveRoleLabel(
  role: RailRoleKey,
  t: RailTranslator,
  locale: "zh-CN" | "en-US" = uiLocale(),
): string {
  const meta = ROLE_META[role];
  return t(meta.labelKey, {
    defaultValue: locale === "en-US" ? meta.defaultEn : meta.defaultZh,
  });
}

export function translateToolCall(
  call: Pick<TraceCall, "name" | "input" | "output">,
  t: RailTranslator = (k, o) => i18n.t(k, o),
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
  const label =
    (Object.prototype.hasOwnProperty.call(traceLabels, effectiveType) ? traceLabels[effectiveType] : undefined) ??
    (Object.prototype.hasOwnProperty.call(traceLabels, row.eventType) ? traceLabels[row.eventType] : undefined) ??
    formatTitle(effectiveType);
  const rawText = row.text === "submit_artifact" ? "" : sanitizeInline(formatTitle(row.text || ""), 42);
  if (linked?.title) {
    const shortTitle = sanitizeInline(formatTitle(linked.title), 32);
    return shortTitle ? `${label} · ${shortTitle}` : label;
  }
  return rawText || label;
}
