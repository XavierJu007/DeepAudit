import type {
  AgentFinding,
  AgentTask,
  AgentTreeNode,
  ComposedAttackChain,
} from "@/shared/api/agentTasks";
import type { CallChainItem } from "../AttackPathGraph";

// ============ Shared Defensive Helpers ============

export interface CriticFunnelLike {
  candidates?: number;
  hard_gate_passed?: number;
  accepted?: number;
  downgraded?: number;
  rejected_fp?: number;
  arbitrated?: number;
}

export interface VerificationBreakdownLike {
  tier_a_live_verified?: number;
  tier_a_poc?: number;
  tier_b_script?: number;
  tier_c_static?: number;
  unreproducible?: number;
  unverified?: number;
  dual_proof_verified?: number;
}

export interface StageTelemetryLike {
  critic_funnel?: CriticFunnelLike;
  verification_breakdown?: VerificationBreakdownLike;
}

export function asObject(value: unknown): Record<string, unknown> | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  return value as Record<string, unknown>;
}

export function asStageTelemetry(repoStats: Record<string, unknown> | null): StageTelemetryLike | null {
  const obj = asObject(repoStats?.stage_telemetry);
  return obj ? (obj as StageTelemetryLike) : null;
}

export function asCallChains(value: unknown): CallChainItem[] {
  if (!Array.isArray(value)) return [];
  return value.filter(
    (item): item is CallChainItem => !!item && typeof item === "object" && !Array.isArray(item),
  );
}

export function asComposedAttackChains(value: unknown): ComposedAttackChain[] {
  if (!Array.isArray(value)) return [];
  return value.filter(
    (item): item is ComposedAttackChain =>
      !!item &&
      typeof item === "object" &&
      !Array.isArray(item) &&
      typeof (item as ComposedAttackChain).title === "string",
  );
}

export function flattenTree(nodes: AgentTreeNode[]): AgentTreeNode[] {
  const out: AgentTreeNode[] = [];
  const seen = new Set<string>();
  const stack = [...nodes];
  while (stack.length > 0) {
    const node = stack.shift()!;
    if (seen.has(node.agent_id)) continue;
    seen.add(node.agent_id);
    out.push(node);
    if (node.children?.length) {
      stack.unshift(...node.children);
    }
  }
  return out;
}

export function formatDurationMs(ms: number | null | undefined): string {
  if (typeof ms !== "number" || !Number.isFinite(ms) || ms < 0) return "—";
  const sec = Math.floor(ms / 1000);
  if (sec < 60) return `${sec}s`;
  const min = Math.floor(sec / 60);
  return `${min}m ${sec % 60}s`;
}

export function formatCompactTokens(value: number): string {
  if (!Number.isFinite(value) || value < 0) return "0";
  if (value >= 1_000_000) return `${(value / 1_000_000).toFixed(2)}M`;
  if (value >= 10_000) return `${(value / 1_000).toFixed(1)}k`;
  return Math.round(value).toLocaleString();
}

const SAFE_ROLE_LABEL_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/i;

export function sanitizeRoleLabels(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  const out: string[] = [];
  const seen = new Set<string>();
  for (const item of raw) {
    if (typeof item !== "string") continue;
    const label = item.trim();
    if (!SAFE_ROLE_LABEL_RE.test(label) || seen.has(label)) continue;
    seen.add(label);
    out.push(label);
  }
  return out;
}

export function readNonNegativeCount(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) && value >= 0
    ? Math.floor(value)
    : null;
}

export interface ParsedDomainHotspots {
  files: Array<{ path: string; score: number }>;
  summary: Record<string, unknown>;
  hasData: boolean;
}

export function extractDomainHotspots(
  task: AgentTask,
  key: "quality_hotspots" | "performance_hotspots",
): ParsedDomainHotspots | null {
  const repoStats = asObject(task.repo_stats);
  const reconModel = asObject(repoStats?.recon_model);
  const attackSummary = asObject(task.attack_surface_summary);
  const raw =
    asObject(repoStats?.[key]) ??
    asObject(reconModel?.[key]) ??
    asObject(attackSummary?.[key]);
  if (!raw) return null;

  const hotspotMap = asObject(raw.hotspots);
  const files: Array<{ path: string; score: number }> = [];
  if (hotspotMap) {
    for (const [path, score] of Object.entries(hotspotMap)) {
      if (typeof score === "number" && Number.isFinite(score) && score >= 0) {
        files.push({ path, score });
      }
    }
    files.sort((a, b) => b.score - a.score || a.path.localeCompare(b.path));
  }

  const summary = asObject(raw.metrics_summary) ?? {};
  const hasPositiveSummary = Object.values(summary).some(
    (v) => typeof v === "number" && Number.isFinite(v) && v > 0,
  );
  if (files.length === 0 && !hasPositiveSummary) return null;
  return { files, summary, hasData: true };
}

export function summarizeStackError(raw: string): { headline: string; detail: string | null } {
  const cleaned = raw.trim();
  if (!cleaned) return { headline: "", detail: null };
  const lines = cleaned
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
  const firstLine = lines[0] ?? cleaned;
  const reasonMatch = cleaned.match(/reason=['"]([a-z0-9_.:-]+)['"]/i);
  const causedBy = lines.find((line) => /^Caused by:/i.test(line));
  let headline = firstLine.replace(/:\s*$/, "");
  if (causedBy && !headline.includes(causedBy)) {
    const shortCause = causedBy.replace(/^Caused by:\s*/i, "").trim();
    if (shortCause) headline = `${headline} · ${shortCause}`;
  } else if (reasonMatch && !headline.includes(reasonMatch[1])) {
    headline = `${headline} (${reasonMatch[1]})`;
  }
  if (headline.length > 180) {
    headline = `${headline.slice(0, 177)}…`;
  }
  const hasMore = lines.length > 1 || cleaned.length > 180;
  return {
    headline,
    detail: hasMore ? cleaned.slice(0, 800) : null,
  };
}

export interface LiveAuthzAnomalyRow {
  method: string;
  route: string;
  verdict: string;
  reason: string;
  loc: string;
}

export interface LiveAuthzPanelData {
  hasProbe: boolean;
  routesProbed: number;
  guardedCount: number;
  anomaliesCount: number;
  inconclusiveCount: number;
  mutationsAllowed: boolean;
  provisionedRoles: string[];
  skippedRoles: string[];
  anomalies: LiveAuthzAnomalyRow[];
  stack: {
    mode: string;
    status: "booted" | "skipped" | "degraded";
    booted: boolean;
    reason: string | null;
    errorHeadline: string;
    errorDetail: string | null;
    attempted: number;
    liveReproduced: number;
    unreproducible: number;
    envError: number;
  } | null;
}

export function extractLiveAuthzPanelData(task: AgentTask): LiveAuthzPanelData | null {
  const repoStats = asObject(task.repo_stats);
  const attackSummary = asObject(task.attack_surface_summary);
  const probe =
    asObject(repoStats?.live_authz_probe) ?? asObject(attackSummary?.live_authz_probe);
  const blindRepro = asObject(repoStats?.blind_live_reproduction);

  if (!probe && !blindRepro) return null;

  const summary = asObject(probe?.summary);
  const rawFindings = Array.isArray(probe?.findings) ? probe.findings : [];
  const rawGuarded = Array.isArray(probe?.guarded_routes) ? probe.guarded_routes : [];
  const rawInconclusive = Array.isArray(probe?.inconclusive_routes)
    ? probe.inconclusive_routes
    : [];

  const probeSessions = asObject(probe?.sessions);
  const blindSessions = asObject(blindRepro?.sessions);
  const sessionsObj = probeSessions ?? blindSessions;
  const provisionedRoles = sanitizeRoleLabels(sessionsObj?.roles);
  const skippedRolesObj = asObject(sessionsObj?.skipped_roles);
  const skippedRoles = skippedRolesObj
    ? sanitizeRoleLabels(Object.keys(skippedRolesObj))
    : [];

  const anomalies: LiveAuthzAnomalyRow[] = [];
  for (const item of rawFindings) {
    const rec = asObject(item);
    if (!rec) continue;
    const method = typeof rec.method === "string" ? rec.method.trim().toUpperCase() : "";
    const route =
      typeof rec.probed_path === "string" && rec.probed_path.trim()
        ? rec.probed_path.trim()
        : typeof rec.path === "string"
          ? rec.path.trim()
          : "";
    const verdict = typeof rec.verdict === "string" ? rec.verdict.trim() : "";
    const reason = typeof rec.reason === "string" ? rec.reason.trim() : "";
    const filePath = typeof rec.file_path === "string" ? rec.file_path.trim() : "";
    const lineNum =
      readNonNegativeCount(rec.line_start) ?? readNonNegativeCount(rec.line);
    const loc = filePath ? (lineNum && lineNum > 0 ? `${filePath}:${lineNum}` : filePath) : "";
    anomalies.push({ method, route, verdict, reason, loc });
  }

  let stack: LiveAuthzPanelData["stack"] = null;
  if (blindRepro) {
    const mode = typeof blindRepro.mode === "string" ? blindRepro.mode.trim() : "";
    const rawError = typeof blindRepro.error === "string" ? blindRepro.error.trim() : "";
    const rawReason = typeof blindRepro.reason === "string" ? blindRepro.reason.trim() : "";
    if (mode && (mode !== "disabled" || rawError.length > 0)) {
      const attempted = readNonNegativeCount(blindRepro.attempted) ?? 0;
      const liveReproduced = readNonNegativeCount(blindRepro.live_reproduced) ?? 0;
      const unreproducible = readNonNegativeCount(blindRepro.unreproducible_likely_fp) ?? 0;
      const envError = readNonNegativeCount(blindRepro.env_error) ?? 0;
      const hasExecutionActivity =
        attempted > 0 ||
        liveReproduced > 0 ||
        unreproducible > 0 ||
        envError > 0 ||
        provisionedRoles.length > 0;
      const status: "booted" | "skipped" | "degraded" =
        rawError.length > 0
          ? "degraded"
          : mode === "skipped" || !hasExecutionActivity
            ? "skipped"
            : "booted";
      const errSummary = rawError ? summarizeStackError(rawError) : { headline: "", detail: null };
      stack = {
        mode,
        status,
        booted: status === "booted",
        reason: rawReason || null,
        errorHeadline: errSummary.headline,
        errorDetail: errSummary.detail,
        attempted,
        liveReproduced,
        unreproducible,
        envError,
      };
    }
  }

  if (!probe && !stack && provisionedRoles.length === 0 && skippedRoles.length === 0) {
    return null;
  }

  return {
    hasProbe: Boolean(probe),
    routesProbed:
      readNonNegativeCount(summary?.routes_probed) ??
      readNonNegativeCount(probe?.routes_probed) ??
      0,
    guardedCount:
      readNonNegativeCount(summary?.confirmed_guarded) ?? rawGuarded.length,
    anomaliesCount:
      readNonNegativeCount(summary?.findings_count) ?? anomalies.length,
    inconclusiveCount:
      readNonNegativeCount(summary?.inconclusive) ?? rawInconclusive.length,
    mutationsAllowed: Boolean(probe?.mutations_allowed),
    provisionedRoles,
    skippedRoles,
    anomalies,
    stack,
  };
}

export interface PatchSummaryBreakdown {
  attempted: number;
  verified: number;
  failed: number;
  skipped: number;
  stillVulnerable: number;
  applyError: number;
  testsFailed: number;
  patchFailed: number;
}

export function extractPatchVerificationSummary(
  task: AgentTask,
  findings: AgentFinding[] | null,
): PatchSummaryBreakdown | null {
  const byFinding = new Map<string, string>();
  const rawMap = asObject(asObject(task.repo_stats)?.patch_verification);
  if (rawMap) {
    for (const [key, val] of Object.entries(rawMap)) {
      const rec = asObject(val);
      if (!rec) continue;
      const status = typeof rec.patch_status === "string" ? rec.patch_status.trim() : "";
      if (!status) continue;
      const fid =
        typeof rec.finding_id === "string" && rec.finding_id.trim()
          ? rec.finding_id.trim()
          : key;
      byFinding.set(fid, status);
    }
  }

  if (findings) {
    for (const f of findings) {
      if (byFinding.has(f.id)) continue;
      const pv = asObject(asObject(f.finding_metadata)?.patch_verification);
      if (!pv) continue;
      const status = typeof pv.patch_status === "string" ? pv.patch_status.trim() : "";
      if (status) byFinding.set(f.id, status);
    }
  }

  if (byFinding.size === 0) return null;

  let verified = 0;
  let skipped = 0;
  let stillVulnerable = 0;
  let applyError = 0;
  let testsFailed = 0;
  let patchFailed = 0;

  for (const status of byFinding.values()) {
    switch (status) {
      case "patch_verified":
        verified += 1;
        break;
      case "skipped":
        skipped += 1;
        break;
      case "still_vulnerable":
        stillVulnerable += 1;
        break;
      case "patch_apply_error":
        applyError += 1;
        break;
      case "tests_failed":
        testsFailed += 1;
        break;
      default:
        patchFailed += 1;
        break;
    }
  }

  return {
    attempted: byFinding.size,
    verified,
    failed: stillVulnerable + applyError + testsFailed + patchFailed,
    skipped,
    stillVulnerable,
    applyError,
    testsFailed,
    patchFailed,
  };
}

export const CORE_ROLE_ORDER = ["architect", "hunter", "critic", "arbiter", "verifier"] as const;

export interface RoleEfficiencyRow {
  role: string;
  count: number;
  tokens: number;
  sharePct: number;
  durationMs: number | null;
  barClass: string;
  dotClass: string;
}

export function roleVisualClasses(role: string): { barClass: string; dotClass: string } {
  switch (role) {
    case "architect":
      return { barClass: "bg-muted-foreground/55", dotClass: "bg-muted-foreground/70" };
    case "hunter":
      return { barClass: "bg-primary", dotClass: "bg-primary" };
    case "critic":
    case "arbiter":
      return { barClass: "bg-success/80", dotClass: "bg-success" };
    case "verifier":
      return { barClass: "bg-warning", dotClass: "bg-warning" };
    default:
      return { barClass: "bg-muted-foreground/45", dotClass: "bg-muted-foreground/60" };
  }
}

export function computeRoleEfficiency(nodes: AgentTreeNode[] | null | undefined): {
  rows: RoleEfficiencyRow[];
  totalAgents: number;
  totalTokens: number;
} | null {
  if (!nodes || nodes.length === 0) return null;
  const flat = flattenTree(nodes);
  const buckets = new Map<
    string,
    { count: number; tokens: number; durationMs: number; hasDuration: boolean }
  >();

  for (const node of flat) {
    const rawRole = (node.role || node.agent_type || "").trim().toLowerCase();
    if (!rawRole || rawRole === "orchestrator" || node.agent_id === "orchestrator") {
      continue;
    }
    const role = rawRole === "sub_agent" ? "hunter" : rawRole;
    const prev = buckets.get(role) ?? {
      count: 0,
      tokens: 0,
      durationMs: 0,
      hasDuration: false,
    };
    prev.count += 1;
    if (typeof node.tokens_used === "number" && Number.isFinite(node.tokens_used) && node.tokens_used > 0) {
      prev.tokens += node.tokens_used;
    }
    if (typeof node.duration_ms === "number" && Number.isFinite(node.duration_ms) && node.duration_ms >= 0) {
      prev.durationMs += node.duration_ms;
      prev.hasDuration = true;
    }
    buckets.set(role, prev);
  }

  if (buckets.size === 0) return null;

  let totalTokens = 0;
  let totalAgents = 0;
  for (const b of buckets.values()) {
    totalTokens += b.tokens;
    totalAgents += b.count;
  }

  const orderedRoles: string[] = [
    ...CORE_ROLE_ORDER.filter((r) => buckets.has(r)),
    ...[...buckets.keys()]
      .filter((r) => !(CORE_ROLE_ORDER as readonly string[]).includes(r))
      .sort(),
  ];

  const rows: RoleEfficiencyRow[] = orderedRoles.map((role) => {
    const b = buckets.get(role)!;
    const sharePct = totalTokens > 0 ? (b.tokens / totalTokens) * 100 : 0;
    const visuals = roleVisualClasses(role);
    return {
      role,
      count: b.count,
      tokens: b.tokens,
      sharePct,
      durationMs: b.hasDuration ? b.durationMs : null,
      ...visuals,
    };
  });

  return { rows, totalAgents, totalTokens };
}

export function formatCounterEvidenceItem(
  entry: Record<string, unknown> | string,
): { loc: string; text: string } {
  if (typeof entry === "string") return { loc: "", text: entry };
  const file =
    typeof entry.file_path === "string"
      ? entry.file_path
      : typeof entry.file === "string"
        ? entry.file
        : "";
  const rawLine = entry.line ?? entry.line_start;
  const line = typeof rawLine === "number" || typeof rawLine === "string" ? String(rawLine) : "";
  const loc = file ? (line ? `${file}:${line}` : file) : "";
  const primary = [entry.check, entry.reason, entry.message, entry.detail, entry.summary].find(
    (val): val is string => typeof val === "string" && val.trim().length > 0,
  );
  if (primary) return { loc, text: primary };
  const rest = Object.entries(entry)
    .filter(([key]) => !["file_path", "file", "line", "line_start"].includes(key))
    .map(([key, value]) =>
      `${key}: ${typeof value === "object" && value !== null ? JSON.stringify(value) : String(value ?? "—")}`,
    );
  return { loc, text: rest.join(" · ") || JSON.stringify(entry) };
}

export function priorityColor(priority: string): string {
  switch (priority.toUpperCase()) {
    case "P0":
      return "text-severity-critical";
    case "P1":
      return "text-severity-high";
    case "P2":
      return "text-severity-medium";
    default:
      return "text-muted-foreground";
  }
}

export const SLICE_STATUS_RANK: Record<string, number> = {
  running: 0,
  active: 0,
  failed: 1,
  completed: 2,
  pending: 3,
  skipped_budget: 4,
  skipped_scope: 5,
};

export const NODE_STATUS_RANK: Record<string, number> = {
  running: 0,
  waiting: 1,
  failed: 2,
  timed_out: 2,
  max_iterations: 2,
  budget_exhausted: 2,
  completed: 3,
  created: 4,
  superseded: 5,
};

