import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { isAxiosError } from "axios";
import { toast } from "sonner";
import {
  ArrowRight,
  ArrowUpRight,
  ChevronDown,
  Info,
  Loader2,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { ChoiceIndicator } from "@/components/ui/ChoiceIndicator";
import {
  expandAgentTaskSlices,
  verifyChainLive,
  type AgentFinding,
  type AgentTask,
  type AgentTreeNode,
  type AuditBlackboardNote,
  type AuditSlice,
  type ComposedAttackChain,
} from "@/shared/api/agentTasks";
import { cn } from "@/shared/utils/utils";
import { formatTitle } from "../utils";
import {
  findingGroup,
  localizeFinding,
  locationLabel,
  severityLabels,
  statusLabels,
  tierLabel,
  verdictLabel,
} from "../workbench";
import {
  AttackPathGraph,
  ComposedAttackChainsSection,
  type CallChainItem,
} from "./AttackPathGraph";
import {
  AttackSurfaceDriftPanel,
  type DriftBaselineCandidate,
} from "./AttackSurfaceDriftPanel";
import { FindingsPanel } from "./FindingsPanel";
import { TelemetryHeatmapPanel } from "./TelemetryHeatmapPanel";
import {
  extractVerificationTemplates,
  hasFrameworkCaveat,
  isLiveBlindVerifiedFinding,
  isReportIncompleteFinding,
  isSandboxExecutedFinding,
  isStaticVerificationTemplate,
  isUnreproducibleFinding,
  VerificationPacketCard,
} from "./VerificationPacketCard";
import { Empty, Severity } from "./WorkbenchUI";

// ============ Shared Defensive Helpers ============

interface CriticFunnelLike {
  candidates?: number;
  hard_gate_passed?: number;
  accepted?: number;
  downgraded?: number;
  rejected_fp?: number;
  arbitrated?: number;
}

interface VerificationBreakdownLike {
  tier_a_live_verified?: number;
  tier_a_poc?: number;
  tier_b_script?: number;
  tier_c_static?: number;
  unreproducible?: number;
  unverified?: number;
  dual_proof_verified?: number;
}

interface StageTelemetryLike {
  critic_funnel?: CriticFunnelLike;
  verification_breakdown?: VerificationBreakdownLike;
}

function asObject(value: unknown): Record<string, unknown> | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  return value as Record<string, unknown>;
}

function asStageTelemetry(repoStats: Record<string, unknown> | null): StageTelemetryLike | null {
  const obj = asObject(repoStats?.stage_telemetry);
  return obj ? (obj as StageTelemetryLike) : null;
}

function asCallChains(value: unknown): CallChainItem[] {
  if (!Array.isArray(value)) return [];
  return value.filter(
    (item): item is CallChainItem => !!item && typeof item === "object" && !Array.isArray(item),
  );
}

function asComposedAttackChains(value: unknown): ComposedAttackChain[] {
  if (!Array.isArray(value)) return [];
  return value.filter(
    (item): item is ComposedAttackChain =>
      !!item &&
      typeof item === "object" &&
      !Array.isArray(item) &&
      typeof (item as ComposedAttackChain).title === "string",
  );
}

function flattenTree(nodes: AgentTreeNode[]): AgentTreeNode[] {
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

function formatDurationMs(ms: number | null | undefined): string {
  if (typeof ms !== "number" || !Number.isFinite(ms) || ms < 0) return "—";
  const sec = Math.floor(ms / 1000);
  if (sec < 60) return `${sec}s`;
  const min = Math.floor(sec / 60);
  return `${min}m ${sec % 60}s`;
}

function formatCompactTokens(value: number): string {
  if (!Number.isFinite(value) || value < 0) return "0";
  if (value >= 1_000_000) return `${(value / 1_000_000).toFixed(2)}M`;
  if (value >= 10_000) return `${(value / 1_000).toFixed(1)}k`;
  return Math.round(value).toLocaleString();
}

const SAFE_ROLE_LABEL_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/i;

function sanitizeRoleLabels(raw: unknown): string[] {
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

function readNonNegativeCount(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) && value >= 0
    ? Math.floor(value)
    : null;
}

interface ParsedDomainHotspots {
  files: Array<{ path: string; score: number }>;
  summary: Record<string, unknown>;
  hasData: boolean;
}

function extractDomainHotspots(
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

function HotspotGroup({
  title,
  data,
  metrics,
  barClass,
  dataAttr,
}: {
  title: string;
  data: ParsedDomainHotspots;
  metrics: string[];
  barClass: string;
  dataAttr: string;
}) {
  const { t: translate } = useTranslation();
  const [expanded, setExpanded] = useState(false);
  const maxScore = Math.max(1, data.files[0]?.score ?? 100, 100);
  const visible = expanded ? data.files : data.files.slice(0, 8);
  const hiddenCount = Math.max(0, data.files.length - visible.length);

  return (
    <div data-domain-hotspots={dataAttr} className="space-y-2">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h4 className="text-xs font-semibold text-foreground">{title}</h4>
        {metrics.length > 0 && (
          <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 font-mono text-[11px] tabular-nums text-muted-foreground">
            {metrics.map((label, idx) => (
              <span key={idx}>{label}</span>
            ))}
          </div>
        )}
      </div>
      {visible.length > 0 && (
        <ul className="divide-y divide-border/40 border-y border-border/50 text-xs">
          {visible.map((item) => (
            <li key={item.path} className="flex items-center gap-3 py-1.5">
              <span className="min-w-0 flex-1 break-all font-mono text-[11px] text-foreground">
                {item.path}
              </span>
              <span
                aria-hidden="true"
                className="hidden h-1 w-20 shrink-0 overflow-hidden bg-border/40 sm:block"
              >
                <span
                  className={cn("block h-full", barClass)}
                  style={{ width: `${Math.min(100, (item.score / maxScore) * 100)}%` }}
                />
              </span>
              <span
                aria-label={`${translate("agent:hotspotScoreLabel")} ${item.score.toFixed(1)}`}
                className="w-10 shrink-0 text-right font-mono text-[11px] font-semibold tabular-nums text-foreground"
              >
                {item.score.toFixed(1)}
              </span>
            </li>
          ))}
        </ul>
      )}
      {(hiddenCount > 0 || (expanded && data.files.length > 8)) && (
        <button
          type="button"
          onClick={() => setExpanded((prev) => !prev)}
          className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground"
        >
          <span>
            {expanded
              ? translate("agent:hotspotShowLess")
              : translate("agent:hotspotShowMore", { value: hiddenCount })}
          </span>
          <ChevronDown className={cn("size-3.5 transition-transform", expanded && "rotate-180")} />
        </button>
      )}
    </div>
  );
}

export function DomainHotspotsSection({ task }: { task: AgentTask }) {
  const { t: translate } = useTranslation();
  const quality = useMemo(() => extractDomainHotspots(task, "quality_hotspots"), [task]);
  const performance = useMemo(() => extractDomainHotspots(task, "performance_hotspots"), [task]);

  if (!quality && !performance) return null;

  const qualityMetrics: string[] = [];
  if (quality) {
    const s = quality.summary;
    const total = readNonNegativeCount(s.total_findings);
    const maxCc = readNonNegativeCount(s.max_cyclomatic_complexity);
    const maxCog = readNonNegativeCount(s.max_cognitive_complexity);
    const clones = readNonNegativeCount(s.clone_cluster_count);
    const cycles = readNonNegativeCount(s.circular_dependency_count);
    const scanned = readNonNegativeCount(s.files_scanned);
    if (scanned != null && scanned > 0) qualityMetrics.push(translate("agent:hotspotFilesScanned", { value: scanned }));
    if (total != null && total > 0) qualityMetrics.push(translate("agent:hotspotTotalFindings", { value: total }));
    if (maxCc != null && maxCc > 0) qualityMetrics.push(translate("agent:hotspotMaxCc", { value: maxCc }));
    if (maxCog != null && maxCog > 0) qualityMetrics.push(translate("agent:hotspotMaxCog", { value: maxCog }));
    if (clones != null && clones > 0) qualityMetrics.push(translate("agent:hotspotClones", { value: clones }));
    if (cycles != null && cycles > 0) qualityMetrics.push(translate("agent:hotspotCycles", { value: cycles }));
  }

  const perfMetrics: string[] = [];
  if (performance) {
    const s = performance.summary;
    const total = readNonNegativeCount(s.total_findings);
    const nPlusOne = readNonNegativeCount(s.n_plus_one_count);
    const blockingAsync = readNonNegativeCount(s.blocking_async_count);
    const redos = readNonNegativeCount(s.redos_count);
    const quadratic = readNonNegativeCount(s.quadratic_count);
    const scanned = readNonNegativeCount(s.files_scanned);
    if (scanned != null && scanned > 0) perfMetrics.push(translate("agent:hotspotFilesScanned", { value: scanned }));
    if (total != null && total > 0) perfMetrics.push(translate("agent:hotspotTotalFindings", { value: total }));
    if (nPlusOne != null && nPlusOne > 0) perfMetrics.push(translate("agent:hotspotNPlusOne", { value: nPlusOne }));
    if (blockingAsync != null && blockingAsync > 0) perfMetrics.push(translate("agent:hotspotBlockingAsync", { value: blockingAsync }));
    if (redos != null && redos > 0) perfMetrics.push(translate("agent:hotspotRedos", { value: redos }));
    if (quadratic != null && quadratic > 0) perfMetrics.push(translate("agent:hotspotQuadratic", { value: quadratic }));
  }

  return (
    <section
      data-phase0-domain-hotspots=""
      aria-label={translate("agent:phase0HotspotsTitle")}
      className="space-y-4 border-b border-border/60 pb-5"
    >
      <h3 className="text-sm font-semibold text-foreground">
        {translate("agent:phase0HotspotsTitle")}
      </h3>
      <div className="space-y-4">
        {quality && (
          <HotspotGroup
            title={translate("agent:phase0QualityHotspotsTitle")}
            data={quality}
            metrics={qualityMetrics}
            barClass="bg-primary"
            dataAttr="quality"
          />
        )}
        {performance && (
          <HotspotGroup
            title={translate("agent:phase0PerfHotspotsTitle")}
            data={performance}
            metrics={perfMetrics}
            barClass="bg-amber-500"
            dataAttr="performance"
          />
        )}
      </div>
    </section>
  );
}

function summarizeStackError(raw: string): { headline: string; detail: string | null } {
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

interface LiveAuthzAnomalyRow {
  method: string;
  route: string;
  verdict: string;
  reason: string;
  loc: string;
}

interface LiveAuthzPanelData {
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
    booted: boolean;
    errorHeadline: string;
    errorDetail: string | null;
    attempted: number;
    liveReproduced: number;
    unreproducible: number;
    envError: number;
  } | null;
}

function extractLiveAuthzPanelData(task: AgentTask): LiveAuthzPanelData | null {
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
    if (mode && (mode !== "disabled" || rawError.length > 0)) {
      const errSummary = rawError ? summarizeStackError(rawError) : { headline: "", detail: null };
      stack = {
        mode,
        booted: rawError.length === 0,
        errorHeadline: errSummary.headline,
        errorDetail: errSummary.detail,
        attempted: readNonNegativeCount(blindRepro.attempted) ?? 0,
        liveReproduced: readNonNegativeCount(blindRepro.live_reproduced) ?? 0,
        unreproducible: readNonNegativeCount(blindRepro.unreproducible_likely_fp) ?? 0,
        envError: readNonNegativeCount(blindRepro.env_error) ?? 0,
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

interface PatchSummaryBreakdown {
  attempted: number;
  verified: number;
  failed: number;
  skipped: number;
  stillVulnerable: number;
  applyError: number;
  testsFailed: number;
  patchFailed: number;
}

function extractPatchVerificationSummary(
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

const CORE_ROLE_ORDER = ["architect", "hunter", "critic", "arbiter", "verifier"] as const;

interface RoleEfficiencyRow {
  role: string;
  count: number;
  tokens: number;
  sharePct: number;
  durationMs: number | null;
  barClass: string;
  dotClass: string;
}

function roleVisualClasses(role: string): { barClass: string; dotClass: string } {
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

function computeRoleEfficiency(nodes: AgentTreeNode[] | null | undefined): {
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

function formatCounterEvidenceItem(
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

function priorityColor(priority: string): string {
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

const SLICE_STATUS_RANK: Record<string, number> = {
  running: 0,
  active: 0,
  failed: 1,
  completed: 2,
  pending: 3,
  skipped_budget: 4,
  skipped_scope: 5,
};

const NODE_STATUS_RANK: Record<string, number> = {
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

// ============ 1. StageHuntingView ============

export interface StageHuntingViewProps {
  task: AgentTask;
  slices: AuditSlice[] | null;
  treeNodes: AgentTreeNode[];
  notes: AuditBlackboardNote[] | null;
  onSelectAgent?: (agentId: string) => void;
  onSelectFinding?: (id: string) => void;
  onSlicesExpanded?: () => void;
}

export function StageHuntingView({
  task,
  slices,
  treeNodes,
  notes,
  onSelectAgent,
  onSlicesExpanded,
}: StageHuntingViewProps) {
  const { t: translate } = useTranslation();
  const [expandHunters, setExpandHunters] = useState(false);
  const [selectedSliceIds, setSelectedSliceIds] = useState<Set<string>>(() => new Set());
  const [expandingSlices, setExpandingSlices] = useState(false);

  const slicesById = useMemo(
    () => new Map((slices ?? []).map((slice) => [slice.id, slice])),
    [slices],
  );

  const hunterNodes = useMemo(() => {
    const flat = flattenTree(treeNodes);
    const nonMgmt = flat.filter((node) => {
      const role = (node.role || node.agent_type || "").toLowerCase();
      if (["orchestrator", "architect", "critic", "arbiter", "verifier"].includes(role)) {
        return false;
      }
      if (node.agent_id === "orchestrator") return false;
      return true;
    });
    const list = nonMgmt.length > 0 ? nonMgmt : flat;
    return [...list].sort(
      (a, b) =>
        (NODE_STATUS_RANK[a.status] ?? 9) - (NODE_STATUS_RANK[b.status] ?? 9) ||
        b.findings_count - a.findings_count,
    );
  }, [treeNodes]);

  const activeHunterCount = useMemo(
    () => hunterNodes.filter((n) => n.status === "running").length,
    [hunterNodes],
  );

  const callChains = useMemo(
    () => asCallChains(task.repo_stats?.call_chains),
    [task.repo_stats],
  );
  const compositionalSummaries = useMemo(
    () => asObject(task.repo_stats?.compositional_summaries) ?? undefined,
    [task.repo_stats],
  );

  const sliceTypeLabel = (rawType: string): string => {
    const norm = (rawType || "").toLowerCase();
    if (norm === "variant_expansion" || norm.includes("variant")) {
      return translate("agent:stageSliceTypeVariant", { defaultValue: "变体扩扫" });
    }
    if (norm === "entrypoint_module" || norm.includes("entrypoint")) {
      return translate("agent:stageSliceTypeEntrypoint", { defaultValue: "入口模块" });
    }
    if (norm.includes("auth") || norm.includes("acl")) {
      return translate("agent:stageSliceTypeAuthz", { defaultValue: "鉴权边界" });
    }
    if (norm.includes("dataflow") || norm.includes("chain") || norm.includes("taint")) {
      return translate("agent:stageSliceTypeDataflow", { defaultValue: "污点链路" });
    }
    if (norm.includes("sink")) {
      return translate("agent:stageSliceTypeSink", { defaultValue: "危险汇点" });
    }
    if (norm.includes("quick") || norm.includes("file_scan") || norm === "file") {
      return translate("agent:stageSliceTypeQuick", { defaultValue: "逐文件通读" });
    }
    return rawType || translate("agent:stageSliceTypeOther", { defaultValue: "其他切片" });
  };

  const { sliceGroups, skippedScopeSlices, skippedBudgetSlices, allSkippedSlices } = useMemo(() => {
    const active: AuditSlice[] = [];
    const skippedScope: AuditSlice[] = [];
    const skippedBudget: AuditSlice[] = [];
    for (const slice of slices ?? []) {
      if (slice.status === "skipped_scope") skippedScope.push(slice);
      else if (slice.status === "skipped_budget") skippedBudget.push(slice);
      else active.push(slice);
    }
    const map = new Map<string, AuditSlice[]>();
    for (const slice of active) {
      const key = slice.slice_type || "other";
      const bucket = map.get(key);
      if (bucket) bucket.push(slice);
      else map.set(key, [slice]);
    }
    const groups = Array.from(map.entries())
      .map(([sliceType, items]) => {
        const sorted = [...items].sort(
          (a, b) =>
            (SLICE_STATUS_RANK[a.status] ?? 9) - (SLICE_STATUS_RANK[b.status] ?? 9) ||
            a.priority.localeCompare(b.priority),
        );
        const completed = sorted.filter((s) => s.status === "completed").length;
        const findingsTotal = sorted.reduce((sum, s) => sum + (s.findings_count ?? 0), 0);
        return { sliceType, items: sorted, completed, findingsTotal };
      })
      .sort((a, b) => {
        // Keep variant_expansion prominently visible right after primary modules
        if (a.sliceType === "variant_expansion" && b.sliceType !== "variant_expansion") return 1;
        if (b.sliceType === "variant_expansion" && a.sliceType !== "variant_expansion") return -1;
        return b.items.length - a.items.length;
      });
    skippedScope.sort((a, b) => a.priority.localeCompare(b.priority));
    skippedBudget.sort((a, b) => a.priority.localeCompare(b.priority));
    return {
      sliceGroups: groups,
      skippedScopeSlices: skippedScope,
      skippedBudgetSlices: skippedBudget,
      allSkippedSlices: [...skippedScope, ...skippedBudget],
    };
  }, [slices]);

  const skippedIdSet = useMemo(
    () => new Set(allSkippedSlices.map((s) => s.id)),
    [allSkippedSlices],
  );
  const validSelectedIds = useMemo(
    () => [...selectedSliceIds].filter((id) => skippedIdSet.has(id)),
    [selectedSliceIds, skippedIdSet],
  );
  const allSkippedSelected =
    allSkippedSlices.length > 0 && validSelectedIds.length === allSkippedSlices.length;

  const toggleSliceSelection = (sliceId: string) => {
    setSelectedSliceIds((prev) => {
      const next = new Set(prev);
      if (next.has(sliceId)) next.delete(sliceId);
      else next.add(sliceId);
      return next;
    });
  };

  const toggleSelectAllSkipped = () => {
    if (allSkippedSelected) {
      setSelectedSliceIds(new Set());
    } else {
      setSelectedSliceIds(new Set(allSkippedSlices.map((s) => s.id)));
    }
  };

  const handleExpandSelectedSlices = async () => {
    if (expandingSlices || validSelectedIds.length === 0) return;
    setExpandingSlices(true);
    try {
      const res = await expandAgentTaskSlices(task.id, { slice_ids: validSelectedIds });
      const count = res?.expanded_slice_ids?.length || validSelectedIds.length;
      toast.success(
        translate("agent:expandSlicesSuccess", {
          count,
          defaultValue: "已将 {{count}} 个切片加入追加深挖队列",
        }),
      );
      setSelectedSliceIds(new Set());
      onSlicesExpanded?.();
    } catch (error) {
      const detail =
        isAxiosError(error) && typeof error.response?.data?.detail === "string"
          ? error.response.data.detail.trim()
          : error instanceof Error && error.message.trim()
            ? error.message.trim()
            : "";
      const baseMsg = translate("agent:expandSlicesFailed", {
        defaultValue: "追加深挖提交失败",
      });
      toast.error(detail ? `${baseMsg}: ${detail}` : baseMsg);
    } finally {
      setExpandingSlices(false);
    }
  };

  const visibleHunters = expandHunters ? hunterNodes : hunterNodes.slice(0, 8);
  const hiddenHuntersCount = Math.max(0, hunterNodes.length - visibleHunters.length);

  return (
    <div className="space-y-6">
      {/* Hairline summary strip */}
      <dl className="grid grid-cols-2 border-b border-border/50 pb-4 sm:grid-cols-4 sm:divide-x sm:divide-border/50">
        <div className="py-1 sm:pr-4">
          <dt className="text-[11px] text-muted-foreground">
            {translate("agent:stageHuntingSlicesCompleted", { defaultValue: "切片进度" })}
          </dt>
          <dd className="mt-1 font-mono text-lg font-semibold tabular-nums text-foreground">
            {task.slices_completed} / {task.slices_total}
          </dd>
        </div>
        <div className="py-1 sm:px-4">
          <dt className="text-[11px] text-muted-foreground">
            {translate("agent:stageHuntingActiveHunters", { defaultValue: "活跃狩猎员" })}
          </dt>
          <dd className="mt-1 font-mono text-lg font-semibold tabular-nums text-foreground">
            {activeHunterCount}
            <span className="ml-1.5 text-xs font-normal text-muted-foreground">
              / {hunterNodes.length}
            </span>
          </dd>
        </div>
        <div className="py-1 sm:px-4">
          <dt className="text-[11px] text-muted-foreground">
            {translate("agent:callChainsTitle", { defaultValue: "多跳调用链" })}
          </dt>
          <dd className="mt-1 font-mono text-lg font-semibold tabular-nums text-foreground">
            {callChains.length}
          </dd>
        </div>
        <div className="py-1 sm:pl-4">
          <dt className="text-[11px] text-muted-foreground">
            {translate("agent:stageHuntingBlackboardNotes", { defaultValue: "黑板沉淀" })}
          </dt>
          <dd className="mt-1 font-mono text-lg font-semibold tabular-nums text-foreground">
            {notes?.length ?? 0}
          </dd>
        </div>
      </dl>

      <DomainHotspotsSection task={task} />

      {task.repo_stats?.ensemble_summary && (
        <section className="space-y-2 border-b border-border/50 pb-4">
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <h3 className="text-sm font-semibold text-foreground">
              {translate("agent:ensembleSummaryTitle")}
            </h3>
            <span className="font-mono text-xs text-muted-foreground">
              {translate("agent:ensembleSummaryStats", {
                completed: task.repo_stats.ensemble_summary.completed_passes ?? 0,
                total: task.repo_stats.ensemble_summary.pass_count ?? 0,
                raw: task.repo_stats.ensemble_summary.raw_candidates_total ?? 0,
                merged: task.repo_stats.ensemble_summary.merged_candidates_total ?? 0,
                unanimous: task.repo_stats.ensemble_summary.unanimous_count ?? 0,
                majority: task.repo_stats.ensemble_summary.majority_count ?? 0,
                single: task.repo_stats.ensemble_summary.single_pass_count ?? 0,
              })}
            </span>
          </div>
          {Array.isArray(task.repo_stats.ensemble_summary.passes) &&
            task.repo_stats.ensemble_summary.passes.length > 0 && (
              <div className="divide-y divide-border/40 text-xs">
                {task.repo_stats.ensemble_summary.passes.map(p => (
                  <div key={p.pass_index} className="flex flex-wrap items-center justify-between gap-2 py-1.5 font-mono">
                    <span className="text-foreground">
                      P{p.pass_index}/{task.repo_stats?.ensemble_summary?.pass_count ?? "?"} · {p.label}
                    </span>
                    <span className="text-muted-foreground">
                      temp={p.temperature} · {p.slices_completed} slices · {p.raw_findings} raw · {p.status}
                    </span>
                  </div>
                ))}
              </div>
            )}
        </section>
      )}

      {/* Active / Recent Hunter Rows */}
      <section className="space-y-2.5">
        <div className="flex items-baseline justify-between gap-2">
          <h3 className="text-sm font-semibold text-foreground">
            {translate("agent:stageHuntingHuntersTitle", { defaultValue: "狩猎员运行态" })}
          </h3>
          <span className="font-mono text-xs tabular-nums text-muted-foreground">
            {hunterNodes.length}
          </span>
        </div>

        {hunterNodes.length === 0 ? (
          <p className="border-y border-border/50 py-5 text-center text-xs text-muted-foreground">
            {translate("agent:stageHuntingNoHunters", {
              defaultValue: "暂无活跃或已完成的狩猎员记录。",
            })}
          </p>
        ) : (
          <>
            <ul className="divide-y divide-border/40 border-y border-border/60 text-xs">
              {visibleHunters.map((node) => {
                const running = node.status === "running";
                const failed =
                  node.status === "failed" ||
                  node.status === "timed_out" ||
                  node.status === "max_iterations" ||
                  node.status === "budget_exhausted";
                const linkedSlice = node.slice_id ? slicesById.get(node.slice_id) : undefined;
                const displayName = formatTitle(node.agent_name) || node.agent_id;

                return (
                  <li
                    key={node.agent_id}
                    className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1.5 py-2.5 transition-colors hover:bg-surface-hover/40"
                  >
                    <div className="flex min-w-0 flex-1 items-center gap-2.5">
                      <span
                        aria-hidden="true"
                        className={cn(
                          "relative size-2 shrink-0 rounded-full",
                          running
                            ? "bg-success"
                            : node.status === "completed"
                              ? "bg-success/80"
                              : failed
                                ? "bg-severity-critical"
                                : "bg-muted-foreground/50",
                        )}
                      >
                        {running && (
                          <span className="absolute inset-0 rounded-full bg-success motion-safe:animate-ping" />
                        )}
                      </span>
                      {onSelectAgent ? (
                        <button
                          type="button"
                          onClick={() => onSelectAgent(node.agent_id)}
                          className="group inline-flex min-w-0 items-center gap-1 font-mono font-medium text-foreground hover:text-primary focus-visible:outline-none"
                        >
                          <span className="truncate">{displayName}</span>
                          <ArrowUpRight className="size-3 shrink-0 opacity-0 transition-opacity group-hover:opacity-100" />
                        </button>
                      ) : (
                        <span className="truncate font-mono font-medium text-foreground">
                          {displayName}
                        </span>
                      )}
                      {linkedSlice && (
                        <span className="hidden truncate text-muted-foreground sm:inline">
                          {formatTitle(linkedSlice.title || linkedSlice.slice_key)}
                        </span>
                      )}
                    </div>

                    <div className="flex shrink-0 flex-wrap items-center gap-3 font-mono text-[11px] tabular-nums text-muted-foreground">
                      <span>{statusLabels[node.status] ?? node.status}</span>
                      <span>
                        {translate("agent:rounds", {
                          value1: node.iterations ?? 0,
                          defaultValue: "{{value1}} 轮",
                        })}
                      </span>
                      <span>
                        {translate("agent:stageHuntingToolCalls", {
                          count: node.tool_calls ?? 0,
                          defaultValue: "{{count}} 次工具",
                        })}
                      </span>
                      {node.findings_count > 0 && (
                        <span className="font-semibold text-severity-critical">
                          {node.findings_count} {translate("agent:findings", { defaultValue: "发现" })}
                        </span>
                      )}
                      <span>{formatDurationMs(node.duration_ms)}</span>
                    </div>
                  </li>
                );
              })}
            </ul>

            {(hiddenHuntersCount > 0 || (expandHunters && hunterNodes.length > 8)) && (
              <button
                type="button"
                onClick={() => setExpandHunters((prev) => !prev)}
                className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground"
              >
                <span>
                  {expandHunters
                    ? translate("agent:stageCollapseList", { defaultValue: "收起" })
                    : translate("agent:stageExpandRemaining", {
                        count: hiddenHuntersCount,
                        defaultValue: "展开其余 {{count}} 项",
                      })}
                </span>
                <ChevronDown className={cn("size-3.5 transition-transform", expandHunters && "rotate-180")} />
              </button>
            )}
          </>
        )}
      </section>

      {/* Slice Matrix grouped by slice_type */}
      <section className="space-y-4">
        <div className="flex items-baseline justify-between gap-2">
          <h3 className="text-sm font-semibold text-foreground">
            {translate("agent:stageHuntingSliceMatrixTitle", { defaultValue: "审计切片矩阵" })}
          </h3>
          <span className="font-mono text-xs tabular-nums text-muted-foreground">
            {slices?.length ?? 0}
          </span>
        </div>

        {sliceGroups.length === 0 && allSkippedSlices.length === 0 ? (
          <Empty>{translate("agent:noAuditSlicesYet", { defaultValue: "尚无审计切片" })}</Empty>
        ) : (
          <div className="space-y-5">
            {sliceGroups.map((group) => (
              <div key={group.sliceType} className="space-y-1.5">
                <div className="flex flex-wrap items-baseline justify-between gap-2 border-b border-border/60 pb-1.5">
                  <div className="flex items-baseline gap-2">
                    <h4 className="text-xs font-semibold text-foreground">
                      {sliceTypeLabel(group.sliceType)}
                    </h4>
                    <span className="font-mono text-[11px] text-muted-foreground">
                      {group.sliceType}
                    </span>
                  </div>
                  <div className="flex items-center gap-3 font-mono text-[11px] tabular-nums text-muted-foreground">
                    <span>
                      {group.completed}/{group.items.length}
                    </span>
                    {group.findingsTotal > 0 && (
                      <span className="text-severity-critical">
                        {group.findingsTotal} {translate("agent:findings", { defaultValue: "发现" })}
                      </span>
                    )}
                  </div>
                </div>

                <ul className="divide-y divide-border/40 text-xs">
                  {group.items.map((slice) => {
                    const isRunningSlice = slice.status === "running" || slice.status === "active";
                    return (
                      <li
                        key={slice.id}
                        className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 py-2.5 transition-colors hover:bg-surface-hover/40"
                      >
                        <div className="flex min-w-0 flex-1 items-baseline gap-2.5">
                          <span
                            className={cn(
                              "shrink-0 font-mono text-[11px] font-semibold",
                              priorityColor(slice.priority),
                            )}
                          >
                            {slice.priority}
                          </span>
                          <span className="min-w-0 truncate font-medium text-foreground">
                            {formatTitle(slice.title || slice.slice_key)}
                          </span>
                          {slice.assigned_agent_id && onSelectAgent && (
                            <button
                              type="button"
                              onClick={() => onSelectAgent(slice.assigned_agent_id!)}
                              className="shrink-0 font-mono text-[11px] text-primary hover:underline"
                            >
                              {formatTitle(slice.assigned_agent_id)}
                            </button>
                          )}
                        </div>

                        <div className="flex shrink-0 flex-wrap items-center gap-3 font-mono text-[11px] tabular-nums text-muted-foreground">
                          <span>
                            {slice.target_files.length}{" "}
                            {translate("agent:files", { defaultValue: "文件 /" }).replace(/\s*\/\s*$/, "")}
                          </span>
                          {slice.findings_count > 0 && (
                            <span className="font-semibold text-severity-critical">
                              {slice.findings_count} {translate("agent:findings", { defaultValue: "发现" })}
                            </span>
                          )}
                          <span className={cn(isRunningSlice && "text-success font-medium")}>
                            {statusLabels[slice.status] ?? slice.status}
                          </span>
                          <span>{formatDurationMs(slice.duration_ms)}</span>
                        </div>
                      </li>
                    );
                  })}
                </ul>
              </div>
            ))}

            {allSkippedSlices.length > 0 && (
              <div className="space-y-4 border-t border-border/60 pt-4 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
                    <h4 className="text-xs font-semibold text-foreground">
                      {translate("agent:skippedSlicesHeading", {
                        defaultValue: "跳过 / 暂缓切片",
                      })}
                    </h4>
                    {skippedScopeSlices.length > 0 && (
                      <span className="font-mono text-[11px] text-primary">
                        {translate("agent:skippedScopeBadge", { defaultValue: "档位跳过" })}{" "}
                        {skippedScopeSlices.length}
                      </span>
                    )}
                    {skippedBudgetSlices.length > 0 && (
                      <span className="font-mono text-[11px] text-warning">
                        {translate("agent:skippedBudgetBadge", { defaultValue: "预算跳过" })}{" "}
                        {skippedBudgetSlices.length}
                      </span>
                    )}
                  </div>

                  <div className="flex flex-wrap items-center gap-3">
                    <button
                      type="button"
                      disabled={expandingSlices}
                      onClick={toggleSelectAllSkipped}
                      className="text-xs text-muted-foreground underline-offset-2 transition-colors hover:text-foreground hover:underline disabled:opacity-50"
                    >
                      {allSkippedSelected
                        ? translate("agent:clearSelectedSlices", { defaultValue: "清空勾选" })
                        : translate("agent:selectAllSkippedSlices", {
                            defaultValue: "全选跳过切片",
                          })}
                    </button>

                    <button
                      type="button"
                      disabled={expandingSlices || validSelectedIds.length === 0}
                      onClick={handleExpandSelectedSlices}
                      className="inline-flex h-8 items-center gap-1.5 border border-primary/60 bg-primary/10 px-3 font-mono text-xs font-medium text-primary transition-colors hover:bg-primary/20 disabled:cursor-not-allowed disabled:opacity-45"
                    >
                      {expandingSlices && (
                        <Loader2 className="size-3.5 motion-safe:animate-spin" />
                      )}
                      <span>
                        {expandingSlices
                          ? translate("agent:expandingSlices", {
                              defaultValue: "正在提交追加深挖…",
                            })
                          : validSelectedIds.length > 0
                            ? translate("agent:expandSelectedSlicesCount", {
                                count: validSelectedIds.length,
                                defaultValue: "追加深挖选中切片 ({{count}})",
                              })
                            : translate("agent:expandSelectedSlices", {
                                defaultValue: "追加深挖选中切片",
                              })}
                      </span>
                    </button>
                  </div>
                </div>

                {[
                  {
                    kind: "skipped_scope" as const,
                    items: skippedScopeSlices,
                    title: translate("agent:skippedScopeGroupTitle", {
                      defaultValue: "档位跳过切片",
                    }),
                    hint: translate("agent:skippedScopeGroupHint", {
                      defaultValue: "当前审计档位未覆盖的次级切片，勾选后可按需追加深挖。",
                    }),
                    badge: translate("agent:skippedScopeBadge", {
                      defaultValue: "档位跳过",
                    }),
                    accentBorder: "border-primary/60",
                    badgeTone: "text-primary",
                  },
                  {
                    kind: "skipped_budget" as const,
                    items: skippedBudgetSlices,
                    title: translate("agent:skippedBudgetGroupTitle", {
                      defaultValue: "预算跳过切片",
                    }),
                    hint: translate("agent:skippedBudgetGroupHint", {
                      defaultValue: "因 Token 或时间配额暂缓的切片，勾选后可追加深挖。",
                    }),
                    badge: translate("agent:skippedBudgetBadge", {
                      defaultValue: "预算跳过",
                    }),
                    accentBorder: "border-warning/60",
                    badgeTone: "text-warning",
                  },
                ]
                  .filter((section) => section.items.length > 0)
                  .map((section) => (
                    <div
                      key={section.kind}
                      data-slice-group={section.kind}
                      className="space-y-1.5"
                    >
                      <div
                        className={cn(
                          "border-l-2 pl-2.5 py-0.5 space-y-0.5",
                          section.accentBorder,
                        )}
                      >
                        <div className="flex items-baseline justify-between gap-2">
                          <span className="font-medium text-foreground">{section.title}</span>
                          <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                            {section.items.length}
                          </span>
                        </div>
                        <p className="text-[11px] text-muted-foreground">{section.hint}</p>
                      </div>

                      <ul className="divide-y divide-border/40 border-y border-border/50">
                        {section.items.map((slice) => {
                          const title = formatTitle(slice.title || slice.slice_key);
                          const checked = selectedSliceIds.has(slice.id);
                          return (
                            <li
                              key={slice.id}
                              data-slice-status={section.kind}
                              className={cn(
                                "flex flex-wrap items-center justify-between gap-x-4 gap-y-1 py-2 transition-colors hover:bg-surface-hover/40",
                                checked && "bg-primary/[0.05]",
                              )}
                            >
                              <label className="flex min-w-0 flex-1 cursor-pointer items-center gap-2.5">
                                <ChoiceIndicator
                                  type="checkbox"
                                  checked={checked}
                                  disabled={expandingSlices}
                                  aria-label={translate("agent:selectSliceCheckbox", {
                                    title,
                                    defaultValue: "选择切片 {{title}}",
                                  })}
                                  onChange={() => toggleSliceSelection(slice.id)}
                                />
                                <span
                                  className={cn(
                                    "shrink-0 font-mono text-[11px] font-semibold",
                                    priorityColor(slice.priority),
                                  )}
                                >
                                  {slice.priority}
                                </span>
                                <span className="min-w-0 truncate font-medium text-foreground">
                                  {title}
                                </span>
                              </label>

                              <div className="flex shrink-0 items-center gap-3 font-mono text-[11px] tabular-nums">
                                <span className="text-muted-foreground">
                                  {slice.target_files.length}{" "}
                                  {translate("agent:files", { defaultValue: "文件 /" }).replace(
                                    /\s*\/\s*$/,
                                    "",
                                  )}
                                </span>
                                <span className={cn("font-medium", section.badgeTone)}>
                                  {section.badge}
                                </span>
                              </div>
                            </li>
                          );
                        })}
                      </ul>
                    </div>
                  ))}
              </div>
            )}
          </div>
        )}
      </section>

      {/* Embedded Multi-Hop AttackPathGraph */}
      {callChains.length > 0 && (
        <section className="space-y-3 border-t border-border/50 pt-5">
          <div className="flex items-baseline justify-between gap-2">
            <h3 className="text-sm font-semibold text-foreground">
              {translate("agent:stageHuntingAttackGraphTitle", { defaultValue: "多跳调用链拓扑" })}
            </h3>
            <span className="font-mono text-xs tabular-nums text-muted-foreground">
              {callChains.length}
            </span>
          </div>
          <AttackPathGraph
            chains={callChains}
            compositionalSummaries={compositionalSummaries}
          />
        </section>
      )}
    </div>
  );
}

// ============ 2. StageCriticView ============

type CriticFilter = "all" | "accepted" | "downgraded" | "rejected_fp" | "pending";

export interface StageCriticViewProps {
  task: AgentTask;
  findings: AgentFinding[] | null;
  onSelectFinding: (id: string) => void;
}

export function StageCriticView({
  task,
  findings,
  onSelectFinding,
}: StageCriticViewProps) {
  const { t: translate, i18n } = useTranslation();
  const activeLang: "zh" | "en" = i18n.resolvedLanguage === "en" ? "en" : "zh";
  const [filter, setFilter] = useState<CriticFilter>("all");

  const localizedFindings = useMemo(
    () => (findings ?? []).map((item) => localizeFinding(item, activeLang)),
    [findings, activeLang],
  );

  // Critic funnel from stage_telemetry with automatic historical fallback
  const funnel = useMemo(() => {
    const raw = asStageTelemetry(task.repo_stats)?.critic_funnel;
    const list = localizedFindings;
    const candidates =
      typeof raw?.candidates === "number" ? raw.candidates : list.length;
    const hardGatePassed =
      typeof raw?.hard_gate_passed === "number"
        ? raw.hard_gate_passed
        : list.filter(
            (f) => f.hard_gate_passed === true || (f.hard_gate_passed == null && f.critic_verdict != null),
          ).length;
    const accepted =
      typeof raw?.accepted === "number"
        ? raw.accepted
        : list.filter((f) => f.critic_verdict === "accepted").length;
    const downgraded =
      typeof raw?.downgraded === "number"
        ? raw.downgraded
        : list.filter((f) => f.critic_verdict === "downgraded").length;
    const rejectedFp =
      typeof raw?.rejected_fp === "number"
        ? raw.rejected_fp
        : list.filter((f) => f.critic_verdict === "rejected_fp").length || task.findings_rejected_fp || 0;
    const arbitrated =
      typeof raw?.arbitrated === "number"
        ? raw.arbitrated
        : Array.isArray(task.repo_stats?.arbitrations)
          ? task.repo_stats.arbitrations.length
          : 0;

    return { candidates, hardGatePassed, accepted, downgraded, rejectedFp, arbitrated };
  }, [task.repo_stats, task.findings_rejected_fp, localizedFindings]);

  const filtered = useMemo(() => {
    return localizedFindings.filter((item) => {
      if (filter === "all") return true;
      if (filter === "pending") return item.critic_verdict == null;
      return item.critic_verdict === filter;
    });
  }, [localizedFindings, filter]);

  const verdictTotal = Math.max(1, funnel.accepted + funnel.downgraded + funnel.rejectedFp);
  const filterTabs: Array<{ key: CriticFilter; label: string; count: number }> = [
    {
      key: "all",
      label: translate("agent:stageCriticFilterAll", { defaultValue: "全部" }),
      count: localizedFindings.length,
    },
    {
      key: "accepted",
      label: translate("agent:accepted", { defaultValue: "采纳" }),
      count: localizedFindings.filter((f) => f.critic_verdict === "accepted").length,
    },
    {
      key: "downgraded",
      label: translate("agent:stageCriticFilterDowngraded", { defaultValue: "降级" }),
      count: localizedFindings.filter((f) => f.critic_verdict === "downgraded").length,
    },
    {
      key: "rejected_fp",
      label: translate("agent:falsePositiveRejected", { defaultValue: "拦截误报" }),
      count: localizedFindings.filter((f) => f.critic_verdict === "rejected_fp").length,
    },
    {
      key: "pending",
      label: translate("agent:awaitingReview", { defaultValue: "待审查" }),
      count: localizedFindings.filter((f) => f.critic_verdict == null).length,
    },
  ];

  const hasCriticData = localizedFindings.some((f) => f.critic_verdict != null);

  return (
    <div className="space-y-6">
      {task.audit_profile === "quick" && !hasCriticData && (
        <div
          role="status"
          className="flex items-start gap-2 border-l-2 border-border-strong bg-surface-sunken/70 px-3 py-2 text-xs text-muted-foreground"
        >
          <Info className="mt-0.5 size-3.5 shrink-0 text-primary" />
          <span>
            {translate("agent:stageCriticQuickNotice", {
              defaultValue: "快审模式默认跳过独立对抗复核阶段。",
            })}
          </span>
        </div>
      )}

      {/* HardGate -> Critic -> Arbiter Funnel */}
      <section className="space-y-3">
        <h3 className="text-sm font-semibold text-foreground">
          {translate("agent:stageCriticFunnelTitle", { defaultValue: "对抗复核漏斗" })}
        </h3>

        <dl className="grid grid-cols-2 border-y border-border/60 py-3 sm:grid-cols-3 lg:grid-cols-6 lg:divide-x lg:divide-border/50">
          <div className="py-1.5 lg:py-0 lg:pr-4">
            <dt className="text-[11px] text-muted-foreground">
              {translate("agent:stageCriticCandidates", { defaultValue: "候选发现" })}
            </dt>
            <dd className="mt-1 font-mono text-xl font-semibold tabular-nums text-foreground">
              {funnel.candidates}
            </dd>
          </div>
          <div className="py-1.5 lg:px-4 lg:py-0">
            <dt className="text-[11px] text-muted-foreground">
              {translate("agent:stageCriticHardGatePassed", { defaultValue: "硬校验通过" })}
            </dt>
            <dd className="mt-1 font-mono text-xl font-semibold tabular-nums text-foreground">
              {funnel.hardGatePassed}
            </dd>
          </div>
          <div className="py-1.5 lg:px-4 lg:py-0">
            <dt className="text-[11px] text-muted-foreground">
              {translate("agent:accepted", { defaultValue: "采纳" })}
            </dt>
            <dd className="mt-1 font-mono text-xl font-semibold tabular-nums text-success">
              {funnel.accepted}
            </dd>
          </div>
          <div className="py-1.5 lg:px-4 lg:py-0">
            <dt className="text-[11px] text-muted-foreground">
              {translate("agent:acceptedAtLowerSeverity", { defaultValue: "降级采纳" })}
            </dt>
            <dd className="mt-1 font-mono text-xl font-semibold tabular-nums text-warning">
              {funnel.downgraded}
            </dd>
          </div>
          <div className="py-1.5 lg:px-4 lg:py-0">
            <dt className="text-[11px] text-muted-foreground">
              {translate("agent:falsePositiveRejected", { defaultValue: "拦截误报" })}
            </dt>
            <dd className="mt-1 font-mono text-xl font-semibold tabular-nums text-muted-foreground">
              {funnel.rejectedFp}
            </dd>
          </div>
          <div className="py-1.5 lg:py-0 lg:pl-4">
            <dt className="text-[11px] text-muted-foreground">
              {translate("agent:stageCriticArbitrated", { defaultValue: "仲裁复审" })}
            </dt>
            <dd className="mt-1 font-mono text-xl font-semibold tabular-nums text-primary">
              {funnel.arbitrated}
            </dd>
          </div>
        </dl>

        {/* Proportional verdict bar */}
        {(funnel.accepted > 0 || funnel.downgraded > 0 || funnel.rejectedFp > 0) && (
          <div aria-hidden="true" className="flex h-1 w-full overflow-hidden bg-border/40">
            {funnel.accepted > 0 && (
              <div
                className="bg-success"
                style={{ width: `${(funnel.accepted / verdictTotal) * 100}%` }}
              />
            )}
            {funnel.downgraded > 0 && (
              <div
                className="bg-warning"
                style={{ width: `${(funnel.downgraded / verdictTotal) * 100}%` }}
              />
            )}
            {funnel.rejectedFp > 0 && (
              <div
                className="bg-muted-foreground/45"
                style={{ width: `${(funnel.rejectedFp / verdictTotal) * 100}%` }}
              />
            )}
          </div>
        )}
      </section>

      {/* Reviewed Findings List */}
      <section className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/60">
          <h3 className="pb-2 text-sm font-semibold text-foreground">
            {translate("agent:stageCriticReviewedListTitle", { defaultValue: "复核裁决明细" })}
          </h3>
          <div role="group" aria-label={translate("agent:criticReview", { defaultValue: "Critic 审查" })} className="flex flex-wrap items-center gap-3 text-xs">
            {filterTabs.map((tab) => {
              const active = filter === tab.key;
              return (
                <button
                  key={tab.key}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setFilter(tab.key)}
                  className={cn(
                    "-mb-px border-b-2 pb-2 transition-colors",
                    active
                      ? "border-primary font-semibold text-foreground"
                      : "border-transparent text-muted-foreground hover:text-foreground",
                  )}
                >
                  {tab.label}
                  <span className="ml-1 font-mono text-[11px] tabular-nums">{tab.count}</span>
                </button>
              );
            })}
          </div>
        </div>

        {filtered.length === 0 ? (
          <Empty>
            {localizedFindings.length === 0
              ? translate("agent:noFindingsYet", { defaultValue: "暂无漏洞发现" })
              : translate("agent:stageCriticNoMatching", {
                  defaultValue: "当前筛选下没有复核记录。",
                })}
          </Empty>
        ) : (
          <div className="divide-y divide-border/50">
            {filtered.map((item) => {
              const loc = locationLabel(item.file_path, item.line_start, item.line_end);
              const verdictTone =
                item.critic_verdict === "accepted"
                  ? "text-success"
                  : item.critic_verdict === "downgraded"
                    ? "text-warning"
                    : item.critic_verdict === "rejected_fp"
                      ? "text-muted-foreground"
                      : "text-muted-foreground";
              const verdictDot =
                item.critic_verdict === "accepted"
                  ? "bg-success"
                  : item.critic_verdict === "downgraded"
                    ? "bg-warning"
                    : "bg-muted-foreground/60";
              const counterEvidence = item.counter_evidence ?? [];

              return (
                <article key={item.id} className="min-w-0 space-y-2.5 py-4 first:pt-1">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
                        <Severity value={item.severity} />
                        {item.original_severity && item.original_severity !== item.severity && (
                          <span className="inline-flex items-center gap-1 font-mono text-[11px] text-muted-foreground">
                            <span>{severityLabels[item.original_severity] ?? item.original_severity}</span>
                            <ArrowRight className="size-3" />
                            <span>{severityLabels[item.severity] ?? item.severity}</span>
                          </span>
                        )}
                        <button
                          type="button"
                          onClick={() => onSelectFinding(item.id)}
                          className="group inline-flex min-w-0 items-center gap-1 text-left text-sm font-semibold text-foreground hover:text-primary focus-visible:outline-none"
                        >
                          <span className="break-words">{formatTitle(item.title)}</span>
                          <ArrowUpRight className="size-3.5 shrink-0 text-muted-foreground group-hover:text-primary" />
                        </button>
                      </div>
                      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px] text-muted-foreground">
                        {loc && <span className="break-all">{loc}</span>}
                        {item.hard_gate_passed != null && (
                          <span>
                            {translate("agent:hardgate", { defaultValue: "证据硬校验" })}:{" "}
                            <span className={item.hard_gate_passed ? "text-success" : "text-severity-critical"}>
                              {item.hard_gate_passed
                                ? translate("common:passed", { defaultValue: "通过" })
                                : translate("agent:failed", { defaultValue: "未通过" })}
                            </span>
                          </span>
                        )}
                        {item.critic_confidence != null && (
                          <span className="tabular-nums">
                            {translate("agent:criticConfidence", { defaultValue: "Critic 置信度" })}{" "}
                            {Math.round(item.critic_confidence * 100)}%
                          </span>
                        )}
                      </div>
                    </div>

                    <span className={cn("inline-flex shrink-0 items-center gap-1.5 text-xs font-medium", verdictTone)}>
                      <span aria-hidden="true" className={cn("size-1.5 rounded-full", verdictDot)} />
                      {verdictLabel(item.critic_verdict)}
                    </span>
                  </div>

                  {item.critic_reasoning && (
                    <p className="whitespace-pre-wrap break-words [overflow-wrap:anywhere] text-xs leading-relaxed text-foreground/90">
                      {item.critic_reasoning}
                    </p>
                  )}

                  {item.attack_preconditions && (
                    <p className="break-words [overflow-wrap:anywhere] text-xs text-muted-foreground">
                      <span className="font-medium text-foreground/80">
                        {translate("agent:attackPrerequisites", { defaultValue: "攻击前置条件" })}:{" "}
                      </span>
                      {item.attack_preconditions}
                    </p>
                  )}

                  {counterEvidence.length > 0 && (
                    <div className="space-y-1 border-l-2 border-warning/70 pl-3">
                      <h4 className="flex items-center gap-1.5 text-[11px] font-semibold text-warning">
                        <ShieldAlert className="size-3.5 shrink-0" />
                        {translate("agent:counterEvidence", { defaultValue: "反证" })}
                      </h4>
                      <ul className="space-y-1 text-xs text-foreground/90">
                        {counterEvidence.map((ce, idx) => {
                          const { loc: ceLoc, text } = formatCounterEvidenceItem(ce);
                          return (
                            <li key={idx}>
                              {ceLoc && (
                                <span className="mr-1.5 break-all font-mono text-[11px] text-muted-foreground">
                                  {ceLoc}
                                </span>
                              )}
                              <span className="break-words [overflow-wrap:anywhere]">{text}</span>
                            </li>
                          );
                        })}
                      </ul>
                    </div>
                  )}
                </article>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
}

// ============ 3. StageVerificationView ============

type VerifyFilter = "all" | "live" | "dynamic" | "static" | "unreproducible" | "unverified";

export interface StageVerificationViewProps {
  task: AgentTask;
  findings: AgentFinding[] | null;
  onSelectFinding: (id: string) => void;
}

export function StageVerificationView({
  task,
  findings,
  onSelectFinding,
}: StageVerificationViewProps) {
  const { t: translate, i18n } = useTranslation();
  const activeLang: "zh" | "en" = i18n.resolvedLanguage === "en" ? "en" : "zh";
  const [filter, setFilter] = useState<VerifyFilter>("all");
  const [expandAuthzAnomalies, setExpandAuthzAnomalies] = useState(false);

  const liveAuthzData = useMemo(() => extractLiveAuthzPanelData(task), [task]);

  const activeFindings = useMemo(
    () =>
      (findings ?? [])
        .filter((f) => f.critic_verdict !== "rejected_fp")
        .map((f) => localizeFinding(f, activeLang)),
    [findings, activeLang],
  );

  // Verification tier breakdown with automatic historical fallback
  const breakdown = useMemo(() => {
    const raw = asStageTelemetry(task.repo_stats)?.verification_breakdown;
    const tierALive =
      typeof raw?.tier_a_live_verified === "number"
        ? raw.tier_a_live_verified
        : activeFindings.filter((f) => f.verification_tier === "tier_a_live_verified").length;
    const tierA =
      typeof raw?.tier_a_poc === "number"
        ? raw.tier_a_poc
        : activeFindings.filter((f) => f.verification_tier === "tier_a_poc").length;
    const tierB =
      typeof raw?.tier_b_script === "number"
        ? raw.tier_b_script
        : activeFindings.filter((f) => f.verification_tier === "tier_b_script").length;
    const tierC =
      typeof raw?.tier_c_static === "number"
        ? raw.tier_c_static
        : activeFindings.filter((f) => f.verification_tier === "tier_c_static").length;
    const unreproducible =
      typeof raw?.unreproducible === "number"
        ? raw.unreproducible
        : activeFindings.filter((f) => f.verification_tier === "unreproducible").length;
    const unverified =
      typeof raw?.unverified === "number"
        ? raw.unverified
        : activeFindings.filter(
            (f) => !f.verification_tier || f.verification_tier === "unverified",
          ).length;
    const dualProofSummary = asObject(task.repo_stats?.dual_proof_summary);
    const dualProof =
      typeof raw?.dual_proof_verified === "number"
        ? raw.dual_proof_verified
        : typeof dualProofSummary?.verified_fix === "number"
          ? dualProofSummary.verified_fix
          : typeof task.repo_stats?.dual_proof_verified === "number"
            ? task.repo_stats.dual_proof_verified
            : 0;
    return { tierALive, tierA, tierB, tierC, unreproducible, unverified, dualProof };
  }, [task.repo_stats, activeFindings]);

  const sandboxDynamicCount = breakdown.tierA + breakdown.tierB;
  const totalCount = Math.max(
    1,
    breakdown.tierALive +
      sandboxDynamicCount +
      breakdown.tierC +
      breakdown.unreproducible +
      breakdown.unverified,
  );

  const filtered = useMemo(() => {
    return activeFindings.filter((item) => {
      if (filter === "all") return true;
      if (filter === "live") return isLiveBlindVerifiedFinding(item);
      if (filter === "dynamic") return isSandboxExecutedFinding(item);
      if (filter === "static") return isStaticVerificationTemplate(item);
      if (filter === "unreproducible") return isUnreproducibleFinding(item);
      return (
        !isLiveBlindVerifiedFinding(item) &&
        !isSandboxExecutedFinding(item) &&
        !isStaticVerificationTemplate(item) &&
        !isUnreproducibleFinding(item)
      );
    });
  }, [activeFindings, filter]);

  const filterTabs: Array<{ key: VerifyFilter; label: string; count: number }> = [
    {
      key: "all",
      label: translate("agent:stageCriticFilterAll", { defaultValue: "全部" }),
      count: activeFindings.length,
    },
    {
      key: "live",
      label: translate("agent:stageVerifyFilterLive", { defaultValue: "实弹盲测" }),
      count: activeFindings.filter((f) => isLiveBlindVerifiedFinding(f)).length,
    },
    {
      key: "dynamic",
      label: translate("agent:stageVerifyFilterDynamic", { defaultValue: "动态实测 (A/B)" }),
      count: activeFindings.filter((f) => isSandboxExecutedFinding(f)).length,
    },
    {
      key: "static",
      label: translate("agent:stageVerifyFilterStatic", { defaultValue: "静态模板 (C)" }),
      count: activeFindings.filter((f) => isStaticVerificationTemplate(f)).length,
    },
    {
      key: "unreproducible",
      label: translate("agent:stageVerifyFilterUnreproducible", { defaultValue: "无法复现" }),
      count: activeFindings.filter((f) => isUnreproducibleFinding(f)).length,
    },
    {
      key: "unverified",
      label: translate("agent:stageVerifyUnverified", { defaultValue: "待验证" }),
      count: activeFindings.filter(
        (f) =>
          !isLiveBlindVerifiedFinding(f) &&
          !isSandboxExecutedFinding(f) &&
          !isStaticVerificationTemplate(f) &&
          !isUnreproducibleFinding(f),
      ).length,
    },
  ];

  return (
    <div className="space-y-6">
      {task.audit_profile === "quick" && (
        <div
          role="status"
          className="flex items-start gap-2 border-l-2 border-border-strong bg-surface-sunken/70 px-3 py-2 text-xs text-muted-foreground"
        >
          <Info className="mt-0.5 size-3.5 shrink-0 text-primary" />
          <span>
            {translate("agent:stageVerifyQuickNotice", {
              defaultValue: "快审模式默认跳过独立动态验证阶段。",
            })}
          </span>
        </div>
      )}

      {/* Tier A Live / A / B / C / Unreproducible / Unverified + Dual-Proof Breakdown */}
      <section className="space-y-3">
        <h3 className="text-sm font-semibold text-foreground">
          {translate("agent:stageVerifyBreakdownTitle", { defaultValue: "验证分层统计" })}
        </h3>

        <dl className="grid grid-cols-2 gap-x-4 gap-y-3 border-y border-border/60 py-3 sm:grid-cols-4 xl:grid-cols-7 xl:gap-x-0 xl:gap-y-0 xl:divide-x xl:divide-border/50">
          <div data-breakdown-tier="tier_a_live_verified" className="min-w-0 py-1 xl:py-0 xl:pr-3">
            <dt className="text-[11px] text-muted-foreground">
              {translate("agent:stageVerifyTierALive", { defaultValue: "Tier A · 实弹盲测" })}
            </dt>
            <dd className="mt-1 font-mono text-xl font-semibold tabular-nums text-success">
              {breakdown.tierALive}
            </dd>
          </div>
          <div data-breakdown-tier="tier_a_poc" className="min-w-0 py-1 xl:px-3 xl:py-0">
            <dt className="text-[11px] text-muted-foreground">
              {translate("agent:stageVerifyTierA", { defaultValue: "Tier A · 动态 PoC" })}
            </dt>
            <dd className="mt-1 font-mono text-xl font-semibold tabular-nums text-success">
              {breakdown.tierA}
            </dd>
          </div>
          <div data-breakdown-tier="tier_b_script" className="min-w-0 py-1 xl:px-3 xl:py-0">
            <dt className="text-[11px] text-muted-foreground">
              {translate("agent:stageVerifyTierB", { defaultValue: "Tier B · 脚本实测" })}
            </dt>
            <dd className="mt-1 font-mono text-xl font-semibold tabular-nums text-foreground">
              {breakdown.tierB}
            </dd>
          </div>
          <div data-breakdown-tier="tier_c_static" className="min-w-0 py-1 xl:px-3 xl:py-0">
            <dt className="text-[11px] text-muted-foreground">
              {translate("agent:stageVerifyTierC", { defaultValue: "Tier C · 静态模板" })}
            </dt>
            <dd className="mt-1 font-mono text-xl font-semibold tabular-nums text-warning">
              {breakdown.tierC}
            </dd>
          </div>
          <div data-breakdown-tier="unreproducible" className="min-w-0 py-1 xl:px-3 xl:py-0">
            <dt className="text-[11px] text-muted-foreground">
              {translate("agent:stageVerifyUnreproducible", { defaultValue: "无法复现" })}
            </dt>
            <dd
              className={cn(
                "mt-1 font-mono text-xl font-semibold tabular-nums",
                breakdown.unreproducible > 0 ? "text-severity-critical" : "text-muted-foreground",
              )}
            >
              {breakdown.unreproducible}
            </dd>
          </div>
          <div data-breakdown-tier="unverified" className="min-w-0 py-1 xl:px-3 xl:py-0">
            <dt className="text-[11px] text-muted-foreground">
              {translate("agent:stageVerifyUnverified", { defaultValue: "待验证" })}
            </dt>
            <dd className="mt-1 font-mono text-xl font-semibold tabular-nums text-muted-foreground">
              {breakdown.unverified}
            </dd>
          </div>
          <div data-breakdown-tier="dual_proof_verified" className="min-w-0 py-1 xl:py-0 xl:pl-3">
            <dt className="text-[11px] text-muted-foreground">
              {translate("agent:stageVerifyDualProof", { defaultValue: "双证验证" })}
            </dt>
            <dd className="mt-1 font-mono text-xl font-semibold tabular-nums text-primary">
              {breakdown.dualProof}
            </dd>
          </div>
        </dl>

        {(breakdown.tierALive > 0 ||
          sandboxDynamicCount > 0 ||
          breakdown.tierC > 0 ||
          breakdown.unreproducible > 0 ||
          breakdown.unverified > 0) && (
          <div aria-hidden="true" className="flex h-1 w-full overflow-hidden bg-border/40">
            {breakdown.tierALive > 0 && (
              <div
                className="bg-success"
                style={{ width: `${(breakdown.tierALive / totalCount) * 100}%` }}
              />
            )}
            {sandboxDynamicCount > 0 && (
              <div
                className="bg-success/65"
                style={{ width: `${(sandboxDynamicCount / totalCount) * 100}%` }}
              />
            )}
            {breakdown.tierC > 0 && (
              <div
                className="bg-warning"
                style={{ width: `${(breakdown.tierC / totalCount) * 100}%` }}
              />
            )}
            {breakdown.unreproducible > 0 && (
              <div
                className="bg-severity-critical/70"
                style={{ width: `${(breakdown.unreproducible / totalCount) * 100}%` }}
              />
            )}
            {breakdown.unverified > 0 && (
              <div
                className="bg-muted-foreground/35"
                style={{ width: `${(breakdown.unverified / totalCount) * 100}%` }}
              />
            )}
          </div>
        )}

        {breakdown.tierC > 0 && (
          <p className="flex items-start gap-1.5 text-[11px] text-muted-foreground">
            <Info className="mt-0.5 size-3.5 shrink-0 text-warning" />
            <span>
              {translate("agent:verificationStaticDualProofNote", {
                defaultValue:
                  "静态推导模板仅用于人工复核，未在沙箱执行，不会触发自动 Dual-Proof。",
              })}
            </span>
          </p>
        )}
      </section>

      {/* v15 Live Multi-Role Authz Probe & Provisioned Roles Strip */}
      {liveAuthzData && (
        <section
          data-live-authz-panel=""
          aria-label={translate("agent:v15LiveAuthzPanelTitle")}
          className="space-y-3 border-b border-border/60 pb-5"
        >
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <h3 className="text-sm font-semibold text-foreground">
              {translate("agent:v15LiveAuthzPanelTitle")}
            </h3>
            {liveAuthzData.hasProbe && (
              <span className="font-mono text-[11px] text-muted-foreground">
                {liveAuthzData.mutationsAllowed
                  ? translate("agent:v14AuthzMutationsAllowed")
                  : translate("agent:v14AuthzReadOnly")}
              </span>
            )}
          </div>

          {liveAuthzData.hasProbe && (
            <dl className="grid grid-cols-2 border-y border-border/60 py-3 sm:grid-cols-4 sm:divide-x sm:divide-border/50">
              <div data-authz-metric="routes_probed" className="py-1 sm:py-0 sm:pr-4">
                <dt className="text-[11px] text-muted-foreground">
                  {translate("agent:v15LiveAuthzRoutesProbed")}
                </dt>
                <dd className="mt-1 font-mono text-lg font-semibold tabular-nums text-foreground">
                  {liveAuthzData.routesProbed}
                </dd>
              </div>
              <div data-authz-metric="guarded_routes" className="py-1 sm:px-4 sm:py-0">
                <dt className="text-[11px] text-muted-foreground">
                  {translate("agent:v15LiveAuthzGuardedRoutes")}
                </dt>
                <dd className="mt-1 font-mono text-lg font-semibold tabular-nums text-success">
                  {liveAuthzData.guardedCount}
                </dd>
              </div>
              <div data-authz-metric="anomalies" className="py-1 sm:px-4 sm:py-0">
                <dt className="text-[11px] text-muted-foreground">
                  {translate("agent:v15LiveAuthzAnomalies")}
                </dt>
                <dd
                  className={cn(
                    "mt-1 font-mono text-lg font-semibold tabular-nums",
                    liveAuthzData.anomaliesCount > 0
                      ? "text-severity-critical"
                      : "text-muted-foreground",
                  )}
                >
                  {liveAuthzData.anomaliesCount}
                </dd>
              </div>
              <div data-authz-metric="inconclusive" className="py-1 sm:py-0 sm:pl-4">
                <dt className="text-[11px] text-muted-foreground">
                  {translate("agent:v15LiveAuthzInconclusive")}
                </dt>
                <dd className="mt-1 font-mono text-lg font-semibold tabular-nums text-muted-foreground">
                  {liveAuthzData.inconclusiveCount}
                </dd>
              </div>
            </dl>
          )}

          {/* Provisioned role labels only — never cookies, tokens, or passwords */}
          {(liveAuthzData.provisionedRoles.length > 0 ||
            liveAuthzData.skippedRoles.length > 0) && (
            <div
              data-live-authz-roles=""
              className="flex flex-wrap items-baseline gap-x-4 gap-y-1 text-xs"
            >
              <div className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
                <span className="text-[11px] text-muted-foreground">
                  {translate("agent:v15LiveAuthzProvisionedRoles")}
                </span>
                {liveAuthzData.provisionedRoles.length > 0 ? (
                  <span className="inline-flex flex-wrap items-center gap-x-2.5 gap-y-0.5 font-mono text-[11px] font-medium text-success">
                    {liveAuthzData.provisionedRoles.map((role) => (
                      <span key={role} className="inline-flex items-center gap-1">
                        <span aria-hidden="true" className="size-1.5 rounded-full bg-success" />
                        {role}
                      </span>
                    ))}
                  </span>
                ) : (
                  <span className="font-mono text-[11px] text-muted-foreground">
                    {translate("agent:v15LiveAuthzNoRolesProvisioned")}
                  </span>
                )}
              </div>

              {liveAuthzData.skippedRoles.length > 0 && (
                <>
                  <span aria-hidden="true" className="text-border-strong">·</span>
                  <div className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
                    <span className="text-[11px] text-muted-foreground">
                      {translate("agent:v15LiveAuthzSkippedRoles")}
                    </span>
                    <span className="font-mono text-[11px] text-muted-foreground">
                      {liveAuthzData.skippedRoles.join(" · ")}
                    </span>
                  </div>
                </>
              )}
            </div>
          )}

          {/* ManagedLiveStack status / degradation line */}
          {liveAuthzData.stack && (
            <div
              data-live-stack-status={liveAuthzData.stack.booted ? "booted" : "degraded"}
              className={cn(
                "space-y-1.5 border-l-2 pl-3 text-xs",
                liveAuthzData.stack.booted ? "border-success/60" : "border-warning/75",
              )}
            >
              <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
                <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5">
                  <span
                    aria-hidden="true"
                    className={cn(
                      "size-1.5 shrink-0 rounded-full",
                      liveAuthzData.stack.booted ? "bg-success" : "bg-warning",
                    )}
                  />
                  <span className="font-mono text-[11px] font-semibold text-foreground">
                    {liveAuthzData.stack.mode === "external_staging"
                      ? translate("agent:v15LiveStackExternalLabel")
                      : translate("agent:v15LiveStackLabel")}
                  </span>
                  <span
                    className={cn(
                      "text-[11px] font-medium",
                      liveAuthzData.stack.booted ? "text-success" : "text-warning",
                    )}
                  >
                    {liveAuthzData.stack.booted
                      ? translate("agent:v15LiveStackBooted")
                      : translate("agent:v15LiveStackDegraded")}
                  </span>
                </div>
                <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                  {translate("agent:v15LiveStackStats", {
                    attempted: liveAuthzData.stack.attempted,
                    reproduced: liveAuthzData.stack.liveReproduced,
                    unrepro: liveAuthzData.stack.unreproducible,
                    envError: liveAuthzData.stack.envError,
                  })}
                </span>
              </div>

              {liveAuthzData.stack.errorHeadline && (
                <div className="space-y-1">
                  <p className="break-words font-mono text-[11px] text-muted-foreground">
                    {liveAuthzData.stack.errorHeadline}
                  </p>
                  {liveAuthzData.stack.errorDetail && (
                    <details className="text-[11px]">
                      <summary className="w-fit cursor-pointer font-medium text-muted-foreground hover:text-foreground">
                        {translate("agent:v15LiveStackDetailsToggle")}
                      </summary>
                      <pre className="mt-1 max-h-40 overflow-auto whitespace-pre-wrap break-all border border-border/50 bg-surface-sunken/70 p-2 font-mono text-[11px] text-muted-foreground">
                        {liveAuthzData.stack.errorDetail}
                      </pre>
                    </details>
                  )}
                </div>
              )}
            </div>
          )}

          {/* Optional expandable anomaly route list (route & verdict only — zero raw HTTP headers/cookies/bodies) */}
          {liveAuthzData.anomalies.length > 0 && (
            <div className="space-y-2">
              <button
                type="button"
                aria-expanded={expandAuthzAnomalies}
                onClick={() => setExpandAuthzAnomalies((prev) => !prev)}
                className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground"
              >
                <span>
                  {expandAuthzAnomalies
                    ? translate("agent:v15LiveAuthzCollapseAnomalies")
                    : translate("agent:v15LiveAuthzExpandAnomalies", {
                        value: liveAuthzData.anomalies.length,
                      })}
                </span>
                <ChevronDown
                  className={cn(
                    "size-3.5 transition-transform",
                    expandAuthzAnomalies && "rotate-180",
                  )}
                />
              </button>

              {expandAuthzAnomalies && (
                <ul className="divide-y divide-border/40 border-y border-border/50 text-xs">
                  {liveAuthzData.anomalies.map((row, idx) => {
                    const verdictText =
                      row.verdict === "confirmed_vertical_privesc"
                        ? translate("agent:v14AuthzVerticalPrivesc")
                        : row.verdict === "confirmed_horizontal_idor"
                          ? translate("agent:v14AuthzHorizontalIdor")
                          : row.verdict === "confirmed_unauth_exposure"
                            ? translate("agent:v14AuthzUnauthExposure")
                            : row.verdict;
                    return (
                      <li key={`${row.verdict}-${row.method}-${row.route}-${idx}`} className="space-y-0.5 py-2">
                        <div className="flex flex-wrap items-baseline justify-between gap-2">
                          <div className="flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-0.5">
                            <span className="inline-flex shrink-0 items-center gap-1.5 font-medium text-severity-critical">
                              <span
                                aria-hidden="true"
                                className="size-1.5 rounded-full bg-severity-critical"
                              />
                              {verdictText}
                            </span>
                            <span className="break-all font-mono font-semibold text-foreground">
                              {[row.method, row.route].filter(Boolean).join(" ")}
                            </span>
                          </div>
                          {row.loc && (
                            <span className="break-all font-mono text-[11px] text-muted-foreground">
                              {row.loc}
                            </span>
                          )}
                        </div>
                        {row.reason && (
                          <p className="pl-3 text-[11px] text-muted-foreground">{row.reason}</p>
                        )}
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>
          )}
        </section>
      )}

      {/* Compact Finding Verification List */}
      <section className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/60">
          <h3 className="pb-2 text-sm font-semibold text-foreground">
            {translate("agent:stageVerifyListTitle", { defaultValue: "漏洞验证清单" })}
          </h3>
          <div role="group" aria-label={translate("agent:verification", { defaultValue: "验证" })} className="flex flex-wrap items-center gap-3 text-xs">
            {filterTabs.map((tab) => {
              const active = filter === tab.key;
              return (
                <button
                  key={tab.key}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setFilter(tab.key)}
                  className={cn(
                    "-mb-px border-b-2 pb-2 transition-colors",
                    active
                      ? "border-primary font-semibold text-foreground"
                      : "border-transparent text-muted-foreground hover:text-foreground",
                  )}
                >
                  {tab.label}
                  <span className="ml-1 font-mono text-[11px] tabular-nums">{tab.count}</span>
                </button>
              );
            })}
          </div>
        </div>

        {filtered.length === 0 ? (
          <Empty>
            {translate("agent:stageVerifyNoItems", {
              defaultValue: "当前筛选下暂无待验证或已验证漏洞。",
            })}
          </Empty>
        ) : (
          <ul className="divide-y divide-border/50">
            {filtered.map((item) => {
              const loc = locationLabel(item.file_path, item.line_start, item.line_end);
              const isLive = isLiveBlindVerifiedFinding(item);
              const isUnrepro = isUnreproducibleFinding(item);
              const isIncomplete = isReportIncompleteFinding(item);
              const isStatic = isStaticVerificationTemplate(item);
              const isSandbox = isSandboxExecutedFinding(item);
              const templates = extractVerificationTemplates(item);
              const hasPacket = Boolean(
                templates.curlCommand ||
                  templates.httpRaw ||
                  templates.rawScript ||
                  templates.steps.length > 0 ||
                  templates.expectedObservation ||
                  templates.sandboxOutput ||
                  item.blind_repro ||
                  isLive ||
                  isUnrepro ||
                  isIncomplete ||
                  hasFrameworkCaveat(item),
              );
              const formats: string[] = [];
              if (templates.curlCommand) formats.push(translate("agent:verificationTabCurl", { defaultValue: "curl" }));
              if (templates.httpRaw) formats.push(translate("agent:verificationTabBurp", { defaultValue: "Burp HTTP" }));
              if (templates.steps.length > 0) {
                formats.push(
                  `${translate("agent:verificationSteps", { defaultValue: "验证步骤" })} (${templates.steps.length})`,
                );
              }

              return (
                <li key={item.id} className="space-y-2 py-3.5 first:pt-1">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
                        <Severity value={item.severity} />
                        <button
                          type="button"
                          onClick={() => onSelectFinding(item.id)}
                          className="group inline-flex min-w-0 items-center gap-1 text-left text-sm font-medium text-foreground hover:text-primary focus-visible:outline-none"
                        >
                          <span className="break-words">{formatTitle(item.title)}</span>
                          <ArrowUpRight className="size-3.5 shrink-0 text-muted-foreground group-hover:text-primary" />
                        </button>
                      </div>
                      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
                        {loc && <span className="break-all font-mono text-[11px]">{loc}</span>}
                        <span className="font-mono text-[11px]">{tierLabel(item.verification_tier)}</span>
                        {formats.length > 0 && (
                          <span className="font-mono text-[11px] text-primary">
                            {formats.join(" · ")}
                          </span>
                        )}
                      </div>
                    </div>

                    <div className="flex shrink-0 items-center gap-3 text-xs">
                      {isLive ? (
                        <span className="inline-flex items-center gap-1.5 font-medium text-success">
                          <span aria-hidden="true" className="size-1.5 rounded-full bg-success" />
                          {translate("agent:verificationProvenanceLiveBlind")}
                        </span>
                      ) : isUnrepro ? (
                        <span className="inline-flex items-center gap-1.5 font-medium text-severity-critical">
                          <span aria-hidden="true" className="size-1.5 rounded-full bg-severity-critical" />
                          {translate("agent:verificationProvenanceUnreproducible")}
                        </span>
                      ) : isIncomplete ? (
                        <span className="inline-flex items-center gap-1.5 font-medium text-warning">
                          <span aria-hidden="true" className="size-1.5 rounded-full bg-warning" />
                          {translate("agent:verificationProvenanceReportIncomplete")}
                        </span>
                      ) : isSandbox ? (
                        <span className="inline-flex items-center gap-1.5 font-medium text-success">
                          <span aria-hidden="true" className="size-1.5 rounded-full bg-success" />
                          {translate("agent:verificationProvenanceSandbox", {
                            defaultValue: "沙箱动态实测",
                          })}
                        </span>
                      ) : isStatic ? (
                        <span className="inline-flex items-center gap-1.5 font-medium text-warning">
                          <span aria-hidden="true" className="size-1.5 rounded-full bg-warning" />
                          {translate("agent:verificationProvenanceStatic", {
                            defaultValue: "静态推导模板 · 未执行",
                          })}
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1.5 text-muted-foreground">
                          <span aria-hidden="true" className="size-1.5 rounded-full bg-muted-foreground/50" />
                          {translate("agent:awaitingVerification", { defaultValue: "待验证" })}
                        </span>
                      )}

                      <button
                        type="button"
                        onClick={() => onSelectFinding(item.id)}
                        className="font-medium text-primary hover:underline"
                      >
                        {translate("agent:stageVerifyOpenPacket", { defaultValue: "定位漏洞" })}
                      </button>
                    </div>
                  </div>

                  {hasPacket && (
                    <details className="text-xs">
                      <summary className="w-fit cursor-pointer font-medium text-muted-foreground hover:text-foreground">
                        {translate("agent:stageVerifyPreviewPacket", { defaultValue: "展开验证包" })}
                      </summary>
                      <div className="mt-2">
                        <VerificationPacketCard finding={item} taskId={task.id} />
                      </div>
                    </details>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </section>
    </div>
  );
}

// ============ 4. StageReportingView ============

export interface StageReportingViewProps {
  task: AgentTask;
  findings: AgentFinding[] | null;
  treeNodes?: AgentTreeNode[] | null;
  legacy: boolean;
  canTriage: boolean;
  focusId: string | null;
  refreshFindings: () => void;
  projectId?: string;
  canVerify?: boolean;
  baselineCandidates?: DriftBaselineCandidate[];
  onSelectFinding: (id: string) => void;
}

export function StageReportingView({
  task,
  findings,
  treeNodes,
  legacy,
  canTriage,
  focusId,
  refreshFindings,
  projectId,
  canVerify,
  baselineCandidates,
  onSelectFinding,
}: StageReportingViewProps) {
  const { t: translate } = useTranslation();

  const patchSummary = useMemo(
    () => extractPatchVerificationSummary(task, findings),
    [task, findings],
  );
  const roleEfficiency = useMemo(
    () => computeRoleEfficiency(treeNodes),
    [treeNodes],
  );

  const roleLabel = (role: string): string => {
    switch (role) {
      case "architect":
        return translate("agent:telemetryRoleArchitect");
      case "hunter":
        return translate("agent:telemetryRoleHunter");
      case "critic":
        return translate("agent:telemetryRoleCritic");
      case "arbiter":
        return translate("agent:telemetryRoleArbiter");
      case "verifier":
        return translate("agent:telemetryRoleVerifier");
      case "orchestrator":
        return translate("agent:telemetryRoleOrchestrator");
      default:
        return role;
    }
  };

  const composedChains = useMemo(
    () => asComposedAttackChains(task.repo_stats?.composed_attack_chains),
    [task.repo_stats],
  );
  const [chainOverrides, setChainOverrides] = useState<
    Record<string, Partial<ComposedAttackChain>>
  >({});
  const [verifyingChainId, setVerifyingChainId] = useState<string | null>(null);
  const [chainVerifyError, setChainVerifyError] = useState<string | null>(null);

  const mergedChains = useMemo(
    () =>
      composedChains.map((chain) =>
        chain.chain_id && chainOverrides[chain.chain_id]
          ? { ...chain, ...chainOverrides[chain.chain_id] }
          : chain,
      ),
    [composedChains, chainOverrides],
  );

  async function handleVerifyChainLive(chainId: string) {
    if (!chainId || verifyingChainId) return;
    setVerifyingChainId(chainId);
    setChainVerifyError(null);
    try {
      const updated = await verifyChainLive(task.id, chainId);
      setChainOverrides((prev) => ({
        ...prev,
        [chainId]: {
          ...prev[chainId],
          verification_status: updated.verification_status ?? "static_hypothesis",
          live_verified: Boolean(updated.live_verified),
          confidence: updated.confidence ?? prev[chainId]?.confidence,
          live_chain_evidence: updated.live_chain_evidence ?? prev[chainId]?.live_chain_evidence,
        },
      }));
      const statusLabel =
        updated.live_verified || updated.verification_status === "live_verified"
          ? translate("agent:chainStatusLiveVerified")
          : translate("agent:chainStatusStaticHypothesis");
      toast.success(translate("agent:chainVerifyLiveSuccess", { status: statusLabel }));
    } catch (error) {
      const detail =
        isAxiosError(error) && typeof error.response?.data?.detail === "string"
          ? error.response.data.detail.trim()
          : error instanceof Error
            ? error.message.trim()
            : "";
      const message = detail || translate("agent:chainVerifyLiveFailed");
      setChainVerifyError(message);
      toast.error(message);
    } finally {
      setVerifyingChainId(null);
    }
  }

  const summary = useMemo(() => {
    const active =
      findings !== null
        ? findings.filter((f) => legacy || f.critic_verdict !== "rejected_fp")
        : null;
    const critical = active
      ? active.filter((f) => f.severity === "critical").length
      : Math.max(0, task.critical_count ?? 0);
    const high = active
      ? active.filter((f) => f.severity === "high").length
      : Math.max(0, task.high_count ?? 0);
    const medium = active
      ? active.filter((f) => f.severity === "medium").length
      : Math.max(0, task.medium_count ?? 0);
    const low = active
      ? active.filter((f) => f.severity === "low").length
      : Math.max(0, task.low_count ?? 0);
    const total = active ? active.length : Math.max(0, task.findings_count ?? 0);
    const confirmed = active
      ? active.filter((f) => findingGroup(f, legacy) === "confirmed").length
      : Math.max(0, task.verified_count ?? 0);
    const dynamicVerified = active
      ? active.filter((f) => isSandboxExecutedFinding(f)).length
      : 0;
    const rejectedFp =
      findings !== null && !legacy
        ? findings.filter((f) => f.critic_verdict === "rejected_fp").length
        : Math.max(0, task.findings_rejected_fp ?? 0);

    return { critical, high, medium, low, total, confirmed, dynamicVerified, rejectedFp };
  }, [findings, legacy, task.critical_count, task.high_count, task.medium_count, task.low_count, task.findings_count, task.verified_count, task.findings_rejected_fp]);

  const severities = [
    {
      key: "critical",
      label: severityLabels.critical ?? "Critical",
      count: summary.critical,
      bar: "bg-severity-critical",
      text: "text-severity-critical",
    },
    {
      key: "high",
      label: severityLabels.high ?? "High",
      count: summary.high,
      bar: "bg-severity-high",
      text: "text-severity-high",
    },
    {
      key: "medium",
      label: severityLabels.medium ?? "Medium",
      count: summary.medium,
      bar: "bg-severity-medium",
      text: "text-severity-medium",
    },
    {
      key: "low",
      label: severityLabels.low ?? "Low",
      count: summary.low,
      bar: "bg-severity-low",
      text: "text-severity-low",
    },
  ];
  const sevTotal = Math.max(1, summary.critical + summary.high + summary.medium + summary.low);

  const scoreTone =
    task.security_score == null
      ? "text-muted-foreground"
      : task.security_score >= 80
        ? "text-success"
        : task.security_score >= 60
          ? "text-warning"
          : "text-severity-critical";

  return (
    <div className="space-y-6">
      {/* Executive Security Posture & Severity Breakdown */}
      <section
        aria-label={translate("agent:stageReportOverviewTitle", { defaultValue: "安全定级总览" })}
        className="space-y-4 border-b border-border/60 pb-5"
      >
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12 lg:divide-x lg:divide-border/50">
          {/* Security Score */}
          <div className="flex items-baseline justify-between gap-4 lg:col-span-2 lg:flex-col lg:justify-start lg:pr-5">
            <span className="inline-flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
              <ShieldCheck className="size-3.5 shrink-0 text-primary" />
              {translate("common:securityScore", { defaultValue: "安全评分" })}
            </span>
            <div className="flex items-baseline gap-1 font-mono tabular-nums">
              <strong className={cn("text-3xl font-semibold tracking-tight", scoreTone)}>
                {task.security_score != null ? task.security_score : "—"}
              </strong>
              {task.security_score != null && (
                <span className="text-xs text-muted-foreground">/ 100</span>
              )}
            </div>
          </div>

          {/* Severity Breakdown */}
          <div className="space-y-2.5 lg:col-span-5 lg:px-5">
            <div className="grid grid-cols-4 gap-2">
              {severities.map((sev) => (
                <div key={sev.key} className="min-w-0">
                  <div className="flex items-center gap-1.5 text-[11px] text-muted-foreground">
                    <span aria-hidden="true" className={cn("size-1.5 shrink-0 rounded-full", sev.bar)} />
                    <span className="truncate">{sev.label}</span>
                  </div>
                  <div className={cn("mt-1 font-mono text-lg font-semibold tabular-nums", sev.count > 0 ? sev.text : "text-muted-foreground")}>
                    {sev.count}
                  </div>
                </div>
              ))}
            </div>
            <div aria-hidden="true" className="flex h-1 w-full overflow-hidden bg-border/40">
              {severities
                .filter((s) => s.count > 0)
                .map((s) => (
                  <div
                    key={s.key}
                    className={s.bar}
                    style={{ width: `${(s.count / sevTotal) * 100}%` }}
                  />
                ))}
            </div>
          </div>

          {/* Yield Metrics */}
          <dl className="grid grid-cols-3 gap-3 lg:col-span-5 lg:pl-5">
            <div className="flex min-w-0 flex-col justify-between">
              <dt className="break-words text-[11px] leading-snug text-muted-foreground">
                {translate("agent:confirmed", { defaultValue: "已确证" })}
              </dt>
              <dd className="mt-1 font-mono text-lg font-semibold tabular-nums text-success">
                {summary.confirmed}
              </dd>
            </div>
            <div className="flex min-w-0 flex-col justify-between">
              <dt className="break-words text-[11px] leading-snug text-muted-foreground">
                {translate("agent:stageReportDynamicVerified", { defaultValue: "动态实测" })}
              </dt>
              <dd className="mt-1 font-mono text-lg font-semibold tabular-nums text-primary">
                {summary.dynamicVerified}
              </dd>
            </div>
            <div className="flex min-w-0 flex-col justify-between">
              <dt className="break-words text-[11px] leading-snug text-muted-foreground">
                {translate("agent:falsePositiveRejected", { defaultValue: "拦截误报" })}
              </dt>
              <dd className="mt-1 font-mono text-lg font-semibold tabular-nums text-muted-foreground">
                {summary.rejectedFp}
              </dd>
            </div>
          </dl>
        </div>
      </section>

      {/* v15 Patch Auto-Verification Summary Strip */}
      {patchSummary && (
        <section
          data-patch-verify-summary=""
          aria-label={translate("agent:v15PatchSummaryTitle")}
          className="space-y-3 border-b border-border/60 pb-5"
        >
          <h3 className="text-sm font-semibold text-foreground">
            {translate("agent:v15PatchSummaryTitle")}
          </h3>
          <dl className="grid grid-cols-2 border-y border-border/60 py-3 sm:grid-cols-4 sm:divide-x sm:divide-border/50">
            <div data-patch-metric="attempted" className="py-1 sm:py-0 sm:pr-4">
              <dt className="text-[11px] text-muted-foreground">
                {translate("agent:v15PatchAttempted")}
              </dt>
              <dd className="mt-1 font-mono text-lg font-semibold tabular-nums text-foreground">
                {patchSummary.attempted}
              </dd>
            </div>
            <div data-patch-metric="patch_verified" className="py-1 sm:px-4 sm:py-0">
              <dt className="text-[11px] text-muted-foreground">
                {translate("agent:v15PatchVerified")}
              </dt>
              <dd className="mt-1 font-mono text-lg font-semibold tabular-nums text-success">
                {patchSummary.verified}
              </dd>
            </div>
            <div data-patch-metric="failed" className="py-1 sm:px-4 sm:py-0">
              <dt className="text-[11px] text-muted-foreground">
                {translate("agent:v15PatchFailed")}
              </dt>
              <dd
                className={cn(
                  "mt-1 font-mono text-lg font-semibold tabular-nums",
                  patchSummary.failed > 0 ? "text-severity-critical" : "text-muted-foreground",
                )}
              >
                {patchSummary.failed}
              </dd>
            </div>
            <div data-patch-metric="skipped" className="py-1 sm:py-0 sm:pl-4">
              <dt className="text-[11px] text-muted-foreground">
                {translate("agent:v15PatchSkipped")}
              </dt>
              <dd className="mt-1 font-mono text-lg font-semibold tabular-nums text-muted-foreground">
                {patchSummary.skipped}
              </dd>
            </div>
          </dl>

          <div aria-hidden="true" className="flex h-1 w-full overflow-hidden bg-border/40">
            {patchSummary.verified > 0 && (
              <div
                className="bg-success"
                style={{ width: `${(patchSummary.verified / Math.max(1, patchSummary.attempted)) * 100}%` }}
              />
            )}
            {patchSummary.failed > 0 && (
              <div
                className="bg-severity-critical"
                style={{ width: `${(patchSummary.failed / Math.max(1, patchSummary.attempted)) * 100}%` }}
              />
            )}
            {patchSummary.skipped > 0 && (
              <div
                className="bg-muted-foreground/45"
                style={{ width: `${(patchSummary.skipped / Math.max(1, patchSummary.attempted)) * 100}%` }}
              />
            )}
          </div>

          {patchSummary.failed > 0 && (
            <p className="font-mono text-[11px] tabular-nums text-muted-foreground">
              {[
                patchSummary.stillVulnerable > 0 &&
                  `${translate("agent:patchStatusStillVulnerable")} ${patchSummary.stillVulnerable}`,
                patchSummary.applyError > 0 &&
                  `${translate("agent:patchStatusApplyError")} ${patchSummary.applyError}`,
                patchSummary.testsFailed > 0 &&
                  `${translate("agent:patchStatusTestsFailed")} ${patchSummary.testsFailed}`,
                patchSummary.patchFailed > 0 &&
                  `${translate("agent:patchStatusFailed")} ${patchSummary.patchFailed}`,
              ]
                .filter(Boolean)
                .join(" · ")}
            </p>
          )}
        </section>
      )}

      {/* v15 Per-Role Efficiency Telemetry Strip */}
      {roleEfficiency && (
        <section
          data-role-efficiency-strip=""
          aria-label={translate("agent:v15RoleEfficiencyTitle")}
          className="space-y-3 border-b border-border/60 pb-5"
        >
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <h3 className="text-sm font-semibold text-foreground">
              {translate("agent:v15RoleEfficiencyTitle")}
            </h3>
            <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
              {translate("agent:v15RoleEfficiencyMeta", {
                agents: roleEfficiency.totalAgents,
                tokens: formatCompactTokens(roleEfficiency.totalTokens),
              })}
            </span>
          </div>

          {roleEfficiency.totalTokens > 0 && (
            <div aria-hidden="true" className="flex h-1.5 w-full overflow-hidden bg-border/40">
              {roleEfficiency.rows
                .filter((row) => row.tokens > 0)
                .map((row) => (
                  <div
                    key={row.role}
                    className={row.barClass}
                    style={{ width: `${row.sharePct}%` }}
                  />
                ))}
            </div>
          )}

          <div
            className={cn(
              "grid grid-cols-2 gap-x-4 gap-y-3 lg:gap-x-0 lg:gap-y-0 lg:divide-x lg:divide-border/50",
              roleEfficiency.rows.length >= 5 ? "sm:grid-cols-3 lg:grid-cols-5" : "sm:grid-cols-4",
            )}
          >
            {roleEfficiency.rows.map((row, idx) => (
              <div
                key={row.role}
                data-role-metric={row.role}
                className={cn(
                  "min-w-0 space-y-1.5",
                  idx === 0 ? "lg:pr-4" : idx === roleEfficiency.rows.length - 1 ? "lg:pl-4" : "lg:px-4",
                )}
              >
                <div className="flex items-baseline justify-between gap-2">
                  <span className="inline-flex min-w-0 items-center gap-1.5 text-xs font-medium text-foreground">
                    <span
                      aria-hidden="true"
                      className={cn("size-1.5 shrink-0 rounded-full", row.dotClass)}
                    />
                    <span className="truncate">{roleLabel(row.role)}</span>
                  </span>
                  <span className="shrink-0 font-mono text-xs font-semibold tabular-nums text-foreground">
                    {row.sharePct.toFixed(1)}%
                  </span>
                </div>
                <div className="flex items-baseline justify-between gap-2 font-mono text-[11px] tabular-nums text-muted-foreground">
                  <span className="truncate">
                    {translate("agent:v15RoleEfficiencyAgentCount", { value: row.count })}
                    {" · "}
                    {formatCompactTokens(row.tokens)}
                  </span>
                  <span className="shrink-0">{formatDurationMs(row.durationMs)}</span>
                </div>
                <div aria-hidden="true" className="h-0.5 w-full overflow-hidden bg-border/35">
                  <div
                    className={cn("h-full", row.barClass)}
                    style={{ width: `${Math.max(0, Math.min(100, row.sharePct))}%` }}
                  />
                </div>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Composed Attack Chains */}
      {mergedChains.length > 0 && (
        <div className="space-y-3">
          <ComposedAttackChainsSection
            chains={mergedChains}
            onSelectFinding={onSelectFinding}
          />
          <section
            data-chain-verification-panel=""
            aria-label={translate("agent:chainVerificationTitle")}
            className="space-y-2 border-b border-border/60 pb-4 text-xs"
          >
            <h4 className="font-semibold text-foreground">
              {translate("agent:chainVerificationTitle")}
            </h4>
            {chainVerifyError && (
              <p role="alert" className="text-[11px] text-severity-critical">
                {chainVerifyError}
              </p>
            )}
            <ul className="divide-y divide-border/40 border-y border-border/50">
              {mergedChains.map((chain, idx) => {
                const isLive =
                  chain.live_verified === true || chain.verification_status === "live_verified";
                const isVerifying = Boolean(chain.chain_id && verifyingChainId === chain.chain_id);
                const evidenceText =
                  typeof chain.live_chain_evidence === "string"
                    ? chain.live_chain_evidence.trim()
                    : chain.live_chain_evidence
                      ? JSON.stringify(chain.live_chain_evidence)
                      : "";

                return (
                  <li
                    key={chain.chain_id || `chain-verify-${idx}`}
                    data-chain-verification-status={isLive ? "live_verified" : "static_hypothesis"}
                    className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2 py-2.5"
                  >
                    <div className="min-w-0 flex-1 space-y-0.5">
                      <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
                        <span
                          className={cn(
                            "inline-flex shrink-0 items-center gap-1.5 font-medium",
                            isLive ? "text-success" : "text-warning",
                          )}
                        >
                          <span
                            aria-hidden="true"
                            className={cn(
                              "size-1.5 rounded-full",
                              isLive ? "bg-success" : "bg-warning",
                            )}
                          />
                          {isLive
                            ? translate("agent:chainStatusLiveVerified")
                            : translate("agent:chainStatusStaticHypothesis")}
                        </span>
                        <span className="truncate font-medium text-foreground">{chain.title}</span>
                        {chain.confidence != null && (
                          <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                            {translate("agent:chainConfidenceLabel")}: {String(chain.confidence)}
                          </span>
                        )}
                      </div>
                      {evidenceText && (
                        <p className="break-words font-mono text-[11px] text-muted-foreground">
                          {translate("agent:chainEvidenceLabel")}: {evidenceText}
                        </p>
                      )}
                    </div>

                    {!legacy && chain.chain_id && (
                      <button
                        type="button"
                        disabled={Boolean(verifyingChainId)}
                        onClick={() => void handleVerifyChainLive(chain.chain_id)}
                        className="inline-flex h-7 shrink-0 items-center gap-1.5 border border-border/70 bg-transparent px-2.5 text-xs font-medium text-foreground transition-colors hover:border-primary/60 hover:text-primary disabled:cursor-not-allowed disabled:opacity-50"
                      >
                        {isVerifying && <Loader2 className="size-3 motion-safe:animate-spin" />}
                        <span>
                          {isVerifying
                            ? translate("agent:chainVerifyingLive")
                            : translate("agent:chainVerifyLiveBtn")}
                        </span>
                      </button>
                    )}
                  </li>
                );
              })}
            </ul>
          </section>
        </div>
      )}

      {/* Multi-Run Attack Surface Drift Comparison */}
      {(Boolean(baselineCandidates?.length) || Boolean(projectId)) && (
        <AttackSurfaceDriftPanel
          projectId={projectId}
          task={task}
          baselineCandidates={baselineCandidates}
          defaultExpanded={Boolean(baselineCandidates?.length)}
        />
      )}

      {/* Lazy-Loaded Cost & Performance Telemetry Heatmap (collapsed by default) */}
      <TelemetryHeatmapPanel taskId={task.id} />

      <DomainHotspotsSection task={task} />

      {/* Embedded Full FindingsPanel */}
      <section className="space-y-3">
        <h3 className="text-sm font-semibold text-foreground">
          {translate("agent:stageReportFindingsSection", { defaultValue: "全部漏洞与证据链" })}
        </h3>
        {findings === null ? (
          <div role="status" className="flex items-center gap-2 py-6 text-sm text-muted-foreground">
            <Loader2 className="size-4 motion-safe:animate-spin" />
            <span>
              {translate("agent:loadingResource", {
                label: translate("agent:vulnerabilityFindings", { defaultValue: "漏洞发现" }),
                defaultValue: "正在加载漏洞发现…",
              })}
            </span>
          </div>
        ) : (
          <FindingsPanel
            key={focusId}
            findings={findings}
            legacy={legacy}
            canTriage={canTriage}
            focusId={focusId}
            refresh={refreshFindings}
            taskId={task.id}
            projectId={projectId ?? task.project_id}
            canVerify={canVerify}
            auditDomain={task.audit_domain}
            baselineCandidates={baselineCandidates?.map((candidate) => ({
              id: candidate.id,
              label: candidate.label ?? candidate.name ?? candidate.id.slice(0, 8),
              createdAt: candidate.createdAt ?? candidate.created_at ?? null,
            }))}
          />
        )}
      </section>
    </div>
  );
}
