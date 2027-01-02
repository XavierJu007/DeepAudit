import axios from "axios";
import { useCallback, useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { ChevronDown, GitCompare, Loader2, ShieldAlert } from "lucide-react";
import { ThemedSelect } from "@/components/ui/ThemedSelect";
import { getAgentTasks, type AgentTask } from "@/shared/api/agentTasks";
import {
  getTaskDiff,
  type DiffFindingItem,
  type TaskDiffResponse,
} from "@/shared/api/diffAndSarif";
import { cn } from "@/shared/utils/utils";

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

type DriftDetailTab =
  | "newRoutes"
  | "removedAuth"
  | "newFindings"
  | "fixedFindings"
  | "regressedFindings";

const HTTP_METHOD_PREFIX_RE = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|ANY)\s+(\S.*)$/i;
const PROTECTED_GUARD_STATUSES = new Set([
  "explicit_authz",
  "authenticated_only",
  "router_inherited",
  "protected",
  "verified",
]);
const UNPROTECTED_GUARD_STATUSES = new Set([
  "missing_guard",
  "unauthenticated",
  "public",
  "none",
  "unprotected",
  "open",
]);

const SEVERITY_DOT_CLASS: Record<string, string> = {
  critical: "bg-severity-critical",
  high: "bg-severity-high",
  medium: "bg-severity-medium",
  low: "bg-severity-low",
  info: "bg-severity-info",
};

const SEVERITY_TEXT_CLASS: Record<string, string> = {
  critical: "text-severity-critical",
  high: "text-severity-high",
  medium: "text-severity-medium",
  low: "text-severity-low",
  info: "text-severity-info",
};

function asRecord(value: unknown): Record<string, unknown> | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  return value as Record<string, unknown>;
}

function asStringArray(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value
    .filter((item): item is string => typeof item === "string" && item.trim().length > 0)
    .map((item) => item.trim());
}

function asPositiveLine(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) && value > 0 ? Math.floor(value) : null;
}

function formatLoc(filePath?: string | null, line?: number | null): string {
  if (!filePath) return "";
  return line && line > 0 ? `${filePath}:${line}` : filePath;
}

function formatShortTimestamp(raw?: string | null): string {
  if (!raw) return "";
  const parsed = Date.parse(raw);
  if (!Number.isFinite(parsed)) return "";
  const dt = new Date(parsed);
  const mm = String(dt.getMonth() + 1).padStart(2, "0");
  const dd = String(dt.getDate()).padStart(2, "0");
  const hh = String(dt.getHours()).padStart(2, "0");
  const min = String(dt.getMinutes()).padStart(2, "0");
  return `${mm}-${dd} ${hh}:${min}`;
}

function candidateDisplayLabel(candidate: DriftBaselineCandidate): string {
  const base = (candidate.label || candidate.name || "").trim() || candidate.id.slice(0, 8);
  const ts = formatShortTimestamp(candidate.created_at ?? candidate.createdAt);
  return ts && !base.includes(ts) ? `${base} (${ts})` : base;
}

function resolveRecon(
  repoStats?: Record<string, unknown> | null,
  attackSurfaceSummary?: Record<string, unknown> | null,
): Record<string, unknown> | null {
  return asRecord(repoStats?.recon_model) ?? asRecord(attackSurfaceSummary?.recon_model);
}

function normalizeRouteKey(method: string, path: string): string {
  return `${method.trim().toUpperCase() || "ANY"} ${path.trim()}`;
}

function extractExposedRoutes(
  repoStats?: Record<string, unknown> | null,
  attackSurfaceSummary?: Record<string, unknown> | null,
): { present: boolean; routes: Map<string, ExposedRouteRecord> } {
  const recon = resolveRecon(repoStats, attackSurfaceSummary);
  const routes = new Map<string, ExposedRouteRecord>();
  let present = false;

  const addRoute = (entry: ExposedRouteRecord) => {
    const existing = routes.get(entry.key);
    if (!existing) {
      routes.set(entry.key, entry);
      return;
    }
    const mergedGuards = Array.from(new Set([...existing.guards, ...entry.guards]));
    routes.set(entry.key, {
      ...existing,
      file_path: existing.file_path || entry.file_path,
      line: existing.line ?? entry.line,
      guard_status: existing.guard_status || entry.guard_status,
      guards: mergedGuards,
    });
  };

  const ingestRouteItem = (raw: unknown) => {
    if (typeof raw === "string") {
      const trimmed = raw.trim();
      if (!trimmed) return;
      const match = HTTP_METHOD_PREFIX_RE.exec(trimmed);
      const method = match ? match[1].toUpperCase() : "ANY";
      const path = match ? match[2].trim() : trimmed;
      addRoute({
        key: normalizeRouteKey(method, path),
        method,
        path,
        file_path: "",
        line: null,
        guard_status: "",
        guards: [],
      });
      return;
    }
    const obj = asRecord(raw);
    if (!obj) return;
    const rawMethod = typeof obj.method === "string" ? obj.method.trim().toUpperCase() : "";
    const rawPath = typeof obj.path === "string" ? obj.path.trim() : "";
    const rawSymbol = typeof obj.symbol === "string" ? obj.symbol.trim() : "";
    const rawKind = typeof obj.kind === "string" ? obj.kind.trim().toLowerCase() : "";
    const filePath = typeof obj.file_path === "string" ? obj.file_path.trim() : "";
    const line = asPositiveLine(obj.line);
    const guardStatus = typeof obj.guard_status === "string" ? obj.guard_status.trim().toLowerCase() : "";
    const guards = [
      ...asStringArray(obj.guards),
      ...asStringArray(obj.auth_annotations),
      ...asStringArray(obj.authz_annotations),
    ];

    if (rawPath) {
      const method = rawMethod || "ANY";
      addRoute({
        key: normalizeRouteKey(method, rawPath),
        method,
        path: rawPath,
        file_path: filePath,
        line,
        guard_status: guardStatus,
        guards: Array.from(new Set(guards)),
      });
      return;
    }

    if (rawSymbol) {
      const match = HTTP_METHOD_PREFIX_RE.exec(rawSymbol);
      if (match || rawKind === "route") {
        const method = match ? match[1].toUpperCase() : rawMethod || "ANY";
        const path = match ? match[2].trim() : rawSymbol;
        addRoute({
          key: normalizeRouteKey(method, path),
          method,
          path,
          file_path: filePath,
          line,
          guard_status: guardStatus,
          guards: Array.from(new Set(guards)),
        });
      }
    }
  };

  const routeSources = [
    repoStats?.routes,
    recon?.routes,
    repoStats?.route_anomalies,
    recon?.route_anomalies,
    repoStats?.entrypoints,
    recon?.entrypoints,
    attackSurfaceSummary?.entrypoints,
    attackSurfaceSummary?.entry_points,
  ];

  for (const src of routeSources) {
    if (Array.isArray(src)) {
      present = true;
      for (const item of src) ingestRouteItem(item);
    }
  }

  return { present, routes };
}

function extractAuthProtections(
  repoStats?: Record<string, unknown> | null,
  attackSurfaceSummary?: Record<string, unknown> | null,
): { present: boolean; protections: Map<string, AuthProtectionRecord> } {
  const recon = resolveRecon(repoStats, attackSurfaceSummary);
  const projectMap = asRecord(repoStats?.project_map) ?? asRecord(recon?.baseline_project_map);
  const protections = new Map<string, AuthProtectionRecord>();
  let present = false;

  const addProtection = (rec: Omit<AuthProtectionRecord, "key">) => {
    const normName = rec.name.trim();
    if (!normName) return;
    const normScope = rec.scope.trim();
    const normFile = rec.file_path.trim();
    const key = `${normName.toLowerCase()}::${normScope.toLowerCase()}::${normFile.toLowerCase()}`;
    if (!protections.has(key)) {
      protections.set(key, {
        key,
        name: normName,
        category: rec.category.trim(),
        scope: normScope,
        file_path: normFile,
        line: rec.line,
      });
    }
  };

  const ingestDefenseList = (raw: unknown) => {
    if (!Array.isArray(raw)) return;
    present = true;
    for (const item of raw) {
      if (typeof item === "string" && item.trim()) {
        addProtection({ name: item.trim(), category: "authz", scope: "", file_path: "", line: null });
        continue;
      }
      const obj = asRecord(item);
      if (!obj) continue;
      const name = typeof obj.name === "string" ? obj.name : typeof obj.annotation === "string" ? obj.annotation : "";
      const category = typeof obj.category === "string" ? obj.category : "authz";
      const scope = typeof obj.scope === "string" ? obj.scope : "";
      const filePath = typeof obj.file_path === "string" ? obj.file_path : "";
      const line = asPositiveLine(obj.line);
      if (name) {
        addProtection({ name, category, scope, file_path: filePath, line });
      }
    }
  };

  ingestDefenseList(repoStats?.defenses);
  ingestDefenseList(recon?.defenses);
  ingestDefenseList(repoStats?.auth_annotations);
  ingestDefenseList(recon?.auth_annotations);
  ingestDefenseList(projectMap?.security_controls);

  const routeSources = [repoStats?.routes, recon?.routes];
  for (const src of routeSources) {
    if (!Array.isArray(src)) continue;
    present = true;
    for (const raw of src) {
      const obj = asRecord(raw);
      if (!obj) continue;
      const method = typeof obj.method === "string" ? obj.method.trim().toUpperCase() : "ANY";
      const path = typeof obj.path === "string" ? obj.path.trim() : "";
      const scope = path ? `${method} ${path}` : "";
      const filePath = typeof obj.file_path === "string" ? obj.file_path.trim() : "";
      const line = asPositiveLine(obj.line);
      const guardStatus = typeof obj.guard_status === "string" ? obj.guard_status.trim().toLowerCase() : "";
      const guards = [
        ...asStringArray(obj.guards),
        ...asStringArray(obj.auth_annotations),
        ...asStringArray(obj.authz_annotations),
      ];
      if (guards.length > 0) {
        for (const guard of guards) {
          addProtection({
            name: guard,
            category: guardStatus || "explicit_authz",
            scope,
            file_path: filePath,
            line,
          });
        }
      } else if (PROTECTED_GUARD_STATUSES.has(guardStatus) && scope) {
        addProtection({
          name: guardStatus,
          category: guardStatus,
          scope,
          file_path: filePath,
          line,
        });
      }
    }
  }

  return { present, protections };
}

export function computeAttackSurfaceDrift(
  baseline: Pick<DriftBaselineCandidate, "repo_stats" | "attack_surface_summary"> | null | undefined,
  current: Pick<AgentTask, "repo_stats" | "attack_surface_summary">,
): AttackSurfaceDriftResult {
  if (!baseline) {
    return {
      hasRouteData: false,
      hasDefenseData: false,
      newExposedRoutes: [],
      removedAuthProtections: [],
    };
  }

  const baseRoutes = extractExposedRoutes(baseline.repo_stats, baseline.attack_surface_summary);
  const currRoutes = extractExposedRoutes(current.repo_stats, current.attack_surface_summary);
  const hasRouteData = baseRoutes.present && currRoutes.present;

  const newExposedRoutes: ExposedRouteRecord[] = [];
  if (hasRouteData) {
    for (const [key, route] of currRoutes.routes) {
      if (!baseRoutes.routes.has(key)) {
        newExposedRoutes.push(route);
      }
    }
    newExposedRoutes.sort((a, b) => a.key.localeCompare(b.key));
  }

  const baseDef = extractAuthProtections(baseline.repo_stats, baseline.attack_surface_summary);
  const currDef = extractAuthProtections(current.repo_stats, current.attack_surface_summary);
  const hasDefenseData = (baseDef.present && currDef.present) || hasRouteData;

  const removedMap = new Map<string, AuthProtectionRecord>();
  if (baseDef.present && currDef.present) {
    for (const [key, prot] of baseDef.protections) {
      if (!currDef.protections.has(key)) {
        removedMap.set(key, prot);
      }
    }
  }

  // Also detect routes whose guard_status downgraded from protected -> unprotected
  if (hasRouteData) {
    for (const [key, baseRoute] of baseRoutes.routes) {
      const currRoute = currRoutes.routes.get(key);
      if (!currRoute) continue;
      const wasProtected =
        PROTECTED_GUARD_STATUSES.has(baseRoute.guard_status) || baseRoute.guards.length > 0;
      const nowUnprotected =
        (currRoute.guard_status !== "" && UNPROTECTED_GUARD_STATUSES.has(currRoute.guard_status)) ||
        (baseRoute.guards.length > 0 && currRoute.guards.length === 0 && !PROTECTED_GUARD_STATUSES.has(currRoute.guard_status));
      if (wasProtected && nowUnprotected) {
        const name = baseRoute.guards.join(", ") || baseRoute.guard_status || "auth_guard";
        const filePath = currRoute.file_path || baseRoute.file_path;
        const dedupeKey = `${name.toLowerCase()}::${key.toLowerCase()}::${filePath.toLowerCase()}`;
        if (!removedMap.has(dedupeKey)) {
          removedMap.set(dedupeKey, {
            key: dedupeKey,
            name,
            category: "guard_removed",
            scope: key,
            file_path: filePath,
            line: currRoute.line ?? baseRoute.line,
          });
        }
      }
    }
  }

  const removedAuthProtections = Array.from(removedMap.values()).sort(
    (a, b) => a.scope.localeCompare(b.scope) || a.name.localeCompare(b.name),
  );

  return {
    hasRouteData,
    hasDefenseData,
    newExposedRoutes,
    removedAuthProtections,
  };
}

function normalizeSnapshotFinding(raw: unknown, idx: number): DiffFindingItem | null {
  if (typeof raw === "string" && raw.trim()) {
    const fp = raw.trim();
    return {
      id: fp,
      fingerprint: fp,
      title: fp,
      severity: "medium",
      category: null,
      cwe_id: null,
      file_path: "",
      line_start: null,
      line_end: null,
      status: null,
      grounding_status: null,
      critic_verdict: null,
      code_snippet: null,
    };
  }
  const obj = asRecord(raw);
  if (!obj) return null;
  const title = typeof obj.title === "string" ? obj.title : "";
  const filePath = typeof obj.file_path === "string" ? obj.file_path : "";
  const lineStart = asPositiveLine(obj.line_start ?? obj.line);
  const cweId = typeof obj.cwe_id === "string" ? obj.cwe_id : null;
  const fp =
    typeof obj.fingerprint === "string" && obj.fingerprint.trim()
      ? obj.fingerprint.trim()
      : `${(cweId || title || "finding").toLowerCase()}::${filePath}::${lineStart ?? 0}`;
  return {
    id: typeof obj.id === "string" && obj.id ? obj.id : `snap-${idx}-${fp}`,
    fingerprint: fp,
    title: title || fp,
    severity: typeof obj.severity === "string" && obj.severity ? obj.severity.toLowerCase() : "medium",
    category: typeof obj.category === "string" ? obj.category : typeof obj.vulnerability_type === "string" ? obj.vulnerability_type : null,
    cwe_id: cweId,
    file_path: filePath,
    line_start: lineStart,
    line_end: asPositiveLine(obj.line_end),
    status: typeof obj.status === "string" ? obj.status.toLowerCase() : null,
    grounding_status: typeof obj.grounding_status === "string" ? obj.grounding_status : null,
    critic_verdict: typeof obj.critic_verdict === "string" ? obj.critic_verdict : null,
    code_snippet: typeof obj.code_snippet === "string" ? obj.code_snippet : null,
  };
}

function extractFixedFingerprints(repoStats?: Record<string, unknown> | null): Set<string> {
  const fixed = new Set<string>();
  if (!repoStats) return fixed;
  for (const fp of asStringArray(repoStats.fixed_fingerprints)) fixed.add(fp);
  for (const fp of asStringArray(repoStats.fixed_finding_fingerprints)) fixed.add(fp);
  if (Array.isArray(repoStats.fixed_findings)) {
    repoStats.fixed_findings.forEach((raw, idx) => {
      const item = normalizeSnapshotFinding(raw, idx);
      if (item) fixed.add(item.fingerprint);
    });
  }
  if (Array.isArray(repoStats.findings)) {
    repoStats.findings.forEach((raw, idx) => {
      const item = normalizeSnapshotFinding(raw, idx);
      if (item && item.status === "fixed") fixed.add(item.fingerprint);
    });
  }
  return fixed;
}

export function computeClientFindingDrift(
  baseline: Pick<DriftBaselineCandidate, "repo_stats"> | null | undefined,
  current: Pick<AgentTask, "repo_stats">,
): ClientFindingDriftResult {
  const baseRaw = baseline?.repo_stats?.findings;
  const currRaw = current.repo_stats?.findings;
  if (!Array.isArray(baseRaw) || !Array.isArray(currRaw)) {
    return {
      hasData: false,
      newFindings: [],
      fixedFindings: [],
      regressedFindings: [],
      persistentCount: 0,
    };
  }

  const baseActive = new Map<string, DiffFindingItem>();
  const baseFixed = extractFixedFingerprints(baseline?.repo_stats);
  baseRaw.forEach((raw, idx) => {
    const item = normalizeSnapshotFinding(raw, idx);
    if (!item || item.critic_verdict === "rejected_fp") return;
    if (item.status === "fixed") {
      baseFixed.add(item.fingerprint);
    } else if (item.status !== "false_positive") {
      baseActive.set(item.fingerprint, item);
    }
  });

  const currActive = new Map<string, DiffFindingItem>();
  currRaw.forEach((raw, idx) => {
    const item = normalizeSnapshotFinding(raw, idx);
    if (!item || item.critic_verdict === "rejected_fp") return;
    if (item.status !== "fixed" && item.status !== "false_positive") {
      currActive.set(item.fingerprint, item);
    }
  });

  const newFindings: DiffFindingItem[] = [];
  const regressedFindings: DiffFindingItem[] = [];
  const fixedFindings: DiffFindingItem[] = [];
  let persistentCount = 0;

  for (const [fp, item] of currActive) {
    if (baseActive.has(fp)) {
      persistentCount += 1;
    } else if (baseFixed.has(fp) || item.status === "regressed") {
      regressedFindings.push(item);
    } else {
      newFindings.push(item);
    }
  }

  for (const [fp, item] of baseActive) {
    if (!currActive.has(fp)) {
      fixedFindings.push(item);
    }
  }

  return {
    hasData: true,
    newFindings,
    fixedFindings,
    regressedFindings,
    persistentCount,
  };
}

interface ExtendedTaskDiffResponse extends TaskDiffResponse {
  regressed_findings?: DiffFindingItem[];
  baseline_diff?: {
    regressed?: Array<Partial<DiffFindingItem> & Record<string, unknown>>;
  } | null;
}

function normalizeRegressedFinding(
  raw: Partial<DiffFindingItem> & Record<string, unknown>,
  fallbackIndex: number,
): DiffFindingItem {
  const id = typeof raw.id === "string" && raw.id.trim() ? raw.id : `regressed-${fallbackIndex}`;
  const fp =
    typeof raw.fingerprint === "string" && raw.fingerprint.trim() ? raw.fingerprint : id;
  return {
    id,
    fingerprint: fp,
    title: typeof raw.title === "string" ? raw.title : "",
    severity: typeof raw.severity === "string" ? raw.severity : "medium",
    category:
      typeof raw.category === "string"
        ? raw.category
        : typeof raw.vulnerability_type === "string"
          ? raw.vulnerability_type
          : null,
    cwe_id: typeof raw.cwe_id === "string" ? raw.cwe_id : null,
    file_path: typeof raw.file_path === "string" ? raw.file_path : "",
    line_start: typeof raw.line_start === "number" ? raw.line_start : null,
    line_end: typeof raw.line_end === "number" ? raw.line_end : null,
    status: typeof raw.status === "string" ? raw.status : "regressed",
    grounding_status: typeof raw.grounding_status === "string" ? raw.grounding_status : null,
    critic_verdict: typeof raw.critic_verdict === "string" ? raw.critic_verdict : null,
    code_snippet: typeof raw.code_snippet === "string" ? raw.code_snippet : null,
  };
}

export function AttackSurfaceDriftPanel({
  projectId,
  task,
  baselineCandidates,
  defaultExpanded,
  className,
}: AttackSurfaceDriftPanelProps) {
  const { t: translate } = useTranslation();
  const resolvedProjectId = projectId ?? task.project_id;
  const hasExternalCandidates = Array.isArray(baselineCandidates) && baselineCandidates.length > 0;
  const [expanded, setExpanded] = useState<boolean>(
    defaultExpanded ?? (hasExternalCandidates || !resolvedProjectId),
  );
  const [fetchedCandidates, setFetchedCandidates] = useState<DriftBaselineCandidate[]>([]);
  const [loadingCandidates, setLoadingCandidates] = useState(false);
  const [selectedBaselineId, setSelectedBaselineId] = useState<string>("");
  const [apiDiff, setApiDiff] = useState<ExtendedTaskDiffResponse | null>(null);
  const [loadingDiff, setLoadingDiff] = useState(false);
  const [apiFailed, setApiFailed] = useState(false);
  const [apiError, setApiError] = useState("");
  const [activeTab, setActiveTab] = useState<DriftDetailTab>("newRoutes");
  const [userPickedTab, setUserPickedTab] = useState(false);

  // Lazy-fetch same-project tasks when expanded and caller did not supply candidates
  useEffect(() => {
    if (!expanded || hasExternalCandidates || !resolvedProjectId) return;
    let cancelled = false;
    setLoadingCandidates(true);
    getAgentTasks({ project_id: resolvedProjectId, limit: 20 })
      .then((tasks) => {
        if (cancelled) return;
        const normalized: DriftBaselineCandidate[] = (Array.isArray(tasks) ? tasks : [])
          .filter((item) => item.id && item.id !== task.id)
          .map((item) => ({
            id: item.id,
            name: item.name,
            status: item.status,
            created_at: item.created_at,
            repo_stats: item.repo_stats,
            attack_surface_summary: item.attack_surface_summary,
            findings_count: item.findings_count,
          }));
        setFetchedCandidates(normalized);
      })
      .catch(() => {
        if (!cancelled) setFetchedCandidates([]);
      })
      .finally(() => {
        if (!cancelled) setLoadingCandidates(false);
      });
    return () => {
      cancelled = true;
    };
  }, [expanded, hasExternalCandidates, resolvedProjectId, task.id]);

  const dedupedCandidates = useMemo(() => {
    const raw = hasExternalCandidates ? baselineCandidates! : fetchedCandidates;
    const seen = new Set<string>();
    const list: DriftBaselineCandidate[] = [];
    for (const item of raw) {
      if (!item?.id || item.id === task.id || seen.has(item.id)) continue;
      seen.add(item.id);
      list.push(item);
    }
    return list;
  }, [hasExternalCandidates, baselineCandidates, fetchedCandidates, task.id]);

  // Keep selected baseline synced to available candidates
  useEffect(() => {
    if (dedupedCandidates.length === 0) {
      setSelectedBaselineId("");
      return;
    }
    if (selectedBaselineId && dedupedCandidates.some((c) => c.id === selectedBaselineId)) {
      return;
    }
    const preferred =
      dedupedCandidates.find((c) => (c.status ?? "").toLowerCase() === "completed") ??
      dedupedCandidates[0];
    setSelectedBaselineId(preferred.id);
  }, [dedupedCandidates, selectedBaselineId]);

  const selectedCandidate = useMemo(
    () => dedupedCandidates.find((c) => c.id === selectedBaselineId) ?? null,
    [dedupedCandidates, selectedBaselineId],
  );

  // Fetch server-side finding diff via shared diffAndSarif API
  const fetchDiff = useCallback(
    async (baselineId: string, signal: AbortSignal) => {
      setLoadingDiff(true);
      setApiFailed(false);
      setApiError("");
      try {
        const res = (await getTaskDiff(
          "agent",
          task.id,
          baselineId,
          signal,
        )) as ExtendedTaskDiffResponse;
        if (signal.aborted) return;
        setApiDiff(res);
      } catch (err) {
        if (signal.aborted || axios.isCancel(err)) return;
        setApiDiff(null);
        setApiFailed(true);
        setApiError(err instanceof Error ? err.message : "");
      } finally {
        if (!signal.aborted) setLoadingDiff(false);
      }
    },
    [task.id],
  );

  useEffect(() => {
    if (!expanded || !selectedBaselineId) {
      setApiDiff(null);
      setApiFailed(false);
      return;
    }
    setUserPickedTab(false);
    const controller = new AbortController();
    void fetchDiff(selectedBaselineId, controller.signal);
    return () => controller.abort();
  }, [expanded, selectedBaselineId, fetchDiff]);

  const surfaceDrift = useMemo(
    () => computeAttackSurfaceDrift(selectedCandidate, task),
    [selectedCandidate, task],
  );

  const clientFindingDrift = useMemo(
    () => computeClientFindingDrift(selectedCandidate, task),
    [selectedCandidate, task],
  );

  const findingDrift = useMemo(() => {
    if (apiDiff && apiDiff.baseline_task_id) {
      const rawRegressed = Array.isArray(apiDiff.baseline_diff?.regressed)
        ? apiDiff.baseline_diff.regressed.map((item, idx) => normalizeRegressedFinding(item, idx))
        : Array.isArray(apiDiff.regressed_findings)
          ? apiDiff.regressed_findings
          : [];
      const explicitRegressed: DiffFindingItem[] = [];
      const explicitRegressedFps = new Set<string>();
      for (const item of rawRegressed) {
        if (explicitRegressedFps.has(item.fingerprint)) continue;
        explicitRegressedFps.add(item.fingerprint);
        explicitRegressed.push(item);
      }
      const baseFixedFps = extractFixedFingerprints(selectedCandidate?.repo_stats);

      const newItems: DiffFindingItem[] = [];
      const regressedItems: DiffFindingItem[] = [...explicitRegressed];
      for (const item of apiDiff.new_findings ?? []) {
        if (explicitRegressedFps.has(item.fingerprint)) continue;
        if (baseFixedFps.has(item.fingerprint) || (item.status ?? "").toLowerCase() === "regressed") {
          regressedItems.push(item);
        } else {
          newItems.push(item);
        }
      }
      return {
        source: "api" as const,
        hasData: true,
        newFindings: newItems,
        fixedFindings: apiDiff.fixed_findings ?? [],
        regressedFindings: regressedItems,
        persistentCount: apiDiff.summary?.persistent_count ?? apiDiff.persistent_findings?.length ?? 0,
      };
    }

    if (clientFindingDrift.hasData) {
      return {
        source: "client" as const,
        ...clientFindingDrift,
      };
    }

    return {
      source: "none" as const,
      hasData: false,
      newFindings: [] as DiffFindingItem[],
      fixedFindings: [] as DiffFindingItem[],
      regressedFindings: [] as DiffFindingItem[],
      persistentCount: 0,
    };
  }, [apiDiff, selectedCandidate?.repo_stats, clientFindingDrift]);

  const hasAnySnapshotData =
    surfaceDrift.hasRouteData || surfaceDrift.hasDefenseData || findingDrift.hasData;

  const tabs: Array<{
    key: DriftDetailTab;
    label: string;
    count: number;
    activeBorder: string;
  }> = useMemo(
    () => [
      {
        key: "newRoutes",
        label: translate("agent:driftTabNewRoutes", { defaultValue: "新增入口" }),
        count: surfaceDrift.newExposedRoutes.length,
        activeBorder: "border-severity-high text-foreground",
      },
      {
        key: "removedAuth",
        label: translate("agent:driftTabRemovedAuth", { defaultValue: "移除鉴权" }),
        count: surfaceDrift.removedAuthProtections.length,
        activeBorder: "border-severity-critical text-foreground",
      },
      {
        key: "newFindings",
        label: translate("agent:driftTabNewFindings", { defaultValue: "新增" }),
        count: findingDrift.newFindings.length,
        activeBorder: "border-severity-critical text-foreground",
      },
      {
        key: "fixedFindings",
        label: translate("agent:driftTabFixedFindings", { defaultValue: "已修复" }),
        count: findingDrift.fixedFindings.length,
        activeBorder: "border-success text-foreground",
      },
      {
        key: "regressedFindings",
        label: translate("agent:driftTabRegressedFindings", { defaultValue: "回归" }),
        count: findingDrift.regressedFindings.length,
        activeBorder: "border-warning text-foreground",
      },
    ],
    [
      translate,
      surfaceDrift.newExposedRoutes.length,
      surfaceDrift.removedAuthProtections.length,
      findingDrift.newFindings.length,
      findingDrift.fixedFindings.length,
      findingDrift.regressedFindings.length,
    ],
  );

  // Pick the highest-signal non-empty tab automatically when data loads
  useEffect(() => {
    if (userPickedTab) return;
    const priority: DriftDetailTab[] = [
      "removedAuth",
      "newRoutes",
      "regressedFindings",
      "newFindings",
      "fixedFindings",
    ];
    const firstNonEmpty = priority.find((key) => {
      const match = tabs.find((t) => t.key === key);
      return (match?.count ?? 0) > 0;
    });
    if (firstNonEmpty) setActiveTab(firstNonEmpty);
  }, [tabs, userPickedTab]);

  return (
    <section
      aria-label={translate("agent:driftPanelTitle", { defaultValue: "攻击面漂移与跨轮次对比" })}
      className={cn("space-y-4 border-b border-border/60 pb-5", className)}
    >
      {/* Header row */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0 space-y-0.5">
          <div className="flex flex-wrap items-center gap-2">
            <GitCompare className="size-4 shrink-0 text-primary" />
            <h3 className="text-sm font-semibold text-foreground">
              {translate("agent:driftPanelTitle", { defaultValue: "攻击面漂移与跨轮次对比" })}
            </h3>
            {expanded && selectedCandidate && hasAnySnapshotData && (
              <span className="font-mono text-[11px] text-muted-foreground">
                {findingDrift.source === "api"
                  ? translate("agent:driftSourceApi", { defaultValue: "服务端 Diff" })
                  : translate("agent:driftSourceClientFallback", { defaultValue: "本地快照对比" })}
              </span>
            )}
          </div>
          {!expanded && (
            <p className="text-xs text-muted-foreground">
              {translate("agent:driftPanelSubtitle", {
                defaultValue: "对比同项目历史审计的新增暴露入口、移除的权限保护与漏洞变化",
              })}
            </p>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {expanded && dedupedCandidates.length > 0 && (
            <ThemedSelect
              ariaLabel={translate("agent:driftBaselineLabel", { defaultValue: "对比基线任务" })}
              value={selectedBaselineId}
              onValueChange={setSelectedBaselineId}
              triggerClassName="h-8 w-auto min-w-[11rem] max-w-xs px-2.5 text-xs font-sans"
              options={dedupedCandidates.map((candidate) => ({
                value: candidate.id,
                label: candidateDisplayLabel(candidate),
              }))}
            />
          )}

          <button
            type="button"
            aria-expanded={expanded}
            onClick={() => setExpanded((prev) => !prev)}
            className="inline-flex h-8 items-center gap-1.5 border border-border/70 bg-transparent px-2.5 text-xs font-medium text-muted-foreground transition-colors hover:border-primary/60 hover:text-foreground"
          >
            <span>
              {expanded
                ? translate("agent:driftCollapseCompare", { defaultValue: "收起对比" })
                : translate("agent:driftExpandCompare", { defaultValue: "展开对比" })}
            </span>
            <ChevronDown className={cn("size-3.5 transition-transform", expanded && "rotate-180")} />
          </button>
        </div>
      </div>

      {/* Expanded comparison body */}
      {expanded && (
        <div className="space-y-4">
          {loadingCandidates ? (
            <div role="status" className="flex items-center gap-2 py-4 text-xs text-muted-foreground">
              <Loader2 className="size-3.5 motion-safe:animate-spin" />
              <span>
                {translate("agent:driftLoadingTasks", { defaultValue: "正在加载同项目历史任务…" })}
              </span>
            </div>
          ) : dedupedCandidates.length === 0 ? (
            <p className="border-y border-border/50 py-5 text-center text-xs text-muted-foreground">
              {translate("agent:driftNoCandidates", {
                defaultValue: "当前项目暂无其他历史审计任务可供对比。",
              })}
            </p>
          ) : loadingDiff && !hasAnySnapshotData ? (
            <div role="status" className="flex items-center gap-2 py-4 text-xs text-muted-foreground">
              <Loader2 className="size-3.5 motion-safe:animate-spin" />
              <span>
                {translate("agent:driftLoadingDiff", {
                  defaultValue: "正在计算攻击面漂移与漏洞差异…",
                })}
              </span>
            </div>
          ) : apiFailed && !hasAnySnapshotData ? (
            <div
              role="alert"
              className="flex flex-wrap items-center justify-between gap-2 border-y border-destructive/30 py-3 text-xs text-destructive"
            >
              <span>
                {translate("agent:driftDiffErrorOnly", { defaultValue: "无法加载基线对比数据" })}
                {apiError ? `: ${apiError}` : ""}
              </span>
            </div>
          ) : (
            <>
              {apiFailed && hasAnySnapshotData && (
                <p className="border-l-2 border-warning/70 pl-2.5 text-xs text-muted-foreground">
                  {translate("agent:driftDiffLoadError", {
                    defaultValue: "服务端漏洞差异暂不可用，已回退本地快照对比。",
                  })}
                </p>
              )}

              {/* 5-column hairline drift KPI strip */}
              <dl className="grid grid-cols-2 divide-y divide-border/50 border-y border-border/60 sm:grid-cols-5 sm:divide-x sm:divide-y-0">
                <div className="py-3 sm:pr-4" data-drift-metric="new_exposed_routes">
                  <dt className="text-[11px] text-muted-foreground">
                    {translate("agent:driftNewExposedRoutes", { defaultValue: "新增暴露入口" })}
                  </dt>
                  <dd
                    className={cn(
                      "mt-1 font-mono text-xl font-semibold tabular-nums",
                      surfaceDrift.hasRouteData && surfaceDrift.newExposedRoutes.length > 0
                        ? "text-severity-high"
                        : "text-muted-foreground",
                    )}
                  >
                    {surfaceDrift.hasRouteData ? `+${surfaceDrift.newExposedRoutes.length}` : "—"}
                  </dd>
                </div>

                <div className="py-3 sm:px-4" data-drift-metric="removed_auth_protections">
                  <dt className="text-[11px] text-muted-foreground">
                    {translate("agent:driftRemovedAuthProtections", {
                      defaultValue: "移除的权限保护",
                    })}
                  </dt>
                  <dd
                    className={cn(
                      "mt-1 font-mono text-xl font-semibold tabular-nums",
                      surfaceDrift.hasDefenseData && surfaceDrift.removedAuthProtections.length > 0
                        ? "text-severity-critical"
                        : "text-muted-foreground",
                    )}
                  >
                    {surfaceDrift.hasDefenseData
                      ? `-${surfaceDrift.removedAuthProtections.length}`
                      : "—"}
                  </dd>
                </div>

                <div className="py-3 sm:px-4" data-drift-metric="new_findings">
                  <dt className="text-[11px] text-muted-foreground">
                    {translate("agent:driftNewFindings", { defaultValue: "新增漏洞" })}
                  </dt>
                  <dd
                    className={cn(
                      "mt-1 font-mono text-xl font-semibold tabular-nums",
                      findingDrift.hasData && findingDrift.newFindings.length > 0
                        ? "text-severity-critical"
                        : "text-muted-foreground",
                    )}
                  >
                    {findingDrift.hasData ? `+${findingDrift.newFindings.length}` : "—"}
                  </dd>
                </div>

                <div className="py-3 sm:px-4" data-drift-metric="fixed_findings">
                  <dt className="text-[11px] text-muted-foreground">
                    {translate("agent:driftFixedFindings", { defaultValue: "已修复" })}
                  </dt>
                  <dd
                    className={cn(
                      "mt-1 font-mono text-xl font-semibold tabular-nums",
                      findingDrift.hasData && findingDrift.fixedFindings.length > 0
                        ? "text-success"
                        : "text-muted-foreground",
                    )}
                  >
                    {findingDrift.hasData ? `-${findingDrift.fixedFindings.length}` : "—"}
                  </dd>
                </div>

                <div className="py-3 sm:pl-4" data-drift-metric="regressed_findings">
                  <dt className="text-[11px] text-muted-foreground">
                    {translate("agent:driftRegressedFindings", { defaultValue: "回归漏洞" })}
                  </dt>
                  <dd
                    className={cn(
                      "mt-1 font-mono text-xl font-semibold tabular-nums",
                      findingDrift.hasData && findingDrift.regressedFindings.length > 0
                        ? "text-warning"
                        : "text-muted-foreground",
                    )}
                  >
                    {findingDrift.hasData ? findingDrift.regressedFindings.length : "—"}
                  </dd>
                </div>
              </dl>

              {!surfaceDrift.hasRouteData && !surfaceDrift.hasDefenseData && findingDrift.hasData && (
                <p className="text-[11px] text-muted-foreground">
                  {translate("agent:driftNoRouteData", {
                    defaultValue: "所选基线或当前任务缺少路由/防御快照，仅展示漏洞差异。",
                  })}
                </p>
              )}

              {/* Underline detail tabs */}
              <div
                role="tablist"
                aria-label={translate("agent:driftRoutesSectionTitle", {
                  defaultValue: "攻击面变化明细",
                })}
                className="flex flex-wrap items-center gap-4 border-b border-border/60"
              >
                {tabs.map((tab) => {
                  const selected = tab.key === activeTab;
                  return (
                    <button
                      key={tab.key}
                      type="button"
                      role="tab"
                      aria-selected={selected}
                      onClick={() => {
                        setActiveTab(tab.key);
                        setUserPickedTab(true);
                      }}
                      className={cn(
                        "-mb-px border-b-2 border-transparent px-1 py-2 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground",
                        selected && tab.activeBorder,
                      )}
                    >
                      <span>{tab.label}</span>
                      <span className="ml-1.5 font-mono tabular-nums text-muted-foreground">
                        {tab.count}
                      </span>
                    </button>
                  );
                })}
                {findingDrift.hasData && findingDrift.persistentCount > 0 && (
                  <span className="ml-auto font-mono text-[11px] tabular-nums text-muted-foreground">
                    {translate("agent:driftPersistentFindings", { defaultValue: "持续存在" })}{" "}
                    {findingDrift.persistentCount}
                  </span>
                )}
              </div>

              {/* Detail list */}
              <div role="tabpanel">
                {activeTab === "newRoutes" &&
                  (surfaceDrift.newExposedRoutes.length === 0 ? (
                    <p className="py-4 text-center text-xs text-muted-foreground">
                      {translate("agent:driftNoNewRoutes", {
                        defaultValue: "未检测到新增暴露入口。",
                      })}
                    </p>
                  ) : (
                    <ul className="divide-y divide-border/40 text-xs">
                      {surfaceDrift.newExposedRoutes.map((route) => {
                        const loc = formatLoc(route.file_path, route.line);
                        return (
                          <li
                            key={route.key}
                            className="flex flex-wrap items-baseline justify-between gap-2 py-2.5"
                          >
                            <div className="flex min-w-0 flex-wrap items-baseline gap-2">
                              <span className="font-mono font-semibold text-severity-high" aria-hidden="true">
                                +
                              </span>
                              <span className="font-mono font-semibold text-foreground">
                                {route.method}
                              </span>
                              <span className="break-all font-mono text-foreground">
                                {route.path}
                              </span>
                              {route.guard_status && (
                                <span
                                  className={cn(
                                    "font-mono text-[11px]",
                                    UNPROTECTED_GUARD_STATUSES.has(route.guard_status)
                                      ? "text-severity-critical"
                                      : "text-muted-foreground",
                                  )}
                                >
                                  {route.guard_status}
                                </span>
                              )}
                            </div>
                            {loc && (
                              <span className="break-all font-mono text-[11px] text-muted-foreground">
                                {loc}
                              </span>
                            )}
                          </li>
                        );
                      })}
                    </ul>
                  ))}

                {activeTab === "removedAuth" &&
                  (surfaceDrift.removedAuthProtections.length === 0 ? (
                    <p className="py-4 text-center text-xs text-muted-foreground">
                      {translate("agent:driftNoRemovedAuth", {
                        defaultValue: "未检测到被移除的权限保护或鉴权注解。",
                      })}
                    </p>
                  ) : (
                    <ul className="divide-y divide-border/40 text-xs">
                      {surfaceDrift.removedAuthProtections.map((prot) => {
                        const loc = formatLoc(prot.file_path, prot.line);
                        return (
                          <li
                            key={prot.key}
                            className="flex flex-wrap items-baseline justify-between gap-2 py-2.5"
                          >
                            <div className="flex min-w-0 flex-wrap items-center gap-2">
                              <ShieldAlert
                                className="size-3.5 shrink-0 text-severity-critical"
                                aria-hidden="true"
                              />
                              <span className="font-mono font-semibold text-severity-critical">
                                {prot.name}
                              </span>
                              {prot.scope && (
                                <span className="break-all font-mono text-foreground">
                                  {prot.scope}
                                </span>
                              )}
                            </div>
                            {loc && (
                              <span className="break-all font-mono text-[11px] text-muted-foreground">
                                {loc}
                              </span>
                            )}
                          </li>
                        );
                      })}
                    </ul>
                  ))}

                {(activeTab === "newFindings" ||
                  activeTab === "fixedFindings" ||
                  activeTab === "regressedFindings") && (() => {
                  const items =
                    activeTab === "newFindings"
                      ? findingDrift.newFindings
                      : activeTab === "fixedFindings"
                        ? findingDrift.fixedFindings
                        : findingDrift.regressedFindings;
                  const marker =
                    activeTab === "newFindings" ? "+" : activeTab === "fixedFindings" ? "-" : "!";
                  const markerClass =
                    activeTab === "newFindings"
                      ? "text-severity-critical"
                      : activeTab === "fixedFindings"
                        ? "text-success"
                        : "text-warning";

                  if (items.length === 0) {
                    return (
                      <p className="py-4 text-center text-xs text-muted-foreground">
                        {translate("agent:driftNoTabItems", {
                          defaultValue: "该分类下无变化项。",
                        })}
                      </p>
                    );
                  }

                  return (
                    <ul className="divide-y divide-border/40 text-xs">
                      {items.map((item) => {
                        const sev = (item.severity || "info").toLowerCase();
                        const loc = formatLoc(item.file_path, item.line_start);
                        return (
                          <li
                            key={`${activeTab}-${item.fingerprint}-${item.id}`}
                            className="flex flex-wrap items-baseline justify-between gap-2 py-2.5"
                          >
                            <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
                              <span
                                className={cn("font-mono font-semibold", markerClass)}
                                aria-hidden="true"
                              >
                                {marker}
                              </span>
                              <span
                                className={cn(
                                  "inline-flex items-center gap-1.5 font-mono text-[11px] font-semibold uppercase",
                                  SEVERITY_TEXT_CLASS[sev] ?? SEVERITY_TEXT_CLASS.info,
                                )}
                              >
                                <span
                                  aria-hidden="true"
                                  className={cn(
                                    "size-1.5 rounded-full",
                                    SEVERITY_DOT_CLASS[sev] ?? SEVERITY_DOT_CLASS.info,
                                  )}
                                />
                                {sev}
                              </span>
                              <span className="min-w-0 break-words font-medium text-foreground">
                                {item.title}
                              </span>
                              {item.cwe_id && (
                                <span className="font-mono text-[11px] text-muted-foreground">
                                  {item.cwe_id}
                                </span>
                              )}
                            </div>
                            {loc && (
                              <span className="break-all font-mono text-[11px] text-muted-foreground">
                                {loc}
                              </span>
                            )}
                          </li>
                        );
                      })}
                    </ul>
                  );
                })()}
              </div>
            </>
          )}
        </div>
      )}
    </section>
  );
}
