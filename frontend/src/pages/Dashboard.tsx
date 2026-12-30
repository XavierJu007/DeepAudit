/**
 * Dashboard Page (v26 First-Principles Redesign)
 * Visual Hierarchy:
 * 1. Top single focal strip: Active Risk Posture (active count, suppression reduction %,
 *    Security / Quality / Performance split, Reachable SCA when projects_with_sca > 0)
 * 2. Top Priority Findings Requiring Action (clean hairline rows -> /agent-audit/:taskId)
 * 3. Quiet secondary strip: Recent Tasks & quick actions (below the fold, no competing grids)
 */

import { uiLocale } from "@/i18n";
import { useTheme } from "next-themes";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";
import {
  ArrowUpRight,
  Bot,
  GitBranch,
  Shield,
  Zap,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { DotMatrixNumber } from "@/components/theme/DotMatrixDisplay";
import { NixieTubeNumber } from "@/components/theme/NixieTubeDisplay";
import { useAsync } from "@/shared/hooks/useAsync";
import { normalizeTheme, type ThemeName } from "@/shared/config/themes";
import { api } from "@/shared/config/database";
import { getAgentTasks, type AgentTask } from "@/shared/api/agentTasks";
import { getGovernanceOverview } from "@/shared/api/governance";
import { getRuleSets } from "@/shared/api/rules";
import { getPromptTemplates } from "@/shared/api/prompts";
import type { AuditTask, UnifiedTask } from "@/shared/types";
import { cn } from "@/shared/utils/utils";

const RUNNING_STATUSES = new Set([
  "running",
  "initializing",
  "planning",
  "indexing",
  "analyzing",
  "verifying",
  "reporting",
]);

async function loadGovernanceOverview() {
  try {
    return (await getGovernanceOverview()) ?? null;
  } catch {
    return null;
  }
}

async function loadTaskActivity() {
  const [tasks, agents] = await Promise.all([
    api.getAuditTasks().catch(() => []),
    getAgentTasks({ limit: 8 }).catch(() => []),
  ]);
  const unified: UnifiedTask[] = [
    ...(Array.isArray(tasks) ? tasks : []).map((task) => ({ kind: "audit" as const, task })),
    ...(Array.isArray(agents) ? agents : []).map((task) => ({ kind: "agent" as const, task })),
  ];
  return unified
    .sort((a, b) => Date.parse(b.task.created_at) - Date.parse(a.task.created_at))
    .slice(0, 6);
}

async function loadUsageSummary() {
  if (typeof api.getUsageSummary !== "function") return null;
  try {
    return (await api.getUsageSummary()) ?? null;
  } catch {
    return null;
  }
}

function formatCompactTokens(value?: number | null): string {
  if (value == null || !Number.isFinite(value)) return "—";
  if (value >= 1_000_000) return `${(value / 1_000_000).toFixed(2)}M`;
  if (value >= 1_000) return `${(value / 1_000).toFixed(1)}K`;
  return value.toLocaleString(uiLocale());
}

export default function Dashboard() {
  const { t: translate } = useTranslation();
  const { theme, forcedTheme } = useTheme();
  const activeTheme: ThemeName = normalizeTheme(forcedTheme ?? theme);

  const { data: governance, loading: loadingGovernance } = useAsync(loadGovernanceOverview);
  const { data: stats, loading: loadingStats } = useAsync(api.getProjectStats);
  const { data: recentTasks, loading: loadingActivity } = useAsync(loadTaskActivity);
  const { data: usageSummary } = useAsync(loadUsageSummary);
  const { data: ruleStats } = useAsync(async () => {
    try {
      const { items } = await getRuleSets();
      return {
        total: items.reduce((sum, item) => sum + item.rules_count, 0),
        enabled: items.reduce((sum, item) => sum + item.enabled_rules_count, 0),
      };
    } catch {
      return null;
    }
  });
  const { data: templateStats } = useAsync(async () => {
    try {
      const { items } = await getPromptTemplates();
      return { total: items.length, active: items.filter((item) => item.is_active).length };
    } catch {
      return null;
    }
  });

  const activeFindings = governance?.active_findings ?? null;
  const suppressedFindings = governance?.suppressed_findings ?? 0;
  const suppressionPct = governance?.suppression_reduction_pct ?? 0;
  const securityCount = governance?.by_domain?.security ?? 0;
  const qualityCount = governance?.by_domain?.quality ?? 0;
  const performanceCount = governance?.by_domain?.performance ?? 0;
  const totalDomainCount = securityCount + qualityCount + performanceCount;
  const sca = governance?.reachable_sca_summary;
  const showSca = (sca?.projects_with_sca ?? 0) > 0;
  const priorityFindings = (governance?.top_priority_findings ?? []).slice(0, 8);
  const totalProjects = governance?.total_projects ?? stats?.total_projects ?? 0;

  const criticalCount = governance?.by_severity?.critical ?? 0;
  const highCount = governance?.by_severity?.high ?? 0;
  const mediumCount = governance?.by_severity?.medium ?? 0;
  const lowCount = governance?.by_severity?.low ?? 0;

  const taskRows = Array.isArray(recentTasks) ? recentTasks : [];
  const runningTasksCount = taskRows.filter((u) => RUNNING_STATUSES.has(u.task.status)).length;
  const cacheHitDisplay =
    usageSummary && Number.isFinite(usageSummary.prompt_tokens) && usageSummary.prompt_tokens > 0
      ? `${((usageSummary.cached_tokens / usageSummary.prompt_tokens) * 100).toFixed(1)}%`
      : "—";

  const renderHeroCount = (value: number | null) => {
    const display = loadingGovernance && value == null ? "—" : String(value ?? 0);
    if (activeTheme === "nixie") {
      return display === "—" ? (
        <span className="inline-flex h-[56px] items-center font-mono text-5xl tabular-nums text-muted-foreground">
          —
        </span>
      ) : (
        <NixieTubeNumber value={display} size="md" />
      );
    }
    if (activeTheme === "arcade") {
      return (
        <div className="sl-dot-text-glow inline-flex items-center">
          <DotMatrixNumber value={display} dotSize={4} gap={1} tone="primary" />
        </div>
      );
    }
    if (activeTheme === "daylight") {
      return (
        <span className="font-display text-6xl font-medium leading-none tracking-[-0.03em] tabular-nums text-foreground">
          {display}
        </span>
      );
    }
    return (
      <span className="font-sans text-6xl font-semibold leading-none tracking-[-0.035em] tabular-nums text-foreground">
        {display}
      </span>
    );
  };

  const domainLabel = (domain: string) => {
    switch (domain) {
      case "quality":
        return translate("dashboard:domainQuality");
      case "performance":
        return translate("dashboard:domainPerformance");
      default:
        return translate("dashboard:domainSecurity");
    }
  };

  const tierLabel = (tier: string) => {
    switch (tier) {
      case "tier_a_live_verified":
        return translate("dashboard:tierLive");
      case "tier_a_poc":
      case "legacy_verified":
        return translate("dashboard:tierPoc");
      case "tier_b_script":
        return translate("dashboard:tierScript");
      case "tier_c_static":
        return translate("dashboard:tierStatic");
      default:
        return translate("dashboard:tierUnverified");
    }
  };

  const statusMeta = (status: string) => {
    switch (status) {
      case "completed":
        return { text: "text-success", dot: "bg-success", label: translate("common:complete") };
      case "partial":
        return { text: "text-amber-600 dark:text-amber-400", dot: "bg-amber-500", label: translate("common:partial") };
      case "failed":
        return { text: "text-destructive", dot: "bg-destructive", label: translate("common:failed") };
      case "cancelled":
        return { text: "text-muted-foreground", dot: "bg-muted-foreground/60", label: translate("common:cancelled") };
      default:
        return RUNNING_STATUSES.has(status)
          ? { text: "text-brand-secondary", dot: "bg-brand-secondary", label: translate("common:running") }
          : { text: "text-muted-foreground", dot: "bg-muted-foreground/60", label: translate("common:pending") };
    }
  };

  const themeEyebrow =
    activeTheme === "tactical"
      ? "OBSIDIAN // POSTURE"
      : activeTheme === "daylight"
        ? "01 // POSTURE"
        : activeTheme === "arcade"
          ? "1P // POSTURE"
          : "NIXIE // NX-18";

  return (
    <div className="min-h-screen bg-transparent px-6 py-8 lg:px-10 font-sans text-foreground">
      <div className="mx-auto max-w-5xl space-y-12">
        {/* 1. Single Focal Strip: Active Risk Posture */}
        <section
          aria-label={translate("dashboard:activeRiskPosture")}
          className="space-y-6 border-b border-border/60 pb-8"
        >
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="space-y-1">
              <p className="font-mono text-[11px] uppercase tracking-[0.14em] text-muted-foreground">
                {themeEyebrow}
              </p>
              <h1 className="text-sm font-medium text-muted-foreground">
                {translate("dashboard:activeRiskPosture")}
              </h1>
            </div>

            <Link to="/agent-audit">
              <Button size="sm" className="h-9 px-4 bg-primary text-primary-foreground hover:bg-primary/90 text-xs font-medium">
                <Bot className="w-3.5 h-3.5 mr-2" />
                {translate("common:agentAuditHeading")}
              </Button>
            </Link>
          </div>

          <div className="flex flex-col gap-8 md:flex-row md:items-end md:justify-between">
            {/* Big Focal Count */}
            <div className="space-y-2.5">
              <div className="flex items-baseline gap-3">
                {renderHeroCount(activeFindings)}
                <span className="text-xs font-medium text-muted-foreground">
                  {translate("dashboard:activeFindingsLabel")}
                </span>
              </div>
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs font-mono tabular-nums text-muted-foreground">
                <span>
                  {translate("dashboard:accessibleProjectsCount", { count: totalProjects })}
                </span>
                {(suppressedFindings > 0 || suppressionPct > 0) && (
                  <>
                    <span aria-hidden="true" className="text-border">·</span>
                    <span className="text-success">
                      {translate("dashboard:suppressionReduction", {
                        pct: suppressionPct.toFixed(1),
                        count: suppressedFindings,
                      })}
                    </span>
                  </>
                )}
              </div>
            </div>

            {/* Compact Security / Quality / Performance Split (+ Reachable SCA when present) */}
            <dl className="flex flex-wrap items-baseline gap-x-7 gap-y-4">
              <div className="space-y-0.5">
                <dt className="text-[11px] text-muted-foreground">{translate("dashboard:domainSecurity")}</dt>
                <dd className="font-mono text-2xl font-semibold leading-none tabular-nums text-severity-critical">
                  {loadingGovernance ? "—" : securityCount}
                </dd>
              </div>
              <div className="space-y-0.5">
                <dt className="text-[11px] text-muted-foreground">{translate("dashboard:domainQuality")}</dt>
                <dd className="font-mono text-2xl font-semibold leading-none tabular-nums text-brand-secondary">
                  {loadingGovernance ? "—" : qualityCount}
                </dd>
              </div>
              <div className="space-y-0.5">
                <dt className="text-[11px] text-muted-foreground">{translate("dashboard:domainPerformance")}</dt>
                <dd className="font-mono text-2xl font-semibold leading-none tabular-nums text-severity-medium">
                  {loadingGovernance ? "—" : performanceCount}
                </dd>
              </div>
              {showSca && sca && (
                <div className="space-y-0.5 border-l border-border/60 pl-7">
                  <dt className="text-[11px] text-muted-foreground">{translate("dashboard:reachableScaLabel")}</dt>
                  <dd className="font-mono text-2xl font-semibold leading-none tabular-nums text-foreground">
                    {sca.reachable_confirmed}
                    <span className="text-sm font-normal text-muted-foreground">/{sca.total_vulnerabilities}</span>
                  </dd>
                </div>
              )}
            </dl>
          </div>

          {/* Subtle hairline proportion bar + quiet severity summary */}
          <div className="space-y-2.5 pt-1">
            {totalDomainCount > 0 && (
              <div aria-hidden="true" className="flex h-1 w-full overflow-hidden bg-surface-sunken">
                {securityCount > 0 && (
                  <div
                    className="h-full bg-severity-critical/85"
                    style={{ width: `${(securityCount / totalDomainCount) * 100}%` }}
                  />
                )}
                {qualityCount > 0 && (
                  <div
                    className="h-full bg-brand-secondary/85"
                    style={{ width: `${(qualityCount / totalDomainCount) * 100}%` }}
                  />
                )}
                {performanceCount > 0 && (
                  <div
                    className="h-full bg-severity-medium/85"
                    style={{ width: `${(performanceCount / totalDomainCount) * 100}%` }}
                  />
                )}
              </div>
            )}

            <div className="flex flex-wrap items-center gap-x-5 gap-y-1 text-xs font-mono tabular-nums text-muted-foreground">
              <span className="inline-flex items-center gap-1.5">
                <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-severity-critical" />
                {translate("dashboard:severityCriticalShort")} {criticalCount}
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-severity-high" />
                {translate("dashboard:severityHighShort")} {highCount}
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-severity-medium" />
                {translate("dashboard:severityMediumShort")} {mediumCount}
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-severity-low" />
                {translate("dashboard:severityLowShort")} {lowCount}
              </span>
            </div>
          </div>
        </section>

        {/* 2. Top Priority Findings Requiring Action */}
        <section aria-label={translate("dashboard:priorityFindingsTitle")} className="space-y-4">
          <div className="flex items-baseline justify-between gap-3">
            <h2 className="text-sm font-semibold tracking-tight text-foreground">
              {translate("dashboard:priorityFindingsTitle")}
            </h2>
            <span className="font-mono text-xs tabular-nums text-muted-foreground">
              {translate("dashboard:priorityFindingsCount", { count: priorityFindings.length })}
            </span>
          </div>

          {priorityFindings.length > 0 ? (
            <ul className="divide-y divide-border/50 border-y border-border/60">
              {priorityFindings.map((item) => {
                const isCritical = item.severity === "critical";
                const location = item.file_path
                  ? `${item.file_path}${item.line_start ? `:${item.line_start}` : ""}`
                  : "";
                return (
                  <li key={item.id}>
                    <Link
                      to={`/agent-audit/${item.task_id}`}
                      className="flex items-center justify-between gap-4 py-3.5 transition-colors hover:bg-surface-hover/40 -mx-2 px-2 group"
                    >
                      <div className="flex items-start gap-3 min-w-0 flex-1">
                        <span
                          aria-hidden="true"
                          className={cn(
                            "mt-1.5 h-2 w-2 shrink-0 rounded-full",
                            isCritical ? "bg-severity-critical" : "bg-severity-high",
                          )}
                        />
                        <div className="min-w-0 flex-1 space-y-0.5">
                          <p className="text-sm font-medium text-foreground group-hover:text-primary transition-colors truncate">
                            {item.title}
                          </p>
                          <p className="text-xs text-muted-foreground font-mono truncate">
                            {item.project_name}
                            {location ? ` · ${location}` : ""}
                          </p>
                        </div>
                      </div>

                      <div className="flex items-center gap-4 shrink-0 text-xs font-mono">
                        <span className="hidden sm:inline text-muted-foreground">
                          {domainLabel(item.issue_domain)}
                        </span>
                        <span className="hidden md:inline text-muted-foreground/80">
                          {tierLabel(item.verification_tier)}
                        </span>
                        <span
                          className={cn(
                            "uppercase font-semibold",
                            isCritical ? "text-severity-critical" : "text-severity-high",
                          )}
                        >
                          {isCritical
                            ? translate("dashboard:severityCriticalShort")
                            : translate("dashboard:severityHighShort")}
                        </span>
                        <ArrowUpRight className="w-3.5 h-3.5 text-muted-foreground group-hover:text-foreground transition-colors" />
                      </div>
                    </Link>
                  </li>
                );
              })}
            </ul>
          ) : (
            <div className="border-y border-border/60 py-10 text-center space-y-1.5">
              <p className="text-sm font-medium text-foreground">
                {loadingGovernance ? translate("common:uiLoading") : translate("dashboard:noPriorityFindings")}
              </p>
              {!loadingGovernance && (
                <p className="text-xs text-muted-foreground">
                  {translate("dashboard:noPriorityFindingsHint")}
                </p>
              )}
            </div>
          )}
        </section>

        {/* 3. Quiet Secondary Strip (Recent Tasks & Quick Actions) */}
        <section className="grid grid-cols-1 gap-10 border-t border-border/50 pt-8 lg:grid-cols-[1fr_240px]">
          <div className="min-w-0 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
                {translate("dashboard:recentTasks")}
              </h2>
              <Link
                to="/audit-tasks"
                className="inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground transition-colors"
              >
                <span>{translate("dashboard:viewAll")}</span>
                <ArrowUpRight className="w-3 h-3" />
              </Link>
            </div>

            {taskRows.length > 0 ? (
              <ul className="divide-y divide-border/40">
                {taskRows.map((unified) => {
                  const isAgent = unified.kind === "agent";
                  const task = unified.task;
                  const taskLink = isAgent ? `/agent-audit/${task.id}` : `/tasks/${task.id}`;
                  const taskName = isAgent
                    ? (task as AgentTask).name || translate("common:unknownProject")
                    : (task as AuditTask).project?.name || translate("common:unknownProject");
                  const score = task.quality_score?.toFixed(1) || "0.0";
                  const st = statusMeta(task.status);
                  return (
                    <li key={`${unified.kind}-${task.id}`}>
                      <Link
                        to={taskLink}
                        className="flex items-center justify-between gap-3 py-2.5 text-sm transition-colors hover:bg-surface-hover/40 -mx-2 px-2 group"
                      >
                        <div className="flex items-center gap-2.5 min-w-0">
                          <span aria-hidden="true" className={cn("h-1.5 w-1.5 rounded-full shrink-0", st.dot)} />
                          <span className="truncate text-foreground/90 group-hover:text-foreground">
                            {taskName}
                          </span>
                          {isAgent && (
                            <span className="font-mono text-[11px] text-muted-foreground shrink-0">
                              Agent
                            </span>
                          )}
                        </div>
                        <div className="flex items-center gap-4 shrink-0 text-xs font-mono tabular-nums">
                          <span className="text-muted-foreground">{score}</span>
                          <span className={st.text}>{st.label}</span>
                        </div>
                      </Link>
                    </li>
                  );
                })}
              </ul>
            ) : (
              <p className="py-4 text-xs text-muted-foreground">
                {loadingActivity ? translate("common:uiLoading") : translate("dashboard:noTasksYet")}
              </p>
            )}
          </div>

          <aside className="space-y-6 lg:border-l lg:border-border/50 lg:pl-8">
            <div className="space-y-2.5">
              <h2 className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
                {translate("dashboard:quickActions")}
              </h2>
              <nav className="flex flex-col space-y-1 text-xs">
                <Link
                  to="/instant-analysis"
                  className="inline-flex items-center gap-2 py-1.5 text-muted-foreground hover:text-foreground transition-colors"
                >
                  <Zap className="w-3.5 h-3.5 shrink-0" />
                  <span>{translate("dashboard:instantCodeAnalysis")}</span>
                </Link>
                <Link
                  to="/projects"
                  className="inline-flex items-center gap-2 py-1.5 text-muted-foreground hover:text-foreground transition-colors"
                >
                  <GitBranch className="w-3.5 h-3.5 shrink-0" />
                  <span>{translate("dashboard:createProject")}</span>
                </Link>
                <Link
                  to="/audit-tasks"
                  className="inline-flex items-center gap-2 py-1.5 text-muted-foreground hover:text-foreground transition-colors"
                >
                  <Shield className="w-3.5 h-3.5 shrink-0" />
                  <span>{translate("dashboard:startAuditTask")}</span>
                </Link>
              </nav>
            </div>

            <div className="space-y-2 border-t border-border/40 pt-5 text-xs">
              <h2 className="text-xs font-medium uppercase tracking-wider text-muted-foreground mb-2.5">
                {translate("dashboard:secondaryOverview")}
              </h2>
              <div className="flex items-center justify-between gap-2 text-muted-foreground">
                <span>{translate("dashboard:runningTasks")}</span>
                <span className="font-mono tabular-nums text-foreground">
                  {loadingActivity ? "—" : runningTasksCount}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2 text-muted-foreground">
                <span>{translate("common:averageQualityScore")}</span>
                <span className="font-mono tabular-nums text-foreground">
                  {loadingStats ? "—" : (stats?.avg_quality_score ?? 0).toFixed(1)}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2 text-muted-foreground">
                <span>{translate("dashboard:totalTokens")}</span>
                <span className="font-mono tabular-nums text-foreground">
                  {formatCompactTokens(usageSummary?.total_tokens)}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2 text-muted-foreground">
                <span>{translate("dashboard:cacheHitRate")}</span>
                <span className="font-mono tabular-nums text-foreground">{cacheHitDisplay}</span>
              </div>
              {ruleStats && (
                <div className="flex items-center justify-between gap-2 text-muted-foreground">
                  <span>{translate("common:auditRules")}</span>
                  <span className="font-mono tabular-nums text-foreground">
                    {ruleStats.enabled}/{ruleStats.total}
                  </span>
                </div>
              )}
              {templateStats && (
                <div className="flex items-center justify-between gap-2 text-muted-foreground">
                  <span>{translate("common:promptTemplate")}</span>
                  <span className="font-mono tabular-nums text-foreground">
                    {templateStats.active}/{templateStats.total}
                  </span>
                </div>
              )}
            </div>
          </aside>
        </section>
      </div>
    </div>
  );
}
