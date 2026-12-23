/**
 * Dashboard Page
 * ShadowLens Security Overview
 */

import { uiLocale } from "@/i18n";
import { useTheme } from "next-themes";
import { useTranslation } from "react-i18next";
import { useAsync } from "@/shared/hooks/useAsync";
import { normalizeTheme, type ThemeName } from "@/shared/config/themes";
import { playThemeSfx } from "@/shared/audio/themeSfx";
import { DotMatrixNumber, DotMatrixBar } from "@/components/theme/DotMatrixDisplay";
import { NixieTubeClock, NixieTubeNumber } from "@/components/theme/NixieTubeDisplay";
import { TacticalRadarScope, type RadarBlip } from "@/components/theme/TacticalRadarScope";
import { ThemeIcon, PixelCoin, PixelTrophy } from "@/components/theme/PixelIcons";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import {
  LineChart, Line, PieChart, Pie, Cell,
  XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer
} from "recharts";
import {
  Activity, AlertTriangle, Clock, Code,
  FileText, GitBranch, Shield, TrendingUp, Zap,
  BarChart3, Target, ArrowUpRight, Calendar,
  MessageSquare, Bot, Cpu, Terminal, Coins, Gauge
} from "lucide-react";
import { api } from "@/shared/config/database";
import type { AuditTask, UnifiedTask } from "@/shared/types";
import { Link } from "react-router-dom";
import { getRuleSets } from "@/shared/api/rules";
import { getPromptTemplates } from "@/shared/api/prompts";
import { getAgentTasks, type AgentTask } from "@/shared/api/agentTasks";

const issueTypes: Record<string, { name: string; color: string }> = {
  security: { name: "dashboard:securityIssues", color: "hsl(var(--severity-critical))" },
  bug: { name: "dashboard:potentialBugs", color: "hsl(var(--severity-high))" },
  performance: { name: "dashboard:performanceIssues", color: "hsl(var(--chart-3))" },
  style: { name: "common:codeStyle", color: "hsl(var(--chart-2))" },
  maintainability: { name: "common:maintainability", color: "hsl(var(--chart-4))" },
};

const DEFAULT_ISSUE_TYPE_COLOR = "hsl(var(--severity-info))";

const tooltipClassName = "bg-popover text-popover-foreground border border-border rounded-md px-3 py-2 shadow-md text-xs";

const cardClassName = "sl-panel p-5 text-card-foreground";

const RUNNING_STATUSES = new Set([
  "running",
  "initializing",
  "planning",
  "indexing",
  "analyzing",
  "verifying",
  "reporting",
]);

function buildRadarBlips(activeProjects: number, runningTasks: number, openIssues: number): RadarBlip[] {
  const blips: RadarBlip[] = [];
  const projectDots = Math.min(Math.max(0, activeProjects), 4);
  for (let i = 0; i < projectDots; i++) {
    blips.push({
      label: `Active project ${i + 1}`,
      angle: (35 + i * 88) % 360,
      radius: 0.72 + (i % 2) * 0.08,
      severity: "normal",
    });
  }
  const runningDots = Math.min(Math.max(0, runningTasks), 4);
  for (let i = 0; i < runningDots; i++) {
    blips.push({
      label: `Running task ${i + 1}`,
      angle: (15 + i * 92) % 360,
      radius: 0.48 + (i % 2) * 0.1,
      severity: "warn",
    });
  }
  const issueDots = Math.min(Math.max(0, openIssues), 4);
  for (let i = 0; i < issueDots; i++) {
    blips.push({
      label: `Open signal ${i + 1}`,
      angle: (68 + i * 84) % 360,
      radius: 0.28 + (i % 2) * 0.14,
      severity: "critical",
    });
  }
  return blips;
}

const badgeBase = "rounded-md px-2 py-0.5 text-xs font-sans font-medium normal-case tracking-normal";

const statusBadgeStyles = {
  success: `${badgeBase} border-success/30 bg-success/10 text-success`,
  info: `${badgeBase} border-brand-secondary/30 bg-brand-secondary/10 text-brand-secondary`,
  danger: `${badgeBase} border-destructive/30 bg-destructive/10 text-destructive`,
  primary: `${badgeBase} border-primary/30 bg-primary/10 text-primary`,
  muted: `${badgeBase} border-border bg-surface-sunken text-muted-foreground`,
} as const;

interface IssueSlice {
  name: string;
  value: number;
  color: string;
  percentage: number;
}

interface ChartTooltipProps<T> {
  active?: boolean;
  payload?: ReadonlyArray<{ payload?: T }>;
}

function IssueDistributionEntry({ name, value, color, percentage }: IssueSlice) {
  return (
    <>
      <span aria-hidden="true" className="h-2.5 w-2.5 shrink-0 rounded-full" style={{ backgroundColor: color }} />
      <span className="min-w-0 flex-1 break-words text-foreground">{name}</span>
      <span className="shrink-0 font-mono tabular-nums text-muted-foreground">{value.toLocaleString(uiLocale())} ({percentage}%)</span>
    </>
  );
}

function IssueDistributionTooltip({ active, payload }: ChartTooltipProps<IssueSlice>) {
  const slice = payload?.[0]?.payload;
  if (!active || !slice) return null;
  return (
    <div role="tooltip" className={`${tooltipClassName} flex items-center gap-2`}>
      <IssueDistributionEntry {...slice} />
    </div>
  );
}

function QualityTrendTooltip({ active, payload }: ChartTooltipProps<{ date: string; score: number }>) {
  const { t: translate } = useTranslation();
  const point = payload?.[0]?.payload;
  if (!active || !point) return null;
  return (
    <div role="tooltip" className={`${tooltipClassName} space-y-1`}>
      <time dateTime={point.date} className="block font-mono tabular-nums text-muted-foreground">
        {new Date(point.date).toLocaleString(uiLocale())}
      </time>
      <p className="text-popover-foreground">
        {translate("dashboard:qualityScore")}{" "}
        <span className="font-mono font-semibold tabular-nums text-foreground">{point.score.toFixed(1)}</span>
      </p>
    </div>
  );
}

async function loadTaskActivity() {
  const [tasks, agents] = await Promise.all([
    api.getAuditTasks().catch(() => []),
    getAgentTasks({ limit: 10 }).catch(() => []),
  ]);
  const unified: UnifiedTask[] = [
    ...(Array.isArray(tasks) ? tasks : []).map(task => ({ kind: "audit" as const, task })),
    ...(Array.isArray(agents) ? agents : []).map(task => ({ kind: "agent" as const, task })),
  ];
  const qualityTrendData = unified.flatMap(({ task }) =>
    task.completed_at && task.quality_score > 0 ? [{ date: task.completed_at, score: task.quality_score }] : []
  ).sort((a, b) => Date.parse(a.date) - Date.parse(b.date)).slice(-6);
  const recentTasks = unified.sort((a, b) => Date.parse(b.task.created_at) - Date.parse(a.task.created_at)).slice(0, 10);
  return { recentTasks, qualityTrendData };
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

function formatDurationMs(value?: number | null): string {
  if (value == null || !Number.isFinite(value) || value <= 0) return "—";
  if (value >= 1000) return `${(value / 1000).toFixed(1)}s`;
  return `${Math.round(value)}ms`;
}

export default function Dashboard() {
  const { t: translate } = useTranslation();
  const { theme, forcedTheme } = useTheme();
  const rawTheme = forcedTheme ?? theme;
  const activeTheme: ThemeName = normalizeTheme(rawTheme);
  const isArcadeTheme = activeTheme === "arcade";
  const isObsidianTheme = activeTheme === "tactical";
  const isEditorialTheme = activeTheme === "daylight";
  const headingClass = isEditorialTheme
    ? "font-display text-[15px] font-medium tracking-[-0.015em] text-foreground"
    : isArcadeTheme
      ? "font-display text-xs uppercase tracking-[0.06em] text-foreground"
      : "text-sm font-semibold tracking-tight text-foreground";
  const renderKpiMetric = (
    value: number | string,
    dotTone: "primary" | "success" | "warning" | "secondary"
  ) => {
    if (activeTheme === "nixie") {
      const text = String(value);
      if (text === "—" || text.length === 0) {
        return (
          <span className="inline-flex h-[44px] items-center font-mono text-2xl tabular-nums text-muted-foreground">
            —
          </span>
        );
      }
      return <NixieTubeNumber value={text} size="sm" />;
    }
    if (isObsidianTheme) {
      return (
        <span className="font-sans text-[30px] font-semibold leading-none tracking-[-0.03em] tabular-nums text-foreground">
          {value}
        </span>
      );
    }
    if (isEditorialTheme) {
      return (
        <span className="font-display text-[32px] font-medium leading-none tracking-[-0.025em] tabular-nums text-foreground">
          {value}
        </span>
      );
    }
    return (
      <DotMatrixNumber
        value={value}
        dotSize={3}
        gap={1}
        tone={dotTone}
      />
    );
  };
  const { data: stats, loading: loadingStats } = useAsync(api.getProjectStats);
  const { data: projects, loading: loadingProjects } = useAsync(api.getProjects);
  const { data: activity, loading: loadingActivity } = useAsync(loadTaskActivity);
  const { data: distribution, loading: loadingDistribution } = useAsync(api.getTaskStats);
  const { data: usageSummary } = useAsync(loadUsageSummary);
  const { data: ruleStats, loading: loadingRules } = useAsync(async () => {
    const { items } = await getRuleSets();
    return {
      total: items.reduce((sum, item) => sum + item.rules_count, 0),
      enabled: items.reduce((sum, item) => sum + item.enabled_rules_count, 0),
    };
  });
  const { data: templateStats, loading: loadingTemplates } = useAsync(async () => {
    const { items } = await getPromptTemplates();
    return { total: items.length, active: items.filter(item => item.is_active).length };
  });
  const recentProjects = Array.isArray(projects) ? projects.slice(0, 6) : [];
  const recentTasks = activity?.recentTasks ?? [];
  const dateCounts = new Map<string, number>();
  const qualityTrendData = (activity?.qualityTrendData ?? []).map(point => {
    const day = new Date(point.date).toLocaleDateString(uiLocale(), { month: "short", day: "numeric" });
    const occurrence = (dateCounts.get(day) ?? 0) + 1;
    dateCounts.set(day, occurrence);
    return { ...point, axisLabel: occurrence === 1 ? day : `${day} #${occurrence}` };
  });
  const issueCounts = Object.entries(distribution?.issues_by_type ?? {}).filter(([, value]) => value > 0);
  const totalIssues = issueCounts.reduce((sum, [, value]) => sum + value, 0);
  const issueTypeData = issueCounts.map(([type, value]) => ({
    type,
    name: translate(issueTypes[type]?.name ?? type, { defaultValue: type }),
    color: issueTypes[type]?.color ?? DEFAULT_ISSUE_TYPE_COLOR,
    value,
    percentage: Math.round(value * 100 / totalIssues),
  }));
  const pendingStat = loadingStats ? "—" : 0;
  const activeProjectsCount = stats?.active_projects ?? 0;
  const runningTasksCount = recentTasks.filter(u => RUNNING_STATUSES.has(u.task.status)).length;
  const openIssuesCount = stats ? stats.total_issues - stats.resolved_issues : null;
  const qualityScoreValue = stats?.avg_quality_score ?? 0;
  const qualityScoreDisplay = stats?.avg_quality_score?.toFixed(1) ?? (loadingStats ? "—" : "0.0");
  const radarBlips = activeTheme === "tactical"
    ? buildRadarBlips(activeProjectsCount, runningTasksCount, openIssuesCount ?? 0)
    : [];
  const activeRulesValue = loadingRules ? "—" : (ruleStats?.enabled ?? 0);
  const activeTemplatesValue = loadingTemplates ? "—" : (templateStats?.active ?? 0);
  const totalTokensDisplay = formatCompactTokens(usageSummary?.total_tokens);
  const cacheHitDisplay =
    usageSummary && Number.isFinite(usageSummary.prompt_tokens) && usageSummary.prompt_tokens > 0
      ? `${((usageSummary.cached_tokens / usageSummary.prompt_tokens) * 100).toFixed(1)}%`
      : "—";
  const estimatedCostDisplay =
    usageSummary?.estimated_cost_usd != null && Number.isFinite(usageSummary.estimated_cost_usd)
      ? `$${usageSummary.estimated_cost_usd.toFixed(4)}`
      : "—";
  const avgDurationDisplay = formatDurationMs(usageSummary?.avg_duration_ms);

  const getStatusBadge = (status: string) => {
    switch (status) {
      case 'completed':
        return <Badge variant="outline" className={statusBadgeStyles.success}>{translate("common:complete")}</Badge>;
      case 'running':
      case 'initializing':
      case 'planning':
      case 'indexing':
      case 'analyzing':
      case 'verifying':
      case 'reporting':
        return <Badge variant="outline" className={statusBadgeStyles.info}>{translate("common:running")}</Badge>;
      case 'failed':
        return <Badge variant="outline" className={statusBadgeStyles.danger}>{translate("common:failed")}</Badge>;
      case 'cancelled':
        return <Badge variant="outline" className={statusBadgeStyles.muted}>{translate("common:cancelled")}</Badge>;
      case 'paused':
        return <Badge variant="outline" className={statusBadgeStyles.muted}>{translate("common:paused")}</Badge>;
      default:
        return <Badge variant="outline" className={statusBadgeStyles.muted}>{translate("common:pending")}</Badge>;
    }
  };

  return (
    <div className="relative space-y-6 p-6 bg-transparent min-h-screen font-sans text-foreground">
      {/* Theme Signature Command Strip (real live metrics only) */}
      {activeTheme === "tactical" && (
        <section
          aria-label={translate("common:tacticalRadarOnline", { defaultValue: "OBSIDIAN // READY" })}
          className="sl-panel flex flex-wrap items-center justify-between gap-4 px-5 py-3.5 text-card-foreground"
        >
          <div className="flex min-w-0 items-center gap-3.5">
            <TacticalRadarScope size={48} compact blips={radarBlips} className="shrink-0" />
            <div className="min-w-0 space-y-1.5">
              <div className="flex flex-wrap items-center gap-2 text-xs font-medium text-foreground">
                <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-primary shadow-[0_0_8px_hsl(var(--primary)/0.75)]" />
                <span className="tracking-[-0.01em]">
                  {translate("common:tacticalSweepActive", { defaultValue: "PRECISION ENGINE ACTIVE" })}
                </span>
                <span aria-hidden="true" className="text-border-strong">·</span>
                <span className="font-mono text-[11px] text-muted-foreground">
                  {translate("common:tacticalRadarOnline", { defaultValue: "OBSIDIAN // READY" })}
                </span>
              </div>
              <div className="flex flex-wrap items-center gap-2.5">
                <span className="text-[11px] text-muted-foreground">
                  {translate("common:averageQualityScore")}
                </span>
                <div
                  role="progressbar"
                  aria-valuenow={Math.round(Math.max(0, Math.min(100, qualityScoreValue)))}
                  aria-valuemin={0}
                  aria-valuemax={100}
                  aria-label={translate("common:averageQualityScore")}
                  className="h-1.5 w-32 overflow-hidden rounded-full bg-surface-sunken ring-1 ring-inset ring-border"
                >
                  <div
                    className="h-full rounded-full bg-primary transition-[width] duration-300"
                    style={{ width: `${Math.max(0, Math.min(100, qualityScoreValue))}%` }}
                  />
                </div>
                <span className="font-mono text-xs font-medium tabular-nums text-foreground">
                  {qualityScoreDisplay}
                </span>
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-5 sm:divide-x sm:divide-border/80">
            <div className="flex items-center gap-5">
              <div className="space-y-0.5">
                <p className="text-[11px] text-muted-foreground">
                  {translate("common:tacticalTargetsLabel", { defaultValue: "Active projects" })}
                </p>
                <p className="font-sans text-lg font-semibold leading-none tracking-[-0.02em] tabular-nums text-foreground">
                  {stats?.active_projects ?? pendingStat}
                </p>
              </div>
              <div className="space-y-0.5">
                <p className="text-[11px] text-muted-foreground">
                  {translate("dashboard:runningTasks")}
                </p>
                <p className="font-sans text-lg font-semibold leading-none tracking-[-0.02em] tabular-nums text-primary">
                  {loadingActivity ? "—" : runningTasksCount}
                </p>
              </div>
              <div className="space-y-0.5">
                <p className="text-[11px] text-muted-foreground">
                  {translate("common:tacticalSignalsLabel", { defaultValue: "Open issues" })}
                </p>
                <p className="font-sans text-lg font-semibold leading-none tracking-[-0.02em] tabular-nums text-foreground">
                  {openIssuesCount ?? pendingStat}
                </p>
              </div>
              <div className="space-y-0.5">
                <p className="text-[11px] text-muted-foreground">
                  {translate("dashboard:cacheHitRate")}
                </p>
                <p className="font-sans text-lg font-semibold leading-none tracking-[-0.02em] tabular-nums text-brand-secondary">
                  {cacheHitDisplay}
                </p>
              </div>
            </div>
            <div className="hidden md:flex items-center gap-2 pl-5 text-[11px] text-muted-foreground">
              <kbd className="rounded border border-border bg-surface-raised px-1.5 py-0.5 font-mono text-[10px] font-medium text-foreground shadow-[inset_0_-1px_0_rgb(0_0_0_/_0.35)]">
                ⌘K
              </kbd>
              <span>{activeRulesValue}</span>
              <span aria-hidden="true" className="text-border-strong">/</span>
              <span>{activeTemplatesValue}</span>
            </div>
          </div>
        </section>
      )}

      {activeTheme === "arcade" && (
        <section
          aria-label={translate("common:arcadeCabinetBadge", { defaultValue: "1P · ARCADE MODE" })}
          className="sl-panel flex flex-wrap items-center justify-between gap-4 border-2 border-border bg-card px-5 py-3.5 text-card-foreground"
        >
          <div className="flex min-w-0 items-center gap-3">
            <div className="flex shrink-0 items-center gap-1.5 text-primary">
              <PixelCoin className="h-5 w-5" />
              <PixelTrophy className="h-5 w-5 text-brand-secondary" />
            </div>
            <div className="min-w-0">
              <p className="font-display text-xs uppercase tracking-[0.14em] text-primary">
                {translate("common:arcadeCabinetBadge", { defaultValue: "1P · ARCADE MODE" })}
              </p>
              <p className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-0.5 font-mono text-[11px] text-muted-foreground tabular-nums">
                <span>{translate("common:activeProjects")}: {stats?.active_projects ?? pendingStat}</span>
                <span>{translate("common:auditRules")}: {activeRulesValue}</span>
                <span>{translate("common:promptTemplate")}: {activeTemplatesValue}</span>
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-5">
            <div className="space-y-1">
              <p className="font-display text-[10px] uppercase tracking-[0.16em] text-muted-foreground">
                {translate("common:arcadeScoreLabel", { defaultValue: "HI-SCORE" })}
              </p>
              <div className="sl-dot-text-glow">
                <DotMatrixNumber
                  value={qualityScoreDisplay}
                  mode="matrix"
                  dotSize={2}
                  gap={1}
                  tone="primary"
                />
              </div>
            </div>
            <div className="space-y-1.5">
              <p className="font-display text-[10px] uppercase tracking-[0.16em] text-brand-secondary">
                {translate("common:arcadeShieldLabel", { defaultValue: "SHIELD HP" })}
              </p>
              <DotMatrixBar
                value={qualityScoreValue}
                max={100}
                segments={12}
                tone="secondary"
                label={translate("common:arcadeShieldLabel", { defaultValue: "SHIELD HP" })}
                className="w-32"
              />
            </div>
            <div className="hidden sm:block space-y-1.5">
              <p className="font-display text-[10px] uppercase tracking-[0.16em] text-primary">
                EXP
              </p>
              <DotMatrixBar
                value={stats && stats.total_tasks > 0 ? (stats.completed_tasks / stats.total_tasks) * 100 : 0}
                max={100}
                segments={8}
                tone="primary"
                label="EXP"
                className="w-24"
              />
            </div>
            <Link
              to="/"
              data-sfx="none"
              onClick={() => playThemeSfx("arcade", "coin")}
              className="inline-flex shrink-0 items-center gap-1.5 border-2 border-primary bg-primary px-3.5 py-2 font-display text-xs uppercase tracking-wider text-primary-foreground shadow-[0_3px_0_hsl(var(--border-strong,var(--border)))] transition-transform active:translate-y-0.5"
            >
              <PixelCoin className="h-3.5 w-3.5" />
              <span className="sl-arcade-blink">{translate("common:arcadePressStart", { defaultValue: "PRESS START" })}</span>
            </Link>
          </div>
        </section>
      )}

      {activeTheme === "nixie" && (
        <section
          data-sl-track
          aria-label={translate("common:nixieLabTitle", { defaultValue: "NIXIE LAB // NX-18" })}
          className="sl-panel sl-nixie-instrument flex flex-wrap items-center justify-between gap-4 px-5 py-3.5 text-card-foreground"
        >
          <span className="sl-hover-fx" aria-hidden="true" />
          <div className="flex min-w-0 flex-wrap items-center gap-4">
            <div className="flex shrink-0 flex-col gap-1">
              <span className="inline-flex items-center gap-2 font-mono text-[10px] font-semibold uppercase tracking-[0.18em] text-[hsl(var(--nixie-hot))]">
                <span
                  aria-hidden="true"
                  className="h-1.5 w-1.5 rounded-full"
                  style={{
                    backgroundColor: "hsl(var(--nixie-glow))",
                    boxShadow: "0 0 8px hsl(var(--nixie-glow) / 0.85)",
                  }}
                />
                <span>{translate("common:nixieLabTitle", { defaultValue: "NIXIE LAB // NX-18" })}</span>
              </span>
              <span className="font-mono text-[9px] uppercase tracking-[0.16em] text-[hsl(var(--nixie-brass))]">
                {translate("common:nixiePostureLabel", { defaultValue: "SL-IN18 // REV 04" })}
              </span>
            </div>

            <div className="rounded-md border border-[hsl(var(--nixie-brass)/0.34)] bg-surface-sunken/90 px-2.5 py-1.5 shadow-[inset_0_2px_10px_rgb(0_0_0_/_0.65)]">
              <NixieTubeClock size="md" showSeconds className="shrink-0" />
            </div>

            <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-muted-foreground tabular-nums">
              <span className="inline-flex items-center gap-1.5 rounded-full border border-[hsl(var(--nixie-brass)/0.28)] bg-surface-sunken/80 px-2.5 py-0.5">
                <span aria-hidden="true" className="h-1 w-1 rounded-full bg-success" />
                <span>{translate("common:activeProjects")}: {stats?.active_projects ?? pendingStat}</span>
              </span>
              <span className="inline-flex items-center gap-1.5 rounded-full border border-[hsl(var(--nixie-brass)/0.28)] bg-surface-sunken/80 px-2.5 py-0.5">
                <span aria-hidden="true" className="h-1 w-1 rounded-full bg-[hsl(var(--nixie-brass))]" />
                <span>{translate("dashboard:runningTasks")}: {loadingActivity ? "—" : runningTasksCount}</span>
              </span>
              <span className="inline-flex items-center gap-1.5 rounded-full border border-[hsl(var(--nixie-brass)/0.28)] bg-surface-sunken/80 px-2.5 py-0.5">
                <span aria-hidden="true" className="h-1 w-1 rounded-full bg-primary" />
                <span>{translate("common:auditRules")}: {activeRulesValue}</span>
              </span>
              <span className="inline-flex items-center gap-1.5 rounded-full border border-[hsl(var(--nixie-brass)/0.28)] bg-surface-sunken/80 px-2.5 py-0.5">
                <span aria-hidden="true" className="h-1 w-1 rounded-full bg-severity-medium" />
                <span>{translate("common:promptTemplate")}: {activeTemplatesValue}</span>
              </span>
            </div>
          </div>

          <div className="flex shrink-0 items-center gap-3">
            <span className="font-mono text-[11px] uppercase tracking-wider text-muted-foreground whitespace-nowrap">
              {translate("common:averageQualityScore")}
            </span>
            <DotMatrixBar
              value={qualityScoreValue}
              max={100}
              segments={14}
              tone="primary"
              label={translate("common:averageQualityScore")}
              className="w-28 shrink-0"
            />
            <span className="font-mono text-xs font-semibold tabular-nums text-[hsl(var(--nixie-hot))] whitespace-nowrap">
              {qualityScoreDisplay}
            </span>
          </div>
        </section>
      )}

      {activeTheme === "daylight" && (
        <section
          aria-label={translate("common:daylightEditorialIndex", { defaultValue: "01 // OVERVIEW" })}
          className="sl-panel flex flex-wrap items-center justify-between gap-4 border border-border bg-card px-5 py-3.5 text-card-foreground"
        >
          <div className="flex min-w-0 flex-wrap items-center gap-3">
            <span className="inline-flex items-center gap-2 font-display text-base font-medium tracking-[-0.02em] text-foreground">
              <span aria-hidden="true" className="h-2 w-2 rounded-full bg-primary" />
              <span>{translate("common:daylightEditorialIndex", { defaultValue: "01 // OVERVIEW" })}</span>
            </span>
            <span aria-hidden="true" className="hidden sm:inline h-3.5 w-px bg-border" />
            <div className="flex flex-wrap items-center gap-4 text-xs text-muted-foreground tabular-nums">
              <span>{translate("common:activeProjects")} <strong className="font-mono font-semibold text-foreground">{stats?.active_projects ?? pendingStat}</strong></span>
              <span>{translate("dashboard:runningTasks")} <strong className="font-mono font-semibold text-foreground">{loadingActivity ? "—" : runningTasksCount}</strong></span>
              <span>{translate("common:auditRules")} <strong className="font-mono font-semibold text-foreground">{activeRulesValue}</strong></span>
              <span>{translate("common:promptTemplate")} <strong className="font-mono font-semibold text-foreground">{activeTemplatesValue}</strong></span>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <span className="text-[11px] font-medium text-muted-foreground">
              {translate("common:daylightDraftingBrief", { defaultValue: "Precision index" })}
            </span>
            <DotMatrixBar
              value={qualityScoreValue}
              max={100}
              segments={10}
              tone="primary"
              label={translate("common:averageQualityScore")}
              className="w-auto shrink-0"
            />
            <span className="font-display text-base font-medium tabular-nums text-foreground">
              {qualityScoreDisplay}
            </span>
          </div>
        </section>
      )}

      {/* Stats Cards */}
      <div aria-busy={loadingStats} className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {/* Total Projects */}
        <div data-sl-track className={cardClassName}>
          <span className="sl-hover-fx" aria-hidden="true" />
          <div className="flex items-start justify-between gap-4">
            <div className="min-w-0">
              <p className="text-xs font-medium text-muted-foreground">{translate("dashboard:totalProjects")}</p>
              <div className={`mt-2 text-3xl font-semibold tracking-tight text-foreground font-mono tabular-nums leading-none ${isArcadeTheme ? "sl-dot-text-glow" : ""}`}>
                {renderKpiMetric(stats?.total_projects ?? pendingStat, "primary")}
              </div>
              <p className="mt-2 text-xs text-success flex items-center gap-1.5">
                <span className="h-1.5 w-1.5 rounded-full bg-success shrink-0" />
                <span>{translate("common:active")}</span>
                <span className="font-mono tabular-nums">{stats?.active_projects ?? pendingStat}</span>
              </p>
            </div>
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-md border border-border bg-surface-sunken text-primary">
              <ThemeIcon name="code" fallback={<Code className="w-5 h-5" />} className="w-5 h-5" />
            </div>
          </div>
        </div>

        {/* Audit Tasks */}
        <div data-sl-track className={cardClassName}>
          <span className="sl-hover-fx" aria-hidden="true" />
          <div className="flex items-start justify-between gap-4">
            <div className="min-w-0">
              <p className="text-xs font-medium text-muted-foreground">{translate("common:auditTasks")}</p>
              <div className={`mt-2 text-3xl font-semibold tracking-tight text-foreground font-mono tabular-nums leading-none ${isArcadeTheme ? "sl-dot-text-glow" : ""}`}>
                {renderKpiMetric(stats?.total_tasks ?? pendingStat, "success")}
              </div>
              <p className="mt-2 text-xs text-success flex items-center gap-1.5">
                <span className="h-1.5 w-1.5 rounded-full bg-success shrink-0" />
                <span>{translate("dashboard:completed")}</span>
                <span className="font-mono tabular-nums">{stats?.completed_tasks ?? pendingStat}</span>
              </p>
            </div>
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-md border border-border bg-surface-sunken text-success">
              <ThemeIcon name="activity" fallback={<Activity className="w-5 h-5" />} className="w-5 h-5" />
            </div>
          </div>
        </div>

        {/* Issues Found */}
        <div data-sl-track className={cardClassName}>
          <span className="sl-hover-fx" aria-hidden="true" />
          <div className="flex items-start justify-between gap-4">
            <div className="min-w-0">
              <p className="text-xs font-medium text-muted-foreground">{translate("common:issuesFound")}</p>
              <div className={`mt-2 text-3xl font-semibold tracking-tight text-foreground font-mono tabular-nums leading-none ${isArcadeTheme ? "sl-dot-text-glow" : ""}`}>
                {renderKpiMetric(stats?.total_issues ?? pendingStat, "warning")}
              </div>
              <p className="mt-2 text-xs text-severity-medium flex items-center gap-1.5">
                <span className="h-1.5 w-1.5 rounded-full bg-severity-medium shrink-0" />
                <span>{translate("dashboard:resolved")}</span>
                <span className="font-mono tabular-nums">{stats?.resolved_issues ?? pendingStat}</span>
              </p>
            </div>
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-md border border-border bg-surface-sunken text-severity-medium">
              <ThemeIcon name="alert" fallback={<AlertTriangle className="w-5 h-5" />} className="w-5 h-5" />
            </div>
          </div>
        </div>

        {/* Quality Score */}
        <div data-sl-track className={cardClassName}>
          <span className="sl-hover-fx" aria-hidden="true" />
          <div className="flex items-start justify-between gap-4">
            <div className="min-w-0 flex-1">
              <p className="text-xs font-medium text-muted-foreground">{translate("common:averageQualityScore")}</p>
              <div className={`mt-2 text-3xl font-semibold tracking-tight text-foreground font-mono tabular-nums leading-none ${isArcadeTheme ? "sl-dot-text-glow" : ""}`}>
                {renderKpiMetric(qualityScoreDisplay, "secondary")}
              </div>
              {isObsidianTheme ? (
                <div
                  role="progressbar"
                  aria-valuenow={Math.round(Math.max(0, Math.min(100, qualityScoreValue)))}
                  aria-valuemin={0}
                  aria-valuemax={100}
                  aria-label={translate("common:averageQualityScore")}
                  className="mt-3 h-1 w-full max-w-[160px] overflow-hidden rounded-full bg-surface-sunken ring-1 ring-inset ring-border"
                >
                  <div
                    className="h-full rounded-full bg-primary transition-[width] duration-300"
                    style={{ width: `${Math.max(0, Math.min(100, qualityScoreValue))}%` }}
                  />
                </div>
              ) : (
                <DotMatrixBar
                  value={qualityScoreValue}
                  max={100}
                  segments={10}
                  tone="secondary"
                  label={translate("common:averageQualityScore")}
                  className="mt-2.5 max-w-[160px]"
                />
              )}
              {stats?.avg_quality_score ? (
                <p className="mt-2 text-xs text-success flex items-center gap-1.5">
                  <TrendingUp className="w-3.5 h-3.5 shrink-0" />
                  <span>{translate("dashboard:continuousImprovement")}</span>
                </p>
              ) : (
                <p className="mt-2 text-xs text-muted-foreground">{translate(loadingStats ? "common:uiLoading" : "dashboard:noDataYet")}</p>
              )}
            </div>
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-md border border-border bg-surface-sunken text-brand-secondary">
              <ThemeIcon name="target" fallback={<Target className="w-5 h-5" />} className="w-5 h-5" />
            </div>
          </div>
        </div>
      </div>

      {/* Observability Strip */}
      <section
        aria-label={translate("dashboard:usageTelemetry")}
        className="sl-panel px-5 py-3.5 text-card-foreground"
      >
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 lg:gap-0 lg:divide-x lg:divide-border/70">
          <div className="flex items-center gap-3 min-w-0 lg:pr-5">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-md border border-border bg-surface-sunken text-primary">
              <Coins className="w-4 h-4" />
            </div>
            <div className="min-w-0">
              <p className="text-[11px] font-medium text-muted-foreground truncate">
                {translate("dashboard:totalTokens")}
              </p>
              <p className="font-mono text-base font-semibold tabular-nums text-foreground">
                {totalTokensDisplay}
              </p>
            </div>
          </div>
          <div className="flex items-center gap-3 min-w-0 lg:px-5">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-md border border-border bg-surface-sunken text-success">
              <Gauge className="w-4 h-4" />
            </div>
            <div className="min-w-0">
              <p className="text-[11px] font-medium text-muted-foreground truncate">
                {translate("dashboard:cacheHitRate")}
              </p>
              <p className="font-mono text-base font-semibold tabular-nums text-foreground">
                {cacheHitDisplay}
              </p>
            </div>
          </div>
          <div className="flex items-center gap-3 min-w-0 lg:px-5">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-md border border-border bg-surface-sunken text-brand-secondary">
              <Zap className="w-4 h-4" />
            </div>
            <div className="min-w-0">
              <p className="text-[11px] font-medium text-muted-foreground truncate">
                {translate("dashboard:estimatedCost")}
              </p>
              <p className="font-mono text-base font-semibold tabular-nums text-foreground">
                {estimatedCostDisplay}
              </p>
            </div>
          </div>
          <div className="flex items-center gap-3 min-w-0 lg:pl-5">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-md border border-border bg-surface-sunken text-severity-medium">
              <Clock className="w-4 h-4" />
            </div>
            <div className="min-w-0">
              <p className="text-[11px] font-medium text-muted-foreground truncate">
                {translate("dashboard:avgAuditDuration")}
              </p>
              <p className="font-mono text-base font-semibold tabular-nums text-foreground">
                {avgDurationDisplay}
              </p>
            </div>
          </div>
        </div>
      </section>

      {/* Main Content */}
      <div className="grid grid-cols-1 xl:grid-cols-4 gap-4">
        {/* Left Content */}
        <div className="xl:col-span-3 space-y-4">
          {/* Charts */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* Quality Trend */}
            <div className={cardClassName}>
              <div className="flex items-center gap-2.5 pb-3 mb-4 border-b border-border">
                <TrendingUp className="w-4 h-4 text-primary shrink-0" />
                <h3 className={headingClass}>{translate("dashboard:codeQualityTrend")}</h3>
              </div>
              {qualityTrendData.length > 0 ? (
                <ResponsiveContainer width="100%" height={220}>
                  <LineChart
                    margin={{ top: 16, right: 24, left: -8, bottom: 8 }}
                    data={qualityTrendData}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="hsl(var(--chart-grid))" vertical={false} />
                    <XAxis
                      dataKey="axisLabel"
                      padding={{ left: 10, right: 18 }}
                      stroke="hsl(var(--chart-grid))"
                      tickLine={false}
                      fontSize={11}
                      tick={{ fill: "hsl(var(--muted-foreground))", fontFamily: "var(--font-code)" }}
                    />
                    <YAxis
                      stroke="hsl(var(--chart-grid))"
                      tickLine={false}
                      axisLine={false}
                      fontSize={11}
                      domain={[0, 100]}
                      tick={{ fill: "hsl(var(--muted-foreground))", fontFamily: "var(--font-code)" }}
                    />
                    <Tooltip
                      content={<QualityTrendTooltip />}
                      cursor={{ stroke: "hsl(var(--border))", strokeDasharray: "3 3" }}
                    />
                    <Line
                      type="monotone"
                      dataKey="score"
                      stroke="hsl(var(--chart-1))"
                      strokeWidth={2}
                      isAnimationActive={false}
                      dot={{ fill: "hsl(var(--chart-1))", stroke: "hsl(var(--card))", strokeWidth: 2, r: 4 }}
                      activeDot={{ r: 5, fill: "hsl(var(--chart-1))", stroke: "hsl(var(--card))", strokeWidth: 2 }}
                    />
                  </LineChart>
                </ResponsiveContainer>
              ) : (
                <div className="flex flex-col items-center justify-center text-center h-[220px] gap-2">
                  <TrendingUp className="w-8 h-8 text-muted-foreground/50" />
                  <p className="text-sm text-muted-foreground">{translate(loadingActivity ? "common:uiLoading" : "dashboard:noQualityTrendDataYet")}</p>
                </div>
              )}
            </div>

            {/* Issue Distribution */}
            <div className={cardClassName}>
              <div className="flex items-center gap-2.5 pb-3 mb-4 border-b border-border">
                <BarChart3 className="w-4 h-4 text-brand-secondary shrink-0" />
                <h3 className={headingClass}>{translate("dashboard:issuesByType")}</h3>
              </div>
              {issueTypeData.length > 0 ? (
                <div className="flex min-h-[220px] flex-wrap items-center justify-center gap-4">
                  <div className="min-w-0 flex-[1_1_10rem]">
                    <ResponsiveContainer width="100%" height={164}>
                      <PieChart>
                        <Pie
                          data={issueTypeData}
                          dataKey="value"
                          innerRadius={44}
                          outerRadius={72}
                          paddingAngle={issueTypeData.length > 1 ? 2 : 0}
                          stroke={issueTypeData.length > 1 ? "hsl(var(--card))" : "none"}
                          strokeWidth={issueTypeData.length > 1 ? 2 : 0}
                          isAnimationActive={false}
                          label={false}
                          labelLine={false}
                        >
                          {issueTypeData.map(entry => <Cell key={entry.type} fill={entry.color} />)}
                        </Pie>
                        <Tooltip content={<IssueDistributionTooltip />} />
                      </PieChart>
                    </ResponsiveContainer>
                  </div>
                  <ul aria-label={translate("dashboard:issuesByType")} className="min-w-0 flex-[1_1_11rem] space-y-2.5 text-xs">
                    {issueTypeData.map(entry => (
                      <li key={entry.type} className="flex items-center gap-2">
                        <IssueDistributionEntry {...entry} />
                      </li>
                    ))}
                  </ul>
                </div>
              ) : (
                <div className="flex flex-col items-center justify-center text-center h-[220px] gap-2">
                  <BarChart3 className="w-8 h-8 text-muted-foreground/50" />
                  <p className="text-sm text-muted-foreground">{translate(loadingDistribution ? "common:uiLoading" : "dashboard:noIssueDistributionDataYet")}</p>
                </div>
              )}
            </div>
          </div>

          {/* Projects Overview */}
          <div className={cardClassName}>
            <div className="flex items-center gap-2.5 pb-3 mb-4 border-b border-border">
              <FileText className="w-4 h-4 text-primary shrink-0" />
              <h3 className={headingClass}>{translate("common:projectOverview")}</h3>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 2xl:grid-cols-3 gap-3">
              {recentProjects.length > 0 ? (
                recentProjects.map((project) => (
                  <Link
                    key={project.id}
                    to={`/projects/${project.id}`}
                    className="block rounded-md border border-border bg-surface-sunken p-4 transition-colors hover:bg-surface-hover hover:border-primary/40 group"
                  >
                    <div className="flex items-start justify-between gap-2 mb-2">
                      <h4 className="text-sm font-semibold text-foreground group-hover:text-primary transition-colors min-w-0 flex-1 line-clamp-2 break-words leading-snug" title={project.name}>
                        {project.name}
                      </h4>
                      <Badge variant="outline" className={`shrink-0 ${project.is_active ? statusBadgeStyles.success : statusBadgeStyles.muted}`}>
                        {project.is_active ? translate("common:activeStatus") : translate("common:pausedStatus")}
                      </Badge>
                    </div>
                    <p className="text-xs text-muted-foreground line-clamp-2 mb-3 leading-relaxed">
                      {project.description || translate("dashboard:noDescription")}
                    </p>
                    <div className="flex items-center gap-1.5 text-xs text-muted-foreground font-mono tabular-nums">
                      <Calendar className="w-3.5 h-3.5 shrink-0" />
                      <span>{new Date(project.created_at).toLocaleDateString(uiLocale())}</span>
                    </div>
                  </Link>
                ))
              ) : (
                <div className="col-span-full flex flex-col items-center justify-center text-center py-10 gap-2">
                  <Code className="w-8 h-8 text-muted-foreground/50" />
                  <p className="text-sm font-medium text-foreground">{translate(loadingProjects ? "common:uiLoading" : "common:noProjectsYet")}</p>
                  {!loadingProjects && <p className="text-xs text-muted-foreground">{translate("dashboard:createYourFirstProjectToStartAuditing")}</p>}
                </div>
              )}
            </div>
          </div>

          {/* Recent Tasks */}
          <div className={cardClassName}>
            <div className="flex items-center gap-2.5 pb-3 mb-4 border-b border-border">
              <Clock className="w-4 h-4 text-success shrink-0" />
              <h3 className={headingClass}>{translate("dashboard:recentTasks")}</h3>
              <Link to="/audit-tasks" className="ml-auto">
                <Button variant="ghost" size="sm" className="h-7 px-2 text-xs font-sans font-medium text-muted-foreground hover:text-foreground hover:bg-surface-hover">
                  {translate("dashboard:viewAll")} <ArrowUpRight className="w-3.5 h-3.5 ml-1" />
                </Button>
              </Link>
            </div>
            <div className="space-y-2">
              {recentTasks.length > 0 ? (
                recentTasks.slice(0, 6).map((unified) => {
                  const isAgent = unified.kind === 'agent';
                  const task = unified.task;
                  const taskLink = isAgent ? `/agent-audit/${task.id}` : `/tasks/${task.id}`;
                  const taskName = isAgent
                    ? ((task as AgentTask).name || translate("common:unknownProject"))
                    : ((task as AuditTask).project?.name || translate("common:unknownProject"));
                  const score = task.quality_score?.toFixed(1) || '0.0';
                  const isRunning = isAgent
                    ? ['running', 'initializing', 'planning', 'indexing', 'analyzing', 'verifying', 'reporting'].includes(task.status)
                    : task.status === 'running';
                  const isCompleted = task.status === 'completed';
                  const isFailed = task.status === 'failed';

                  return (
                    <Link
                      key={`${unified.kind}-${task.id}`}
                      to={taskLink}
                      className="flex items-center justify-between gap-3 rounded-md border border-border bg-surface-sunken px-3.5 py-3 transition-colors hover:bg-surface-hover hover:border-primary/30 group"
                    >
                      <div className="flex items-center gap-3 min-w-0">
                        <div className={`w-8 h-8 shrink-0 rounded-md border flex items-center justify-center ${
                          isCompleted ? "border-success/25 bg-success/10 text-success" :
                          isRunning ? "border-brand-secondary/25 bg-brand-secondary/10 text-brand-secondary" :
                          isFailed ? "border-destructive/25 bg-destructive/10 text-destructive" :
                          "border-border bg-muted/60 text-muted-foreground"
                        }`}>
                          {isAgent ? <Bot className="w-4 h-4" /> :
                           isCompleted ? <Activity className="w-4 h-4" /> :
                           isRunning ? <Clock className="w-4 h-4" /> :
                           isFailed ? <AlertTriangle className="w-4 h-4" /> :
                           <Clock className="w-4 h-4" />}
                        </div>
                        <div className="min-w-0">
                          <p className="text-sm font-medium text-foreground group-hover:text-primary transition-colors flex items-center gap-2 truncate">
                            <span className="truncate">{taskName}</span>
                            {isAgent && (
                              <span className="shrink-0 rounded border border-primary/25 bg-primary/10 px-1.5 py-0.5 text-[11px] font-mono font-medium leading-none text-primary">
                                Agent
                              </span>
                            )}
                          </p>
                          <p className="text-xs text-muted-foreground mt-0.5">
                            {translate("dashboard:qualityScore")}{" "}
                            <span className="font-mono font-medium tabular-nums text-foreground">{score}</span>
                          </p>
                        </div>
                      </div>
                      {getStatusBadge(task.status)}
                    </Link>
                  );
                })
              ) : (
                <div className="flex flex-col items-center justify-center text-center py-10 gap-2">
                  <Activity className="w-8 h-8 text-muted-foreground/50" />
                  <p className="text-sm text-muted-foreground">{translate(loadingActivity ? "common:uiLoading" : "dashboard:noTasksYet")}</p>
                </div>
              )}
            </div>
          </div>
        </div>

        {/* Right Sidebar */}
        <div className="xl:col-span-1 space-y-4">
          {/* Quick Actions */}
          <div className={cardClassName}>
            <div className="flex items-center gap-2.5 pb-3 mb-4 border-b border-border">
              <Zap className="w-4 h-4 text-primary shrink-0" />
              <h3 className={headingClass}>{translate("dashboard:quickActions")}</h3>
            </div>
            <div className="space-y-2">
              <Link to="/agent-audit" className="block">
                <Button className="w-full justify-start h-9 px-3 text-xs font-sans font-medium bg-primary text-primary-foreground hover:bg-primary/90 overflow-hidden">
                  <Bot className="w-4 h-4 mr-2 shrink-0" />
                  <span className="truncate">{translate("common:agentAuditHeading")}</span>
                </Button>
              </Link>
              <Link to="/instant-analysis" className="block">
                <Button variant="outline" className="w-full justify-start h-9 px-3 text-xs font-sans font-medium bg-surface-sunken border-border text-foreground hover:bg-surface-hover overflow-hidden">
                  <Zap className="w-4 h-4 mr-2 shrink-0" />
                  <span className="truncate">{translate("dashboard:instantCodeAnalysis")}</span>
                </Button>
              </Link>
              <Link to="/projects" className="block">
                <Button variant="outline" className="w-full justify-start h-9 px-3 text-xs font-sans font-medium bg-surface-sunken border-border text-foreground hover:bg-surface-hover overflow-hidden">
                  <GitBranch className="w-4 h-4 mr-2 shrink-0" />
                  <span className="truncate">{translate("dashboard:createProject")}</span>
                </Button>
              </Link>
              <Link to="/audit-tasks" className="block">
                <Button variant="outline" className="w-full justify-start h-9 px-3 text-xs font-sans font-medium bg-surface-sunken border-border text-foreground hover:bg-surface-hover overflow-hidden">
                  <Shield className="w-4 h-4 mr-2 shrink-0" />
                  <span className="truncate">{translate("dashboard:startAuditTask")}</span>
                </Button>
              </Link>
            </div>
          </div>

          {/* System Status */}
          <div className={cardClassName}>
            <div className="flex items-center gap-2.5 pb-3 mb-4 border-b border-border">
              <Cpu className="w-4 h-4 text-success shrink-0" />
              <h3 className={headingClass}>{translate("dashboard:systemStatus")}</h3>
            </div>
            <div className="space-y-3">
              <div className="flex items-center justify-between gap-2">
                <span className="text-sm text-muted-foreground">{translate("dashboard:databaseMode")}</span>
                <Badge variant="outline" className={statusBadgeStyles.primary}>
                  {translate("dashboard:backend")}
                </Badge>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-sm text-muted-foreground">{translate("common:activeProjects")}</span>
                <span className="text-sm font-semibold font-mono tabular-nums text-foreground">{stats?.active_projects ?? pendingStat}</span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-sm text-muted-foreground">{translate("dashboard:runningTasks")}</span>
                <span className="text-sm font-semibold font-mono tabular-nums text-brand-secondary">
                  {loadingActivity ? "—" : runningTasksCount}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-sm text-muted-foreground">{translate("dashboard:openIssues")}</span>
                <span className="text-sm font-semibold font-mono tabular-nums text-severity-medium">
                  {openIssuesCount ?? pendingStat}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-sm text-muted-foreground flex items-center gap-1.5">
                  <Shield className="w-3.5 h-3.5 shrink-0" />
                  <span>{translate("common:auditRules")}</span>
                </span>
                <span className="text-sm font-semibold font-mono tabular-nums text-primary">
                  {loadingRules ? "—" : `${ruleStats?.enabled ?? 0}/${ruleStats?.total ?? 0}`}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-sm text-muted-foreground flex items-center gap-1.5">
                  <MessageSquare className="w-3.5 h-3.5 shrink-0" />
                  <span>{translate("common:promptTemplate")}</span>
                </span>
                <span className="text-sm font-semibold font-mono tabular-nums text-success">
                  {loadingTemplates ? "—" : `${templateStats?.active ?? 0}/${templateStats?.total ?? 0}`}
                </span>
              </div>
            </div>
          </div>

          {/* Recent Activity */}
          <div className={cardClassName}>
            <div className="flex items-center gap-2.5 pb-3 mb-4 border-b border-border">
              <Terminal className="w-4 h-4 text-severity-medium shrink-0" />
              <h3 className={headingClass}>{translate("dashboard:recentActivity")}</h3>
            </div>
            <div className="space-y-2">
              {recentTasks.length > 0 ? (
                recentTasks.slice(0, 3).map((unified) => {
                  const isAgent = unified.kind === 'agent';
                  const task = unified.task;
                  const taskLink = isAgent ? `/agent-audit/${task.id}` : `/tasks/${task.id}`;
                  const isRunning = isAgent
                    ? ['running', 'initializing', 'planning', 'indexing', 'analyzing', 'verifying', 'reporting'].includes(task.status)
                    : task.status === 'running';
                  const isCompleted = task.status === 'completed';
                  const isFailed = task.status === 'failed';

                  const timeAgo = (() => {
                    const now = new Date();
                    const taskDate = new Date(task.created_at);
                    const diffMs = now.getTime() - taskDate.getTime();
                    const diffMins = Math.floor(diffMs / 60000);
                    const diffHours = Math.floor(diffMs / 3600000);
                    const diffDays = Math.floor(diffMs / 86400000);

                    if (diffMins < 60) return translate("dashboard:minAgo", { diffMins });
                    if (diffHours < 24) return translate("dashboard:hrAgo", { diffHours });
                    return translate("dashboard:daysAgo", { diffDays });
                  })();

                  const statusText = isAgent
                    ? (isCompleted ? translate("dashboard:agentTaskCompleted") :
                       isRunning ? translate("dashboard:agentTaskRunning") :
                       isFailed ? translate("dashboard:agentTaskFailed") : translate("dashboard:agentTaskPending"))
                    : (isCompleted ? translate("dashboard:taskCompleted") :
                       isRunning ? translate("dashboard:taskRunning") :
                       isFailed ? translate("common:taskFailed") : translate("dashboard:taskPending"));

                  const taskName = isAgent
                    ? ((task as AgentTask).name || translate("common:unknownProject"))
                    : ((task as AuditTask).project?.name || translate("common:unknownProject"));
                  const issuesCount = isAgent
                    ? (task as AgentTask).findings_count
                    : (task as AuditTask).issues_count;

                  return (
                    <Link
                      key={`${unified.kind}-${task.id}`}
                      to={taskLink}
                      className={`block rounded-md border p-3 transition-colors hover:bg-surface-hover ${
                        isCompleted ? "border-success/25 bg-success/5 hover:border-success/40" :
                        isRunning ? "border-brand-secondary/25 bg-brand-secondary/5 hover:border-brand-secondary/40" :
                        isFailed ? "border-destructive/25 bg-destructive/5 hover:border-destructive/40" :
                        "border-border bg-surface-sunken hover:border-primary/30"
                      }`}
                    >
                      <p className="text-sm font-medium text-foreground">{statusText}</p>
                      <p className="text-xs text-muted-foreground mt-1 line-clamp-1">
                        {translate("dashboard:project")}{taskName}"
                        {isCompleted && issuesCount > 0 &&
                          translate("dashboard:issuesFound", { issuesCount })
                        }
                      </p>
                      <p className="text-xs text-muted-foreground/80 mt-1 font-mono tabular-nums">{timeAgo}</p>
                    </Link>
                  );
                })
              ) : (
                <div className="flex flex-col items-center justify-center text-center py-6 gap-2">
                  <Clock className="w-7 h-7 text-muted-foreground/50" />
                  <p className="text-sm text-muted-foreground">{translate(loadingActivity ? "common:uiLoading" : "common:noActivityYet")}</p>
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
