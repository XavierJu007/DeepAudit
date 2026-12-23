/**
 * Dashboard Page
 * ShadowLens Security Overview
 */

import { uiLocale } from "@/i18n";
import { useTranslation } from "react-i18next";
import { useAsync } from "@/shared/hooks/useAsync";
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
  MessageSquare, Bot, Cpu, Terminal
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

const cardClassName = "rounded-lg border border-border bg-card text-card-foreground p-5 [box-shadow:var(--shadow-panel,var(--shadow-sm))]";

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

export default function Dashboard() {
  const { t: translate } = useTranslation();
  const { data: stats, loading: loadingStats } = useAsync(api.getProjectStats);
  const { data: projects, loading: loadingProjects } = useAsync(api.getProjects);
  const { data: activity, loading: loadingActivity } = useAsync(loadTaskActivity);
  const { data: distribution, loading: loadingDistribution } = useAsync(api.getTaskStats);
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
    <div className="space-y-6 p-6 bg-background min-h-screen font-sans text-foreground">
      {/* Stats Cards */}
      <div aria-busy={loadingStats} className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {/* Total Projects */}
        <div className={cardClassName}>
          <div className="flex items-start justify-between gap-4">
            <div className="min-w-0">
              <p className="text-xs font-medium text-muted-foreground">{translate("dashboard:totalProjects")}</p>
              <p className="mt-2 text-3xl font-semibold tracking-tight text-foreground font-mono tabular-nums">
                {stats?.total_projects ?? pendingStat}
              </p>
              <p className="mt-2 text-xs text-success flex items-center gap-1.5">
                <span className="h-1.5 w-1.5 rounded-full bg-success shrink-0" />
                <span>{translate("common:active")}</span>
                <span className="font-mono tabular-nums">{stats?.active_projects ?? pendingStat}</span>
              </p>
            </div>
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-md border border-border bg-surface-sunken text-primary">
              <Code className="w-5 h-5" />
            </div>
          </div>
        </div>

        {/* Audit Tasks */}
        <div className={cardClassName}>
          <div className="flex items-start justify-between gap-4">
            <div className="min-w-0">
              <p className="text-xs font-medium text-muted-foreground">{translate("common:auditTasks")}</p>
              <p className="mt-2 text-3xl font-semibold tracking-tight text-foreground font-mono tabular-nums">
                {stats?.total_tasks ?? pendingStat}
              </p>
              <p className="mt-2 text-xs text-success flex items-center gap-1.5">
                <span className="h-1.5 w-1.5 rounded-full bg-success shrink-0" />
                <span>{translate("dashboard:completed")}</span>
                <span className="font-mono tabular-nums">{stats?.completed_tasks ?? pendingStat}</span>
              </p>
            </div>
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-md border border-border bg-surface-sunken text-success">
              <Activity className="w-5 h-5" />
            </div>
          </div>
        </div>

        {/* Issues Found */}
        <div className={cardClassName}>
          <div className="flex items-start justify-between gap-4">
            <div className="min-w-0">
              <p className="text-xs font-medium text-muted-foreground">{translate("common:issuesFound")}</p>
              <p className="mt-2 text-3xl font-semibold tracking-tight text-foreground font-mono tabular-nums">
                {stats?.total_issues ?? pendingStat}
              </p>
              <p className="mt-2 text-xs text-severity-medium flex items-center gap-1.5">
                <span className="h-1.5 w-1.5 rounded-full bg-severity-medium shrink-0" />
                <span>{translate("dashboard:resolved")}</span>
                <span className="font-mono tabular-nums">{stats?.resolved_issues ?? pendingStat}</span>
              </p>
            </div>
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-md border border-border bg-surface-sunken text-severity-medium">
              <AlertTriangle className="w-5 h-5" />
            </div>
          </div>
        </div>

        {/* Quality Score */}
        <div className={cardClassName}>
          <div className="flex items-start justify-between gap-4">
            <div className="min-w-0">
              <p className="text-xs font-medium text-muted-foreground">{translate("common:averageQualityScore")}</p>
              <p className="mt-2 text-3xl font-semibold tracking-tight text-foreground font-mono tabular-nums">
                {stats?.avg_quality_score?.toFixed(1) ?? (loadingStats ? "—" : "0.0")}
              </p>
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
              <Target className="w-5 h-5" />
            </div>
          </div>
        </div>
      </div>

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
                <h3 className="text-sm font-semibold tracking-tight text-foreground">{translate("dashboard:codeQualityTrend")}</h3>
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
                <h3 className="text-sm font-semibold tracking-tight text-foreground">{translate("dashboard:issuesByType")}</h3>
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
              <h3 className="text-sm font-semibold tracking-tight text-foreground">{translate("common:projectOverview")}</h3>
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
              <h3 className="text-sm font-semibold tracking-tight text-foreground">{translate("dashboard:recentTasks")}</h3>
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
              <h3 className="text-sm font-semibold tracking-tight text-foreground">{translate("dashboard:quickActions")}</h3>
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
              <h3 className="text-sm font-semibold tracking-tight text-foreground">{translate("dashboard:systemStatus")}</h3>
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
                  {loadingActivity ? "—" : recentTasks.filter(u => {
                    const s = u.task.status;
                    return s === 'running' || s === 'initializing' || s === 'planning' || s === 'indexing' || s === 'analyzing' || s === 'verifying' || s === 'reporting';
                  }).length}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-sm text-muted-foreground">{translate("dashboard:openIssues")}</span>
                <span className="text-sm font-semibold font-mono tabular-nums text-severity-medium">
                  {stats ? stats.total_issues - stats.resolved_issues : pendingStat}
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
              <h3 className="text-sm font-semibold tracking-tight text-foreground">{translate("dashboard:recentActivity")}</h3>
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
