import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { ArrowRight, ArrowUpRight, Info, ShieldAlert } from "lucide-react";
import type {
  AgentFinding,
  AgentTask,
} from "@/shared/api/agentTasks";
import { cn } from "@/shared/utils/utils";
import { formatTitle } from "../../utils";
import {
  localizeFinding,
  locationLabel,
  severityLabels,
  verdictLabel,
} from "../../workbench";
import { Empty, Severity } from "../WorkbenchUI";
import {
  asStageTelemetry,
  formatCounterEvidenceItem,
} from "./helpers";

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

