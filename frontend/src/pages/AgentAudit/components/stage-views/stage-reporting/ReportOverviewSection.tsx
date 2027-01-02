import { ShieldCheck } from "lucide-react";
import { useTranslation } from "react-i18next";
import { cn } from "@/shared/utils/utils";
import {
  buildSeverityBreakdown,
  type ReportSummary,
  resolveSecurityScoreTone,
} from "./reportingSelectors";

export interface ReportOverviewSectionProps {
  securityScore: number | null | undefined;
  summary: ReportSummary;
}

/** Displays the executive security score, severity distribution bar, and yield counts. */
export function ReportOverviewSection({
  securityScore,
  summary,
}: ReportOverviewSectionProps) {
  const { t: translate } = useTranslation();

  const severities = buildSeverityBreakdown(summary);
  const sevTotal = Math.max(
    1,
    summary.critical + summary.high + summary.medium + summary.low,
  );
  const scoreTone = resolveSecurityScoreTone(securityScore);

  return (
    <section
      aria-label={translate("agent:stageReportOverviewTitle", {
        defaultValue: "安全定级总览",
      })}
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
            <strong
              className={cn("text-3xl font-semibold tracking-tight", scoreTone)}
            >
              {securityScore != null ? securityScore : "—"}
            </strong>
            {securityScore != null && (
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
                  <span
                    aria-hidden="true"
                    className={cn("size-1.5 shrink-0 rounded-full", sev.bar)}
                  />
                  <span className="truncate">{sev.label}</span>
                </div>
                <div
                  className={cn(
                    "mt-1 font-mono text-lg font-semibold tabular-nums",
                    sev.count > 0 ? sev.text : "text-muted-foreground",
                  )}
                >
                  {sev.count}
                </div>
              </div>
            ))}
          </div>
          <div
            aria-hidden="true"
            className="flex h-1 w-full overflow-hidden bg-border/40"
          >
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
              {translate("agent:stageReportDynamicVerified", {
                defaultValue: "动态实测",
              })}
            </dt>
            <dd className="mt-1 font-mono text-lg font-semibold tabular-nums text-primary">
              {summary.dynamicVerified}
            </dd>
          </div>
          <div className="flex min-w-0 flex-col justify-between">
            <dt className="break-words text-[11px] leading-snug text-muted-foreground">
              {translate("agent:falsePositiveRejected", {
                defaultValue: "拦截误报",
              })}
            </dt>
            <dd className="mt-1 font-mono text-lg font-semibold tabular-nums text-muted-foreground">
              {summary.rejectedFp}
            </dd>
          </div>
        </dl>
      </div>
    </section>
  );
}
