import { useTranslation } from "react-i18next";
import { BarChart3 } from "lucide-react";
import type { ProjectCodeStats } from "@/shared/api/projects";

export interface ProjectDetailCodeStatsSectionProps {
  codeStats: ProjectCodeStats | null;
  codeStatsLoading: boolean;
  codeStatsError: boolean;
}

export function ProjectDetailCodeStatsSection({
  codeStats,
  codeStatsLoading,
  codeStatsError,
}: ProjectDetailCodeStatsSectionProps) {
  const { t: translate } = useTranslation();

  const renderAvailableStats = (stats: ProjectCodeStats) => {
    const totalLines = stats.total_lines ?? 0;
    const nonEmptyLines = stats.non_empty_lines ?? 0;
    const totalFiles = stats.total_files ?? 0;
    const frontendLines = stats.frontend_lines ?? 0;
    const frontendFiles = stats.frontend_files ?? 0;
    const backendLines = stats.backend_lines ?? 0;
    const backendFiles = stats.backend_files ?? 0;
    const otherLines = stats.other_lines ?? 0;
    const otherFiles = stats.other_files ?? 0;
    const pctOf = (part: number) => (totalLines > 0 ? (part / totalLines) * 100 : 0);
    const frontendPct = pctOf(frontendLines);
    const backendPct = pctOf(backendLines);
    const otherPct = pctOf(otherLines);
    const byLanguage = Array.isArray(stats.by_language) ? stats.by_language : [];

    return (
      <div className="space-y-5 min-w-0">
        <dl className="grid grid-cols-2 md:grid-cols-4 gap-y-4 md:gap-y-0 md:divide-x md:divide-border/50 border-b border-border/50 pb-5">
          <div className="min-w-0 md:pr-6">
            <dt className="stat-label">{translate("projects:codeStatsTotalLines")}</dt>
            <dd className="stat-value tabular-nums mt-1">{totalLines.toLocaleString()}</dd>
            <p className="mt-1 font-mono text-xs tabular-nums text-muted-foreground">
              {translate("projects:codeStatsNonEmptyFiles", {
                nonEmpty: nonEmptyLines.toLocaleString(),
                files: totalFiles.toLocaleString(),
              })}
            </p>
          </div>

          <div className="min-w-0 md:px-6">
            <dt className="stat-label inline-flex items-center gap-1.5">
              <span aria-hidden="true" className="h-2 w-2 shrink-0 rounded-full bg-severity-low" />
              {translate("projects:codeStatsFrontend")}
            </dt>
            <dd className="stat-value tabular-nums mt-1 text-severity-low">
              {frontendLines.toLocaleString()}
            </dd>
            <p className="mt-1 font-mono text-xs tabular-nums text-muted-foreground">
              {translate("projects:codeStatsShareFiles", {
                pct: frontendPct.toFixed(1),
                files: frontendFiles.toLocaleString(),
              })}
            </p>
          </div>

          <div className="min-w-0 md:px-6">
            <dt className="stat-label inline-flex items-center gap-1.5">
              <span aria-hidden="true" className="h-2 w-2 shrink-0 rounded-full bg-primary" />
              {translate("projects:codeStatsBackend")}
            </dt>
            <dd className="stat-value tabular-nums mt-1 text-primary">
              {backendLines.toLocaleString()}
            </dd>
            <p className="mt-1 font-mono text-xs tabular-nums text-muted-foreground">
              {translate("projects:codeStatsShareFiles", {
                pct: backendPct.toFixed(1),
                files: backendFiles.toLocaleString(),
              })}
            </p>
          </div>

          <div className="min-w-0 md:pl-6">
            <dt className="stat-label inline-flex items-center gap-1.5">
              <span
                aria-hidden="true"
                className="h-2 w-2 shrink-0 rounded-full bg-muted-foreground/60"
              />
              {translate("projects:codeStatsOther")}
            </dt>
            <dd className="stat-value tabular-nums mt-1">{otherLines.toLocaleString()}</dd>
            <p className="mt-1 font-mono text-xs tabular-nums text-muted-foreground">
              {translate("projects:codeStatsShareFiles", {
                pct: otherPct.toFixed(1),
                files: otherFiles.toLocaleString(),
              })}
            </p>
          </div>
        </dl>

        {/* 3-segment stacked proportion bar */}
        <div className="space-y-2">
          <div
            role="img"
            aria-label={`${translate("projects:codeStatsCompositionLabel")}: ${translate("projects:codeStatsFrontend")} ${frontendPct.toFixed(1)}%, ${translate("projects:codeStatsBackend")} ${backendPct.toFixed(1)}%, ${translate("projects:codeStatsOther")} ${otherPct.toFixed(1)}%`}
            className="flex h-2 w-full overflow-hidden border border-border/50 bg-surface-sunken"
          >
            {frontendPct > 0 && (
              <div
                data-segment="frontend"
                className="h-full bg-severity-low transition-[width]"
                style={{ width: `${frontendPct}%` }}
              />
            )}
            {backendPct > 0 && (
              <div
                data-segment="backend"
                className="h-full bg-primary transition-[width]"
                style={{ width: `${backendPct}%` }}
              />
            )}
            {otherPct > 0 && (
              <div
                data-segment="other"
                className="h-full bg-muted-foreground/50 transition-[width]"
                style={{ width: `${otherPct}%` }}
              />
            )}
          </div>
          <div className="flex flex-wrap items-center gap-x-5 gap-y-1 font-mono text-[11px] tabular-nums text-muted-foreground">
            <span className="inline-flex items-center gap-1.5">
              <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-severity-low" />
              {translate("projects:codeStatsFrontend")} {frontendPct.toFixed(1)}%
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-primary" />
              {translate("projects:codeStatsBackend")} {backendPct.toFixed(1)}%
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-muted-foreground/50" />
              {translate("projects:codeStatsOther")} {otherPct.toFixed(1)}%
            </span>
          </div>
        </div>

        {/* Breakdown by language */}
        <div className="space-y-2.5 min-w-0">
          <h4 className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
            {translate("projects:codeStatsByLanguage")}
          </h4>
          {byLanguage.length === 0 ? (
            <p className="border-y border-border/50 py-5 text-center text-xs text-muted-foreground">
              {translate("projects:codeStatsNoLanguages")}
            </p>
          ) : (
            <div className="overflow-x-auto border-y border-border/60">
              <table className="w-full min-w-[520px] border-collapse text-left text-xs">
                <thead>
                  <tr className="border-b border-border/60 text-[11px] font-medium text-muted-foreground">
                    <th scope="col" className="py-2 pr-4 font-medium">
                      {translate("projects:codeStatsColLanguage")}
                    </th>
                    <th scope="col" className="w-20 px-3 py-2 text-right font-medium">
                      {translate("projects:codeStatsColFiles")}
                    </th>
                    <th scope="col" className="w-28 px-3 py-2 text-right font-medium">
                      {translate("projects:codeStatsColTotalLines")}
                    </th>
                    <th scope="col" className="w-24 px-3 py-2 text-right font-medium">
                      {translate("projects:codeStatsColFrontend")}
                    </th>
                    <th scope="col" className="w-24 px-3 py-2 text-right font-medium">
                      {translate("projects:codeStatsColBackend")}
                    </th>
                    <th scope="col" className="w-36 py-2 pl-3 text-right font-medium">
                      {translate("projects:codeStatsColShare")}
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border/40">
                  {byLanguage.map((lang) => {
                    const share = Number.isFinite(lang.percentage) ? lang.percentage : 0;
                    const barWidth = Math.max(0, Math.min(100, share));
                    return (
                      <tr key={lang.language} className="transition-colors hover:bg-surface-hover/30">
                        <td className="py-2.5 pr-4 font-mono font-medium text-foreground">
                          {lang.language}
                        </td>
                        <td className="px-3 py-2.5 text-right font-mono tabular-nums text-muted-foreground">
                          {lang.files.toLocaleString()}
                        </td>
                        <td className="px-3 py-2.5 text-right font-mono font-medium tabular-nums text-foreground">
                          {lang.lines.toLocaleString()}
                        </td>
                        <td className="px-3 py-2.5 text-right font-mono tabular-nums text-severity-low">
                          {lang.frontend_lines.toLocaleString()}
                        </td>
                        <td className="px-3 py-2.5 text-right font-mono tabular-nums text-primary">
                          {lang.backend_lines.toLocaleString()}
                        </td>
                        <td className="py-2.5 pl-3 text-right font-mono tabular-nums text-muted-foreground">
                          <div className="flex items-center justify-end gap-2">
                            <div className="h-1 w-16 overflow-hidden bg-border/40 shrink-0">
                              <div
                                className="h-full bg-primary/80"
                                style={{ width: `${barWidth}%` }}
                              />
                            </div>
                            <span className="w-12 text-right">{share.toFixed(1)}%</span>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    );
  };

  return (
    <section
      data-code-stats-panel=""
      aria-label={translate("projects:codeStatsTitle")}
      className="border-t border-border/60 pt-6 space-y-5 min-w-0"
    >
      <div className="flex flex-wrap items-baseline justify-between gap-2 pb-3 border-b border-border/60">
        <div className="flex items-center gap-2 min-w-0">
          <BarChart3 className="w-4 h-4 text-primary shrink-0" />
          <h3 className="text-sm font-semibold tracking-tight text-foreground">
            {translate("projects:codeStatsTitle")}
          </h3>
        </div>
        <span className="text-xs text-muted-foreground">
          {translate("projects:codeStatsSubtitle")}
        </span>
      </div>

      {codeStatsLoading ? (
        <div
          role="status"
          className="flex items-center gap-2.5 py-6 text-xs font-mono text-muted-foreground"
        >
          <div className="loading-spinner w-4 h-4 shrink-0" />
          <span>{translate("projects:codeStatsLoading")}</span>
        </div>
      ) : codeStats?.available === true ? (
        renderAvailableStats(codeStats)
      ) : (
        <div className="border-y border-border/50 py-6 text-center space-y-1.5">
          <p className="text-sm font-medium text-foreground">
            {codeStatsError
              ? translate("projects:codeStatsLoadFailed")
              : translate("projects:codeStatsUnavailable")}
          </p>
          {!codeStatsError && (
            <p className="text-xs text-muted-foreground">
              {translate("projects:codeStatsUnavailableHint")}
            </p>
          )}
          {codeStats?.reason && (
            <p className="font-mono text-[11px] text-muted-foreground">{codeStats.reason}</p>
          )}
        </div>
      )}
    </section>
  );
}
