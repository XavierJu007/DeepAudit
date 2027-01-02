import { useCallback, useMemo } from "react";
import { useTranslation } from "react-i18next";
import type { TaskTelemetryHeatmap } from "@/shared/api/observabilityLab";
import { formatCompactTokens, formatDurationMs } from "./formatters";

export interface TelemetryBreakdownSectionProps {
  stageBreakdown: TaskTelemetryHeatmap["stage_breakdown"];
  roleBreakdown: TaskTelemetryHeatmap["role_breakdown"];
}

export function TelemetryBreakdownSection({
  stageBreakdown,
  roleBreakdown,
}: TelemetryBreakdownSectionProps) {
  const { t: translate } = useTranslation();

  const stageLabel = useCallback(
    (stage: string): string => {
      const norm = (stage || "").trim().toLowerCase();
      switch (norm) {
        case "baseline":
        case "recon":
        case "indexing":
          return translate("agent:telemetryStageBaseline", { defaultValue: "基线侦察" });
        case "planning":
        case "architect":
        case "architecture":
          return translate("agent:telemetryStagePlanning", { defaultValue: "架构规划" });
        case "hunting":
        case "analysis":
        case "deep_audit":
          return translate("agent:telemetryStageHunting", { defaultValue: "深度狩猎" });
        case "critic":
        case "review":
        case "arbiter":
          return translate("agent:telemetryStageCritic", { defaultValue: "对抗复核" });
        case "verification":
        case "verify":
          return translate("agent:telemetryStageVerification", { defaultValue: "沙箱验证" });
        case "reporting":
        case "report":
          return translate("agent:telemetryStageReporting", { defaultValue: "汇总报告" });
        default:
          return stage || "—";
      }
    },
    [translate],
  );

  const roleLabel = useCallback(
    (role: string): string => {
      const norm = (role || "").trim().toLowerCase();
      switch (norm) {
        case "orchestrator":
          return translate("agent:telemetryRoleOrchestrator", { defaultValue: "编排器" });
        case "architect":
          return translate("agent:telemetryRoleArchitect", { defaultValue: "架构师" });
        case "hunter":
        case "sub_agent":
          return translate("agent:telemetryRoleHunter", { defaultValue: "狩猎员" });
        case "critic":
          return translate("agent:telemetryRoleCritic", { defaultValue: "复核员" });
        case "arbiter":
          return translate("agent:telemetryRoleArbiter", { defaultValue: "仲裁员" });
        case "verifier":
          return translate("agent:telemetryRoleVerifier", { defaultValue: "验证员" });
        default:
          return role || "—";
      }
    },
    [translate],
  );

  const maxStageTokens = useMemo(
    () => Math.max(1, ...stageBreakdown.map((item) => item.tokens_total || 0)),
    [stageBreakdown],
  );
  const maxStageDuration = useMemo(
    () => Math.max(1, ...stageBreakdown.map((item) => item.duration_ms || 0)),
    [stageBreakdown],
  );
  const maxRoleTokens = useMemo(
    () => Math.max(1, ...roleBreakdown.map((item) => item.tokens_total || 0)),
    [roleBreakdown],
  );

  return (
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
      {/* Stage Token & Latency Breakdown */}
      <div className="space-y-2.5">
        <div className="flex items-baseline justify-between gap-2 border-b border-border/60 pb-1.5">
          <h4 className="text-xs font-semibold uppercase tracking-wider text-foreground">
            {translate("agent:telemetryStageBreakdownTitle", {
              defaultValue: "阶段 Token 与耗时分布",
            })}
          </h4>
          <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
            {stageBreakdown.length}
          </span>
        </div>

        {stageBreakdown.length === 0 ? (
          <p className="py-3 text-xs text-muted-foreground">
            {translate("agent:telemetryNoBreakdown", {
              defaultValue: "暂无阶段/角色细分遥测记录。",
            })}
          </p>
        ) : (
          <ul className="space-y-2.5">
            {stageBreakdown.map((item) => {
              const tokPct =
                item.tokens_total > 0
                  ? Math.max(3, Math.round((item.tokens_total / maxStageTokens) * 100))
                  : 0;
              const durPct =
                item.duration_ms > 0
                  ? Math.max(3, Math.round((item.duration_ms / maxStageDuration) * 100))
                  : 0;
              return (
                <li key={item.stage} className="space-y-1">
                  <div className="flex flex-wrap items-baseline justify-between gap-2 text-xs">
                    <div className="flex min-w-0 items-baseline gap-2">
                      <span className="truncate font-medium text-foreground">
                        {stageLabel(item.stage)}
                      </span>
                      <span className="font-mono text-[10px] text-muted-foreground">
                        {item.node_count}x
                      </span>
                    </div>
                    <div className="flex shrink-0 items-baseline gap-3 font-mono text-[11px] tabular-nums">
                      <span className="text-foreground">
                        {formatCompactTokens(item.tokens_total)} tok
                      </span>
                      <span className="text-muted-foreground">
                        {formatDurationMs(item.duration_ms)}
                      </span>
                    </div>
                  </div>
                  <div className="space-y-0.5">
                    <div className="h-1 w-full overflow-hidden bg-border/40">
                      <div className="h-full bg-primary/80" style={{ width: `${tokPct}%` }} />
                    </div>
                    <div className="h-0.5 w-full overflow-hidden bg-border/30">
                      <div className="h-full bg-chart-2/80" style={{ width: `${durPct}%` }} />
                    </div>
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </div>

      {/* Role Token & Latency Breakdown */}
      <div className="space-y-2.5">
        <div className="flex items-baseline justify-between gap-2 border-b border-border/60 pb-1.5">
          <h4 className="text-xs font-semibold uppercase tracking-wider text-foreground">
            {translate("agent:telemetryRoleBreakdownTitle", {
              defaultValue: "智能体角色消耗分布",
            })}
          </h4>
          <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
            {roleBreakdown.length}
          </span>
        </div>

        {roleBreakdown.length === 0 ? (
          <p className="py-3 text-xs text-muted-foreground">
            {translate("agent:telemetryNoBreakdown", {
              defaultValue: "暂无阶段/角色细分遥测记录。",
            })}
          </p>
        ) : (
          <ul className="space-y-2.5">
            {roleBreakdown.map((item) => {
              const tokPct =
                item.tokens_total > 0
                  ? Math.max(3, Math.round((item.tokens_total / maxRoleTokens) * 100))
                  : 0;
              return (
                <li key={item.role} className="space-y-1">
                  <div className="flex flex-wrap items-baseline justify-between gap-2 text-xs">
                    <div className="flex min-w-0 items-baseline gap-2">
                      <span className="truncate font-medium text-foreground">
                        {roleLabel(item.role)}
                      </span>
                      <span className="font-mono text-[10px] text-muted-foreground">
                        {item.node_count}x
                      </span>
                    </div>
                    <div className="flex shrink-0 items-baseline gap-3 font-mono text-[11px] tabular-nums">
                      <span className="text-foreground">
                        {formatCompactTokens(item.tokens_total)} tok
                      </span>
                      <span className="text-muted-foreground">
                        {formatDurationMs(item.duration_ms)}
                      </span>
                    </div>
                  </div>
                  <div className="h-1 w-full overflow-hidden bg-border/40">
                    <div className="h-full bg-chart-3/85" style={{ width: `${tokPct}%` }} />
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </div>
    </div>
  );
}
