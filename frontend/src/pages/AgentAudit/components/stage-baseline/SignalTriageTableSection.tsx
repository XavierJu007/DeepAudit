import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Check, ChevronDown } from "lucide-react";
import { cn } from "@/shared/utils/utils";
import { DEFAULT_RULE_ROWS, type ScanBreakdownSignalRule } from "./helpers";

export interface SignalTriageTableSectionProps {
  signalRules: ScanBreakdownSignalRule[];
  totalSignalTriaged: number;
  totalSignalHits: number;
  firstSignalIdByRule: Map<string, string>;
  onOpenSignal?: (signalId: string) => void;
  onJumpSignals?: () => void;
}

export function SignalTriageTableSection({
  signalRules,
  totalSignalTriaged,
  totalSignalHits,
  firstSignalIdByRule,
  onOpenSignal,
  onJumpSignals,
}: SignalTriageTableSectionProps) {
  const { t: translate } = useTranslation();
  const [expandRules, setExpandRules] = useState(false);

  const visibleRules = expandRules ? signalRules : signalRules.slice(0, DEFAULT_RULE_ROWS);
  const hiddenRulesCount = Math.max(0, signalRules.length - visibleRules.length);

  return (
    <section className="space-y-3">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h3 className="text-sm font-semibold text-foreground">
          {translate("agent:stageBaselineSignalTableTitle", { defaultValue: "扫描线索核对表" })}
        </h3>
        <span className="font-mono text-xs tabular-nums text-muted-foreground">
          {translate("agent:stageBaselineTriagedSummary", {
            triaged: totalSignalTriaged,
            total: totalSignalHits,
            defaultValue: "已核对 {{triaged}} / {{total}}",
          })}
        </span>
      </div>

      {signalRules.length === 0 ? (
        <p className="border-y border-border/50 py-6 text-center text-xs text-muted-foreground">
          {translate("agent:stageBaselineNoSignals", {
            defaultValue: "基线侦察未产生静态规则线索。",
          })}
        </p>
      ) : (
        <div className="overflow-x-auto border-y border-border/60">
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-border/60 text-[11px] font-medium text-muted-foreground">
                <th scope="col" className="py-2 pr-4 font-medium">
                  {translate("agent:stageBaselineColRule", { defaultValue: "规则" })}
                </th>
                <th scope="col" className="w-24 px-3 py-2 text-right font-medium">
                  {translate("agent:stageBaselineColFiles", { defaultValue: "涉及文件" })}
                </th>
                <th scope="col" className="w-20 px-3 py-2 text-right font-medium">
                  {translate("agent:stageBaselineColHits", { defaultValue: "命中" })}
                </th>
                <th scope="col" className="w-32 py-2 pl-3 text-right font-medium">
                  {translate("agent:stageBaselineColTriaged", { defaultValue: "已核对" })}
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border/40">
              {visibleRules.map((rule) => {
                const sigId = firstSignalIdByRule.get(rule.rule_id);
                const allTriaged = rule.hits > 0 && rule.triaged >= rule.hits;
                const ratio =
                  rule.hits > 0 ? Math.min(100, Math.round((rule.triaged / rule.hits) * 100)) : 0;
                const clickable = Boolean((onOpenSignal && sigId) || onJumpSignals);

                return (
                  <tr key={rule.rule_id} className="transition-colors hover:bg-surface-hover/40">
                    <td className="py-2.5 pr-4 align-top">
                      {clickable ? (
                        <button
                          type="button"
                          onClick={() => {
                            if (onOpenSignal && sigId) onOpenSignal(sigId);
                            else onJumpSignals?.();
                          }}
                          className="group inline-flex flex-col text-left focus-visible:outline-none"
                        >
                          <span className="break-all font-mono font-medium text-foreground group-hover:text-primary group-hover:underline">
                            {rule.rule_id}
                          </span>
                          {rule.label && rule.label !== rule.rule_id && (
                            <span className="mt-0.5 line-clamp-1 text-[11px] text-muted-foreground">
                              {rule.label}
                            </span>
                          )}
                        </button>
                      ) : (
                        <div className="flex flex-col">
                          <span className="break-all font-mono font-medium text-foreground">
                            {rule.rule_id}
                          </span>
                          {rule.label && rule.label !== rule.rule_id && (
                            <span className="mt-0.5 line-clamp-1 text-[11px] text-muted-foreground">
                              {rule.label}
                            </span>
                          )}
                        </div>
                      )}
                    </td>
                    <td className="px-3 py-2.5 text-right align-top font-mono tabular-nums text-muted-foreground">
                      {rule.files_count}
                    </td>
                    <td className="px-3 py-2.5 text-right align-top font-mono font-medium tabular-nums text-foreground">
                      {rule.hits}
                    </td>
                    <td className="py-2.5 pl-3 text-right align-top font-mono tabular-nums">
                      <div className="inline-flex items-center justify-end gap-1.5">
                        {allTriaged && <Check className="size-3 text-success" />}
                        <span className={cn(allTriaged ? "text-success" : "text-muted-foreground")}>
                          {rule.triaged}/{rule.hits}
                        </span>
                      </div>
                      <div className="ml-auto mt-1 h-0.5 w-16 overflow-hidden bg-border/50">
                        <div
                          className={cn("h-full", allTriaged ? "bg-success" : "bg-primary/75")}
                          style={{ width: `${ratio}%` }}
                        />
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {(hiddenRulesCount > 0 || (expandRules && signalRules.length > DEFAULT_RULE_ROWS)) && (
        <button
          type="button"
          onClick={() => setExpandRules((prev) => !prev)}
          className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground"
        >
          <span>
            {expandRules
              ? translate("agent:stageCollapseList", { defaultValue: "收起" })
              : translate("agent:stageExpandRemaining", {
                  count: hiddenRulesCount,
                  defaultValue: "展开其余 {{count}} 项",
                })}
          </span>
          <ChevronDown
            className={cn("size-3.5 transition-transform", expandRules && "rotate-180")}
          />
        </button>
      )}
    </section>
  );
}
