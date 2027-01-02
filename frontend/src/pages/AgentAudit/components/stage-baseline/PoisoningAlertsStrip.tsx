import { useState } from "react";
import { useTranslation } from "react-i18next";
import { ChevronDown, ShieldAlert } from "lucide-react";
import { cn } from "@/shared/utils/utils";
import {
  DEFAULT_POISONING_ROWS,
  SEVERITY_DOT_CLASS,
  SEVERITY_TEXT_CLASS,
  type PoisoningAlertLike,
} from "./helpers";

export function PoisoningAlertsStrip({
  poisoningAlerts,
}: {
  poisoningAlerts: PoisoningAlertLike[];
}) {
  const { t: translate } = useTranslation();
  const [expandPoisoning, setExpandPoisoning] = useState(false);

  if (poisoningAlerts.length === 0) return null;

  const visiblePoisoningAlerts = expandPoisoning
    ? poisoningAlerts
    : poisoningAlerts.slice(0, DEFAULT_POISONING_ROWS);
  const hiddenPoisoningCount = Math.max(0, poisoningAlerts.length - visiblePoisoningAlerts.length);

  const poisoningKindLabel = (rawKind?: string): string => {
    const norm = (rawKind || "").trim().toLowerCase();
    switch (norm) {
      case "trojan_source_bidi":
        return translate("agent:poisoningKindTrojanBidi", {
          defaultValue: "Trojan Source BiDi 隐蔽字符",
        });
      case "hidden_zero_width":
        return translate("agent:poisoningKindZeroWidth", {
          defaultValue: "隐藏零宽字符 / BOM",
        });
      case "delimiter_spoofing":
        return translate("agent:poisoningKindDelimiterSpoofing", {
          defaultValue: "围栏标签伪造",
        });
      case "llm_control_token":
        return translate("agent:poisoningKindControlToken", {
          defaultValue: "LLM 控制令牌注入",
        });
      case "prompt_injection_override":
        return translate("agent:poisoningKindPromptOverride", {
          defaultValue: "提示词越权覆写",
        });
      case "verdict_manipulation":
        return translate("agent:poisoningKindVerdictManipulation", {
          defaultValue: "裁决操纵注入",
        });
      case "waf_fp_laundering":
        return translate("agent:poisoningKindWafLaundering", {
          defaultValue: "WAF 误报洗白声明",
        });
      case "spoofed_tool_call":
        return translate("agent:poisoningKindSpoofedToolCall", {
          defaultValue: "伪造工具调用载荷",
        });
      default:
        return rawKind || translate("agent:poisoningKindUnknown", { defaultValue: "疑似投毒" });
    }
  };

  return (
    <section
      aria-label={translate("agent:stageBaselinePoisoningTitle", {
        defaultValue: "提示词投毒与 Trojan Source 告警",
      })}
      data-poisoning-strip=""
      className="space-y-2.5 border-l-2 border-severity-high bg-severity-high/[0.04] py-3 pl-3.5 pr-3"
    >
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <ShieldAlert className="size-4 shrink-0 text-severity-high" />
          <h3 className="text-sm font-semibold text-foreground">
            {translate("agent:stageBaselinePoisoningTitle", {
              defaultValue: "提示词投毒与 Trojan Source 告警",
            })}
          </h3>
          <span className="font-mono text-xs font-medium tabular-nums text-severity-high">
            {translate("agent:stageBaselinePoisoningCount", {
              count: poisoningAlerts.length,
              defaultValue: "{{count}} 条告警",
            })}
          </span>
        </div>
        <span className="text-[11px] text-muted-foreground">
          {translate("agent:stageBaselinePoisoningHint", {
            defaultValue: "仓库源码中检测到可疑指令注入或隐蔽字符，审计上下文已自动隔离中和。",
          })}
        </span>
      </div>

      <ul className="divide-y divide-border/40 border-t border-border/50 text-xs">
        {visiblePoisoningAlerts.map((alert, idx) => {
          const sev = (alert.severity || "medium").toLowerCase();
          const loc = alert.file_path
            ? typeof alert.line === "number" && alert.line > 0
              ? `${alert.file_path}:${alert.line}`
              : alert.file_path
            : "";
          return (
            <li
              key={`${alert.kind || "alert"}-${alert.file_path || idx}-${alert.line || idx}-${idx}`}
              data-poisoning-kind={alert.kind || "unknown"}
              className="space-y-1 py-2"
            >
              <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1">
                <div className="flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-0.5">
                  <span
                    className={cn(
                      "inline-flex shrink-0 items-center gap-1 font-mono text-[11px] font-semibold uppercase",
                      SEVERITY_TEXT_CLASS[sev] ?? SEVERITY_TEXT_CLASS.medium,
                    )}
                  >
                    <span
                      aria-hidden="true"
                      className={cn(
                        "size-1.5 rounded-full",
                        SEVERITY_DOT_CLASS[sev] ?? SEVERITY_DOT_CLASS.medium,
                      )}
                    />
                    {sev}
                  </span>
                  <span className="font-medium text-foreground">
                    {poisoningKindLabel(alert.kind)}
                  </span>
                  {alert.kind && (
                    <span className="font-mono text-[11px] text-muted-foreground">
                      {alert.kind}
                    </span>
                  )}
                </div>
                {loc && (
                  <span className="break-all font-mono text-[11px] text-muted-foreground">
                    {loc}
                  </span>
                )}
              </div>
              {alert.excerpt && (
                <p className="overflow-x-auto break-all bg-surface-sunken/70 px-2 py-1 font-mono text-[11px] text-foreground/85">
                  {alert.excerpt}
                </p>
              )}
            </li>
          );
        })}
      </ul>

      {(hiddenPoisoningCount > 0 ||
        (expandPoisoning && poisoningAlerts.length > DEFAULT_POISONING_ROWS)) && (
        <button
          type="button"
          onClick={() => setExpandPoisoning((prev) => !prev)}
          className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground"
        >
          <span>
            {expandPoisoning
              ? translate("agent:stageCollapseList", { defaultValue: "收起" })
              : translate("agent:stageExpandRemaining", {
                  count: hiddenPoisoningCount,
                  defaultValue: "展开其余 {{count}} 项",
                })}
          </span>
          <ChevronDown
            className={cn("size-3.5 transition-transform", expandPoisoning && "rotate-180")}
          />
        </button>
      )}
    </section>
  );
}
