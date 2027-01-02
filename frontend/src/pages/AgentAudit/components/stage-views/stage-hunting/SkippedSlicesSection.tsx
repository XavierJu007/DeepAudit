import { Loader2 } from "lucide-react";
import { useTranslation } from "react-i18next";
import { ChoiceIndicator } from "@/components/ui/ChoiceIndicator";
import type { AuditSlice } from "@/shared/api/agentTasks";
import { cn } from "@/shared/utils/utils";
import { formatTitle } from "../../../utils";
import { priorityColor } from "../helpers";

export interface SkippedSlicesSectionProps {
  skippedScopeSlices: AuditSlice[];
  skippedBudgetSlices: AuditSlice[];
  selectedSliceIds: Set<string>;
  validSelectedCount: number;
  allSkippedSelected: boolean;
  expandingSlices: boolean;
  onToggleSlice: (sliceId: string) => void;
  onToggleSelectAll: () => void;
  onExpandSelected: () => void;
}

/** Renders skipped_scope and skipped_budget slice groups with multi-select deep-dive action. */
export function SkippedSlicesSection({
  skippedScopeSlices,
  skippedBudgetSlices,
  selectedSliceIds,
  validSelectedCount,
  allSkippedSelected,
  expandingSlices,
  onToggleSlice,
  onToggleSelectAll,
  onExpandSelected,
}: SkippedSlicesSectionProps) {
  const { t: translate } = useTranslation();

  const sections = [
    {
      kind: "skipped_scope" as const,
      items: skippedScopeSlices,
      title: translate("agent:skippedScopeGroupTitle", {
        defaultValue: "档位跳过切片",
      }),
      hint: translate("agent:skippedScopeGroupHint", {
        defaultValue: "当前审计档位未覆盖的次级切片，勾选后可按需追加深挖。",
      }),
      badge: translate("agent:skippedScopeBadge", {
        defaultValue: "档位跳过",
      }),
      accentBorder: "border-primary/60",
      badgeTone: "text-primary",
    },
    {
      kind: "skipped_budget" as const,
      items: skippedBudgetSlices,
      title: translate("agent:skippedBudgetGroupTitle", {
        defaultValue: "预算跳过切片",
      }),
      hint: translate("agent:skippedBudgetGroupHint", {
        defaultValue: "因 Token 或时间配额暂缓的切片，勾选后可追加深挖。",
      }),
      badge: translate("agent:skippedBudgetBadge", {
        defaultValue: "预算跳过",
      }),
      accentBorder: "border-warning/60",
      badgeTone: "text-warning",
    },
  ].filter((section) => section.items.length > 0);

  return (
    <div className="space-y-4 border-t border-border/60 pt-4 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
          <h4 className="text-xs font-semibold text-foreground">
            {translate("agent:skippedSlicesHeading", {
              defaultValue: "跳过 / 暂缓切片",
            })}
          </h4>
          {skippedScopeSlices.length > 0 && (
            <span className="font-mono text-[11px] text-primary">
              {translate("agent:skippedScopeBadge", { defaultValue: "档位跳过" })}{" "}
              {skippedScopeSlices.length}
            </span>
          )}
          {skippedBudgetSlices.length > 0 && (
            <span className="font-mono text-[11px] text-warning">
              {translate("agent:skippedBudgetBadge", { defaultValue: "预算跳过" })}{" "}
              {skippedBudgetSlices.length}
            </span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <button
            type="button"
            disabled={expandingSlices}
            onClick={onToggleSelectAll}
            className="text-xs text-muted-foreground underline-offset-2 transition-colors hover:text-foreground hover:underline disabled:opacity-50"
          >
            {allSkippedSelected
              ? translate("agent:clearSelectedSlices", { defaultValue: "清空勾选" })
              : translate("agent:selectAllSkippedSlices", {
                  defaultValue: "全选跳过切片",
                })}
          </button>

          <button
            type="button"
            disabled={expandingSlices || validSelectedCount === 0}
            onClick={onExpandSelected}
            className="inline-flex h-8 items-center gap-1.5 border border-primary/60 bg-primary/10 px-3 font-mono text-xs font-medium text-primary transition-colors hover:bg-primary/20 disabled:cursor-not-allowed disabled:opacity-45"
          >
            {expandingSlices && (
              <Loader2 className="size-3.5 motion-safe:animate-spin" />
            )}
            <span>
              {expandingSlices
                ? translate("agent:expandingSlices", {
                    defaultValue: "正在提交追加深挖…",
                  })
                : validSelectedCount > 0
                  ? translate("agent:expandSelectedSlicesCount", {
                      count: validSelectedCount,
                      defaultValue: "追加深挖选中切片 ({{count}})",
                    })
                  : translate("agent:expandSelectedSlices", {
                      defaultValue: "追加深挖选中切片",
                    })}
            </span>
          </button>
        </div>
      </div>

      {sections.map((section) => (
        <div
          key={section.kind}
          data-slice-group={section.kind}
          className="space-y-1.5"
        >
          <div
            className={cn(
              "border-l-2 pl-2.5 py-0.5 space-y-0.5",
              section.accentBorder,
            )}
          >
            <div className="flex items-baseline justify-between gap-2">
              <span className="font-medium text-foreground">{section.title}</span>
              <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                {section.items.length}
              </span>
            </div>
            <p className="text-[11px] text-muted-foreground">{section.hint}</p>
          </div>

          <ul className="divide-y divide-border/40 border-y border-border/50">
            {section.items.map((slice) => {
              const title = formatTitle(slice.title || slice.slice_key);
              const checked = selectedSliceIds.has(slice.id);
              return (
                <li
                  key={slice.id}
                  data-slice-status={section.kind}
                  className={cn(
                    "flex flex-wrap items-center justify-between gap-x-4 gap-y-1 py-2 transition-colors hover:bg-surface-hover/40",
                    checked && "bg-primary/[0.05]",
                  )}
                >
                  <label className="flex min-w-0 flex-1 cursor-pointer items-center gap-2.5">
                    <ChoiceIndicator
                      type="checkbox"
                      checked={checked}
                      disabled={expandingSlices}
                      aria-label={translate("agent:selectSliceCheckbox", {
                        title,
                        defaultValue: "选择切片 {{title}}",
                      })}
                      onChange={() => onToggleSlice(slice.id)}
                    />
                    <span
                      className={cn(
                        "shrink-0 font-mono text-[11px] font-semibold",
                        priorityColor(slice.priority),
                      )}
                    >
                      {slice.priority}
                    </span>
                    <span className="min-w-0 truncate font-medium text-foreground">
                      {title}
                    </span>
                  </label>

                  <div className="flex shrink-0 items-center gap-3 font-mono text-[11px] tabular-nums">
                    <span className="text-muted-foreground">
                      {slice.target_files.length}{" "}
                      {translate("agent:files", { defaultValue: "文件 /" }).replace(
                        /\s*\/\s*$/,
                        "",
                      )}
                    </span>
                    <span className={cn("font-medium", section.badgeTone)}>
                      {section.badge}
                    </span>
                  </div>
                </li>
              );
            })}
          </ul>
        </div>
      ))}
    </div>
  );
}
