import { GitCompare, RefreshCw } from "lucide-react";
import type { FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { ThemedSelect } from "@/components/ui/ThemedSelect";
import { cn } from "@/shared/utils/utils";
import type { BaselineOption } from "./types";

export interface BaselineSelectorToolbarProps {
  taskId: string;
  baselineOptions: BaselineOption[];
  selectedBaselineId: string;
  onSelectBaseline: (baselineId: string) => void;
  manualBaselineId: string;
  onManualBaselineChange: (value: string) => void;
  onManualSubmit: (event: FormEvent<HTMLFormElement>) => void;
  onRefresh: () => void;
  loadingMeta: boolean;
  loadingCompare: boolean;
}

/** Render the baseline selector dropdown, manual task ID form, and refresh action. */
export function BaselineSelectorToolbar({
  taskId,
  baselineOptions,
  selectedBaselineId,
  onSelectBaseline,
  manualBaselineId,
  onManualBaselineChange,
  onManualSubmit,
  onRefresh,
  loadingMeta,
  loadingCompare,
}: BaselineSelectorToolbarProps) {
  const { t: translate } = useTranslation();

  return (
    <div className="flex flex-col gap-2.5 border-b border-border/60 pb-3.5 sm:flex-row sm:flex-wrap sm:items-end">
      <div className="min-w-[12rem] flex-1 space-y-1">
        <label
          htmlFor="regression-baseline-select"
          className="flex items-center gap-1.5 text-[11px] font-medium text-muted-foreground"
        >
          <GitCompare className="size-3.5 text-primary" />
          <span>
            {translate("agent:compareBaselineLabel", { defaultValue: "Baseline Task" })}
          </span>
        </label>
        {baselineOptions.length > 0 ? (
          <ThemedSelect
            ariaLabel={translate("agent:compareBaselineLabel", {
              defaultValue: "Baseline Task",
            })}
            value={selectedBaselineId}
            onValueChange={onSelectBaseline}
            triggerClassName="h-8 w-full text-xs font-mono"
            options={baselineOptions.map((opt) => ({
              value: opt.id,
              label: opt.label,
            }))}
          />
        ) : (
          <div
            id="regression-baseline-select"
            className="flex h-8 items-center rounded border border-border/60 bg-surface-sunken px-2.5 text-[11px] text-muted-foreground"
          >
            {loadingMeta
              ? translate("agent:compareLoading", { defaultValue: "Loading comparison…" })
              : translate("agent:compareBaselinePlaceholder", {
                  defaultValue: "Select a baseline task",
                })}
          </div>
        )}
      </div>

      <form onSubmit={onManualSubmit} className="flex min-w-0 flex-1 items-end gap-1.5">
        <Input
          type="text"
          value={manualBaselineId}
          onChange={(event) => onManualBaselineChange(event.target.value)}
          aria-label={translate("agent:compareManualPlaceholder", {
            defaultValue: "Or paste baseline task ID",
          })}
          placeholder={translate("agent:compareManualPlaceholder", {
            defaultValue: "Or paste baseline task ID",
          })}
          className="h-8 flex-1 font-mono text-xs"
        />
        <Button
          type="submit"
          size="sm"
          variant="outline"
          disabled={!manualBaselineId.trim() || manualBaselineId.trim() === taskId || loadingCompare}
          className="h-8 shrink-0 px-2.5 text-xs"
        >
          {translate("agent:compareRunAction", { defaultValue: "Compare" })}
        </Button>
        <Button
          type="button"
          size="sm"
          variant="outline"
          disabled={!selectedBaselineId || loadingCompare}
          onClick={onRefresh}
          aria-label={translate("agent:compareRefreshAction", { defaultValue: "Refresh" })}
          className="h-8 w-8 shrink-0 p-0"
        >
          <RefreshCw className={cn("size-3.5", loadingCompare && "motion-safe:animate-spin")} />
        </Button>
      </form>
    </div>
  );
}
