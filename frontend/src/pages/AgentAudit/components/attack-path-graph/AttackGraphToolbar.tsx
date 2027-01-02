import { useTranslation } from "react-i18next";
import { Minus, Plus, RotateCcw } from "lucide-react";
import { Button } from "@/components/ui/button";
import { ThemedSelect } from "@/components/ui/ThemedSelect";
import { cn } from "@/shared/utils/utils";
import { MAX_ZOOM, MIN_ZOOM, severityDotClass } from "./layout";
import type { CallChainItem } from "./types";

export interface AttackGraphToolbarProps {
  chainsCount: number;
  safeIndex: number;
  activeChain: CallChainItem;
  chainOptions: Array<{ value: string; label: string }>;
  onChainChange: (value: string) => void;
  zoom: number;
  onZoomIn: () => void;
  onZoomOut: () => void;
  onResetZoomAndPan: () => void;
}

export function AttackGraphToolbar({
  chainsCount,
  safeIndex,
  activeChain,
  chainOptions,
  onChainChange,
  zoom,
  onZoomIn,
  onZoomOut,
  onResetZoomAndPan,
}: AttackGraphToolbarProps) {
  const { t: translate } = useTranslation();

  return (
    <div className="flex flex-wrap items-center justify-between gap-2 border-y border-border/60 py-2">
      <div className="flex min-w-0 flex-1 flex-wrap items-center gap-3">
        {chainsCount > 1 ? (
          <div className="min-w-[16rem] max-w-md flex-1">
            <ThemedSelect
              ariaLabel={translate("agent:attackGraphSelectChain")}
              value={String(safeIndex)}
              onValueChange={onChainChange}
              options={chainOptions}
              triggerClassName="h-8 text-xs"
            />
          </div>
        ) : (
          <div className="flex min-w-0 flex-wrap items-center gap-2 font-mono text-xs text-foreground">
            <span
              aria-hidden="true"
              className={cn("h-1.5 w-1.5 shrink-0 rounded-full", severityDotClass(activeChain.severity))}
            />
            <span className="truncate">{activeChain.entrypoint_label || activeChain.entrypoint_file || "—"}</span>
            <span className="text-muted-foreground">→</span>
            <span className="truncate text-primary">{activeChain.sink_label || "—"}</span>
          </div>
        )}

        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-muted-foreground">
          {activeChain.cwe_id && <span>{activeChain.cwe_id}</span>}
          {activeChain.pattern_id && <span>{activeChain.pattern_id}</span>}
        </div>
      </div>

      <div className="flex items-center gap-1 border-l border-border/50 pl-2">
        <Button
          type="button"
          variant="ghost"
          size="sm"
          className="h-7 w-7 p-0 text-muted-foreground hover:text-foreground"
          aria-label={translate("agent:attackGraphZoomOut")}
          onClick={onZoomOut}
          disabled={zoom <= MIN_ZOOM}
        >
          <Minus className="h-3.5 w-3.5" />
        </Button>
        <span
          data-testid="attack-graph-zoom-value"
          className="min-w-[3rem] text-center font-mono text-[11px] tabular-nums text-muted-foreground"
        >
          {Math.round(zoom * 100)}%
        </span>
        <Button
          type="button"
          variant="ghost"
          size="sm"
          className="h-7 w-7 p-0 text-muted-foreground hover:text-foreground"
          aria-label={translate("agent:attackGraphZoomIn")}
          onClick={onZoomIn}
          disabled={zoom >= MAX_ZOOM}
        >
          <Plus className="h-3.5 w-3.5" />
        </Button>
        <Button
          type="button"
          variant="ghost"
          size="sm"
          className="h-7 px-2 text-[11px] text-muted-foreground hover:text-foreground"
          aria-label={translate("agent:attackGraphZoomReset")}
          onClick={onResetZoomAndPan}
        >
          <RotateCcw className="mr-1 h-3 w-3" />
          {translate("agent:attackGraphZoomReset")}
        </Button>
      </div>
    </div>
  );
}
