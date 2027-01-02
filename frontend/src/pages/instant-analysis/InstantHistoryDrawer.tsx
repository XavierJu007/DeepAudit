import { ChevronRight, X } from "lucide-react";
import type React from "react";
import { useTranslation } from "react-i18next";
import { Button } from "@/components/ui/button";
import { ScrollArea } from "@/components/ui/scroll-area";
import { uiLocale } from "@/i18n";
import type { InstantAnalysis as InstantAnalysisType } from "@/shared/types";
import { cn } from "@/shared/utils/utils";

export interface InstantHistoryDrawerProps {
  historyRecords: InstantAnalysisType[];
  loadingHistory: boolean;
  selectedHistoryId: string | null;
  onViewRecord: (record: InstantAnalysisType) => void;
  onDeleteRecord: (e: React.MouseEvent, recordId: string) => void;
  onClearAll: () => void;
  onClose: () => void;
}

export function InstantHistoryDrawer({
  historyRecords,
  loadingHistory,
  selectedHistoryId,
  onViewRecord,
  onDeleteRecord,
  onClearAll,
  onClose,
}: InstantHistoryDrawerProps) {
  const { t: translate } = useTranslation();

  return (
    <section className="space-y-3 border-b border-border/60 pb-6">
      <div className="flex items-center justify-between">
        <h2 className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
          {translate("audit:analysisHistory")}
        </h2>
        <div className="flex items-center gap-2">
          {historyRecords.length > 0 && (
            <Button
              variant="ghost"
              size="sm"
              onClick={onClearAll}
              className="h-7 text-xs text-destructive hover:text-destructive"
            >
              {translate("audit:clearAll")}
            </Button>
          )}
          <Button variant="ghost" size="sm" onClick={onClose} className="h-7 w-7 p-0">
            <X className="w-3.5 h-3.5" />
          </Button>
        </div>
      </div>

      {loadingHistory ? (
        <p className="py-4 text-xs text-muted-foreground font-mono">
          {translate("common:loading")}
        </p>
      ) : historyRecords.length === 0 ? (
        <p className="py-4 text-xs text-muted-foreground">{translate("audit:noHistoryYet")}</p>
      ) : (
        <ScrollArea className="max-h-60">
          <div className="divide-y divide-border/40 pr-2">
            {historyRecords.map((record) => (
              <div
                key={record.id}
                onClick={() => onViewRecord(record)}
                className={cn(
                  "flex items-center justify-between gap-3 py-2.5 px-2 -mx-1 cursor-pointer transition-colors hover:bg-surface-hover/40",
                  selectedHistoryId === record.id && "bg-primary/5",
                )}
              >
                <div className="flex items-center gap-3 text-xs font-mono">
                  <span className="uppercase font-medium text-foreground">{record.language}</span>
                  <span className="text-muted-foreground tabular-nums">
                    {new Date(record.created_at).toLocaleString(uiLocale(), {
                      month: "2-digit",
                      day: "2-digit",
                      hour: "2-digit",
                      minute: "2-digit",
                    })}
                  </span>
                </div>
                <div className="flex items-center gap-3 text-xs font-mono tabular-nums text-muted-foreground">
                  <span>
                    {record.issues_count} {translate("audit:issues")}
                  </span>
                  <span>{(record.quality_score ?? 0).toFixed(1)}</span>
                  <button
                    type="button"
                    aria-label={translate("common:delete")}
                    onClick={(e) => onDeleteRecord(e, record.id)}
                    className="hover:text-destructive"
                  >
                    <X className="w-3.5 h-3.5" />
                  </button>
                  <ChevronRight className="w-3.5 h-3.5" />
                </div>
              </div>
            ))}
          </div>
        </ScrollArea>
      )}
    </section>
  );
}
