import { useTranslation } from "react-i18next";
import { ShieldAlert } from "lucide-react";
import type { SourceFileResponse } from "@/shared/api/interactiveWorkbench";
import { locationLabel } from "../../workbench";
import { Severity } from "../WorkbenchUI";

export interface RelatedFindingsBarProps {
  findingRefs: SourceFileResponse["finding_refs"];
  onSelectFinding?: (findingId: string) => void;
}

export function RelatedFindingsBar({ findingRefs, onSelectFinding }: RelatedFindingsBarProps) {
  const { t: translate } = useTranslation();
  if (findingRefs.length === 0) return null;

  return (
    <div className="shrink-0 border-b border-border/50 bg-surface-sunken/50 px-4 py-2">
      <div className="mb-1.5 flex items-center gap-1.5 text-[11px] font-medium text-muted-foreground">
        <ShieldAlert className="size-3.5 text-severity-high" />
        <span>
          {translate("agent:sourceDrawerRelatedFindings", {
            count: findingRefs.length,
            defaultValue: "关联漏洞 ({{count}})",
          })}
        </span>
      </div>
      <ul className="divide-y divide-border/40 text-xs">
        {findingRefs.map((ref) => {
          const range = locationLabel(null, ref.line_start, ref.line_end ?? null);
          return (
            <li key={ref.finding_id} className="flex items-center justify-between gap-2 py-1">
              <div className="flex min-w-0 items-center gap-2">
                <Severity value={ref.severity} />
                {onSelectFinding ? (
                  <button
                    type="button"
                    onClick={() => onSelectFinding(ref.finding_id)}
                    className="truncate text-left font-medium text-foreground underline-offset-2 hover:text-primary hover:underline"
                  >
                    {ref.title}
                  </button>
                ) : (
                  <span className="truncate font-medium text-foreground">{ref.title}</span>
                )}
              </div>
              {range && (
                <span className="shrink-0 font-mono text-[11px] tabular-nums text-muted-foreground">
                  {range}
                </span>
              )}
            </li>
          );
        })}
      </ul>
    </div>
  );
}
