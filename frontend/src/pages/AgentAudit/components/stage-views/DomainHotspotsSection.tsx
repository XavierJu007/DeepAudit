import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { ChevronDown } from "lucide-react";
import type { AgentTask } from "@/shared/api/agentTasks";
import { cn } from "@/shared/utils/utils";
import {
  extractDomainHotspots,
  readNonNegativeCount,
  type ParsedDomainHotspots,
} from "./helpers";

function HotspotGroup({
  title,
  data,
  metrics,
  barClass,
  dataAttr,
}: {
  title: string;
  data: ParsedDomainHotspots;
  metrics: string[];
  barClass: string;
  dataAttr: string;
}) {
  const { t: translate } = useTranslation();
  const [expanded, setExpanded] = useState(false);
  const maxScore = Math.max(1, data.files[0]?.score ?? 100, 100);
  const visible = expanded ? data.files : data.files.slice(0, 8);
  const hiddenCount = Math.max(0, data.files.length - visible.length);

  return (
    <div data-domain-hotspots={dataAttr} className="space-y-2">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h4 className="text-xs font-semibold text-foreground">{title}</h4>
        {metrics.length > 0 && (
          <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 font-mono text-[11px] tabular-nums text-muted-foreground">
            {metrics.map((label, idx) => (
              <span key={idx}>{label}</span>
            ))}
          </div>
        )}
      </div>
      {visible.length > 0 && (
        <ul className="divide-y divide-border/40 border-y border-border/50 text-xs">
          {visible.map((item) => (
            <li key={item.path} className="flex items-center gap-3 py-1.5">
              <span className="min-w-0 flex-1 break-all font-mono text-[11px] text-foreground">
                {item.path}
              </span>
              <span
                aria-hidden="true"
                className="hidden h-1 w-20 shrink-0 overflow-hidden bg-border/40 sm:block"
              >
                <span
                  className={cn("block h-full", barClass)}
                  style={{ width: `${Math.min(100, (item.score / maxScore) * 100)}%` }}
                />
              </span>
              <span
                aria-label={`${translate("agent:hotspotScoreLabel")} ${item.score.toFixed(1)}`}
                className="w-10 shrink-0 text-right font-mono text-[11px] font-semibold tabular-nums text-foreground"
              >
                {item.score.toFixed(1)}
              </span>
            </li>
          ))}
        </ul>
      )}
      {(hiddenCount > 0 || (expanded && data.files.length > 8)) && (
        <button
          type="button"
          onClick={() => setExpanded((prev) => !prev)}
          className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground"
        >
          <span>
            {expanded
              ? translate("agent:hotspotShowLess")
              : translate("agent:hotspotShowMore", { value: hiddenCount })}
          </span>
          <ChevronDown className={cn("size-3.5 transition-transform", expanded && "rotate-180")} />
        </button>
      )}
    </div>
  );
}

export function DomainHotspotsSection({ task }: { task: AgentTask }) {
  const { t: translate } = useTranslation();
  const quality = useMemo(() => extractDomainHotspots(task, "quality_hotspots"), [task]);
  const performance = useMemo(() => extractDomainHotspots(task, "performance_hotspots"), [task]);

  if (!quality && !performance) return null;

  const qualityMetrics: string[] = [];
  if (quality) {
    const s = quality.summary;
    const total = readNonNegativeCount(s.total_findings);
    const maxCc = readNonNegativeCount(s.max_cyclomatic_complexity);
    const maxCog = readNonNegativeCount(s.max_cognitive_complexity);
    const clones = readNonNegativeCount(s.clone_cluster_count);
    const cycles = readNonNegativeCount(s.circular_dependency_count);
    const scanned = readNonNegativeCount(s.files_scanned);
    if (scanned != null && scanned > 0) qualityMetrics.push(translate("agent:hotspotFilesScanned", { value: scanned }));
    if (total != null && total > 0) qualityMetrics.push(translate("agent:hotspotTotalFindings", { value: total }));
    if (maxCc != null && maxCc > 0) qualityMetrics.push(translate("agent:hotspotMaxCc", { value: maxCc }));
    if (maxCog != null && maxCog > 0) qualityMetrics.push(translate("agent:hotspotMaxCog", { value: maxCog }));
    if (clones != null && clones > 0) qualityMetrics.push(translate("agent:hotspotClones", { value: clones }));
    if (cycles != null && cycles > 0) qualityMetrics.push(translate("agent:hotspotCycles", { value: cycles }));
  }

  const perfMetrics: string[] = [];
  if (performance) {
    const s = performance.summary;
    const total = readNonNegativeCount(s.total_findings);
    const nPlusOne = readNonNegativeCount(s.n_plus_one_count);
    const blockingAsync = readNonNegativeCount(s.blocking_async_count);
    const redos = readNonNegativeCount(s.redos_count);
    const quadratic = readNonNegativeCount(s.quadratic_count);
    const scanned = readNonNegativeCount(s.files_scanned);
    if (scanned != null && scanned > 0) perfMetrics.push(translate("agent:hotspotFilesScanned", { value: scanned }));
    if (total != null && total > 0) perfMetrics.push(translate("agent:hotspotTotalFindings", { value: total }));
    if (nPlusOne != null && nPlusOne > 0) perfMetrics.push(translate("agent:hotspotNPlusOne", { value: nPlusOne }));
    if (blockingAsync != null && blockingAsync > 0) perfMetrics.push(translate("agent:hotspotBlockingAsync", { value: blockingAsync }));
    if (redos != null && redos > 0) perfMetrics.push(translate("agent:hotspotRedos", { value: redos }));
    if (quadratic != null && quadratic > 0) perfMetrics.push(translate("agent:hotspotQuadratic", { value: quadratic }));
  }

  return (
    <section
      data-phase0-domain-hotspots=""
      aria-label={translate("agent:phase0HotspotsTitle")}
      className="space-y-4 border-b border-border/60 pb-5"
    >
      <h3 className="text-sm font-semibold text-foreground">
        {translate("agent:phase0HotspotsTitle")}
      </h3>
      <div className="space-y-4">
        {quality && (
          <HotspotGroup
            title={translate("agent:phase0QualityHotspotsTitle")}
            data={quality}
            metrics={qualityMetrics}
            barClass="bg-primary"
            dataAttr="quality"
          />
        )}
        {performance && (
          <HotspotGroup
            title={translate("agent:phase0PerfHotspotsTitle")}
            data={performance}
            metrics={perfMetrics}
            barClass="bg-amber-500"
            dataAttr="performance"
          />
        )}
      </div>
    </section>
  );
}
