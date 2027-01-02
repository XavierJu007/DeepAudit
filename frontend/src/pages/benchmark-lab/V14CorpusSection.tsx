import { useTranslation } from "react-i18next";
import type { BenchmarkV14CorpusMetrics } from "@/shared/api/observabilityLab";
import { cn } from "@/shared/utils/utils";
import { formatDurationMs, formatPct } from "./formatters";

interface V14CorpusSectionProps {
  corpus: BenchmarkV14CorpusMetrics;
  runDurationMs: number;
}

export function V14CorpusSection({ corpus, runDurationMs }: V14CorpusSectionProps) {
  const { t: translate } = useTranslation();

  return (
    <section
      data-v14-scorecard=""
      aria-label={translate("agent:benchmarkV14Title")}
      className="space-y-4"
    >
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h3 className="text-sm font-semibold text-foreground">
          {translate("agent:benchmarkV14Title")}
        </h3>
        <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
          TP {corpus.tp} · FN {corpus.fn} · TN {corpus.tn} · FP {corpus.fp} ·{" "}
          {formatDurationMs(corpus.duration_ms ?? runDurationMs)}
        </span>
      </div>

      <dl className="grid grid-cols-2 divide-y divide-border/50 border-y border-border/60 sm:grid-cols-4 sm:divide-x sm:divide-y-0">
        <div className="py-3 sm:pr-4">
          <dt className="text-[11px] text-muted-foreground">
            {translate("agent:benchmarkKpiPrecision")}
          </dt>
          <dd
            className={cn(
              "mt-1 font-mono text-2xl font-semibold tabular-nums",
              corpus.precision >= 0.9 ? "text-success" : "text-warning",
            )}
          >
            {formatPct(corpus.precision)}
          </dd>
        </div>
        <div className="py-3 sm:px-4">
          <dt className="text-[11px] text-muted-foreground">
            {translate("agent:benchmarkKpiRecall")}
          </dt>
          <dd
            className={cn(
              "mt-1 font-mono text-2xl font-semibold tabular-nums",
              corpus.recall >= 0.9 ? "text-success" : "text-warning",
            )}
          >
            {formatPct(corpus.recall)}
          </dd>
        </div>
        <div className="py-3 sm:px-4">
          <dt className="text-[11px] text-muted-foreground">
            {translate("agent:benchmarkV14F1")}
          </dt>
          <dd className="mt-1 font-mono text-2xl font-semibold tabular-nums text-foreground">
            {formatPct(corpus.f1)}
          </dd>
        </div>
        <div className="py-3 sm:pl-4">
          <dt className="text-[11px] text-muted-foreground">
            {translate("agent:benchmarkV14HighCritRecall")}
          </dt>
          <dd
            className={cn(
              "mt-1 font-mono text-2xl font-semibold tabular-nums",
              corpus.high_crit_recall >= 0.9 ? "text-success" : "text-warning",
            )}
          >
            {formatPct(corpus.high_crit_recall)}
          </dd>
        </div>
      </dl>

      <dl className="grid grid-cols-2 gap-x-4 gap-y-3 border-b border-border/60 pb-4 sm:grid-cols-3 lg:grid-cols-6">
        <div>
          <dt className="text-[11px] text-muted-foreground">
            {translate("agent:benchmarkV14NegCtrlFpRate")}
          </dt>
          <dd
            className={cn(
              "mt-0.5 font-mono text-sm font-semibold tabular-nums",
              corpus.negative_control_fp_rate === 0 ? "text-success" : "text-severity-critical",
            )}
          >
            {formatPct(corpus.negative_control_fp_rate)}
          </dd>
        </div>
        <div>
          <dt className="text-[11px] text-muted-foreground">
            {translate("agent:benchmarkV14TruthCatchRate")}
          </dt>
          <dd className="mt-0.5 font-mono text-sm font-semibold tabular-nums text-foreground">
            {formatPct(corpus.truth_conflict_catch_rate)}
          </dd>
        </div>
        <div>
          <dt className="text-[11px] text-muted-foreground">
            {translate("agent:benchmarkV14SecondOrderRecall")}
          </dt>
          <dd className="mt-0.5 font-mono text-sm font-semibold tabular-nums text-foreground">
            {formatPct(corpus.second_order_recall)}
          </dd>
        </div>
        <div>
          <dt className="text-[11px] text-muted-foreground">
            {translate("agent:benchmarkV14BizLogicRecall")}
          </dt>
          <dd className="mt-0.5 font-mono text-sm font-semibold tabular-nums text-foreground">
            {formatPct(corpus.business_logic_recall)}
          </dd>
        </div>
        <div>
          <dt className="text-[11px] text-muted-foreground">
            {translate("agent:benchmarkV14GadgetRecall")}
          </dt>
          <dd className="mt-0.5 font-mono text-sm font-semibold tabular-nums text-foreground">
            {formatPct(corpus.gadget_recall)}
          </dd>
        </div>
        <div>
          <dt className="text-[11px] text-muted-foreground">
            {translate("agent:benchmarkV14FullstackRecall")}
          </dt>
          <dd className="mt-0.5 font-mono text-sm font-semibold tabular-nums text-foreground">
            {formatPct(corpus.fullstack_gap_recall)}
          </dd>
        </div>
      </dl>

      {Object.keys(corpus.per_stack ?? {}).length > 0 && (
        <div className="space-y-2">
          <h4 className="text-xs font-semibold text-foreground">
            {translate("agent:benchmarkV14PerStackTitle")}
          </h4>
          <div className="overflow-x-auto border-y border-border/60">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-border/60 text-[11px] font-medium text-muted-foreground">
                  <th scope="col" className="py-2 pr-3 font-medium whitespace-nowrap">
                    {translate("agent:benchmarkV14ColStack")}
                  </th>
                  <th scope="col" className="px-3 py-2 text-right font-medium">
                    TP
                  </th>
                  <th scope="col" className="px-3 py-2 text-right font-medium">
                    FN
                  </th>
                  <th scope="col" className="px-3 py-2 text-right font-medium">
                    TN
                  </th>
                  <th scope="col" className="px-3 py-2 text-right font-medium">
                    FP
                  </th>
                  <th scope="col" className="px-3 py-2 text-right font-medium">
                    {translate("agent:benchmarkMetricPrecision")}
                  </th>
                  <th scope="col" className="px-3 py-2 text-right font-medium">
                    {translate("agent:benchmarkMetricRecall")}
                  </th>
                  <th scope="col" className="py-2 pl-3 text-right font-medium">
                    F1
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/40">
                {Object.entries(corpus.per_stack).map(([stack, stats]) => (
                  <tr key={stack} data-v14-stack={stack}>
                    <td className="py-2 pr-3 font-mono font-medium text-foreground whitespace-nowrap">
                      {stack}
                    </td>
                    <td className="px-3 py-2 text-right font-mono tabular-nums text-foreground">
                      {stats.tp}
                    </td>
                    <td className="px-3 py-2 text-right font-mono tabular-nums text-muted-foreground">
                      {stats.fn}
                    </td>
                    <td className="px-3 py-2 text-right font-mono tabular-nums text-foreground">
                      {stats.tn}
                    </td>
                    <td
                      className={cn(
                        "px-3 py-2 text-right font-mono tabular-nums",
                        stats.fp > 0
                          ? "font-semibold text-severity-critical"
                          : "text-muted-foreground",
                      )}
                    >
                      {stats.fp}
                    </td>
                    <td className="px-3 py-2 text-right font-mono tabular-nums text-foreground">
                      {formatPct(stats.precision)}
                    </td>
                    <td className="px-3 py-2 text-right font-mono tabular-nums text-foreground">
                      {formatPct(stats.recall)}
                    </td>
                    <td className="py-2 pl-3 text-right font-mono tabular-nums text-foreground">
                      {formatPct(stats.f1)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {(corpus.missed_tps?.length ?? 0) > 0 && (
        <div className="space-y-1 text-xs">
          <h4 className="font-medium text-warning">
            {translate("agent:benchmarkV14MissedTitle", {
              count: corpus.missed_tps!.length,
            })}
          </h4>
          <ul className="list-disc pl-4 font-mono text-[11px] text-muted-foreground">
            {corpus.missed_tps!.map((m) => (
              <li key={m.id}>
                {m.id} · {m.stack} · {m.file_path}
              </li>
            ))}
          </ul>
        </div>
      )}

      {(corpus.false_positives?.length ?? 0) > 0 && (
        <div className="space-y-1 text-xs">
          <h4 className="font-medium text-severity-critical">
            {translate("agent:benchmarkV14FalsePosTitle", {
              count: corpus.false_positives!.length,
            })}
          </h4>
          <ul className="list-disc pl-4 font-mono text-[11px] text-muted-foreground">
            {corpus.false_positives!.map((fp) => (
              <li key={fp.id}>
                {fp.id} · {fp.stack} · {fp.reason}
              </li>
            ))}
          </ul>
        </div>
      )}
    </section>
  );
}
