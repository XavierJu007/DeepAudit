import { useMemo } from "react";
import { useTranslation } from "react-i18next";
import { cn } from "@/shared/utils/utils";
import { formatDurationMs, formatPct } from "./formatters";
import type {
  V31FrontierMetric,
  V31FrontierMetricKey,
  V31FrontierSuite,
} from "./types";

export function normalizeV31FrontierMetrics(
  suite: V31FrontierSuite,
): Partial<Record<V31FrontierMetricKey, V31FrontierMetric>> {
  const checks = suite.checks;
  if (!checks) return suite;

  const out: Partial<Record<V31FrontierMetricKey, V31FrontierMetric>> = {};

  if (checks.field_sensitive_taint) {
    const c = checks.field_sensitive_taint;
    out.field_sensitive_taint = {
      passed: c.passed,
      ...(typeof c.positive_hit === "boolean" ? { recall: c.positive_hit ? 1 : 0 } : {}),
      ...(typeof c.sibling_negative_control_clean === "boolean"
        ? { neg_control_fp_rate: c.sibling_negative_control_clean ? 0 : 1 }
        : {}),
    };
  }
  if (checks.virtual_dispatch_di) {
    const c = checks.virtual_dispatch_di;
    out.virtual_dispatch_di = {
      passed: c.passed,
      recall: c.recall,
      cases_passed: c.hits,
      cases_total: c.total,
    };
  }
  if (checks.closure_async_taint) {
    const c = checks.closure_async_taint;
    out.closure_taint = {
      passed: c.passed,
      recall: c.recall,
      cases_passed: c.hits,
      cases_total: c.total,
    };
  }
  if (checks.symbolic_prover) {
    const c = checks.symbolic_prover;
    const detailParts = [
      typeof c.compound_bypass_status === "string"
        ? `bypass=${c.compound_bypass_status}`
        : "",
      typeof c.anchored_allowlist_status === "string"
        ? `allowlist=${c.anchored_allowlist_status}`
        : "",
      typeof c.unsat_core_size === "number" ? `unsat_core=${c.unsat_core_size}` : "",
    ].filter(Boolean);
    out.z3_compound_proof = {
      passed: c.passed,
      ...(typeof c.accuracy === "number" ? { precision: c.accuracy } : {}),
      ...(typeof c.compound_bypass_witness_found === "boolean"
        ? { sat_proven: c.compound_bypass_witness_found ? 1 : 0 }
        : {}),
      ...(typeof c.anchored_allowlist_status === "string"
        ? { unsat_proven: c.anchored_allowlist_status.toLowerCase().includes("unsat") ? 1 : 0 }
        : {}),
      ...(detailParts.length > 0 ? { detail: detailParts.join(" · ") } : {}),
    };
  }
  if (checks.redos_prover) {
    const c = checks.redos_prover;
    const maxTiming =
      Array.isArray(c.timings_ms) && c.timings_ms.length > 0
        ? Math.max(
            ...c.timings_ms.filter(
              (v): v is number => typeof v === "number" && Number.isFinite(v),
            ),
          )
        : undefined;
    const detailParts = [
      typeof c.catastrophic === "boolean" ? `catastrophic=${c.catastrophic}` : "",
      typeof c.growth_ratio === "number" ? `growth=${c.growth_ratio.toFixed(1)}×` : "",
      typeof c.timed_out_at === "number" ? `timeout@${c.timed_out_at}` : "",
    ].filter(Boolean);
    out.redos_timing_prover = {
      passed: c.passed,
      ...(typeof maxTiming === "number" && Number.isFinite(maxTiming)
        ? { elapsed_ms: maxTiming }
        : {}),
      ...(detailParts.length > 0 ? { detail: detailParts.join(" · ") } : {}),
    };
  }
  if (checks.incremental_index) {
    const c = checks.incremental_index;
    const detailParts = [
      typeof c.cold_elapsed_ms === "number" ? `cold=${formatDurationMs(c.cold_elapsed_ms)}` : "",
      typeof c.warm_elapsed_ms === "number" ? `warm=${formatDurationMs(c.warm_elapsed_ms)}` : "",
    ].filter(Boolean);
    out.incremental_index_speedup = {
      passed: c.passed,
      speedup: c.speedup,
      hit_ratio: c.hit_ratio,
      cases_passed: c.reused_files,
      cases_total: c.total_files,
      ...(detailParts.length > 0 ? { detail: detailParts.join(" · ") } : {}),
    };
  }
  return out;
}

interface V31FrontierSectionProps {
  v31Frontier: V31FrontierSuite | null | undefined;
}

export function V31FrontierSection({ v31Frontier }: V31FrontierSectionProps) {
  const { t: translate } = useTranslation();

  const v31FrontierCards = useMemo(() => {
    if (!v31Frontier) return [];
    const normalized = normalizeV31FrontierMetrics(v31Frontier);
    const defs: Array<{ key: V31FrontierMetricKey; title: string }> = [
      {
        key: "field_sensitive_taint",
        title: translate("agent:benchmarkV31FieldSensitive", {
          defaultValue: "Field-Sensitive Taint + Sibling Neg Control",
        }),
      },
      {
        key: "virtual_dispatch_di",
        title: translate("agent:benchmarkV31VirtualDispatch", {
          defaultValue: "Virtual Dispatch / DI",
        }),
      },
      {
        key: "closure_taint",
        title: translate("agent:benchmarkV31ClosureTaint", {
          defaultValue: "Closure Taint",
        }),
      },
      {
        key: "z3_compound_proof",
        title: translate("agent:benchmarkV31Z3Compound", {
          defaultValue: "Z3 Compound Bypass & Unsat Proof",
        }),
      },
      {
        key: "redos_timing_prover",
        title: translate("agent:benchmarkV31RedosProver", {
          defaultValue: "ReDoS Timing Prover",
        }),
      },
      {
        key: "incremental_index_speedup",
        title: translate("agent:benchmarkV31IncrementalSpeedup", {
          defaultValue: "Incremental CodeIndex Speedup",
        }),
      },
    ];
    return defs.flatMap((def) => {
      const metric = normalized[def.key];
      if (!metric || typeof metric !== "object") return [];
      return [{ ...def, metric }];
    });
  }, [v31Frontier, translate]);

  if (v31FrontierCards.length === 0) return null;

  return (
    <section
      data-v31-frontier=""
      aria-label={translate("agent:benchmarkV31FrontierTitle", {
        defaultValue: "v31 Frontier Suite",
      })}
      className="space-y-3"
    >
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <div className="space-y-0.5">
          <div className="flex items-center gap-2">
            <span
              aria-hidden="true"
              className={cn(
                "size-2 shrink-0 rounded-full",
                v31Frontier?.passed === false ? "bg-severity-critical" : "bg-success",
              )}
            />
            <h3 className="text-sm font-semibold text-foreground">
              {translate("agent:benchmarkV31FrontierTitle", {
                defaultValue: "v31 Frontier Suite",
              })}
            </h3>
          </div>
          <p className="text-xs text-muted-foreground">
            {translate("agent:benchmarkV31FrontierSubtitle", {
              defaultValue:
                "Precision taint, dispatch/closure propagation, Z3 symbolic proofs, ReDoS timing, and incremental index cache metrics.",
            })}
          </p>
        </div>
        {typeof v31Frontier?.passed === "boolean" && (
          <span
            className={cn(
              "font-mono text-[11px] font-semibold",
              v31Frontier.passed ? "text-success" : "text-severity-critical",
            )}
          >
            {v31Frontier.passed
              ? translate("agent:benchmarkStatusPass", { defaultValue: "PASS" })
              : translate("agent:benchmarkStatusFail", { defaultValue: "FAIL" })}
          </span>
        )}
      </div>

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
        {v31FrontierCards.map(({ key, title, metric }) => {
          const isPassed =
            typeof metric.passed === "boolean"
              ? metric.passed
              : metric.status
                ? metric.status.toLowerCase() === "passed" ||
                  metric.status.toLowerCase() === "pass"
                : null;
          const negFp = metric.neg_control_fp_rate ?? metric.fp_rate;
          const speedup = metric.speedup ?? metric.speedup_ratio;
          return (
            <article
              key={key}
              data-v31-frontier-card={key}
              className="space-y-2 rounded-md border border-border/70 bg-card/70 p-3 text-xs"
            >
              <div className="flex items-start justify-between gap-2">
                <h4 className="font-medium leading-snug text-foreground">{title}</h4>
                {isPassed !== null && (
                  <span
                    className={cn(
                      "inline-flex shrink-0 items-center gap-1 font-mono text-[10px] font-semibold",
                      isPassed ? "text-success" : "text-severity-critical",
                    )}
                  >
                    <span
                      aria-hidden="true"
                      className={cn(
                        "size-1.5 rounded-full",
                        isPassed ? "bg-success" : "bg-severity-critical",
                      )}
                    />
                    {isPassed
                      ? translate("agent:benchmarkStatusPass", { defaultValue: "PASS" })
                      : translate("agent:benchmarkStatusFail", { defaultValue: "FAIL" })}
                  </span>
                )}
              </div>

              <dl className="flex flex-wrap gap-x-4 gap-y-1 font-mono text-[11px] tabular-nums text-muted-foreground">
                {typeof metric.recall === "number" && (
                  <div>
                    <dt className="font-sans text-[10px]">
                      {translate("agent:benchmarkMetricRecall", { defaultValue: "Recall" })}
                    </dt>
                    <dd className="text-foreground">{formatPct(metric.recall)}</dd>
                  </div>
                )}
                {typeof metric.precision === "number" && (
                  <div>
                    <dt className="font-sans text-[10px]">
                      {translate("agent:benchmarkMetricPrecision", { defaultValue: "Precision" })}
                    </dt>
                    <dd className="text-foreground">{formatPct(metric.precision)}</dd>
                  </div>
                )}
                {typeof negFp === "number" && (
                  <div>
                    <dt className="font-sans text-[10px]">
                      {translate("agent:benchmarkV31NegCtrlFp", { defaultValue: "Neg Ctrl FP" })}
                    </dt>
                    <dd className={cn(negFp === 0 ? "text-success" : "text-severity-critical")}>
                      {formatPct(negFp)}
                    </dd>
                  </div>
                )}
                {typeof speedup === "number" && (
                  <div>
                    <dt className="font-sans text-[10px]">
                      {translate("agent:benchmarkV31Speedup", { defaultValue: "Speedup" })}
                    </dt>
                    <dd className="text-primary">{speedup.toFixed(1)}×</dd>
                  </div>
                )}
                {typeof metric.hit_ratio === "number" && (
                  <div>
                    <dt className="font-sans text-[10px]">
                      {translate("agent:benchmarkV31HitRatio", { defaultValue: "Hit Ratio" })}
                    </dt>
                    <dd className="text-foreground">{formatPct(metric.hit_ratio)}</dd>
                  </div>
                )}
                {typeof metric.elapsed_ms === "number" && (
                  <div>
                    <dt className="font-sans text-[10px]">
                      {translate("agent:benchmarkColRuntime", { defaultValue: "耗时" })}
                    </dt>
                    <dd className="text-foreground">{formatDurationMs(metric.elapsed_ms)}</dd>
                  </div>
                )}
              </dl>

              {(typeof metric.sat_proven === "number" ||
                typeof metric.unsat_proven === "number") && (
                <p className="font-mono text-[11px] tabular-nums text-foreground">
                  {translate("agent:benchmarkV31SatUnsat", {
                    sat: metric.sat_proven ?? 0,
                    unsat: metric.unsat_proven ?? 0,
                    defaultValue: "SAT {{sat}} / UNSAT {{unsat}}",
                  })}
                </p>
              )}

              {typeof metric.cases_passed === "number" && typeof metric.cases_total === "number" && (
                <p className="font-mono text-[11px] tabular-nums text-muted-foreground">
                  {translate("agent:benchmarkV31Cases", {
                    passed: metric.cases_passed,
                    total: metric.cases_total,
                    defaultValue: "{{passed}}/{{total}} cases",
                  })}
                </p>
              )}

              {metric.detail && (
                <p className="text-[11px] text-muted-foreground">{metric.detail}</p>
              )}
            </article>
          );
        })}
      </div>
    </section>
  );
}
