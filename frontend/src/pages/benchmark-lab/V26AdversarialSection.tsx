import { useCallback, useMemo } from "react";
import { useTranslation } from "react-i18next";
import { ChevronDown, ChevronUp } from "lucide-react";
import type { BenchmarkV26AdversarialMetrics } from "@/shared/api/observabilityLab";
import { cn } from "@/shared/utils/utils";
import {
  deltaToneClass,
  displayLanguageName,
  formatDeltaPct,
  formatDurationMs,
  formatPct,
  sortLanguagesByPreference,
} from "./formatters";

interface V26AdversarialSectionProps {
  adversarial: BenchmarkV26AdversarialMetrics;
  runDurationMs: number;
  failedExpanded: boolean;
  onToggleFailedExpanded: () => void;
}

export function V26AdversarialSection({
  adversarial,
  runDurationMs,
  failedExpanded,
  onToggleFailedExpanded,
}: V26AdversarialSectionProps) {
  const { t: translate } = useTranslation();

  const v26Languages = useMemo(
    () => sortLanguagesByPreference(adversarial.per_language),
    [adversarial.per_language],
  );

  const v26DomainLabel = useCallback(
    (domain: string) => {
      switch (domain.trim().toLowerCase()) {
        case "security":
          return translate("agent:benchmarkV26DomainSecurity");
        case "quality":
          return translate("agent:benchmarkV26DomainQuality");
        case "performance":
          return translate("agent:benchmarkV26DomainPerformance");
        default:
          return domain;
      }
    },
    [translate],
  );

  return (
    <section
      data-v26-adversarial=""
      aria-label={translate("agent:benchmarkV26Title")}
      className="space-y-4"
    >
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <div className="space-y-0.5">
          <div className="flex items-center gap-2">
            <span
              aria-hidden="true"
              className={cn(
                "size-2 shrink-0 rounded-full",
                adversarial.passed ? "bg-success" : "bg-severity-critical",
              )}
            />
            <h3 className="text-sm font-semibold text-foreground">
              {translate("agent:benchmarkV26Title")}
            </h3>
          </div>
          <p className="text-xs text-muted-foreground">
            {translate("agent:benchmarkV26Subtitle")}
          </p>
        </div>
        <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
          TP {adversarial.overall.tp} · FN {adversarial.overall.fn} · TN {adversarial.overall.tn} ·
          FP {adversarial.overall.fp} ·{" "}
          {translate("agent:benchmarkV26DecoysRatio", {
            rejected: adversarial.overall.decoy_rejected,
            total: adversarial.overall.decoy_count,
          })}
          {" · "}
          {formatDurationMs(adversarial.overall.duration_ms ?? runDurationMs)}
        </span>
      </div>

      <dl className="grid grid-cols-2 divide-y divide-border/50 border-y border-border/60 sm:grid-cols-4 sm:divide-x sm:divide-y-0">
        <div className="py-3.5 sm:pr-4">
          <dt className="text-[11px] text-muted-foreground">
            {translate("agent:benchmarkKpiRecall")}
          </dt>
          <dd
            className={cn(
              "mt-1 font-mono text-2xl font-semibold tabular-nums",
              adversarial.overall.recall >= 0.9 ? "text-success" : "text-warning",
            )}
          >
            {formatPct(adversarial.overall.recall)}
          </dd>
          {adversarial.delta_vs_prior && (
            <p
              data-v26-delta="recall"
              className={cn(
                "mt-0.5 font-mono text-[11px] tabular-nums",
                deltaToneClass(adversarial.delta_vs_prior.recall_delta),
              )}
            >
              {formatDeltaPct(adversarial.delta_vs_prior.recall_delta)}
            </p>
          )}
        </div>

        <div className="py-3.5 sm:px-4">
          <dt className="text-[11px] text-muted-foreground">
            {translate("agent:benchmarkKpiPrecision")}
          </dt>
          <dd
            className={cn(
              "mt-1 font-mono text-2xl font-semibold tabular-nums",
              adversarial.overall.precision >= 0.9 ? "text-success" : "text-warning",
            )}
          >
            {formatPct(adversarial.overall.precision)}
          </dd>
          {adversarial.delta_vs_prior && (
            <p
              data-v26-delta="precision"
              className={cn(
                "mt-0.5 font-mono text-[11px] tabular-nums",
                deltaToneClass(adversarial.delta_vs_prior.precision_delta),
              )}
            >
              {formatDeltaPct(adversarial.delta_vs_prior.precision_delta)}
            </p>
          )}
        </div>

        <div className="py-3.5 sm:px-4">
          <dt className="text-[11px] text-muted-foreground">
            {translate("agent:benchmarkV14F1")}
          </dt>
          <dd className="mt-1 font-mono text-2xl font-semibold tabular-nums text-foreground">
            {formatPct(adversarial.overall.f1)}
          </dd>
          {adversarial.delta_vs_prior && (
            <p
              data-v26-delta="f1"
              className={cn(
                "mt-0.5 font-mono text-[11px] tabular-nums",
                deltaToneClass(adversarial.delta_vs_prior.f1_delta),
              )}
            >
              {formatDeltaPct(adversarial.delta_vs_prior.f1_delta)}
            </p>
          )}
        </div>

        <div className="py-3.5 sm:pl-4">
          <dt className="text-[11px] text-muted-foreground">
            {translate("agent:benchmarkV26FpDecoyRejection")}
          </dt>
          <dd
            className={cn(
              "mt-1 font-mono text-2xl font-semibold tabular-nums",
              adversarial.overall.fp_decoy_rejection_rate >= 0.9
                ? "text-success"
                : "text-severity-critical",
            )}
          >
            {formatPct(adversarial.overall.fp_decoy_rejection_rate)}
          </dd>
          {adversarial.delta_vs_prior && (
            <p
              data-v26-delta="fp_rejection"
              className={cn(
                "mt-0.5 font-mono text-[11px] tabular-nums",
                deltaToneClass(adversarial.delta_vs_prior.fp_rejection_delta),
              )}
            >
              {formatDeltaPct(adversarial.delta_vs_prior.fp_rejection_delta)}
            </p>
          )}
        </div>
      </dl>

      {adversarial.delta_vs_prior?.prior_run_id && (
        <p className="font-mono text-[11px] text-muted-foreground">
          {translate("agent:benchmarkV26DeltaPrior", {
            runId: adversarial.delta_vs_prior.prior_run_id,
          })}
        </p>
      )}

      {/* Per-Domain Breakdown */}
      {Object.keys(adversarial.per_domain ?? {}).length > 0 && (
        <div className="space-y-2">
          <h4 className="text-xs font-semibold text-foreground">
            {translate("agent:benchmarkV26PerDomainTitle")}
          </h4>
          <div className="overflow-x-auto border-y border-border/60">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-border/60 text-[11px] font-medium text-muted-foreground">
                  <th scope="col" className="py-2 pr-3 font-medium">
                    {translate("agent:benchmarkV26ColDomain")}
                  </th>
                  <th scope="col" className="px-3 py-2 text-right font-medium">
                    TP/FN/TN/FP
                  </th>
                  <th scope="col" className="px-3 py-2 text-right font-medium">
                    {translate("agent:benchmarkV26ColDecoys")}
                  </th>
                  <th scope="col" className="px-3 py-2 text-right font-medium">
                    {translate("agent:benchmarkMetricRecall")}
                  </th>
                  <th scope="col" className="px-3 py-2 text-right font-medium">
                    {translate("agent:benchmarkMetricPrecision")}
                  </th>
                  <th scope="col" className="px-3 py-2 text-right font-medium">
                    F1
                  </th>
                  <th
                    scope="col"
                    className="py-2 pl-3 text-right font-medium whitespace-nowrap"
                  >
                    {translate("agent:benchmarkV26ColFpRejection")}
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/40">
                {Object.entries(adversarial.per_domain).map(([domain, bucket]) => (
                  <tr key={domain} data-v26-domain={domain}>
                    <td className="py-2 pr-3 font-medium text-foreground">
                      {v26DomainLabel(domain)}
                    </td>
                    <td className="px-3 py-2 text-right font-mono tabular-nums text-muted-foreground">
                      {bucket.tp}/{bucket.fn}/{bucket.tn}/{bucket.fp}
                    </td>
                    <td className="px-3 py-2 text-right font-mono tabular-nums text-muted-foreground">
                      {bucket.decoy_rejected}/{bucket.decoy_count}
                    </td>
                    <td className="px-3 py-2 text-right font-mono tabular-nums text-foreground">
                      {formatPct(bucket.recall)}
                    </td>
                    <td className="px-3 py-2 text-right font-mono tabular-nums text-foreground">
                      {formatPct(bucket.precision)}
                    </td>
                    <td className="px-3 py-2 text-right font-mono tabular-nums text-foreground">
                      {formatPct(bucket.f1)}
                    </td>
                    <td className="py-2 pl-3 text-right font-mono tabular-nums text-foreground">
                      {formatPct(bucket.fp_decoy_rejection_rate)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Per-Language Breakdown */}
      {v26Languages.length > 0 && (
        <div className="space-y-2">
          <h4 className="text-xs font-semibold text-foreground">
            {translate("agent:benchmarkV26PerLanguageTitle")}
          </h4>
          <div className="overflow-x-auto border-y border-border/60">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-border/60 text-[11px] font-medium text-muted-foreground">
                  <th scope="col" className="py-2 pr-3 font-medium">
                    {translate("agent:benchmarkV26ColLanguage")}
                  </th>
                  <th scope="col" className="px-3 py-2 text-right font-medium">
                    TP/FN/TN/FP
                  </th>
                  <th scope="col" className="px-3 py-2 text-right font-medium">
                    {translate("agent:benchmarkV26ColDecoys")}
                  </th>
                  <th scope="col" className="px-3 py-2 text-right font-medium">
                    {translate("agent:benchmarkMetricRecall")}
                  </th>
                  <th scope="col" className="px-3 py-2 text-right font-medium">
                    {translate("agent:benchmarkMetricPrecision")}
                  </th>
                  <th scope="col" className="px-3 py-2 text-right font-medium">
                    F1
                  </th>
                  <th
                    scope="col"
                    className="py-2 pl-3 text-right font-medium whitespace-nowrap"
                  >
                    {translate("agent:benchmarkV26ColFpRejection")}
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/40">
                {v26Languages.map(([lang, bucket]) => (
                  <tr key={lang} data-v26-lang={lang.toLowerCase()}>
                    <td className="py-2 pr-3 font-mono font-medium text-foreground">
                      {displayLanguageName(lang)}
                    </td>
                    <td className="px-3 py-2 text-right font-mono tabular-nums text-muted-foreground">
                      {bucket.tp}/{bucket.fn}/{bucket.tn}/{bucket.fp}
                    </td>
                    <td className="px-3 py-2 text-right font-mono tabular-nums text-muted-foreground">
                      {bucket.decoy_rejected}/{bucket.decoy_count}
                    </td>
                    <td className="px-3 py-2 text-right font-mono tabular-nums text-foreground">
                      {formatPct(bucket.recall)}
                    </td>
                    <td className="px-3 py-2 text-right font-mono tabular-nums text-foreground">
                      {formatPct(bucket.precision)}
                    </td>
                    <td className="px-3 py-2 text-right font-mono tabular-nums text-foreground">
                      {formatPct(bucket.f1)}
                    </td>
                    <td className="py-2 pl-3 text-right font-mono tabular-nums text-foreground">
                      {formatPct(bucket.fp_decoy_rejection_rate)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Expandable Failed Cases */}
      {(adversarial.failed_cases?.length ?? 0) > 0 && (
        <div className="border-b border-border/60 pb-2">
          <button
            type="button"
            aria-expanded={failedExpanded}
            onClick={onToggleFailedExpanded}
            className="inline-flex items-center gap-1.5 py-1 text-xs font-medium text-severity-critical hover:underline underline-offset-4"
          >
            {failedExpanded ? (
              <ChevronUp className="w-3.5 h-3.5" />
            ) : (
              <ChevronDown className="w-3.5 h-3.5" />
            )}
            <span>
              {failedExpanded
                ? translate("agent:benchmarkV26CollapseFailed")
                : translate("agent:benchmarkV26ExpandFailed", {
                    count: adversarial.failed_cases!.length,
                  })}
            </span>
          </button>

          {failedExpanded && (
            <ul className="mt-2 divide-y divide-border/40 border-t border-border/40">
              {adversarial.failed_cases!.map((fc, idx) => (
                <li key={`${fc.case_id}-${idx}`} className="py-2 space-y-0.5 text-xs">
                  <div className="flex flex-wrap items-center gap-x-2.5 font-mono">
                    <span className="font-semibold text-foreground">{fc.case_id}</span>
                    <span className="text-muted-foreground">{v26DomainLabel(fc.domain)}</span>
                    <span className="text-muted-foreground">
                      {displayLanguageName(fc.language)}
                    </span>
                    {fc.analyzer && <span className="text-muted-foreground">{fc.analyzer}</span>}
                    {fc.kind && <span className="text-severity-critical">{fc.kind}</span>}
                  </div>
                  {fc.detail && <p className="text-[11px] text-muted-foreground">{fc.detail}</p>}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </section>
  );
}
