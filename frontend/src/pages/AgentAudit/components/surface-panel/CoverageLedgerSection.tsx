import { useTranslation } from "react-i18next";
import type { CoverageLedger } from "./model";

export function CoverageLedgerSection({ ledger }: { ledger: CoverageLedger }) {
  const { t: translate } = useTranslation();
  const deferredSamples = Array.isArray(ledger.deferred_samples)
    ? ledger.deferred_samples.filter((sample): sample is string => typeof sample === "string" && sample.length > 0)
    : [];
  const reasons = ledger.reasons && typeof ledger.reasons === "object" && !Array.isArray(ledger.reasons)
    ? ledger.reasons
    : {};
  const stats = [
    { label: translate("agent:coverageFirstPartyAnalyzed"), value: ledger.first_party_analyzed ?? 0 },
    { label: translate("agent:coverageDeferredByBudget"), value: ledger.deferred_by_budget ?? 0 },
    { label: translate("agent:coverageSkippedGenerated"), value: ledger.skipped_generated ?? 0 },
    { label: translate("agent:coverageSkippedVendor"), value: ledger.skipped_vendor ?? 0 },
    { label: translate("agent:coverageSkippedTest"), value: ledger.skipped_test ?? 0 },
    { label: translate("agent:coverageSkippedAsset"), value: ledger.skipped_asset ?? 0 },
  ];

  return (
    <section aria-label={translate("agent:coverageLedgerTitle")} className="space-y-3 border-b border-border/70 pb-5">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h3 className="text-sm font-semibold text-foreground">{translate("agent:coverageLedgerTitle")}</h3>
        {typeof ledger.total_registered === "number" && (
          <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
            {translate("agent:coverageTotalRegistered", { count: ledger.total_registered })}
          </span>
        )}
      </div>

      <dl className="grid grid-cols-2 gap-y-3 border-y border-border/60 py-3 sm:grid-cols-3 lg:grid-cols-6 lg:gap-y-0 lg:divide-x lg:divide-border/50">
        {stats.map((item) => (
          <div key={item.label} className="min-w-0 lg:px-3 lg:first:pl-0 lg:last:pr-0">
            <dt className="truncate text-[11px] text-muted-foreground">{item.label}</dt>
            <dd className="mt-0.5 font-mono text-sm font-semibold tabular-nums text-foreground">{item.value}</dd>
          </div>
        ))}
      </dl>

      {deferredSamples.length > 0 && (
        <details className="space-y-2">
          <summary className="cursor-pointer text-xs text-muted-foreground hover:text-foreground">
            {translate("agent:coverageDeferredSamples", { count: deferredSamples.length })}
          </summary>
          <ul className="mt-2 divide-y divide-border/50 border-t border-border/50">
            {deferredSamples.map((sample) => (
              <li key={sample} className="flex flex-wrap items-baseline justify-between gap-2 py-1.5 font-mono text-[11px]">
                <span className="break-all text-foreground">{sample}</span>
                {typeof reasons[sample] === "string" && (
                  <span className="text-muted-foreground">{reasons[sample]}</span>
                )}
              </li>
            ))}
          </ul>
        </details>
      )}
    </section>
  );
}
